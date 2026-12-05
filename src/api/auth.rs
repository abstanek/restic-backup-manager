use crate::{
    api::{
        AdminUser, AppState, AuthUser, build_clear_session_cookie, build_session_cookie,
        resolve_webauthn_rp_and_origin,
    },
    auth::{
        SESSION_COOKIE_NAME, create_session, delete_session_by_token, delete_user_sessions,
        hash_password, verify_password,
        webauthn::{
            self, AuthenticationOptions, LoginFinishRequest, RegisterFinishRequest,
            RegistrationOptions,
        },
    },
    db::{PasskeyRow, UserRow},
    error::{AppError, AppResult},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, header},
};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct LoginPasswordRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user: UserRow,
}

pub async fn login_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<LoginPasswordRequest>,
) -> AppResult<(CookieJar, Json<AuthResponse>)> {
    let username = req.username.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(AppError::BadRequest(
            "username and password are required".to_string(),
        ));
    }

    let user: Option<UserRow> = sqlx::query_as("SELECT * FROM users WHERE username = ?")
        .bind(username)
        .fetch_optional(&state.pool)
        .await?;

    let Some(user) = user else {
        return Err(AppError::Unauthorized("invalid username or password".to_string()));
    };

    if !verify_password(&req.password, &user.password_hash) {
        return Err(AppError::Unauthorized("invalid username or password".to_string()));
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let token = create_session(
        &state.pool,
        &user.id,
        state.config.session_ttl_hours,
        user_agent,
    )
    .await?;

    let jar = jar.add(build_session_cookie(token, &state.config));
    Ok((jar, Json(AuthResponse { user })))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<(CookieJar, Json<serde_json::Value>)> {
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        let _ = delete_session_by_token(&state.pool, cookie.value()).await;
    }
    let jar = jar.add(build_clear_session_cookie(&state.config));
    Ok((jar, Json(serde_json::json!({ "ok": true }))))
}

pub async fn me(AuthUser(user): AuthUser) -> Json<AuthResponse> {
    Json(AuthResponse { user })
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.new_password.len() < 8 {
        return Err(AppError::BadRequest(
            "new password must be at least 8 characters".to_string(),
        ));
    }
    if !verify_password(&req.current_password, &user.password_hash) {
        return Err(AppError::Unauthorized(
            "current password is incorrect".to_string(),
        ));
    }

    let new_hash = hash_password(&req.new_password)?;
    let now = Utc::now().to_rfc3339();
    sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(&new_hash)
        .bind(&now)
        .bind(&user.id)
        .execute(&state.pool)
        .await?;

    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Passkey (WebAuthn) endpoints ---

#[derive(Serialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub cose_alg: i64,
    pub sign_count: i64,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

impl From<PasskeyRow> for PasskeySummary {
    fn from(row: PasskeyRow) -> Self {
        let transports: Vec<String> = serde_json::from_str(&row.transports).unwrap_or_default();
        Self {
            id: row.id,
            name: row.name,
            cose_alg: row.cose_alg,
            sign_count: row.sign_count,
            transports,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        }
    }
}

pub async fn list_passkeys(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> AppResult<Json<Vec<PasskeySummary>>> {
    let rows: Vec<PasskeyRow> =
        sqlx::query_as("SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at DESC")
            .bind(&user.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows.into_iter().map(PasskeySummary::from).collect()))
}

pub async fn delete_passkey(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&user.id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("passkey not found".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn passkey_register_start(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<RegistrationOptions>> {
    let (rp_id, origin) = resolve_webauthn_rp_and_origin(&state.config, &headers)?;
    let opts = webauthn::start_registration(
        &state.pool,
        &user,
        &rp_id,
        &origin,
        &state.config.webauthn_rp_name,
    )
    .await?;
    Ok(Json(opts))
}

pub async fn passkey_register_finish(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> AppResult<Json<PasskeySummary>> {
    let saved = webauthn::finish_registration(&state.pool, &user, req).await?;
    Ok(Json(PasskeySummary::from(saved)))
}

#[derive(Deserialize, Default)]
pub struct PasskeyLoginStartRequest {
    pub username: Option<String>,
}

pub async fn passkey_login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<PasskeyLoginStartRequest>>,
) -> AppResult<Json<AuthenticationOptions>> {
    let (rp_id, origin) = resolve_webauthn_rp_and_origin(&state.config, &headers)?;
    let username = body.and_then(|Json(b)| b.username);
    let opts =
        webauthn::start_authentication(&state.pool, username.as_deref(), &rp_id, &origin).await?;
    Ok(Json(opts))
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<LoginFinishRequest>,
) -> AppResult<(CookieJar, Json<AuthResponse>)> {
    let user = webauthn::finish_authentication(&state.pool, req).await?;
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let token = create_session(
        &state.pool,
        &user.id,
        state.config.session_ttl_hours,
        user_agent,
    )
    .await?;
    let jar = jar.add(build_session_cookie(token, &state.config));
    Ok((jar, Json(AuthResponse { user })))
}

// --- Admin User Management ---

pub async fn list_users(
    _admin: AdminUser,
    State(state): State<AppState>,
) -> AppResult<Json<Vec<UserRow>>> {
    let users: Vec<UserRow> =
        sqlx::query_as("SELECT * FROM users ORDER BY created_at ASC")
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(users))
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub is_admin: bool,
}

pub async fn create_user(
    _admin: AdminUser,
    State(state): State<AppState>,
    Json(req): Json<CreateUserRequest>,
) -> AppResult<Json<UserRow>> {
    let username = req.username.trim();
    if username.len() < 2 || username.len() > 64 {
        return Err(AppError::BadRequest(
            "username must be between 2 and 64 characters".to_string(),
        ));
    }
    if req.password.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters".to_string(),
        ));
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let pw_hash = hash_password(&req.password)?;

    sqlx::query(
        "INSERT INTO users (id, username, password_hash, is_admin, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(&pw_hash)
    .bind(req.is_admin)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    let created: UserRow = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(created))
}

pub async fn delete_user(
    AdminUser(admin): AdminUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    if admin.id == id {
        return Err(AppError::BadRequest(
            "cannot delete your own account".to_string(),
        ));
    }
    let res = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("user not found".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct AdminResetPasswordRequest {
    pub new_password: String,
}

pub async fn admin_reset_password(
    _admin: AdminUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AdminResetPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.new_password.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters".to_string(),
        ));
    }
    let hash = hash_password(&req.new_password)?;
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(&hash)
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("user not found".to_string()));
    }
    delete_user_sessions(&state.pool, &id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
