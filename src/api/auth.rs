use crate::{
    api::{
        AdminUser, AppState, AuthUser, ClientIp, build_clear_session_cookie,
        build_session_cookie, webauthn_rp,
    },
    auth::{
        SESSION_COOKIE_NAME, create_session, delete_other_user_sessions, delete_session_by_token,
        delete_user_sessions,
        hash_password,
        throttle::Limit,
        verify_password, verify_password_or_dummy,
        webauthn::{
            self, FinishAuthenticationRequest, FinishRegistrationRequest,
            StartAuthenticationResponse, StartRegistrationResponse,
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
use std::time::Duration;
use uuid::Uuid;

const MAX_USERNAME_LEN: usize = 64;

/// Failed password logins allowed per username.
const LOGIN_FAILURES_PER_USER: Limit = Limit {
    max: 5,
    window: Duration::from_secs(15 * 60),
};

/// Failed password logins allowed per client address.
const LOGIN_FAILURES_PER_IP: Limit = Limit {
    max: 20,
    window: Duration::from_secs(15 * 60),
};

/// Passkey sign-in ceremonies that one client address can start. Each start stores a
/// challenge row until it expires.
const PASSKEY_STARTS_PER_IP: Limit = Limit {
    max: 30,
    window: Duration::from_secs(60),
};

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
    ClientIp(client_ip): ClientIp,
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
    if username.len() > MAX_USERNAME_LEN {
        return Err(AppError::Unauthorized("invalid username or password".to_string()));
    }

    // Failures count against the username and the client address, whether or not the user
    // exists. The per-username limit holds against a client that rotates addresses.
    let user_key = format!("login-user:{}", username.to_lowercase());
    let ip_key = client_ip.map(|ip| format!("login-ip:{ip}"));
    let limits = [
        (Some(&user_key), LOGIN_FAILURES_PER_USER),
        (ip_key.as_ref(), LOGIN_FAILURES_PER_IP),
    ];
    for (key, limit) in limits {
        if let Some(wait) = key.and_then(|k| state.limiter.check(k, limit).err()) {
            return Err(AppError::TooManyRequests {
                retry_after_secs: wait.as_secs().max(1),
            });
        }
    }

    let user: Option<UserRow> = sqlx::query_as("SELECT * FROM users WHERE username = ?")
        .bind(username)
        .fetch_optional(&state.pool)
        .await?;

    let hash = user.as_ref().map(|u| u.password_hash.as_str());
    let verified = verify_password_or_dummy(&req.password, hash).await?;
    let Some(user) = user.filter(|_| verified) else {
        for (key, limit) in limits {
            if let Some(key) = key {
                state.limiter.record(key, limit);
            }
        }
        return Err(AppError::Unauthorized("invalid username or password".to_string()));
    };
    state.limiter.clear(&user_key);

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

/// Returns `Forbidden` unless `password` is the current password of `user`.
///
/// Sensitive account operations call this function so that a hijacked session alone cannot
/// perform them. The status is 403, not 401, because the session itself is still valid.
async fn require_current_password(user: &UserRow, password: &str) -> AppResult<()> {
    if verify_password(password, &user.password_hash).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "current password is incorrect".to_string(),
        ))
    }
}

pub async fn change_password(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.new_password.len() < 8 {
        return Err(AppError::BadRequest(
            "new password must be at least 8 characters".to_string(),
        ));
    }
    require_current_password(&user, &req.current_password).await?;

    let new_hash = hash_password(&req.new_password).await?;
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
    )
    .bind(&new_hash)
    .bind(&now)
    .bind(&user.id)
        .execute(&state.pool)
        .await?;

    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        delete_other_user_sessions(&state.pool, &user.id, cookie.value()).await?;
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Passkey (WebAuthn) endpoints ---

#[derive(Serialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub algorithm: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

impl From<PasskeyRow> for PasskeySummary {
    fn from(row: PasskeyRow) -> Self {
        let algorithm = webauthn::passkey_algorithm_name(&row);
        Self {
            id: row.id,
            name: row.name,
            algorithm,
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
) -> AppResult<Json<StartRegistrationResponse>> {
    let (rp_id, origin) = webauthn_rp(&state.config)?;
    let resp = webauthn::start_registration(
        &state.pool,
        &user,
        rp_id,
        origin,
        &state.config.webauthn_rp_name,
    )
    .await?;
    Ok(Json(resp))
}

pub async fn passkey_register_finish(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<FinishRegistrationRequest>,
) -> AppResult<Json<PasskeySummary>> {
    let saved = webauthn::finish_registration(
        &state.pool,
        &user,
        &state.config.webauthn_rp_name,
        req,
    )
    .await?;
    Ok(Json(PasskeySummary::from(saved)))
}

pub async fn passkey_login_start(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
) -> AppResult<Json<StartAuthenticationResponse>> {
    let (rp_id, origin) = webauthn_rp(&state.config)?;

    if let Some(key) = client_ip.map(|ip| format!("passkey-start-ip:{ip}")) {
        if let Err(wait) = state.limiter.check(&key, PASSKEY_STARTS_PER_IP) {
            return Err(AppError::TooManyRequests {
                retry_after_secs: wait.as_secs().max(1),
            });
        }
        state.limiter.record(&key, PASSKEY_STARTS_PER_IP);
    }
    let resp = webauthn::start_authentication(
        &state.pool,
        rp_id,
        origin,
        &state.config.webauthn_rp_name,
    )
    .await?;
    Ok(Json(resp))
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<FinishAuthenticationRequest>,
) -> AppResult<(CookieJar, Json<AuthResponse>)> {
    let user =
        webauthn::finish_authentication(&state.pool, &state.config.webauthn_rp_name, req).await?;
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
    /// The caller's own password. Required if `is_admin` is true.
    pub current_password: Option<String>,
}

pub async fn create_user(
    AdminUser(admin): AdminUser,
    State(state): State<AppState>,
    Json(req): Json<CreateUserRequest>,
) -> AppResult<Json<UserRow>> {
    let username = req.username.trim();
    if username.len() < 2 || username.len() > MAX_USERNAME_LEN {
        return Err(AppError::BadRequest(
            "username must be between 2 and 64 characters".to_string(),
        ));
    }
    if req.password.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters".to_string(),
        ));
    }
    if req.is_admin {
        let current = req.current_password.as_deref().unwrap_or_default();
        require_current_password(&admin, current).await?;
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let pw_hash = hash_password(&req.password).await?;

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
    /// The caller's own password.
    pub current_password: String,
}

/// Sets a new password for a user and revokes that user's sessions and passkeys.
pub async fn admin_reset_password(
    AdminUser(admin): AdminUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AdminResetPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.new_password.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters".to_string(),
        ));
    }
    require_current_password(&admin, &req.current_password).await?;

    let hash = hash_password(&req.new_password).await?;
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
    sqlx::query("DELETE FROM passkeys WHERE user_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
