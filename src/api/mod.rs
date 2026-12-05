pub mod auth;
pub mod jobs;
pub mod repos;

use crate::{
    auth::{SESSION_COOKIE_NAME, get_user_by_session_token, throttle::AttemptLimiter},
    config::AppConfig,
    crypto::SecretCipher,
    db::UserRow,
    error::{AppError, AppResult},
    restic::ResticRunner,
    scheduler::{Scheduler, cron::CronSchedule},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, FromRequestParts, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use cookie::{Cookie, SameSite, time::Duration as CookieDuration};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tower_http::{set_header::SetResponseHeaderLayer, trace::TraceLayer};

#[derive(Embed)]
#[folder = "web/"]
struct WebAssets;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<AppConfig>,
    pub cipher: SecretCipher,
    pub runner: ResticRunner,
    pub scheduler: Arc<Scheduler>,
    pub limiter: Arc<AttemptLimiter>,
}

pub struct AuthUser(pub UserRow);
pub struct AdminUser(pub UserRow);

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar
            .get(SESSION_COOKIE_NAME)
            .map(|c| c.value().to_string())
            .ok_or_else(|| AppError::Unauthorized("authentication required".to_string()))?;

        let user = get_user_by_session_token(&state.pool, &token)
            .await?
            .ok_or_else(|| AppError::Unauthorized("session expired or invalid".to_string()))?;

        Ok(AuthUser(user))
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let AuthUser(user) = AuthUser::from_request_parts(parts, state).await?;
        if !user.is_admin {
            return Err(AppError::Forbidden("administrator privileges required".to_string()));
        }
        Ok(AdminUser(user))
    }
}

/// The address of the client, used as a rate-limit key.
///
/// By default this is the TCP peer address. If `TRUST_PROXY_HEADERS` is set, it is the last
/// entry of `X-Forwarded-For`, which is the address the nearest proxy saw. The value is `None`
/// if the server cannot determine an address.
pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let forwarded = state
            .config
            .trust_proxy_headers
            .then(|| parts.headers.get("x-forwarded-for"))
            .flatten()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok());
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());
        Ok(ClientIp(forwarded.or(peer)))
    }
}

pub fn build_session_cookie(token: String, config: &AppConfig) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(config.cookie_secure)
        .max_age(CookieDuration::hours(config.session_ttl_hours))
        .build()
}

pub fn build_clear_session_cookie(config: &AppConfig) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(config.cookie_secure)
        .max_age(CookieDuration::ZERO)
        .build()
}

/// Returns the configured WebAuthn `(rp_id, origin)`.
/// Returns `AppError::NotConfigured` if passkeys are disabled.
pub fn webauthn_rp(config: &AppConfig) -> AppResult<(&str, &str)> {
    config.webauthn_rp().ok().flatten().ok_or_else(|| {
        AppError::NotConfigured(
            "passkeys are disabled: the server operator must set WEBAUTHN_RP_ID and \
             WEBAUTHN_RP_ORIGIN"
                .to_string(),
        )
    })
}

/// Defence in depth against script injection: the UI loads scripts only from its own origin
/// and uses no inline scripts or inline event handlers. `style-src` allows `'unsafe-inline'`
/// because the UI renders `style` attributes.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; \
    form-action 'self'; frame-ancestors 'none'";

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        // Health
        .route("/health", get(health))
        // Auth & Passkeys
        .route("/auth/login", post(auth::login_password))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/passkeys", get(auth::list_passkeys))
        .route("/auth/passkeys/{id}", delete(auth::delete_passkey))
        .route("/auth/passkey/register/start", post(auth::passkey_register_start))
        .route("/auth/passkey/register/finish", post(auth::passkey_register_finish))
        .route("/auth/passkey/login/start", post(auth::passkey_login_start))
        .route("/auth/passkey/login/finish", post(auth::passkey_login_finish))
        // Users (Admin)
        .route("/users", get(auth::list_users).post(auth::create_user))
        .route("/users/{id}", delete(auth::delete_user))
        .route("/users/{id}/password", post(auth::admin_reset_password))
        // System, Cron, and Container Path Browser
        .route("/system/info", get(system_info))
        .route("/fs/browse", get(browse_fs))
        .route("/cron/preview", post(cron_preview))
        // Repositories
        .route("/repositories", get(repos::list_repositories).post(repos::create_repository))
        .route(
            "/repositories/{id}",
            get(repos::get_repository)
                .put(repos::update_repository)
                .delete(repos::delete_repository),
        )
        .route("/repositories/{id}/init", post(repos::init_repository))
        .route("/repositories/{id}/test", post(repos::test_repository))
        .route("/repositories/{id}/stats", get(repos::repository_stats))
        .route("/repositories/{id}/check", post(repos::check_repository))
        .route("/repositories/{id}/prune", post(repos::prune_repository))
        .route("/repositories/{id}/unlock", post(repos::unlock_repository))
        // Snapshots & Contents
        .route("/repositories/{id}/snapshots", get(repos::list_snapshots))
        .route("/repositories/{id}/snapshots/{snap_id}", delete(repos::delete_snapshot))
        .route("/repositories/{id}/snapshots/{snap_id}/ls", get(repos::ls_snapshot))
        .route("/repositories/{id}/snapshots/{snap_id}/dump", get(repos::dump_snapshot_file))
        .route("/repositories/{id}/snapshots/{snap_id}/restore", post(repos::restore_snapshot))
        // Backup Jobs
        .route("/jobs", get(jobs::list_jobs).post(jobs::create_job))
        .route(
            "/jobs/{id}",
            get(jobs::get_job)
                .put(jobs::update_job)
                .delete(jobs::delete_job),
        )
        .route("/jobs/{id}/run", post(jobs::run_job_now))
        .route("/jobs/{id}/toggle", post(jobs::toggle_job))
        // Job Runs
        .route("/runs", get(jobs::list_runs))
        .route("/runs/{id}", get(jobs::get_run))
        .route("/runs/{id}/cancel", post(jobs::cancel_run));

    let api = api.layer(middleware::from_fn_with_state(
        state.clone(),
        reject_cross_origin_writes,
    ));

    Router::new()
        .nest("/api", api)
        .fallback(serve_static)
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Rejects state-changing requests that a browser sends from another origin.
///
/// The session cookie is `SameSite=Lax`, and browsers still attach it to requests from other
/// ports and sibling subdomains of the same site. Clients that are not browsers send neither
/// `Sec-Fetch-Site` nor `Origin`, and their requests pass.
async fn reject_cross_origin_writes(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let is_read = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !is_read && !is_same_origin(req.headers(), &state.config) {
        return Err(AppError::Forbidden(
            "cross-origin request rejected".to_string(),
        ));
    }
    Ok(next.run(req).await)
}

fn is_same_origin(headers: &HeaderMap, config: &AppConfig) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return matches!(site.as_bytes(), b"same-origin" | b"none");
    }

    // Browsers omit Sec-Fetch-Site on plain HTTP outside localhost, but still send Origin
    // with every request that is not a GET or HEAD.
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let configured = config.webauthn_rp_origin.as_deref();
    if configured.is_some_and(|o| o.trim_end_matches('/') == origin) {
        return true;
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    origin
        .split_once("://")
        .is_some_and(|(_, authority)| Some(authority) == host)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

#[derive(Serialize)]
struct SystemInfoResponse {
    version: &'static str,
    restic_version: Option<String>,
    restic_error: Option<String>,
    backup_roots: Vec<String>,
    allow_unrestricted_paths: bool,
    running_job_ids: Vec<String>,
    repositories_count: i64,
    jobs_count: i64,
    enabled_jobs_count: i64,
    server_time_utc: String,
}

async fn system_info(
    _user: AuthUser,
    State(state): State<AppState>,
) -> AppResult<Json<SystemInfoResponse>> {
    let (restic_version, restic_error) = match state.runner.version().await {
        Ok(v) => (Some(v), None),
        Err(e) => (None, Some(e.to_string())),
    };

    let (repos_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM repositories")
        .fetch_one(&state.pool)
        .await?;
    let (jobs_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM backup_jobs")
        .fetch_one(&state.pool)
        .await?;
    let (enabled_jobs_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM backup_jobs WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await?;

    Ok(Json(SystemInfoResponse {
        version: env!("CARGO_PKG_VERSION"),
        restic_version,
        restic_error,
        backup_roots: state
            .config
            .backup_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        allow_unrestricted_paths: state.config.allow_unrestricted_paths,
        running_job_ids: state.scheduler.running_job_ids().await,
        repositories_count: repos_count,
        jobs_count,
        enabled_jobs_count,
        server_time_utc: Utc::now().to_rfc3339(),
    }))
}

#[derive(Deserialize)]
struct CronPreviewRequest {
    schedule: String,
    count: Option<usize>,
}

#[derive(Serialize)]
struct CronPreviewResponse {
    valid: bool,
    error: Option<String>,
    next_runs: Vec<String>,
}

async fn cron_preview(
    _user: AuthUser,
    Json(req): Json<CronPreviewRequest>,
) -> Json<CronPreviewResponse> {
    let count = req.count.unwrap_or(5).clamp(1, 20);
    match CronSchedule::parse(&req.schedule) {
        Ok(sched) => {
            let next_runs = sched
                .next_n(Utc::now(), count)
                .into_iter()
                .map(|dt| dt.to_rfc3339())
                .collect();
            Json(CronPreviewResponse {
                valid: true,
                error: None,
                next_runs,
            })
        }
        Err(e) => Json(CronPreviewResponse {
            valid: false,
            error: Some(e.to_string()),
            next_runs: Vec::new(),
        }),
    }
}

#[derive(Deserialize)]
struct BrowseFsQuery {
    path: Option<String>,
}

#[derive(Serialize)]
struct FsEntry {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
}

#[derive(Serialize)]
struct BrowseFsResponse {
    current_path: Option<String>,
    parent_path: Option<String>,
    roots: Vec<String>,
    entries: Vec<FsEntry>,
}

async fn browse_fs(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<BrowseFsQuery>,
) -> AppResult<Json<BrowseFsResponse>> {
    let roots: Vec<String> = state
        .config
        .backup_roots
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    let requested = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // If no path requested and multiple roots exist, show the roots themselves
    let Some(req_path_str) = requested else {
        if state.config.backup_roots.len() > 1 {
            let entries = state
                .config
                .backup_roots
                .iter()
                .map(|p| FsEntry {
                    name: p.display().to_string(),
                    path: p.display().to_string(),
                    is_dir: p.is_dir(),
                    size: 0,
                })
                .collect();
            return Ok(Json(BrowseFsResponse {
                current_path: None,
                parent_path: None,
                roots,
                entries,
            }));
        }
        let Some(default_root) = state.config.backup_roots.first() else {
            return Ok(Json(BrowseFsResponse {
                current_path: None,
                parent_path: None,
                roots,
                entries: Vec::new(),
            }));
        };
        return list_directory(default_root, &state.config, roots);
    };

    let target = PathBuf::from(req_path_str);
    list_directory(&target, &state.config, roots)
}

fn is_path_within_roots(candidate: &Path, config: &AppConfig) -> bool {
    if config.allow_unrestricted_paths {
        return true;
    }
    let canon_cand = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    config.backup_roots.iter().any(|root| {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        canon_cand.starts_with(&canon_root)
    })
}

fn list_directory(
    target: &Path,
    config: &AppConfig,
    roots: Vec<String>,
) -> AppResult<Json<BrowseFsResponse>> {
    if !is_path_within_roots(target, config) {
        return Err(AppError::Forbidden(
            "path is outside configured BACKUP_ROOTS".to_string(),
        ));
    }

    let canon = std::fs::canonicalize(target)
        .map_err(|e| AppError::NotFound(format!("cannot access {}: {e}", target.display())))?;
    if !is_path_within_roots(&canon, config) {
        return Err(AppError::Forbidden(
            "resolved path is outside configured BACKUP_ROOTS".to_string(),
        ));
    }

    let read_dir = std::fs::read_dir(&canon)
        .map_err(|e| AppError::BadRequest(format!("cannot list {}: {e}", canon.display())))?;

    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        entries.push(FsEntry {
            name,
            path: path.display().to_string(),
            is_dir: meta.is_dir(),
            size: if meta.is_file() { meta.len() } else { 0 },
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let parent_path = canon
        .parent()
        .filter(|p| is_path_within_roots(p, config))
        .map(|p| p.display().to_string());

    Ok(Json(BrowseFsResponse {
        current_path: Some(canon.display().to_string()),
        parent_path,
        roots,
        entries,
    }))
}

async fn serve_static(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = WebAssets::get(path) {
        let mime = guess_mime(path);
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime)],
            asset.data.into_owned(),
        )
            .into_response();
    }

    // SPA fallback to index.html for non-API paths
    if !raw_path.starts_with("api/") {
        if let Some(index) = WebAssets::get("index.html") {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                index.data.into_owned(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

fn guess_mime(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}
