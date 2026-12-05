use crate::{
    api::{AppState, AuthUser},
    db::RepositoryRow,
    error::{AppError, AppResult},
    restic::{ResticLsNode, ResticRepoConfig, ResticSnapshot, ResticStats},
};
use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Cursor, path::PathBuf};
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

#[derive(Serialize)]
pub struct RepositoryView {
    pub id: String,
    pub name: String,
    pub uri: String,
    pub env_keys: Vec<String>,
    pub cache_dir: Option<String>,
    pub compression: Option<String>,
    pub pack_size: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub extra_args: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

fn repo_to_view(row: RepositoryRow, state: &AppState) -> RepositoryView {
    let env_keys = state
        .cipher
        .decrypt(&row.encrypted_env_json)
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .map(|m| m.into_keys().collect())
        .unwrap_or_default();

    RepositoryView {
        id: row.id,
        name: row.name,
        uri: row.uri,
        env_keys,
        cache_dir: row.cache_dir,
        compression: row.compression,
        pack_size: row.pack_size,
        limit_upload: row.limit_upload,
        limit_download: row.limit_download,
        extra_args: row.extra_args,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

#[derive(Deserialize)]
pub struct CreateRepositoryRequest {
    pub name: String,
    pub uri: String,
    pub password: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cache_dir: Option<String>,
    pub compression: Option<String>,
    pub pack_size: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub extra_args: Option<String>,
    #[serde(default)]
    pub init: bool,
}

#[derive(Deserialize)]
pub struct UpdateRepositoryRequest {
    pub name: String,
    pub uri: String,
    pub password: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub cache_dir: Option<String>,
    pub compression: Option<String>,
    pub pack_size: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub extra_args: Option<String>,
}

async fn load_repo_row(state: &AppState, id: &str) -> AppResult<RepositoryRow> {
    sqlx::query_as("SELECT * FROM repositories WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("repository not found".to_string()))
}

fn clean_opt_str(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

pub async fn list_repositories(
    _user: AuthUser,
    State(state): State<AppState>,
) -> AppResult<Json<Vec<RepositoryView>>> {
    let rows: Vec<RepositoryRow> =
        sqlx::query_as("SELECT * FROM repositories ORDER BY name ASC")
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(
        rows.into_iter().map(|r| repo_to_view(r, &state)).collect(),
    ))
}

pub async fn get_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<RepositoryView>> {
    let row = load_repo_row(&state, &id).await?;
    Ok(Json(repo_to_view(row, &state)))
}

pub async fn create_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateRepositoryRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let name = req.name.trim();
    let uri = req.uri.trim();
    if name.is_empty() || uri.is_empty() || req.password.is_empty() {
        return Err(AppError::BadRequest(
            "name, uri, and password are required".to_string(),
        ));
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let enc_pw = state.cipher.encrypt(&req.password)?;
    let env_json = serde_json::to_string(&req.env).unwrap_or_else(|_| "{}".to_string());
    let enc_env = state.cipher.encrypt(&env_json)?;

    sqlx::query(
        "INSERT INTO repositories
         (id, name, uri, encrypted_password, encrypted_env_json, cache_dir, compression, pack_size, limit_upload, limit_download, extra_args, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(uri)
    .bind(&enc_pw)
    .bind(&enc_env)
    .bind(clean_opt_str(req.cache_dir))
    .bind(clean_opt_str(req.compression))
    .bind(req.pack_size)
    .bind(req.limit_upload)
    .bind(req.limit_download)
    .bind(clean_opt_str(req.extra_args))
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    let row = load_repo_row(&state, &id).await?;
    let mut init_output: Option<String> = None;
    let mut init_error: Option<String> = None;

    if req.init {
        let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
        match state.runner.init(&cfg).await {
            Ok(out) => init_output = Some(out),
            Err(e) => init_error = Some(e.to_string()),
        }
    }

    Ok(Json(serde_json::json!({
        "repository": repo_to_view(row, &state),
        "init_output": init_output,
        "init_error": init_error,
    })))
}

pub async fn update_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpdateRepositoryRequest>,
) -> AppResult<Json<RepositoryView>> {
    let existing = load_repo_row(&state, &id).await?;
    let name = req.name.trim();
    let uri = req.uri.trim();
    if name.is_empty() || uri.is_empty() {
        return Err(AppError::BadRequest("name and uri are required".to_string()));
    }

    let enc_pw = match req.password.as_deref().filter(|s| !s.is_empty()) {
        Some(pw) => state.cipher.encrypt(pw)?,
        None => existing.encrypted_password,
    };

    let enc_env = match req.env {
        Some(map) => {
            let env_json = serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string());
            state.cipher.encrypt(&env_json)?
        }
        None => existing.encrypted_env_json,
    };

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE repositories
         SET name = ?, uri = ?, encrypted_password = ?, encrypted_env_json = ?,
             cache_dir = ?, compression = ?, pack_size = ?, limit_upload = ?, limit_download = ?,
             extra_args = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(name)
    .bind(uri)
    .bind(&enc_pw)
    .bind(&enc_env)
    .bind(clean_opt_str(req.cache_dir))
    .bind(clean_opt_str(req.compression))
    .bind(req.pack_size)
    .bind(req.limit_upload)
    .bind(req.limit_download)
    .bind(clean_opt_str(req.extra_args))
    .bind(&now)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    let updated = load_repo_row(&state, &id).await?;
    Ok(Json(repo_to_view(updated, &state)))
}

pub async fn delete_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM repositories WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("repository not found".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn init_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let out = state.runner.init(&cfg).await?;
    Ok(Json(serde_json::json!({ "ok": true, "output": out })))
}

pub async fn test_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let config_info = state.runner.test_connection(&cfg).await?;
    Ok(Json(serde_json::json!({ "ok": true, "config": config_info })))
}

#[derive(Deserialize)]
pub struct StatsQuery {
    pub snapshot_id: Option<String>,
}

pub async fn repository_stats(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<StatsQuery>,
) -> AppResult<Json<ResticStats>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let stats = state
        .runner
        .stats(&cfg, q.snapshot_id.as_deref())
        .await?;
    Ok(Json(stats))
}

#[derive(Deserialize, Default)]
pub struct CheckRepoRequest {
    #[serde(default)]
    pub read_data: bool,
}

pub async fn check_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<CheckRepoRequest>>,
) -> AppResult<Json<serde_json::Value>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let read_data = body.map(|Json(b)| b.read_data).unwrap_or(false);

    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let exec = state.runner.check(&cfg, read_data).await?;
    let finished_at = Utc::now().to_rfc3339();
    let status = if exec.exit_code == 0 {
        "succeeded"
    } else {
        "failed"
    };
    let log = exec.combined_log();
    let err = if exec.exit_code == 0 {
        None
    } else {
        Some(exec.stderr.trim().to_string())
    };

    sqlx::query(
        "INSERT INTO job_runs
         (id, job_id, job_name, repository_id, repository_name, operation, trigger_type, status, started_at, finished_at, exit_code, log_output, error_message)
         VALUES (?, NULL, ?, ?, ?, 'check', 'manual', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(if read_data { "Check Repository (read-data)" } else { "Check Repository" })
    .bind(&row.id)
    .bind(&row.name)
    .bind(status)
    .bind(&started_at)
    .bind(&finished_at)
    .bind(exec.exit_code as i64)
    .bind(&log)
    .bind(&err)
    .execute(&state.pool)
    .await?;

    Ok(Json(serde_json::json!({
        "ok": exec.exit_code == 0,
        "run_id": run_id,
        "exit_code": exec.exit_code,
        "output": log,
    })))
}

pub async fn prune_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;

    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let exec = state.runner.prune(&cfg).await?;
    let finished_at = Utc::now().to_rfc3339();
    let status = if exec.exit_code == 0 {
        "succeeded"
    } else {
        "failed"
    };
    let log = exec.combined_log();
    let err = if exec.exit_code == 0 {
        None
    } else {
        Some(exec.stderr.trim().to_string())
    };

    sqlx::query(
        "INSERT INTO job_runs
         (id, job_id, job_name, repository_id, repository_name, operation, trigger_type, status, started_at, finished_at, exit_code, log_output, error_message)
         VALUES (?, NULL, 'Prune Repository', ?, ?, 'prune', 'manual', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(&row.id)
    .bind(&row.name)
    .bind(status)
    .bind(&started_at)
    .bind(&finished_at)
    .bind(exec.exit_code as i64)
    .bind(&log)
    .bind(&err)
    .execute(&state.pool)
    .await?;

    Ok(Json(serde_json::json!({
        "ok": exec.exit_code == 0,
        "run_id": run_id,
        "exit_code": exec.exit_code,
        "output": log,
    })))
}

pub async fn unlock_repository(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let out = state.runner.unlock(&cfg).await?;
    Ok(Json(serde_json::json!({ "ok": true, "output": out })))
}

// --- Snapshots & Snapshot Content Browsing ---

#[derive(Deserialize)]
pub struct ListSnapshotsQuery {
    pub tag: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
}

pub async fn list_snapshots(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ListSnapshotsQuery>,
) -> AppResult<Json<Vec<ResticSnapshot>>> {
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let snaps = state
        .runner
        .snapshots(
            &cfg,
            q.tag.as_deref(),
            q.host.as_deref(),
            q.path.as_deref(),
        )
        .await?;
    Ok(Json(snaps))
}

#[derive(Deserialize)]
pub struct DeleteSnapshotQuery {
    #[serde(default)]
    pub prune: bool,
}

pub async fn delete_snapshot(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((id, snap_id)): Path<(String, String)>,
    Query(q): Query<DeleteSnapshotQuery>,
) -> AppResult<Json<serde_json::Value>> {
    validate_snapshot_id(&snap_id)?;
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let out = state
        .runner
        .forget_snapshot(&cfg, &snap_id, q.prune)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true, "output": out })))
}

#[derive(Deserialize)]
pub struct LsSnapshotQuery {
    pub path: Option<String>,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Serialize)]
pub struct LsSnapshotResponse {
    pub snapshot_id: String,
    pub path: String,
    pub entries: Vec<ResticLsNode>,
}

pub async fn ls_snapshot(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((id, snap_id)): Path<(String, String)>,
    Query(q): Query<LsSnapshotQuery>,
) -> AppResult<Json<LsSnapshotResponse>> {
    validate_snapshot_id(&snap_id)?;
    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let dir_path = q.path.unwrap_or_else(|| "/".to_string());
    let entries = state
        .runner
        .ls(&cfg, &snap_id, &dir_path, q.recursive)
        .await?;
    Ok(Json(LsSnapshotResponse {
        snapshot_id: snap_id,
        path: if dir_path.trim().is_empty() {
            "/".to_string()
        } else {
            dir_path
        },
        entries,
    }))
}

const DUMP_FIRST_CHUNK_LEN: usize = 64 * 1024;

#[derive(Deserialize)]
pub struct DumpSnapshotQuery {
    pub path: String,
}

pub async fn dump_snapshot_file(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((id, snap_id)): Path<(String, String)>,
    Query(q): Query<DumpSnapshotQuery>,
) -> AppResult<Response> {
    validate_snapshot_id(&snap_id)?;
    let file_path = q.path.trim();
    if file_path.is_empty() {
        return Err(AppError::BadRequest("path query parameter is required".to_string()));
    }

    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;
    let mut child = state.runner.spawn_dump(&cfg, &snap_id, file_path)?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Restic("failed to capture restic dump stdout".to_string()))?;

    // Drain stderr concurrently so that restic never blocks on a full pipe.
    let stderr = child.stderr.take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    // Read the first chunk before responding. If restic cannot open the snapshot or the
    // file, it exits without writing to stdout, and the client gets an error instead of an
    // empty download. A failure after the first chunk truncates the download.
    let mut first = vec![0u8; DUMP_FIRST_CHUNK_LEN];
    let len = stdout
        .read(&mut first)
        .await
        .map_err(|e| AppError::Restic(format!("failed reading restic dump: {e}")))?;
    first.truncate(len);

    if first.is_empty() {
        let status = child
            .wait()
            .await
            .map_err(|e| AppError::Restic(format!("failed waiting on restic dump: {e}")))?;
        if !status.success() {
            let err_buf = stderr_task.await.unwrap_or_default();
            let msg = String::from_utf8_lossy(&err_buf).trim().to_string();
            return Err(AppError::Restic(if msg.is_empty() {
                format!("restic dump failed with exit status {status}")
            } else {
                msg
            }));
        }
    } else {
        // Reap restic when it exits. If the client disconnects, the body drops stdout and
        // restic exits on the broken pipe.
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }

    let body = Body::from_stream(ReaderStream::new(Cursor::new(first).chain(stdout)));

    let filename = file_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download")
        .replace('"', "_");

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    if let Ok(cd) = format!("attachment; filename=\"{filename}\"").parse() {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }

    Ok((StatusCode::OK, headers, body).into_response())
}

#[derive(Deserialize)]
pub struct RestoreSnapshotRequest {
    pub target: String,
    #[serde(default)]
    pub includes: Vec<String>,
}

pub async fn restore_snapshot(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((id, snap_id)): Path<(String, String)>,
    Json(req): Json<RestoreSnapshotRequest>,
) -> AppResult<Json<serde_json::Value>> {
    validate_snapshot_id(&snap_id)?;
    let target = req.target.trim();
    if target.is_empty() {
        return Err(AppError::BadRequest("restore target path is required".to_string()));
    }

    let row = load_repo_row(&state, &id).await?;
    let cfg = ResticRepoConfig::from_row(&row, &state.cipher)?;

    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let exec = state
        .runner
        .restore(&cfg, &snap_id, &PathBuf::from(target), &req.includes)
        .await?;
    let finished_at = Utc::now().to_rfc3339();
    let status = if exec.exit_code == 0 {
        "succeeded"
    } else {
        "failed"
    };
    let log = exec.combined_log();
    let err = if exec.exit_code == 0 {
        None
    } else {
        Some(exec.stderr.trim().to_string())
    };

    sqlx::query(
        "INSERT INTO job_runs
         (id, job_id, job_name, repository_id, repository_name, operation, trigger_type, status, started_at, finished_at, snapshot_id, exit_code, log_output, error_message)
         VALUES (?, NULL, ?, ?, ?, 'restore', 'manual', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(format!("Restore {} -> {}", &snap_id.chars().take(8).collect::<String>(), target))
    .bind(&row.id)
    .bind(&row.name)
    .bind(status)
    .bind(&started_at)
    .bind(&finished_at)
    .bind(&snap_id)
    .bind(exec.exit_code as i64)
    .bind(&log)
    .bind(&err)
    .execute(&state.pool)
    .await?;

    Ok(Json(serde_json::json!({
        "ok": exec.exit_code == 0,
        "run_id": run_id,
        "exit_code": exec.exit_code,
        "output": log,
    })))
}

fn validate_snapshot_id(snap_id: &str) -> AppResult<()> {
    let s = snap_id.trim();
    if s.is_empty()
        || s.len() > 64
        || !(s == "latest" || s.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::BadRequest("invalid snapshot ID".to_string()));
    }
    Ok(())
}
