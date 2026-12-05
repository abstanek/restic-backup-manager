use crate::{
    api::{AppState, AuthUser},
    db::{BackupJobRow, JobRunRow},
    error::{AppError, AppResult},
    scheduler::cron::CronSchedule,
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize)]
pub struct BackupJobView {
    pub id: String,
    pub name: String,
    pub repository_id: String,
    pub repository_name: String,
    pub paths: Vec<String>,
    pub schedule: String,
    pub enabled: bool,
    pub tags: Vec<String>,
    pub hostname: Option<String>,
    pub excludes: Vec<String>,
    pub iexcludes: Vec<String>,
    pub exclude_caches: bool,
    pub exclude_if_present: Vec<String>,
    pub exclude_larger_than: Option<String>,
    pub one_file_system: bool,
    pub compression: Option<String>,
    pub read_concurrency: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub pack_size: Option<i64>,
    pub skip_if_unchanged: bool,
    pub extra_args: Option<String>,
    pub retention_enabled: bool,
    pub keep_last: Option<i64>,
    pub keep_hourly: Option<i64>,
    pub keep_daily: Option<i64>,
    pub keep_weekly: Option<i64>,
    pub keep_monthly: Option<i64>,
    pub keep_yearly: Option<i64>,
    pub keep_within: Option<String>,
    pub forget_group_by: Option<String>,
    pub auto_prune: bool,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub next_run_at: Option<String>,
    pub is_running: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize)]
pub struct UpsertJobRequest {
    pub name: String,
    pub repository_id: String,
    pub paths: Vec<String>,
    pub schedule: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub hostname: Option<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub iexcludes: Vec<String>,
    #[serde(default)]
    pub exclude_caches: bool,
    #[serde(default)]
    pub exclude_if_present: Vec<String>,
    pub exclude_larger_than: Option<String>,
    #[serde(default)]
    pub one_file_system: bool,
    pub compression: Option<String>,
    pub read_concurrency: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub pack_size: Option<i64>,
    #[serde(default)]
    pub skip_if_unchanged: bool,
    pub extra_args: Option<String>,
    #[serde(default)]
    pub retention_enabled: bool,
    pub keep_last: Option<i64>,
    pub keep_hourly: Option<i64>,
    pub keep_daily: Option<i64>,
    pub keep_weekly: Option<i64>,
    pub keep_monthly: Option<i64>,
    pub keep_yearly: Option<i64>,
    pub keep_within: Option<String>,
    pub forget_group_by: Option<String>,
    #[serde(default)]
    pub auto_prune: bool,
}

fn default_true() -> bool {
    true
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn clean_opt(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

async fn to_job_view(row: BackupJobRow, state: &AppState) -> BackupJobView {
    let repo_name: String = sqlx::query_scalar("SELECT name FROM repositories WHERE id = ?")
        .bind(&row.repository_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "Unknown".to_string());

    let is_running = state.scheduler.is_job_running(&row.id).await;

    BackupJobView {
        id: row.id,
        name: row.name,
        repository_id: row.repository_id,
        repository_name: repo_name,
        paths: serde_json::from_str(&row.paths_json).unwrap_or_default(),
        schedule: row.schedule,
        enabled: row.enabled,
        tags: serde_json::from_str(&row.tags_json).unwrap_or_default(),
        hostname: row.hostname,
        excludes: serde_json::from_str(&row.excludes_json).unwrap_or_default(),
        iexcludes: serde_json::from_str(&row.iexcludes_json).unwrap_or_default(),
        exclude_caches: row.exclude_caches,
        exclude_if_present: serde_json::from_str(&row.exclude_if_present_json).unwrap_or_default(),
        exclude_larger_than: row.exclude_larger_than,
        one_file_system: row.one_file_system,
        compression: row.compression,
        read_concurrency: row.read_concurrency,
        limit_upload: row.limit_upload,
        limit_download: row.limit_download,
        pack_size: row.pack_size,
        skip_if_unchanged: row.skip_if_unchanged,
        extra_args: row.extra_args,
        retention_enabled: row.retention_enabled,
        keep_last: row.keep_last,
        keep_hourly: row.keep_hourly,
        keep_daily: row.keep_daily,
        keep_weekly: row.keep_weekly,
        keep_monthly: row.keep_monthly,
        keep_yearly: row.keep_yearly,
        keep_within: row.keep_within,
        forget_group_by: row.forget_group_by,
        auto_prune: row.auto_prune,
        last_run_at: row.last_run_at,
        last_status: row.last_status,
        next_run_at: row.next_run_at,
        is_running,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

pub async fn list_jobs(
    _user: AuthUser,
    State(state): State<AppState>,
) -> AppResult<Json<Vec<BackupJobView>>> {
    let rows: Vec<BackupJobRow> = sqlx::query_as("SELECT * FROM backup_jobs ORDER BY name ASC")
        .fetch_all(&state.pool)
        .await?;
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        views.push(to_job_view(row, &state).await);
    }
    Ok(Json(views))
}

pub async fn get_job(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<BackupJobView>> {
    let row: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("backup job not found".to_string()))?;
    Ok(Json(to_job_view(row, &state).await))
}

pub async fn create_job(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<UpsertJobRequest>,
) -> AppResult<Json<BackupJobView>> {
    let name = req.name.trim();
    let paths = clean_list(req.paths);
    if name.is_empty() {
        return Err(AppError::BadRequest("job name is required".to_string()));
    }
    if paths.is_empty() {
        return Err(AppError::BadRequest(
            "at least one source path is required".to_string(),
        ));
    }

    let sched = CronSchedule::parse(&req.schedule)
        .map_err(|e| AppError::BadRequest(format!("invalid cron schedule: {e}")))?;

    let repo_exists: Option<(String,)> =
        sqlx::query_as("SELECT id FROM repositories WHERE id = ?")
            .bind(&req.repository_id)
            .fetch_optional(&state.pool)
            .await?;
    if repo_exists.is_none() {
        return Err(AppError::BadRequest("selected repository does not exist".to_string()));
    }

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let next_run_at = if req.enabled {
        sched.next_after(now).map(|dt| dt.to_rfc3339())
    } else {
        None
    };

    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO backup_jobs (
            id, name, repository_id, paths_json, schedule, enabled,
            tags_json, hostname, excludes_json, iexcludes_json, exclude_caches,
            exclude_if_present_json, exclude_larger_than, one_file_system,
            compression, read_concurrency, limit_upload, limit_download, pack_size,
            skip_if_unchanged, extra_args,
            retention_enabled, keep_last, keep_hourly, keep_daily, keep_weekly,
            keep_monthly, keep_yearly, keep_within, forget_group_by, auto_prune,
            next_run_at, created_at, updated_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?
        )",
    )
    .bind(&id)
    .bind(name)
    .bind(&req.repository_id)
    .bind(serde_json::to_string(&paths).unwrap())
    .bind(req.schedule.trim())
    .bind(req.enabled)
    .bind(serde_json::to_string(&clean_list(req.tags)).unwrap())
    .bind(clean_opt(req.hostname))
    .bind(serde_json::to_string(&clean_list(req.excludes)).unwrap())
    .bind(serde_json::to_string(&clean_list(req.iexcludes)).unwrap())
    .bind(req.exclude_caches)
    .bind(serde_json::to_string(&clean_list(req.exclude_if_present)).unwrap())
    .bind(clean_opt(req.exclude_larger_than))
    .bind(req.one_file_system)
    .bind(clean_opt(req.compression))
    .bind(req.read_concurrency)
    .bind(req.limit_upload)
    .bind(req.limit_download)
    .bind(req.pack_size)
    .bind(req.skip_if_unchanged)
    .bind(clean_opt(req.extra_args))
    .bind(req.retention_enabled)
    .bind(req.keep_last)
    .bind(req.keep_hourly)
    .bind(req.keep_daily)
    .bind(req.keep_weekly)
    .bind(req.keep_monthly)
    .bind(req.keep_yearly)
    .bind(clean_opt(req.keep_within))
    .bind(clean_opt(req.forget_group_by))
    .bind(req.auto_prune)
    .bind(&next_run_at)
    .bind(&now_str)
    .bind(&now_str)
    .execute(&state.pool)
    .await?;

    let row: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(to_job_view(row, &state).await))
}

pub async fn update_job(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpsertJobRequest>,
) -> AppResult<Json<BackupJobView>> {
    let _existing: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("backup job not found".to_string()))?;

    let name = req.name.trim();
    let paths = clean_list(req.paths);
    if name.is_empty() || paths.is_empty() {
        return Err(AppError::BadRequest(
            "name and at least one source path are required".to_string(),
        ));
    }

    let sched = CronSchedule::parse(&req.schedule)
        .map_err(|e| AppError::BadRequest(format!("invalid cron schedule: {e}")))?;

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let next_run_at = if req.enabled {
        sched.next_after(now).map(|dt| dt.to_rfc3339())
    } else {
        None
    };

    sqlx::query(
        "UPDATE backup_jobs SET
            name = ?, repository_id = ?, paths_json = ?, schedule = ?, enabled = ?,
            tags_json = ?, hostname = ?, excludes_json = ?, iexcludes_json = ?, exclude_caches = ?,
            exclude_if_present_json = ?, exclude_larger_than = ?, one_file_system = ?,
            compression = ?, read_concurrency = ?, limit_upload = ?, limit_download = ?, pack_size = ?,
            skip_if_unchanged = ?, extra_args = ?,
            retention_enabled = ?, keep_last = ?, keep_hourly = ?, keep_daily = ?, keep_weekly = ?,
            keep_monthly = ?, keep_yearly = ?, keep_within = ?, forget_group_by = ?, auto_prune = ?,
            next_run_at = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(name)
    .bind(&req.repository_id)
    .bind(serde_json::to_string(&paths).unwrap())
    .bind(req.schedule.trim())
    .bind(req.enabled)
    .bind(serde_json::to_string(&clean_list(req.tags)).unwrap())
    .bind(clean_opt(req.hostname))
    .bind(serde_json::to_string(&clean_list(req.excludes)).unwrap())
    .bind(serde_json::to_string(&clean_list(req.iexcludes)).unwrap())
    .bind(req.exclude_caches)
    .bind(serde_json::to_string(&clean_list(req.exclude_if_present)).unwrap())
    .bind(clean_opt(req.exclude_larger_than))
    .bind(req.one_file_system)
    .bind(clean_opt(req.compression))
    .bind(req.read_concurrency)
    .bind(req.limit_upload)
    .bind(req.limit_download)
    .bind(req.pack_size)
    .bind(req.skip_if_unchanged)
    .bind(clean_opt(req.extra_args))
    .bind(req.retention_enabled)
    .bind(req.keep_last)
    .bind(req.keep_hourly)
    .bind(req.keep_daily)
    .bind(req.keep_weekly)
    .bind(req.keep_monthly)
    .bind(req.keep_yearly)
    .bind(clean_opt(req.keep_within))
    .bind(clean_opt(req.forget_group_by))
    .bind(req.auto_prune)
    .bind(&next_run_at)
    .bind(&now_str)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    let row: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(to_job_view(row, &state).await))
}

pub async fn delete_job(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("backup job not found".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn toggle_job(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<BackupJobView>> {
    let job: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("backup job not found".to_string()))?;

    let new_enabled = !job.enabled;
    let now = Utc::now();
    let next_run_at = if new_enabled {
        CronSchedule::parse(&job.schedule)
            .ok()
            .and_then(|s| s.next_after(now))
            .map(|dt| dt.to_rfc3339())
    } else {
        None
    };

    sqlx::query(
        "UPDATE backup_jobs SET enabled = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(new_enabled)
    .bind(&next_run_at)
    .bind(now.to_rfc3339())
    .bind(&id)
    .execute(&state.pool)
    .await?;

    let updated: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(to_job_view(updated, &state).await))
}

pub async fn run_job_now(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<JobRunRow>> {
    let run = state.scheduler.trigger_job(&id, "manual").await?;
    Ok(Json(run))
}

#[derive(Deserialize)]
pub struct ListRunsQuery {
    pub job_id: Option<String>,
    pub repository_id: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_runs(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<ListRunsQuery>,
) -> AppResult<Json<Vec<JobRunRow>>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);

    let runs: Vec<JobRunRow> = if let Some(job_id) = q.job_id.filter(|s| !s.is_empty()) {
        sqlx::query_as(
            "SELECT * FROM job_runs WHERE job_id = ? ORDER BY started_at DESC LIMIT ?",
        )
        .bind(job_id)
        .bind(limit)
        .fetch_all(&state.pool)
        .await?
    } else if let Some(repo_id) = q.repository_id.filter(|s| !s.is_empty()) {
        sqlx::query_as(
            "SELECT * FROM job_runs WHERE repository_id = ? ORDER BY started_at DESC LIMIT ?",
        )
        .bind(repo_id)
        .bind(limit)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as("SELECT * FROM job_runs ORDER BY started_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&state.pool)
            .await?
    };

    Ok(Json(runs))
}

pub async fn get_run(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<JobRunRow>> {
    let run: JobRunRow = sqlx::query_as("SELECT * FROM job_runs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("run not found".to_string()))?;
    Ok(Json(run))
}

pub async fn cancel_run(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    state.scheduler.cancel_run(&id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
