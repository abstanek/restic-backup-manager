use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::str::FromStr;

pub async fn init_pool(database_url: &str) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::from_str(database_url)
        .with_context(|| format!("invalid DATABASE_URL: {database_url}"))?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .context("failed to connect to SQLite database")?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("failed to run database migrations")?;

    Ok(pool)
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub is_admin: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PasskeyRow {
    pub id: String,
    pub user_id: String,
    #[serde(skip_serializing)]
    pub credential_id: Vec<u8>,
    pub name: String,
    #[serde(skip_serializing)]
    pub public_key_cose: Vec<u8>,
    pub cose_alg: i64,
    pub sign_count: i64,
    pub transports: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct RepositoryRow {
    pub id: String,
    pub name: String,
    pub uri: String,
    #[serde(skip_serializing)]
    pub encrypted_password: String,
    #[serde(skip_serializing)]
    pub encrypted_env_json: String,
    pub cache_dir: Option<String>,
    pub compression: Option<String>,
    pub pack_size: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub extra_args: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct BackupJobRow {
    pub id: String,
    pub name: String,
    pub repository_id: String,
    pub paths_json: String,
    pub schedule: String,
    pub enabled: bool,
    pub tags_json: String,
    pub hostname: Option<String>,
    pub excludes_json: String,
    pub iexcludes_json: String,
    pub exclude_caches: bool,
    pub exclude_if_present_json: String,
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
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct JobRunRow {
    pub id: String,
    pub job_id: Option<String>,
    pub job_name: String,
    pub repository_id: Option<String>,
    pub repository_name: String,
    pub operation: String,
    pub trigger_type: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub snapshot_id: Option<String>,
    pub files_new: Option<i64>,
    pub files_changed: Option<i64>,
    pub files_unmodified: Option<i64>,
    pub dirs_new: Option<i64>,
    pub dirs_changed: Option<i64>,
    pub dirs_unmodified: Option<i64>,
    pub data_added: Option<i64>,
    pub total_files_processed: Option<i64>,
    pub total_bytes_processed: Option<i64>,
    pub total_duration: Option<f64>,
    pub exit_code: Option<i64>,
    pub log_output: String,
    pub error_message: Option<String>,
}
