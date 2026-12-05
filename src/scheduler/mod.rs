pub mod cron;

use crate::{
    auth::cleanup_expired_auth_records,
    crypto::SecretCipher,
    db::{BackupJobRow, JobRunRow, RepositoryRow},
    error::{AppError, AppResult},
    restic::{ResticRepoConfig, ResticRunner},
    scheduler::cron::CronSchedule,
};
use chrono::Utc;
use sqlx::SqlitePool;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

#[derive(Clone)]
pub struct Scheduler {
    pool: SqlitePool,
    cipher: SecretCipher,
    runner: ResticRunner,
    interval_secs: u64,
    active_jobs: Arc<Mutex<HashSet<String>>>,
    cancel_handles: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
}

impl Scheduler {
    pub fn new(
        pool: SqlitePool,
        cipher: SecretCipher,
        runner: ResticRunner,
        interval_secs: u64,
    ) -> Self {
        Self {
            pool,
            cipher,
            runner,
            interval_secs,
            active_jobs: Arc::new(Mutex::new(HashSet::new())),
            cancel_handles: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Reconcile interrupted runs from previous shutdowns and compute initial `next_run_at` values.
    pub async fn initialize(&self) -> AppResult<()> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        sqlx::query(
            "UPDATE job_runs
             SET status = 'failed',
                 finished_at = ?,
                 error_message = COALESCE(error_message, 'Interrupted by server restart')
             WHERE status = 'running'",
        )
        .bind(&now_str)
        .execute(&self.pool)
        .await?;

        let jobs: Vec<BackupJobRow> = sqlx::query_as("SELECT * FROM backup_jobs")
            .fetch_all(&self.pool)
            .await?;

        for job in jobs {
            if job.enabled {
                if let Ok(sched) = CronSchedule::parse(&job.schedule) {
                    if let Some(next) = sched.next_after(now) {
                        sqlx::query("UPDATE backup_jobs SET next_run_at = ? WHERE id = ?")
                            .bind(next.to_rfc3339())
                            .bind(&job.id)
                            .execute(&self.pool)
                            .await?;
                    }
                }
            } else {
                sqlx::query("UPDATE backup_jobs SET next_run_at = NULL WHERE id = ?")
                    .bind(&job.id)
                    .execute(&self.pool)
                    .await?;
            }
        }

        Ok(())
    }

    pub fn spawn_background_loop(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(self.interval_secs));
            let mut cleanup_counter: u64 = 0;

            loop {
                tick.tick().await;
                if let Err(e) = self.check_due_jobs().await {
                    tracing::error!(error = %e, "scheduler tick failed");
                }
                cleanup_counter += 1;
                if cleanup_counter % 20 == 0 {
                    let _ = cleanup_expired_auth_records(&self.pool).await;
                }
            }
        });
    }

    pub async fn check_due_jobs(&self) -> AppResult<()> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        let due_jobs: Vec<BackupJobRow> = sqlx::query_as(
            "SELECT * FROM backup_jobs
             WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?",
        )
        .bind(&now_str)
        .fetch_all(&self.pool)
        .await?;

        for job in due_jobs {
            // Advance next_run_at immediately so a slow or skipped job won't re-trigger in the same minute.
            let next_str = CronSchedule::parse(&job.schedule)
                .ok()
                .and_then(|s| s.next_after(now))
                .map(|dt| dt.to_rfc3339());

            sqlx::query("UPDATE backup_jobs SET next_run_at = ? WHERE id = ?")
                .bind(&next_str)
                .bind(&job.id)
                .execute(&self.pool)
                .await?;

            match self.trigger_job(&job.id, "scheduled").await {
                Ok(run) => {
                    tracing::info!(job = %job.name, run_id = %run.id, "Triggered scheduled backup job");
                }
                Err(AppError::Conflict(_)) => {
                    tracing::warn!(job = %job.name, "Skipping scheduled run because job is already running");
                }
                Err(e) => {
                    tracing::error!(job = %job.name, error = %e, "Failed to trigger scheduled job");
                }
            }
        }

        Ok(())
    }

    pub async fn is_job_running(&self, job_id: &str) -> bool {
        self.active_jobs.lock().await.contains(job_id)
    }

    pub async fn running_job_ids(&self) -> Vec<String> {
        self.active_jobs.lock().await.iter().cloned().collect()
    }

    pub async fn cancel_run(&self, run_id: &str) -> AppResult<()> {
        let handles = self.cancel_handles.lock().await;
        if let Some(tx) = handles.get(run_id) {
            let _ = tx.send(true);
            Ok(())
        } else {
            Err(AppError::NotFound("run is not currently active".to_string()))
        }
    }

    pub async fn trigger_job(&self, job_id: &str, trigger_type: &str) -> AppResult<JobRunRow> {
        let job: BackupJobRow = sqlx::query_as("SELECT * FROM backup_jobs WHERE id = ?")
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| AppError::NotFound("backup job not found".to_string()))?;

        let repo: RepositoryRow = sqlx::query_as("SELECT * FROM repositories WHERE id = ?")
            .bind(&job.repository_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| AppError::NotFound("repository not found".to_string()))?;

        {
            let mut active = self.active_jobs.lock().await;
            if active.contains(&job.id) {
                return Err(AppError::Conflict("this backup job is already running".to_string()));
            }
            active.insert(job.id.clone());
        }

        let run_id = Uuid::new_v4().to_string();
        let started_at = Utc::now().to_rfc3339();

        let insert_res = sqlx::query(
            "INSERT INTO job_runs
             (id, job_id, job_name, repository_id, repository_name, operation, trigger_type, status, started_at, log_output)
             VALUES (?, ?, ?, ?, ?, 'backup', ?, 'running', ?, '')",
        )
        .bind(&run_id)
        .bind(&job.id)
        .bind(&job.name)
        .bind(&repo.id)
        .bind(&repo.name)
        .bind(trigger_type)
        .bind(&started_at)
        .execute(&self.pool)
        .await;

        if let Err(e) = insert_res {
            self.active_jobs.lock().await.remove(&job.id);
            return Err(e.into());
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.cancel_handles
            .lock()
            .await
            .insert(run_id.clone(), cancel_tx);

        let run_row: JobRunRow = sqlx::query_as("SELECT * FROM job_runs WHERE id = ?")
            .bind(&run_id)
            .fetch_one(&self.pool)
            .await?;

        let scheduler = self.clone();
        let run_id_bg = run_id.clone();
        tokio::spawn(async move {
            scheduler
                .execute_backup_run(run_id_bg, job, repo, cancel_rx)
                .await;
        });

        Ok(run_row)
    }

    async fn execute_backup_run(
        &self,
        run_id: String,
        job: BackupJobRow,
        repo: RepositoryRow,
        cancel_rx: watch::Receiver<bool>,
    ) {
        let repo_cfg = match ResticRepoConfig::from_row(&repo, &self.cipher) {
            Ok(c) => c,
            Err(e) => {
                self.finish_run_error(&run_id, &job.id, &e.to_string(), None)
                    .await;
                self.cleanup_handles(&run_id, &job.id).await;
                return;
            }
        };

        let backup_res = self
            .runner
            .run_backup_job(&repo_cfg, &job, Some(cancel_rx.clone()))
            .await;

        let mut full_log = String::new();
        match backup_res {
            Ok((exec, summary)) => {
                full_log.push_str(&exec.combined_log());

                if exec.cancelled {
                    let finished_at = Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "UPDATE job_runs
                         SET status = 'cancelled', finished_at = ?, exit_code = ?, log_output = ?, error_message = 'Cancelled by user'
                         WHERE id = ?",
                    )
                    .bind(&finished_at)
                    .bind(exec.exit_code as i64)
                    .bind(&full_log)
                    .bind(&run_id)
                    .execute(&self.pool)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE backup_jobs SET last_run_at = ?, last_status = 'cancelled' WHERE id = ?",
                    )
                    .bind(&finished_at)
                    .bind(&job.id)
                    .execute(&self.pool)
                    .await;
                } else if exec.exit_code != 0 {
                    let err_msg = if !exec.stderr.trim().is_empty() {
                        exec.stderr.trim().to_string()
                    } else {
                        format!("restic backup failed with exit code {}", exec.exit_code)
                    };
                    let finished_at = Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "UPDATE job_runs
                         SET status = 'failed', finished_at = ?, exit_code = ?, log_output = ?, error_message = ?
                         WHERE id = ?",
                    )
                    .bind(&finished_at)
                    .bind(exec.exit_code as i64)
                    .bind(&full_log)
                    .bind(&err_msg)
                    .bind(&run_id)
                    .execute(&self.pool)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE backup_jobs SET last_run_at = ?, last_status = 'failed' WHERE id = ?",
                    )
                    .bind(&finished_at)
                    .bind(&job.id)
                    .execute(&self.pool)
                    .await;
                } else {
                    // Backup succeeded! Optionally run retention/forget policy.
                    let mut final_status = "succeeded";
                    let mut final_err: Option<String> = None;
                    let mut final_exit = exec.exit_code as i64;

                    if job.retention_enabled && has_retention_rules(&job) {
                        full_log.push_str("\n\n=== Applying retention policy (restic forget) ===\n");
                        match self
                            .runner
                            .run_retention_policy(&repo_cfg, &job, Some(cancel_rx))
                            .await
                        {
                            Ok(fexec) => {
                                full_log.push_str(&fexec.combined_log());
                                if fexec.cancelled {
                                    final_status = "cancelled";
                                    final_err = Some("Retention step cancelled by user".to_string());
                                    final_exit = fexec.exit_code as i64;
                                } else if fexec.exit_code != 0 {
                                    final_status = "failed";
                                    final_err = Some(format!(
                                        "Backup succeeded, but retention policy failed (exit {}): {}",
                                        fexec.exit_code,
                                        fexec.stderr.trim()
                                    ));
                                    final_exit = fexec.exit_code as i64;
                                }
                            }
                            Err(e) => {
                                final_status = "failed";
                                final_err = Some(format!(
                                    "Backup succeeded, but retention policy failed: {e}"
                                ));
                            }
                        }
                    }

                    let finished_at = Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "UPDATE job_runs
                         SET status = ?, finished_at = ?, snapshot_id = ?,
                             files_new = ?, files_changed = ?, files_unmodified = ?,
                             dirs_new = ?, dirs_changed = ?, dirs_unmodified = ?,
                             data_added = ?, total_files_processed = ?, total_bytes_processed = ?,
                             total_duration = ?, exit_code = ?, log_output = ?, error_message = ?
                         WHERE id = ?",
                    )
                    .bind(final_status)
                    .bind(&finished_at)
                    .bind(&summary.snapshot_id)
                    .bind(summary.files_new)
                    .bind(summary.files_changed)
                    .bind(summary.files_unmodified)
                    .bind(summary.dirs_new)
                    .bind(summary.dirs_changed)
                    .bind(summary.dirs_unmodified)
                    .bind(summary.data_added)
                    .bind(summary.total_files_processed)
                    .bind(summary.total_bytes_processed)
                    .bind(summary.total_duration)
                    .bind(final_exit)
                    .bind(&full_log)
                    .bind(&final_err)
                    .bind(&run_id)
                    .execute(&self.pool)
                    .await;

                    let _ = sqlx::query(
                        "UPDATE backup_jobs SET last_run_at = ?, last_status = ? WHERE id = ?",
                    )
                    .bind(&finished_at)
                    .bind(final_status)
                    .bind(&job.id)
                    .execute(&self.pool)
                    .await;
                }
            }
            Err(e) => {
                self.finish_run_error(&run_id, &job.id, &e.to_string(), None)
                    .await;
            }
        }

        self.cleanup_handles(&run_id, &job.id).await;
    }

    async fn finish_run_error(
        &self,
        run_id: &str,
        job_id: &str,
        err_msg: &str,
        exit_code: Option<i64>,
    ) {
        let finished_at = Utc::now().to_rfc3339();
        let _ = sqlx::query(
            "UPDATE job_runs
             SET status = 'failed', finished_at = ?, exit_code = ?, error_message = ?
             WHERE id = ?",
        )
        .bind(&finished_at)
        .bind(exit_code)
        .bind(err_msg)
        .bind(run_id)
        .execute(&self.pool)
        .await;

        let _ = sqlx::query(
            "UPDATE backup_jobs SET last_run_at = ?, last_status = 'failed' WHERE id = ?",
        )
        .bind(&finished_at)
        .bind(job_id)
        .execute(&self.pool)
        .await;
    }

    async fn cleanup_handles(&self, run_id: &str, job_id: &str) {
        self.cancel_handles.lock().await.remove(run_id);
        self.active_jobs.lock().await.remove(job_id);
    }
}

fn has_retention_rules(job: &BackupJobRow) -> bool {
    job.keep_last.unwrap_or(0) > 0
        || job.keep_hourly.unwrap_or(0) > 0
        || job.keep_daily.unwrap_or(0) > 0
        || job.keep_weekly.unwrap_or(0) > 0
        || job.keep_monthly.unwrap_or(0) > 0
        || job.keep_yearly.unwrap_or(0) > 0
        || job
            .keep_within
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}
