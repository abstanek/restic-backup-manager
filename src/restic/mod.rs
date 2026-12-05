use crate::{
    crypto::SecretCipher,
    db::{BackupJobRow, RepositoryRow},
    error::{AppError, AppResult},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    sync::watch,
};

#[derive(Debug, Clone)]
pub struct ResticRepoConfig {
    pub uri: String,
    pub password: String,
    pub env: BTreeMap<String, String>,
    pub cache_dir: Option<String>,
    pub compression: Option<String>,
    pub pack_size: Option<i64>,
    pub limit_upload: Option<i64>,
    pub limit_download: Option<i64>,
    pub extra_args: Option<String>,
}

impl ResticRepoConfig {
    pub fn from_row(row: &RepositoryRow, cipher: &SecretCipher) -> AppResult<Self> {
        let password = cipher
            .decrypt(&row.encrypted_password)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to decrypt repo password: {e}")))?;
        let env_json = cipher
            .decrypt(&row.encrypted_env_json)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to decrypt repo env: {e}")))?;
        let env: BTreeMap<String, String> = serde_json::from_str(&env_json).unwrap_or_default();

        Ok(Self {
            uri: row.uri.clone(),
            password,
            env,
            cache_dir: row.cache_dir.clone(),
            compression: row.compression.clone(),
            pack_size: row.pack_size,
            limit_upload: row.limit_upload,
            limit_download: row.limit_download,
            extra_args: row.extra_args.clone(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ResticRunner {
    pub bin: String,
    pub default_cache_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResticSnapshot {
    pub id: String,
    #[serde(default)]
    pub short_id: Option<String>,
    pub time: String,
    #[serde(default)]
    pub tree: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub program_version: Option<String>,
    #[serde(default)]
    pub summary: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResticLsNode {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String, // "file", "dir", "symlink", etc.
    pub path: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub mode: Option<u64>,
    #[serde(default)]
    pub permissions: Option<String>,
    #[serde(default)]
    pub mtime: Option<String>,
    #[serde(default)]
    pub uid: Option<u64>,
    #[serde(default)]
    pub gid: Option<u64>,
    #[serde(default)]
    pub linktarget: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResticBackupSummary {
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResticStats {
    #[serde(default)]
    pub total_size: u64,
    #[serde(default)]
    pub total_file_count: u64,
    #[serde(default)]
    pub snapshots_count: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct CommandExecution {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub cancelled: bool,
}

impl CommandExecution {
    pub fn combined_log(&self) -> String {
        match (self.stdout.trim().is_empty(), self.stderr.trim().is_empty()) {
            (false, false) => format!("{}\n--- stderr ---\n{}", self.stdout.trim_end(), self.stderr.trim_end()),
            (false, true) => self.stdout.clone(),
            (true, false) => self.stderr.clone(),
            (true, true) => String::new(),
        }
    }
}

impl ResticRunner {
    pub fn new(bin: impl Into<String>, default_cache_dir: PathBuf) -> Self {
        Self {
            bin: bin.into(),
            default_cache_dir,
        }
    }

    fn base_command(&self, repo: &ResticRepoConfig) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env("RESTIC_REPOSITORY", &repo.uri);
        cmd.env("RESTIC_PASSWORD", &repo.password);

        let cache_dir = repo
            .cache_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_cache_dir.clone());
        let _ = std::fs::create_dir_all(&cache_dir);
        cmd.env("RESTIC_CACHE_DIR", cache_dir);

        for (k, v) in &repo.env {
            let k = k.trim();
            if !k.is_empty() && k != "RESTIC_REPOSITORY" && k != "RESTIC_PASSWORD" {
                cmd.env(k, v);
            }
        }

        // Global repo-level restic flags (job-level flags may override where applicable)
        if let Some(comp) = repo.compression.as_deref().filter(|s| !s.is_empty()) {
            cmd.arg("--compression").arg(comp);
        }
        if let Some(ps) = repo.pack_size.filter(|&v| v > 0) {
            cmd.arg("--pack-size").arg(ps.to_string());
        }
        if let Some(lu) = repo.limit_upload.filter(|&v| v > 0) {
            cmd.arg("--limit-upload").arg(lu.to_string());
        }
        if let Some(ld) = repo.limit_download.filter(|&v| v > 0) {
            cmd.arg("--limit-download").arg(ld.to_string());
        }
        if let Some(extra) = repo.extra_args.as_deref() {
            for arg in split_args(extra) {
                cmd.arg(arg);
            }
        }

        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd
    }

    pub async fn version(&self) -> AppResult<String> {
        let out = Command::new(&self.bin)
            .arg("version")
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|e| AppError::Restic(format!("failed to execute '{}': {e}", self.bin)))?;
        if !out.status.success() {
            return Err(AppError::Restic(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    pub async fn init(&self, repo: &ResticRepoConfig) -> AppResult<String> {
        let mut cmd = self.base_command(repo);
        cmd.arg("init");
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        Ok(exec.combined_log())
    }

    pub async fn test_connection(&self, repo: &ResticRepoConfig) -> AppResult<serde_json::Value> {
        let mut cmd = self.base_command(repo);
        cmd.arg("cat").arg("config");
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        let val = serde_json::from_str::<serde_json::Value>(exec.stdout.trim())
            .unwrap_or_else(|_| serde_json::json!({ "raw": exec.stdout.trim() }));
        Ok(val)
    }

    pub async fn stats(
        &self,
        repo: &ResticRepoConfig,
        snapshot_id: Option<&str>,
    ) -> AppResult<ResticStats> {
        let mut cmd = self.base_command(repo);
        cmd.arg("stats").arg("--json");
        if let Some(id) = snapshot_id {
            cmd.arg(id);
        }
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        serde_json::from_str::<ResticStats>(exec.stdout.trim())
            .map_err(|e| AppError::Restic(format!("failed to parse restic stats JSON: {e}")))
    }

    pub async fn check(&self, repo: &ResticRepoConfig, read_data: bool) -> AppResult<CommandExecution> {
        let mut cmd = self.base_command(repo);
        cmd.arg("check");
        if read_data {
            cmd.arg("--read-data");
        }
        run_command(cmd, None).await
    }

    pub async fn prune(&self, repo: &ResticRepoConfig) -> AppResult<CommandExecution> {
        let mut cmd = self.base_command(repo);
        cmd.arg("prune");
        run_command(cmd, None).await
    }

    pub async fn unlock(&self, repo: &ResticRepoConfig) -> AppResult<String> {
        let mut cmd = self.base_command(repo);
        cmd.arg("unlock");
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        Ok(exec.combined_log())
    }

    pub async fn snapshots(
        &self,
        repo: &ResticRepoConfig,
        tag: Option<&str>,
        host: Option<&str>,
        path: Option<&str>,
    ) -> AppResult<Vec<ResticSnapshot>> {
        let mut cmd = self.base_command(repo);
        cmd.arg("snapshots").arg("--json");
        if let Some(t) = tag.filter(|s| !s.trim().is_empty()) {
            cmd.arg("--tag").arg(t);
        }
        if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
            cmd.arg("--host").arg(h);
        }
        if let Some(p) = path.filter(|s| !s.trim().is_empty()) {
            cmd.arg("--path").arg(p);
        }
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        let trimmed = exec.stdout.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }
        let mut snaps: Vec<ResticSnapshot> = serde_json::from_str(trimmed)
            .map_err(|e| AppError::Restic(format!("failed to parse restic snapshots JSON: {e}")))?;
        for s in &mut snaps {
            if s.short_id.is_none() {
                s.short_id = Some(s.id.chars().take(8).collect());
            }
        }
        // Newest first
        snaps.sort_by(|a, b| b.time.cmp(&a.time));
        Ok(snaps)
    }

    pub async fn forget_snapshot(
        &self,
        repo: &ResticRepoConfig,
        snapshot_id: &str,
        prune: bool,
    ) -> AppResult<String> {
        let mut cmd = self.base_command(repo);
        cmd.arg("forget").arg(snapshot_id);
        if prune {
            cmd.arg("--prune");
        }
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }
        Ok(exec.combined_log())
    }

    /// List entries inside a snapshot at `dir_path`.
    /// Because `restic ls` outputs recursively, when `recursive == false` we return direct
    /// children of `dir_path` (synthesizing missing intermediate directories when needed so
    /// top-level browsing from `/` always works cleanly!).
    pub async fn ls(
        &self,
        repo: &ResticRepoConfig,
        snapshot_id: &str,
        dir_path: &str,
        recursive: bool,
    ) -> AppResult<Vec<ResticLsNode>> {
        let mut cmd = self.base_command(repo);
        cmd.arg("ls").arg("--json").arg(snapshot_id);
        let norm_dir = normalize_snapshot_dir(dir_path);
        if norm_dir != "/" {
            cmd.arg(&norm_dir);
        }
        let exec = run_command(cmd, None).await?;
        if exec.exit_code != 0 {
            return Err(AppError::Restic(non_empty_err(&exec)));
        }

        let all_nodes = parse_ls_ndjson(&exec.stdout);
        if recursive {
            return Ok(all_nodes);
        }

        Ok(filter_direct_children(all_nodes, &norm_dir))
    }

    /// Spawn `restic dump <snapshot_id> <file_path>` for streaming file download.
    pub fn spawn_dump(
        &self,
        repo: &ResticRepoConfig,
        snapshot_id: &str,
        file_path: &str,
    ) -> AppResult<Child> {
        let mut cmd = self.base_command(repo);
        cmd.arg("dump").arg(snapshot_id).arg(file_path);
        cmd.spawn()
            .map_err(|e| AppError::Restic(format!("failed to spawn restic dump: {e}")))
    }

    pub async fn restore(
        &self,
        repo: &ResticRepoConfig,
        snapshot_id: &str,
        target: &Path,
        includes: &[String],
    ) -> AppResult<CommandExecution> {
        let mut cmd = self.base_command(repo);
        cmd.arg("restore")
            .arg(snapshot_id)
            .arg("--target")
            .arg(target);
        for inc in includes {
            if !inc.trim().is_empty() {
                cmd.arg("--include").arg(inc);
            }
        }
        run_command(cmd, None).await
    }

    pub async fn run_backup_job(
        &self,
        repo: &ResticRepoConfig,
        job: &BackupJobRow,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> AppResult<(CommandExecution, ResticBackupSummary)> {
        let paths: Vec<String> = serde_json::from_str(&job.paths_json).unwrap_or_default();
        if paths.is_empty() {
            return Err(AppError::BadRequest("backup job has no source paths configured".to_string()));
        }

        let mut cmd = self.base_command(repo);
        cmd.arg("backup").arg("--json");

        // Standard restic backup options
        let tags: Vec<String> = serde_json::from_str(&job.tags_json).unwrap_or_default();
        for tag in tags {
            if !tag.trim().is_empty() {
                cmd.arg("--tag").arg(tag.trim());
            }
        }
        if let Some(host) = job.hostname.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--host").arg(host.trim());
        }

        let excludes: Vec<String> = serde_json::from_str(&job.excludes_json).unwrap_or_default();
        for ex in excludes {
            if !ex.trim().is_empty() {
                cmd.arg("--exclude").arg(ex.trim());
            }
        }
        let iexcludes: Vec<String> = serde_json::from_str(&job.iexcludes_json).unwrap_or_default();
        for iex in iexcludes {
            if !iex.trim().is_empty() {
                cmd.arg("--iexclude").arg(iex.trim());
            }
        }
        if job.exclude_caches {
            cmd.arg("--exclude-caches");
        }
        let exclude_if_present: Vec<String> =
            serde_json::from_str(&job.exclude_if_present_json).unwrap_or_default();
        for marker in exclude_if_present {
            if !marker.trim().is_empty() {
                cmd.arg("--exclude-if-present").arg(marker.trim());
            }
        }
        if let Some(max_sz) = job
            .exclude_larger_than
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            cmd.arg("--exclude-larger-than").arg(max_sz.trim());
        }
        if job.one_file_system {
            cmd.arg("--one-file-system");
        }
        if let Some(comp) = job.compression.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--compression").arg(comp.trim());
        }
        if let Some(rc) = job.read_concurrency.filter(|&v| v > 0) {
            cmd.arg("--read-concurrency").arg(rc.to_string());
        }
        if let Some(lu) = job.limit_upload.filter(|&v| v > 0) {
            cmd.arg("--limit-upload").arg(lu.to_string());
        }
        if let Some(ld) = job.limit_download.filter(|&v| v > 0) {
            cmd.arg("--limit-download").arg(ld.to_string());
        }
        if let Some(ps) = job.pack_size.filter(|&v| v > 0) {
            cmd.arg("--pack-size").arg(ps.to_string());
        }
        if job.skip_if_unchanged {
            cmd.arg("--skip-if-unchanged");
        }
        if let Some(extra) = job.extra_args.as_deref() {
            for arg in split_args(extra) {
                cmd.arg(arg);
            }
        }

        cmd.arg("--");
        for p in &paths {
            cmd.arg(p);
        }

        let exec = run_command(cmd, cancel_rx).await?;
        let summary = parse_backup_summary(&exec.stdout);
        Ok((exec, summary))
    }

    pub async fn run_retention_policy(
        &self,
        repo: &ResticRepoConfig,
        job: &BackupJobRow,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> AppResult<CommandExecution> {
        let mut cmd = self.base_command(repo);
        cmd.arg("forget");

        if let Some(v) = job.keep_last.filter(|&v| v > 0) {
            cmd.arg("--keep-last").arg(v.to_string());
        }
        if let Some(v) = job.keep_hourly.filter(|&v| v > 0) {
            cmd.arg("--keep-hourly").arg(v.to_string());
        }
        if let Some(v) = job.keep_daily.filter(|&v| v > 0) {
            cmd.arg("--keep-daily").arg(v.to_string());
        }
        if let Some(v) = job.keep_weekly.filter(|&v| v > 0) {
            cmd.arg("--keep-weekly").arg(v.to_string());
        }
        if let Some(v) = job.keep_monthly.filter(|&v| v > 0) {
            cmd.arg("--keep-monthly").arg(v.to_string());
        }
        if let Some(v) = job.keep_yearly.filter(|&v| v > 0) {
            cmd.arg("--keep-yearly").arg(v.to_string());
        }
        if let Some(w) = job.keep_within.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--keep-within").arg(w.trim());
        }
        if let Some(gb) = job
            .forget_group_by
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            cmd.arg("--group-by").arg(gb.trim());
        }

        // Scope retention to this job's host/tags if specified
        if let Some(host) = job.hostname.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--host").arg(host.trim());
        }
        let tags: Vec<String> = serde_json::from_str(&job.tags_json).unwrap_or_default();
        if !tags.is_empty() {
            cmd.arg("--tag").arg(tags.join(","));
        }

        if job.auto_prune {
            cmd.arg("--prune");
        }

        run_command(cmd, cancel_rx).await
    }
}

async fn run_command(
    mut cmd: Command,
    mut cancel_rx: Option<watch::Receiver<bool>>,
) -> AppResult<CommandExecution> {
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Restic(format!("failed to spawn restic: {e}")))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut cancelled = false;
    let status = if let Some(ref mut rx) = cancel_rx {
        tokio::select! {
            res = child.wait() => res.map_err(|e| AppError::Restic(format!("wait failed: {e}")))?,
            _ = async {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                cancelled = true;
                let _ = child.kill().await;
                child.wait().await.map_err(|e| AppError::Restic(format!("wait after kill failed: {e}")))?
            }
        }
    } else {
        child
            .wait()
            .await
            .map_err(|e| AppError::Restic(format!("wait failed: {e}")))?
    };

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();

    Ok(CommandExecution {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        cancelled,
    })
}

fn non_empty_err(exec: &CommandExecution) -> String {
    let err = exec.stderr.trim();
    if !err.is_empty() {
        err.to_string()
    } else if !exec.stdout.trim().is_empty() {
        exec.stdout.trim().to_string()
    } else {
        format!("restic exited with status {}", exec.exit_code)
    }
}

/// Parse restic backup `--json` newline-delimited JSON output to extract the final summary.
pub fn parse_backup_summary(stdout: &str) -> ResticBackupSummary {
    let mut summary = ResticBackupSummary::default();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("message_type").and_then(|v| v.as_str()) == Some("summary") {
            summary.snapshot_id = val
                .get("snapshot_id")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            summary.files_new = val.get("files_new").and_then(|v| v.as_i64());
            summary.files_changed = val.get("files_changed").and_then(|v| v.as_i64());
            summary.files_unmodified = val.get("files_unmodified").and_then(|v| v.as_i64());
            summary.dirs_new = val.get("dirs_new").and_then(|v| v.as_i64());
            summary.dirs_changed = val.get("dirs_changed").and_then(|v| v.as_i64());
            summary.dirs_unmodified = val.get("dirs_unmodified").and_then(|v| v.as_i64());
            summary.data_added = val.get("data_added").and_then(|v| v.as_i64());
            summary.total_files_processed =
                val.get("total_files_processed").and_then(|v| v.as_i64());
            summary.total_bytes_processed =
                val.get("total_bytes_processed").and_then(|v| v.as_i64());
            summary.total_duration = val.get("total_duration").and_then(|v| v.as_f64());
        }
    }
    summary
}

pub fn parse_ls_ndjson(stdout: &str) -> Vec<ResticLsNode> {
    let mut nodes = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("struct_type").and_then(|v| v.as_str()) == Some("node") {
            if let Ok(node) = serde_json::from_value::<ResticLsNode>(val) {
                nodes.push(node);
            }
        }
    }
    nodes
}

fn normalize_snapshot_dir(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    with_leading.trim_end_matches('/').to_string()
}

/// Filter a recursive list of restic `ls` nodes down to direct children of `dir`.
pub fn filter_direct_children(nodes: Vec<ResticLsNode>, dir: &str) -> Vec<ResticLsNode> {
    let norm_dir = normalize_snapshot_dir(dir);
    let prefix = if norm_dir == "/" {
        "/".to_string()
    } else {
        format!("{norm_dir}/")
    };

    let mut direct_map: BTreeMap<String, ResticLsNode> = BTreeMap::new();
    let mut implicit_dirs: BTreeSet<String> = BTreeSet::new();

    for node in nodes {
        let node_path = normalize_snapshot_dir(&node.path);
        if node_path == norm_dir {
            continue;
        }
        let Some(rel) = node_path.strip_prefix(&prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        if let Some((first_seg, _rest)) = rel.split_once('/') {
            let child_path = format!("{prefix}{first_seg}");
            implicit_dirs.insert(child_path);
        } else {
            direct_map.insert(node_path, node);
        }
    }

    for dir_path in implicit_dirs {
        if !direct_map.contains_key(&dir_path) {
            let name = dir_path
                .rsplit('/')
                .next()
                .unwrap_or(&dir_path)
                .to_string();
            direct_map.insert(
                dir_path.clone(),
                ResticLsNode {
                    name,
                    node_type: "dir".to_string(),
                    path: dir_path,
                    size: None,
                    mode: None,
                    permissions: Some("drwxr-xr-x".to_string()),
                    mtime: None,
                    uid: None,
                    gid: None,
                    linktarget: None,
                },
            );
        }
    }

    let mut result: Vec<ResticLsNode> = direct_map.into_values().collect();
    result.sort_by(|a, b| {
        let a_is_dir = a.node_type == "dir";
        let b_is_dir = b.node_type == "dir";
        b_is_dir
            .cmp(&a_is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result
}

/// Safe whitespace/quote argument splitter (no shell invocation).
pub fn split_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_backup_summary_json() {
        let ndjson = r#"
{"message_type":"status","percent_done":0.5,"total_files":10}
{"message_type":"summary","files_new":3,"files_changed":1,"files_unmodified":6,"dirs_new":1,"dirs_changed":0,"dirs_unmodified":2,"data_added":1048576,"total_files_processed":10,"total_bytes_processed":2097152,"total_duration":1.25,"snapshot_id":"abcdef1234567890"}
"#;
        let s = parse_backup_summary(ndjson);
        assert_eq!(s.snapshot_id.as_deref(), Some("abcdef1234567890"));
        assert_eq!(s.files_new, Some(3));
        assert_eq!(s.data_added, Some(1048576));
        assert_eq!(s.total_files_processed, Some(10));
    }

    #[test]
    fn filters_ls_to_direct_children_and_synthesizes_dirs() {
        let ndjson = r#"
{"struct_type":"snapshot","id":"abc"}
{"struct_type":"node","name":"sources","type":"dir","path":"/sources"}
{"struct_type":"node","name":"docs","type":"dir","path":"/sources/docs"}
{"struct_type":"node","name":"readme.txt","type":"file","path":"/sources/docs/readme.txt","size":123}
{"struct_type":"node","name":"notes.md","type":"file","path":"/sources/notes.md","size":45}
"#;
        let all = parse_ls_ndjson(ndjson);
        let root_children = filter_direct_children(all.clone(), "/");
        assert_eq!(root_children.len(), 1);
        assert_eq!(root_children[0].path, "/sources");

        let source_children = filter_direct_children(all, "/sources");
        assert_eq!(source_children.len(), 2);
        assert_eq!(source_children[0].name, "docs");
        assert_eq!(source_children[0].node_type, "dir");
        assert_eq!(source_children[1].name, "notes.md");
        assert_eq!(source_children[1].size, Some(45));
    }

    #[test]
    fn splits_extra_args_safely() {
        assert_eq!(
            split_args(r#"--option "s3.connections=8" --verbose 'a b'"#),
            vec!["--option", "s3.connections=8", "--verbose", "a b"]
        );
    }
}
