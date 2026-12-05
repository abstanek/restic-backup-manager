-- Initial schema for restic-backup-manager

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    name TEXT NOT NULL,
    public_key_cose BLOB NOT NULL,
    cose_alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '[]',
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backup_state INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id TEXT PRIMARY KEY NOT NULL,
    challenge TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL, -- 'register' or 'login'
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    uri TEXT NOT NULL,
    encrypted_password TEXT NOT NULL,
    encrypted_env_json TEXT NOT NULL,
    cache_dir TEXT,
    compression TEXT,
    pack_size INTEGER,
    limit_upload INTEGER,
    limit_download INTEGER,
    extra_args TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_jobs (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    repository_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    paths_json TEXT NOT NULL,
    schedule TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    tags_json TEXT NOT NULL DEFAULT '[]',
    hostname TEXT,
    excludes_json TEXT NOT NULL DEFAULT '[]',
    iexcludes_json TEXT NOT NULL DEFAULT '[]',
    exclude_caches INTEGER NOT NULL DEFAULT 0,
    exclude_if_present_json TEXT NOT NULL DEFAULT '[]',
    exclude_larger_than TEXT,
    one_file_system INTEGER NOT NULL DEFAULT 0,
    compression TEXT,
    read_concurrency INTEGER,
    limit_upload INTEGER,
    limit_download INTEGER,
    pack_size INTEGER,
    skip_if_unchanged INTEGER NOT NULL DEFAULT 0,
    extra_args TEXT,
    retention_enabled INTEGER NOT NULL DEFAULT 0,
    keep_last INTEGER,
    keep_hourly INTEGER,
    keep_daily INTEGER,
    keep_weekly INTEGER,
    keep_monthly INTEGER,
    keep_yearly INTEGER,
    keep_within TEXT,
    forget_group_by TEXT,
    auto_prune INTEGER NOT NULL DEFAULT 0,
    last_run_at TEXT,
    last_status TEXT,
    next_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_jobs_repo_id ON backup_jobs(repository_id);

CREATE TABLE IF NOT EXISTS job_runs (
    id TEXT PRIMARY KEY NOT NULL,
    job_id TEXT REFERENCES backup_jobs(id) ON DELETE SET NULL,
    job_name TEXT NOT NULL,
    repository_id TEXT REFERENCES repositories(id) ON DELETE SET NULL,
    repository_name TEXT NOT NULL,
    operation TEXT NOT NULL DEFAULT 'backup', -- 'backup', 'forget', 'check', 'prune', 'restore'
    trigger_type TEXT NOT NULL, -- 'scheduled', 'manual'
    status TEXT NOT NULL, -- 'running', 'succeeded', 'failed', 'cancelled'
    started_at TEXT NOT NULL,
    finished_at TEXT,
    snapshot_id TEXT,
    files_new INTEGER,
    files_changed INTEGER,
    files_unmodified INTEGER,
    dirs_new INTEGER,
    dirs_changed INTEGER,
    dirs_unmodified INTEGER,
    data_added INTEGER,
    total_files_processed INTEGER,
    total_bytes_processed INTEGER,
    total_duration REAL,
    exit_code INTEGER,
    log_output TEXT NOT NULL DEFAULT '',
    error_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job_id ON job_runs(job_id);
CREATE INDEX IF NOT EXISTS idx_job_runs_started_at ON job_runs(started_at DESC);
