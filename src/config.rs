use anyhow::bail;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub database_url: String,
    pub restic_bin: String,
    pub restic_cache_dir: PathBuf,
    pub backup_roots: Vec<PathBuf>,
    pub allow_unrestricted_paths: bool,
    pub admin_username: String,
    pub admin_password: Option<String>,
    pub secret_key_hex: Option<String>,
    pub webauthn_rp_id: Option<String>,
    pub webauthn_rp_origin: Option<String>,
    pub webauthn_rp_name: String,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub trust_proxy_headers: bool,
    pub scheduler_interval_secs: u64,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let data_dir = PathBuf::from(
            std::env::var("DATA_DIR").unwrap_or_else(|_| "./data".to_string()),
        );
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            let db_path = data_dir.join("manager.db");
            format!("sqlite://{}?mode=rwc", db_path.display())
        });
        let restic_cache_dir = std::env::var("RESTIC_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("restic-cache"));

        let backup_roots = std::env::var("BACKUP_ROOTS")
            .ok()
            .map(|raw| {
                raw.split(':')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                let sources = PathBuf::from("/sources");
                if sources.exists() {
                    vec![sources]
                } else {
                    vec![PathBuf::from("/")]
                }
            });

        let allow_unrestricted_paths = std::env::var("ALLOW_UNRESTRICTED_PATHS")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let webauthn_rp_origin = std::env::var("WEBAUTHN_RP_ORIGIN")
            .ok()
            .filter(|s| !s.is_empty());

        let cookie_secure = std::env::var("COOKIE_SECURE")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or_else(|_| {
                webauthn_rp_origin
                    .as_deref()
                    .is_some_and(|o| o.starts_with("https://"))
            });

        let trust_proxy_headers = std::env::var("TRUST_PROXY_HEADERS")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let session_ttl_hours = std::env::var("SESSION_TTL_HOURS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(24 * 7);

        let scheduler_interval_secs = std::env::var("SCHEDULER_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 5)
            .unwrap_or(15);

        Self {
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            data_dir,
            database_url,
            restic_bin: std::env::var("RESTIC_BIN").unwrap_or_else(|_| "restic".to_string()),
            restic_cache_dir,
            backup_roots,
            allow_unrestricted_paths,
            admin_username: std::env::var("ADMIN_USERNAME")
                .unwrap_or_else(|_| "admin".to_string()),
            admin_password: std::env::var("ADMIN_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty()),
            secret_key_hex: std::env::var("APP_SECRET_KEY")
                .ok()
                .filter(|s| !s.is_empty()),
            webauthn_rp_id: std::env::var("WEBAUTHN_RP_ID")
                .ok()
                .filter(|s| !s.is_empty()),
            webauthn_rp_origin,
            webauthn_rp_name: std::env::var("WEBAUTHN_RP_NAME")
                .unwrap_or_else(|_| "Restic Backup Manager".to_string()),
            session_ttl_hours,
            cookie_secure,
            trust_proxy_headers,
            scheduler_interval_secs,
        }
    }

    /// Returns the WebAuthn relying party as `(rp_id, origin)`, or `None` if passkeys are
    /// disabled.
    ///
    /// Passkeys are enabled only if both `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN` are set.
    /// Returns an error if exactly one of them is set. The relying party is never derived
    /// from request headers, because a client controls them.
    pub fn webauthn_rp(&self) -> anyhow::Result<Option<(&str, &str)>> {
        match (&self.webauthn_rp_id, &self.webauthn_rp_origin) {
            (Some(id), Some(origin)) => Ok(Some((id, origin))),
            (None, None) => Ok(None),
            (Some(_), None) => bail!("WEBAUTHN_RP_ID is set but WEBAUTHN_RP_ORIGIN is not"),
            (None, Some(_)) => bail!("WEBAUTHN_RP_ORIGIN is set but WEBAUTHN_RP_ID is not"),
        }
    }
}
