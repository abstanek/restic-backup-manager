pub mod throttle;
pub mod webauthn;

use crate::{config::AppConfig, db::UserRow, error::{AppError, AppResult}};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use chrono::{Duration, Utc};
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::sync::OnceLock;
use uuid::Uuid;

pub const SESSION_COOKIE_NAME: &str = "rbm_session";

const MIN_ADMIN_PASSWORD_LEN: usize = 12;

/// Hashes `password` with Argon2id on the blocking thread pool.
pub async fn hash_password(password: &str) -> AppResult<String> {
    let password = password.to_owned();
    run_blocking(move || hash_password_sync(&password)).await?
}

/// Returns whether `password` matches the Argon2 `hash`. Runs on the blocking thread pool.
pub async fn verify_password(password: &str, hash: &str) -> AppResult<bool> {
    let (password, hash) = (password.to_owned(), hash.to_owned());
    run_blocking(move || verify_password_sync(&password, &hash)).await
}

/// Returns whether `password` matches `hash`.
///
/// If `hash` is `None`, verifies against a dummy hash and returns `false`. A login for an
/// unknown user then takes as long as a login with a wrong password.
pub async fn verify_password_or_dummy(password: &str, hash: Option<&str>) -> AppResult<bool> {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();

    let (password, hash) = (password.to_owned(), hash.map(str::to_owned));
    run_blocking(move || match hash {
        Some(hash) => verify_password_sync(&password, &hash),
        None => {
            let dummy = DUMMY_HASH.get_or_init(|| {
                hash_password_sync(&generate_random_password(24)).unwrap_or_default()
            });
            verify_password_sync(&password, dummy);
            false
        }
    })
    .await
}

async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> AppResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("password hashing task failed: {e}")))
}

fn hash_password_sync(password: &str) -> AppResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("password hashing failed: {e}")))?;
    Ok(hash.to_string())
}

fn verify_password_sync(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generate a cryptographically random password easy to copy from container logs.
pub fn generate_random_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_";
    let mut rng = rand::rngs::OsRng;
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

fn hash_session_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Ensures at least one user exists on first start.
/// If the `users` table is empty, creates the initial admin account with either `ADMIN_PASSWORD`
/// or a freshly generated random password, and logs it prominently so the operator can read it from logs.
pub async fn ensure_admin_user(pool: &SqlitePool, config: &AppConfig) -> AppResult<Option<String>> {
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;

    if count.0 > 0 {
        return Ok(None);
    }

    let (password, generated) = match &config.admin_password {
        Some(pw) if pw.chars().count() < MIN_ADMIN_PASSWORD_LEN => {
            return Err(AppError::BadRequest(format!(
                "ADMIN_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LEN} characters"
            )));
        }
        Some(pw) => (pw.clone(), false),
        None => (generate_random_password(24), true),
    };

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let password_hash = hash_password(&password).await?;

    sqlx::query(
        "INSERT INTO users
         (id, username, password_hash, is_admin, must_change_password, created_at, updated_at)
         VALUES (?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&config.admin_username)
    .bind(&password_hash)
    .bind(generated)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    if generated {
        tracing::warn!("======================================================================");
        tracing::warn!("FIRST START: Initial admin account created!");
        tracing::warn!("  Username: {}", config.admin_username);
        tracing::warn!("  Password: {}", password);
        tracing::warn!("Sign in and change this password. The web UI asks for a new one.");
        tracing::warn!("======================================================================");
    } else {
        tracing::info!(
            username = %config.admin_username,
            "Initial admin account created from ADMIN_PASSWORD environment variable"
        );
    }

    Ok(Some(password))
}

pub async fn create_session(
    pool: &SqlitePool,
    user_id: &str,
    ttl_hours: i64,
    user_agent: Option<&str>,
) -> AppResult<String> {
    let mut raw = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let token = hex::encode(raw);
    let token_hash = hash_session_token(&token);

    let now = Utc::now();
    let expires_at = now + Duration::hours(ttl_hours);
    let id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO sessions (id, token_hash, user_id, expires_at, created_at, user_agent)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&token_hash)
    .bind(user_id)
    .bind(expires_at.to_rfc3339())
    .bind(now.to_rfc3339())
    .bind(user_agent)
    .execute(pool)
    .await?;

    Ok(token)
}

pub async fn get_user_by_session_token(
    pool: &SqlitePool,
    token: &str,
) -> AppResult<Option<UserRow>> {
    let token_hash = hash_session_token(token);
    let now = Utc::now().to_rfc3339();

    let user: Option<UserRow> = sqlx::query_as(
        "SELECT u.id, u.username, u.password_hash, u.is_admin, u.must_change_password,
                u.created_at, u.updated_at
         FROM sessions s
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.expires_at > ?",
    )
    .bind(&token_hash)
    .bind(&now)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

pub async fn delete_session_by_token(pool: &SqlitePool, token: &str) -> AppResult<()> {
    let token_hash = hash_session_token(token);
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(&token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_user_sessions(pool: &SqlitePool, user_id: &str) -> AppResult<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Deletes every session of `user_id` except the one that `keep_token` identifies.
pub async fn delete_other_user_sessions(
    pool: &SqlitePool,
    user_id: &str,
    keep_token: &str,
) -> AppResult<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
        .bind(user_id)
        .bind(hash_session_token(keep_token))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn cleanup_expired_auth_records(pool: &SqlitePool) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(&now)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at <= ?")
        .bind(&now)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_pool;

    #[test]
    fn password_hashing_and_verification() {
        let pw = generate_random_password(24);
        assert_eq!(pw.len(), 24);
        let hashed = hash_password_sync(&pw).unwrap();
        assert!(verify_password_sync(&pw, &hashed));
        assert!(!verify_password_sync("wrong-password", &hashed));
    }

    #[tokio::test]
    async fn rejects_a_short_admin_password() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let config = AppConfig {
            admin_password: Some("elevenchars".into()),
            ..AppConfig::from_env()
        };
        assert!(ensure_admin_user(&pool, &config).await.is_err());

        let config = AppConfig {
            admin_password: Some("twelve-chars".into()),
            ..config
        };
        ensure_admin_user(&pool, &config).await.unwrap();
        let admin: UserRow = sqlx::query_as("SELECT * FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!admin.must_change_password);
    }

    #[tokio::test]
    async fn dummy_verification_never_succeeds() {
        assert!(!verify_password_or_dummy("anything", None).await.unwrap());
        let hash = hash_password("right-password").await.unwrap();
        assert!(verify_password_or_dummy("right-password", Some(&hash)).await.unwrap());
        assert!(!verify_password_or_dummy("wrong-password", Some(&hash)).await.unwrap());
    }

    #[tokio::test]
    async fn first_start_admin_bootstrap_is_idempotent() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let config = AppConfig::from_env();

        let pw1 = ensure_admin_user(&pool, &config).await.unwrap();
        assert!(pw1.is_some());
        let pw1 = pw1.unwrap();

        // Second start should not recreate or overwrite admin
        let pw2 = ensure_admin_user(&pool, &config).await.unwrap();
        assert!(pw2.is_none());

        let admin: UserRow = sqlx::query_as("SELECT * FROM users WHERE username = 'admin'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(admin.is_admin);
        assert!(admin.must_change_password);
        assert!(verify_password_sync(&pw1, &admin.password_hash));

        // Session roundtrip
        let token = create_session(&pool, &admin.id, 24, Some("test-agent"))
            .await
            .unwrap();
        let found = get_user_by_session_token(&pool, &token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, admin.id);

        delete_session_by_token(&pool, &token).await.unwrap();
        assert!(get_user_by_session_token(&pool, &token).await.unwrap().is_none());
    }
}
