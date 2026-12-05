//! Passkey (WebAuthn / FIDO2) registration and authentication powered by `webauthn-rs`.
//!
//! Sign-in uses discoverable (usernameless) credentials only, so the server never has to tell
//! an unauthenticated client which credentials a username owns. Ceremony state is persisted
//! in SQLite.

use crate::{
    db::{PasskeyRow, UserRow},
    error::{AppError, AppResult},
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, DiscoverableAuthentication, DiscoverableKey, Passkey,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Webauthn, WebauthnBuilder,
};
use webauthn_rs_proto::ResidentKeyRequirement;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartRegistrationResponse {
    pub state_id: String,
    #[serde(flatten)]
    pub options: CreationChallengeResponse,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishRegistrationRequest {
    pub state_id: String,
    pub name: Option<String>,
    pub credential: RegisterPublicKeyCredential,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartAuthenticationResponse {
    pub state_id: String,
    #[serde(flatten)]
    pub options: RequestChallengeResponse,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishAuthenticationRequest {
    pub state_id: String,
    pub credential: PublicKeyCredential,
}

#[derive(Debug, sqlx::FromRow)]
struct ChallengeStateRow {
    kind: String,
    user_id: Option<String>,
    rp_id: String,
    origin: String,
    state_json: String,
    expires_at: String,
}

fn build_webauthn(rp_id: &str, origin: &str, rp_name: &str) -> AppResult<Webauthn> {
    let rp_origin = Url::parse(origin)
        .map_err(|e| AppError::BadRequest(format!("invalid WebAuthn origin '{origin}': {e}")))?;
    WebauthnBuilder::new(rp_id, &rp_origin)
        .map_err(|e| AppError::BadRequest(format!("invalid WebAuthn RP configuration: {e}")))?
        .rp_name(rp_name)
        .build()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to build Webauthn instance: {e}")))
}

fn parse_user_uuid(user: &UserRow) -> AppResult<Uuid> {
    Uuid::parse_str(&user.id)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("user id is not a valid UUID: {e}")))
}

fn parse_stored_passkey(row: &PasskeyRow) -> AppResult<Passkey> {
    serde_json::from_str(&row.passkey_json)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("corrupted stored passkey JSON: {e}")))
}

/// Start WebAuthn passkey registration for an authenticated user.
pub async fn start_registration(
    pool: &SqlitePool,
    user: &UserRow,
    rp_id: &str,
    origin: &str,
    rp_name: &str,
) -> AppResult<StartRegistrationResponse> {
    let webauthn = build_webauthn(rp_id, origin, rp_name)?;
    let user_uuid = parse_user_uuid(user)?;

    let existing_rows: Vec<PasskeyRow> =
        sqlx::query_as("SELECT * FROM passkeys WHERE user_id = ?")
            .bind(&user.id)
            .fetch_all(pool)
            .await?;

    let exclude_ids: Vec<CredentialID> = existing_rows
        .iter()
        .filter_map(|r| parse_stored_passkey(r).ok())
        .map(|pk| pk.cred_id().clone())
        .collect();
    let exclude = if exclude_ids.is_empty() {
        None
    } else {
        Some(exclude_ids)
    };

    let (mut ccr, reg_state) = webauthn
        .start_passkey_registration(user_uuid, &user.username, &user.username, exclude)
        .map_err(|e| AppError::BadRequest(format!("failed to start passkey registration: {e}")))?;

    // webauthn-rs discourages discoverable credentials by default. Sign-in needs one.
    if let Some(selection) = ccr.public_key.authenticator_selection.as_mut() {
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
    }

    let state_json = serde_json::to_string(&reg_state)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to serialize reg state: {e}")))?;

    let state_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = now + Duration::minutes(5);

    sqlx::query(
        "INSERT INTO webauthn_challenges
         (id, kind, user_id, rp_id, origin, state_json, expires_at, created_at)
         VALUES (?, 'register', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&state_id)
    .bind(&user.id)
    .bind(rp_id)
    .bind(origin)
    .bind(&state_json)
    .bind(expires_at.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(pool)
    .await?;

    Ok(StartRegistrationResponse {
        state_id,
        options: ccr,
    })
}

/// Complete and verify WebAuthn passkey registration via `webauthn-rs`.
pub async fn finish_registration(
    pool: &SqlitePool,
    user: &UserRow,
    rp_name: &str,
    req: FinishRegistrationRequest,
) -> AppResult<PasskeyRow> {
    let challenge_row = consume_challenge_state(pool, &req.state_id, &["register"]).await?;
    if challenge_row.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(AppError::Unauthorized(
            "registration challenge does not belong to current user".to_string(),
        ));
    }

    let reg_state: PasskeyRegistration = serde_json::from_str(&challenge_row.state_json)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("corrupted registration state: {e}")))?;

    let webauthn = build_webauthn(&challenge_row.rp_id, &challenge_row.origin, rp_name)?;
    let passkey = webauthn
        .finish_passkey_registration(&req.credential, &reg_state)
        .map_err(|e| AppError::BadRequest(format!("passkey registration verification failed: {e}")))?;

    let passkey_json = serde_json::to_string(&passkey)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to serialize passkey: {e}")))?;
    let cred_id_bytes: &[u8] = passkey.cred_id().as_ref();

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Passkey")
        .chars()
        .take(64)
        .collect::<String>();

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, name, passkey_json, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)",
    )
    .bind(&id)
    .bind(&user.id)
    .bind(cred_id_bytes)
    .bind(&name)
    .bind(&passkey_json)
    .bind(&now)
    .execute(pool)
    .await?;

    let saved: PasskeyRow = sqlx::query_as("SELECT * FROM passkeys WHERE id = ?")
        .bind(&id)
        .fetch_one(pool)
        .await?;
    Ok(saved)
}

/// Start a discoverable (usernameless) WebAuthn passkey authentication.
pub async fn start_authentication(
    pool: &SqlitePool,
    rp_id: &str,
    origin: &str,
    rp_name: &str,
) -> AppResult<StartAuthenticationResponse> {
    let webauthn = build_webauthn(rp_id, origin, rp_name)?;

    // An unauthenticated client can call this function, so drop expired rows on every call
    // rather than waiting for the periodic cleanup.
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at <= ?")
        .bind(Utc::now().to_rfc3339())
        .execute(pool)
        .await?;

    let (rcr, disc_state) = webauthn
        .start_discoverable_authentication()
        .map_err(|e| AppError::BadRequest(format!("failed to start passkey login: {e}")))?;
    let state_json = serde_json::to_string(&disc_state)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to serialize auth state: {e}")))?;

    let state_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = now + Duration::minutes(5);

    sqlx::query(
        "INSERT INTO webauthn_challenges
         (id, kind, user_id, rp_id, origin, state_json, expires_at, created_at)
         VALUES (?, 'discoverable_login', NULL, ?, ?, ?, ?, ?)",
    )
    .bind(&state_id)
    .bind(rp_id)
    .bind(origin)
    .bind(&state_json)
    .bind(expires_at.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(pool)
    .await?;

    Ok(StartAuthenticationResponse {
        state_id,
        options: rcr,
    })
}

/// Complete and verify a WebAuthn passkey login assertion via `webauthn-rs`.
pub async fn finish_authentication(
    pool: &SqlitePool,
    rp_name: &str,
    req: FinishAuthenticationRequest,
) -> AppResult<UserRow> {
    let challenge_row =
        consume_challenge_state(pool, &req.state_id, &["discoverable_login"]).await?;
    let webauthn = build_webauthn(&challenge_row.rp_id, &challenge_row.origin, rp_name)?;

    let disc_state: DiscoverableAuthentication = serde_json::from_str(&challenge_row.state_json)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("corrupted auth state: {e}")))?;

    let (user_uuid, cred_id) = webauthn
        .identify_discoverable_authentication(&req.credential)
        .map_err(|e| AppError::Unauthorized(format!("could not identify passkey: {e}")))?;

    let mut passkey_row: PasskeyRow =
        sqlx::query_as("SELECT * FROM passkeys WHERE credential_id = ?")
            .bind(cred_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::Unauthorized("unknown passkey credential".to_string()))?;

    if passkey_row.user_id != user_uuid.to_string() {
        return Err(AppError::Unauthorized(
            "passkey user handle mismatch".to_string(),
        ));
    }

    let mut passkey = parse_stored_passkey(&passkey_row)?;
    let disc_key = DiscoverableKey::from(passkey.clone());
    let auth_result = webauthn
        .finish_discoverable_authentication(&req.credential, disc_state, &[disc_key])
        .map_err(|e| AppError::Unauthorized(format!("passkey verification failed: {e}")))?;

    // Apply WebAuthn counter / backup flag updates as required by spec
    passkey.update_credential(&auth_result);
    let updated_json = serde_json::to_string(&passkey)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("failed to serialize updated passkey: {e}")))?;
    let now = Utc::now().to_rfc3339();
    passkey_row.last_used_at = Some(now.clone());

    sqlx::query("UPDATE passkeys SET passkey_json = ?, last_used_at = ? WHERE id = ?")
        .bind(&updated_json)
        .bind(&now)
        .bind(&passkey_row.id)
        .execute(pool)
        .await?;

    let user: UserRow = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&passkey_row.user_id)
        .fetch_one(pool)
        .await?;

    Ok(user)
}

/// Extract display-friendly metadata from a stored `PasskeyRow`.
pub fn passkey_algorithm_name(row: &PasskeyRow) -> String {
    parse_stored_passkey(row)
        .map(|pk| format!("{:?}", pk.cred_algorithm()))
        .unwrap_or_else(|_| "Unknown".to_string())
}

async fn consume_challenge_state(
    pool: &SqlitePool,
    state_id: &str,
    allowed_kinds: &[&str],
) -> AppResult<ChallengeStateRow> {
    // One statement reads and deletes the row, so two concurrent requests cannot both use
    // the same challenge.
    let row: Option<ChallengeStateRow> =
        sqlx::query_as("DELETE FROM webauthn_challenges WHERE id = ? RETURNING *")
            .bind(state_id)
            .fetch_optional(pool)
            .await?;

    let Some(row) = row else {
        return Err(AppError::Unauthorized(
            "invalid or already used WebAuthn challenge".to_string(),
        ));
    };

    if !allowed_kinds.contains(&row.kind.as_str()) {
        return Err(AppError::BadRequest(
            "unexpected WebAuthn ceremony type".to_string(),
        ));
    }

    let now = Utc::now().to_rfc3339();
    if row.expires_at <= now {
        return Err(AppError::Unauthorized(
            "WebAuthn challenge expired".to_string(),
        ));
    }

    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::ensure_admin_user, config::AppConfig, db::init_pool};
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
    use webauthn_rs_proto::AllowCredentials;

    #[tokio::test]
    async fn webauthn_rs_passkey_registration_and_authentication() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let config = AppConfig::from_env();
        ensure_admin_user(&pool, &config).await.unwrap();
        let admin: UserRow = sqlx::query_as("SELECT * FROM users WHERE username = 'admin'")
            .fetch_one(&pool)
            .await
            .unwrap();

        let rp_id = "localhost";
        let origin = "http://localhost:8080";
        let origin_url = Url::parse(origin).unwrap();
        let rp_name = "Restic Backup Manager";

        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));

        // 1. Register a passkey
        let reg_start = start_registration(&pool, &admin, rp_id, origin, rp_name)
            .await
            .unwrap();
        // The server must ask for a discoverable credential. SoftPasskey refuses to create
        // one, so drop the requirement before handing it the options.
        let mut options = reg_start.options;
        let selection = options.public_key.authenticator_selection.as_mut().unwrap();
        assert_eq!(selection.resident_key, Some(ResidentKeyRequirement::Required));
        assert!(selection.require_resident_key);
        selection.resident_key = None;
        selection.require_resident_key = false;
        let reg_cred = authenticator
            .do_registration(origin_url.clone(), options)
            .unwrap();

        let cred_id = reg_cred.raw_id.clone();

        let saved = finish_registration(
            &pool,
            &admin,
            rp_name,
            FinishRegistrationRequest {
                state_id: reg_start.state_id,
                name: Some("SoftPasskey Test".into()),
                credential: reg_cred,
            },
        )
        .await
        .unwrap();
        assert_eq!(saved.name, "SoftPasskey Test");

        // 2. Authenticate with a discoverable passkey login. SoftPasskey cannot look up
        // discoverable credentials, so name the credential for it and add the user handle
        // that a discoverable authenticator returns.
        let auth_start = start_authentication(&pool, rp_id, origin, rp_name)
            .await
            .unwrap();
        let mut options = auth_start.options;
        assert!(options.public_key.allow_credentials.is_empty());
        options.public_key.allow_credentials = vec![AllowCredentials {
            type_: "public-key".into(),
            id: cred_id,
            transports: None,
        }];
        let mut auth_cred = authenticator
            .do_authentication(origin_url, options)
            .unwrap();
        let user_handle = Uuid::parse_str(&admin.id).unwrap().as_bytes().to_vec();
        auth_cred.response.user_handle = Some(user_handle.into());

        let logged_in = finish_authentication(
            &pool,
            rp_name,
            FinishAuthenticationRequest {
                state_id: auth_start.state_id.clone(),
                credential: auth_cred.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(logged_in.id, admin.id);

        // 3. Single-use challenge: replaying the same state_id must fail
        let replay = finish_authentication(
            &pool,
            rp_name,
            FinishAuthenticationRequest {
                state_id: auth_start.state_id,
                credential: auth_cred,
            },
        )
        .await;
        assert!(replay.is_err());
    }
}
