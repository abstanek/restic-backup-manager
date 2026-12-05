//! Standards-compliant WebAuthn Level 2/3 Passkey registration and authentication.
//!
//! Supports:
//! - ES256 (COSE alg -7, ECDSA P-256 + SHA-256)
//! - EdDSA (COSE alg -8, Ed25519)
//! - RS256 (COSE alg -257, RSASSA-PKCS1-v1_5 + SHA-256)
//! - Discoverable (usernameless / resident) and non-discoverable passkeys.

use crate::{
    auth::cbor::{self, CborValue},
    db::{PasskeyRow, UserRow},
    error::{AppError, AppResult},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use uuid::Uuid;

const COSE_ALG_ES256: i64 = -7;
const COSE_ALG_EDDSA: i64 = -8;
const COSE_ALG_RS256: i64 = -257;

const FLAG_UP: u8 = 0x01; // User Present
const FLAG_BE: u8 = 0x08; // Backup Eligible
const FLAG_BS: u8 = 0x10; // Backup State
const FLAG_AT: u8 = 0x40; // Attested Credential Data included

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationOptions {
    pub challenge: String,
    pub rp: RpEntity,
    pub user: UserEntity,
    pub pub_key_cred_params: Vec<PubKeyCredParam>,
    pub timeout: u64,
    pub attestation: &'static str,
    pub exclude_credentials: Vec<CredentialDescriptor>,
    pub authenticator_selection: AuthenticatorSelection,
}

#[derive(Debug, Clone, Serialize)]
pub struct RpEntity {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    pub id: String,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PubKeyCredParam {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub alg: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialDescriptor {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelection {
    pub resident_key: &'static str,
    pub require_resident_key: bool,
    pub user_verification: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationOptions {
    pub challenge: String,
    pub timeout: u64,
    pub rp_id: String,
    pub allow_credentials: Vec<CredentialDescriptor>,
    pub user_verification: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterFinishRequest {
    pub name: Option<String>,
    pub raw_id: String,
    pub response: RegisterResponsePayload,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub transports: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginFinishRequest {
    pub raw_id: String,
    pub response: LoginResponsePayload,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[allow(dead_code)]
    pub user_handle: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    pub kind: String,
    pub challenge: String,
    pub origin: String,
    #[serde(default)]
    pub cross_origin: Option<bool>,
}

#[derive(Debug, sqlx::FromRow)]
struct ChallengeRow {
    id: String,
    user_id: Option<String>,
    rp_id: String,
    origin: String,
    expires_at: String,
}

fn random_challenge_b64url() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    B64URL.encode(bytes)
}

fn decode_b64url(input: &str, field: &str) -> AppResult<Vec<u8>> {
    B64URL
        .decode(input.trim_end_matches('='))
        .map_err(|_| AppError::BadRequest(format!("invalid base64url in {field}")))
}

/// Start WebAuthn passkey registration for an authenticated user.
pub async fn start_registration(
    pool: &SqlitePool,
    user: &UserRow,
    rp_id: &str,
    origin: &str,
    rp_name: &str,
) -> AppResult<RegistrationOptions> {
    let challenge = random_challenge_b64url();
    let now = Utc::now();
    let expires_at = now + Duration::minutes(5);

    sqlx::query(
        "INSERT INTO webauthn_challenges (id, challenge, kind, user_id, rp_id, origin, expires_at, created_at)
         VALUES (?, ?, 'register', ?, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&challenge)
    .bind(&user.id)
    .bind(rp_id)
    .bind(origin)
    .bind(expires_at.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(pool)
    .await?;

    let existing: Vec<PasskeyRow> =
        sqlx::query_as("SELECT * FROM passkeys WHERE user_id = ?")
            .bind(&user.id)
            .fetch_all(pool)
            .await?;

    let exclude_credentials = existing
        .into_iter()
        .map(|pk| {
            let transports: Vec<String> = serde_json::from_str(&pk.transports).unwrap_or_default();
            CredentialDescriptor {
                kind: "public-key",
                id: B64URL.encode(&pk.credential_id),
                transports: if transports.is_empty() {
                    None
                } else {
                    Some(transports)
                },
            }
        })
        .collect();

    Ok(RegistrationOptions {
        challenge,
        rp: RpEntity {
            id: rp_id.to_string(),
            name: rp_name.to_string(),
        },
        user: UserEntity {
            id: B64URL.encode(user.id.as_bytes()),
            name: user.username.clone(),
            display_name: user.username.clone(),
        },
        pub_key_cred_params: vec![
            PubKeyCredParam {
                kind: "public-key",
                alg: COSE_ALG_ES256,
            },
            PubKeyCredParam {
                kind: "public-key",
                alg: COSE_ALG_EDDSA,
            },
            PubKeyCredParam {
                kind: "public-key",
                alg: COSE_ALG_RS256,
            },
        ],
        timeout: 300_000,
        attestation: "none",
        exclude_credentials,
        authenticator_selection: AuthenticatorSelection {
            resident_key: "preferred",
            require_resident_key: false,
            user_verification: "preferred",
        },
    })
}

/// Complete and verify WebAuthn passkey registration.
pub async fn finish_registration(
    pool: &SqlitePool,
    user: &UserRow,
    req: RegisterFinishRequest,
) -> AppResult<PasskeyRow> {
    let client_data_bytes = decode_b64url(&req.response.client_data_json, "clientDataJSON")?;
    let client_data: CollectedClientData = serde_json::from_slice(&client_data_bytes)
        .map_err(|_| AppError::BadRequest("invalid clientDataJSON".to_string()))?;

    if client_data.kind != "webauthn.create" {
        return Err(AppError::BadRequest("unexpected clientData type".to_string()));
    }
    if client_data.cross_origin == Some(true) {
        return Err(AppError::BadRequest("cross-origin registration is not allowed".to_string()));
    }

    let challenge_row = consume_challenge(pool, &client_data.challenge, "register").await?;
    if challenge_row.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(AppError::Unauthorized("registration challenge does not match user".to_string()));
    }
    if !origins_match(&client_data.origin, &challenge_row.origin) {
        return Err(AppError::BadRequest(format!(
            "origin mismatch: got {}, expected {}",
            client_data.origin, challenge_row.origin
        )));
    }

    let att_bytes = decode_b64url(&req.response.attestation_object, "attestationObject")?;
    let att_cbor = cbor::decode(&att_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid attestationObject CBOR: {e}")))?;
    let auth_data = att_cbor
        .map_get_str("authData")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| AppError::BadRequest("missing authData in attestationObject".to_string()))?;

    let parsed = parse_registration_auth_data(auth_data, &challenge_row.rp_id)?;

    // Ensure rawId matches credentialId inside attestedCredentialData
    let raw_id_bytes = decode_b64url(&req.raw_id, "rawId")?;
    if raw_id_bytes != parsed.credential_id {
        return Err(AppError::BadRequest("rawId does not match credentialId".to_string()));
    }

    // Validate the COSE key is well-formed and supported before saving
    let cose_alg = validate_cose_public_key(&parsed.public_key_cose)?;

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Passkey")
        .chars()
        .take(64)
        .collect::<String>();

    let transports_json = serde_json::to_string(&req.response.transports)
        .unwrap_or_else(|_| "[]".to_string());
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO passkeys
         (id, user_id, credential_id, name, public_key_cose, cose_alg, sign_count, transports, backup_eligible, backup_state, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
    )
    .bind(&id)
    .bind(&user.id)
    .bind(&parsed.credential_id)
    .bind(&name)
    .bind(&parsed.public_key_cose)
    .bind(cose_alg)
    .bind(parsed.sign_count as i64)
    .bind(&transports_json)
    .bind(parsed.backup_eligible)
    .bind(parsed.backup_state)
    .bind(&now)
    .execute(pool)
    .await?;

    let saved: PasskeyRow = sqlx::query_as("SELECT * FROM passkeys WHERE id = ?")
        .bind(&id)
        .fetch_one(pool)
        .await?;
    Ok(saved)
}

/// Start WebAuthn passkey login (optionally scoped to a username, or discoverable if None).
pub async fn start_authentication(
    pool: &SqlitePool,
    username: Option<&str>,
    rp_id: &str,
    origin: &str,
) -> AppResult<AuthenticationOptions> {
    let mut user_id: Option<String> = None;
    let mut allow_credentials = Vec::new();

    if let Some(uname) = username.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(user) = sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE username = ?")
            .bind(uname)
            .fetch_optional(pool)
            .await?
        {
            user_id = Some(user.id.clone());
            let keys: Vec<PasskeyRow> =
                sqlx::query_as("SELECT * FROM passkeys WHERE user_id = ?")
                    .bind(&user.id)
                    .fetch_all(pool)
                    .await?;
            allow_credentials = keys
                .into_iter()
                .map(|pk| {
                    let transports: Vec<String> =
                        serde_json::from_str(&pk.transports).unwrap_or_default();
                    CredentialDescriptor {
                        kind: "public-key",
                        id: B64URL.encode(&pk.credential_id),
                        transports: if transports.is_empty() {
                            None
                        } else {
                            Some(transports)
                        },
                    }
                })
                .collect();
        }
    }

    let challenge = random_challenge_b64url();
    let now = Utc::now();
    let expires_at = now + Duration::minutes(5);

    sqlx::query(
        "INSERT INTO webauthn_challenges (id, challenge, kind, user_id, rp_id, origin, expires_at, created_at)
         VALUES (?, ?, 'login', ?, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&challenge)
    .bind(&user_id)
    .bind(rp_id)
    .bind(origin)
    .bind(expires_at.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(pool)
    .await?;

    Ok(AuthenticationOptions {
        challenge,
        timeout: 300_000,
        rp_id: rp_id.to_string(),
        allow_credentials,
        user_verification: "preferred",
    })
}

/// Complete and cryptographically verify a WebAuthn passkey login assertion.
pub async fn finish_authentication(
    pool: &SqlitePool,
    req: LoginFinishRequest,
) -> AppResult<UserRow> {
    let client_data_bytes = decode_b64url(&req.response.client_data_json, "clientDataJSON")?;
    let client_data: CollectedClientData = serde_json::from_slice(&client_data_bytes)
        .map_err(|_| AppError::BadRequest("invalid clientDataJSON".to_string()))?;

    if client_data.kind != "webauthn.get" {
        return Err(AppError::BadRequest("unexpected clientData type".to_string()));
    }
    if client_data.cross_origin == Some(true) {
        return Err(AppError::BadRequest("cross-origin login is not allowed".to_string()));
    }

    let challenge_row = consume_challenge(pool, &client_data.challenge, "login").await?;
    if !origins_match(&client_data.origin, &challenge_row.origin) {
        return Err(AppError::Unauthorized("origin mismatch".to_string()));
    }

    let credential_id = decode_b64url(&req.raw_id, "rawId")?;
    let passkey: PasskeyRow =
        sqlx::query_as("SELECT * FROM passkeys WHERE credential_id = ?")
            .bind(&credential_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::Unauthorized("unknown passkey credential".to_string()))?;

    if let Some(expected_user_id) = &challenge_row.user_id {
        if expected_user_id != &passkey.user_id {
            return Err(AppError::Unauthorized("passkey does not belong to user".to_string()));
        }
    }

    let auth_data = decode_b64url(&req.response.authenticator_data, "authenticatorData")?;
    if auth_data.len() < 37 {
        return Err(AppError::BadRequest("authenticatorData too short".to_string()));
    }

    // 1. Verify rpIdHash
    let expected_rp_hash = Sha256::digest(challenge_row.rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err(AppError::Unauthorized("rpIdHash mismatch".to_string()));
    }

    // 2. Verify User Present flag
    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(AppError::Unauthorized("user presence flag not set".to_string()));
    }
    let backup_state = (flags & FLAG_BS) != 0;

    // 3. Verify signCount (replay detection)
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]) as i64;
    if (passkey.sign_count > 0 || new_sign_count > 0) && new_sign_count <= passkey.sign_count {
        return Err(AppError::Unauthorized(
            "passkey sign count did not advance (possible cloned authenticator)".to_string(),
        ));
    }

    // 4. Verify cryptographic signature over authenticatorData || SHA-256(clientDataJSON)
    let client_data_hash = Sha256::digest(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let signature = decode_b64url(&req.response.signature, "signature")?;
    verify_cose_signature(&passkey.public_key_cose, &signed_data, &signature)?;

    // 5. Update passkey metadata
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?",
    )
    .bind(new_sign_count)
    .bind(backup_state)
    .bind(&now)
    .bind(&passkey.id)
    .execute(pool)
    .await?;

    let user: UserRow = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&passkey.user_id)
        .fetch_one(pool)
        .await?;

    Ok(user)
}

async fn consume_challenge(
    pool: &SqlitePool,
    challenge: &str,
    expected_kind: &str,
) -> AppResult<ChallengeRow> {
    let row: Option<ChallengeRow> = sqlx::query_as(
        "SELECT id, user_id, rp_id, origin, expires_at
         FROM webauthn_challenges
         WHERE challenge = ? AND kind = ?",
    )
    .bind(challenge)
    .bind(expected_kind)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(AppError::Unauthorized(
            "invalid or already used WebAuthn challenge".to_string(),
        ));
    };

    // Single-use: delete immediately regardless of expiry
    sqlx::query("DELETE FROM webauthn_challenges WHERE id = ?")
        .bind(&row.id)
        .execute(pool)
        .await?;

    let now = Utc::now().to_rfc3339();
    if row.expires_at <= now {
        return Err(AppError::Unauthorized("WebAuthn challenge expired".to_string()));
    }

    Ok(row)
}

fn origins_match(actual: &str, expected: &str) -> bool {
    actual.trim_end_matches('/') == expected.trim_end_matches('/')
}

struct ParsedRegistrationAuthData {
    credential_id: Vec<u8>,
    public_key_cose: Vec<u8>,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
}

fn parse_registration_auth_data(
    auth_data: &[u8],
    expected_rp_id: &str,
) -> AppResult<ParsedRegistrationAuthData> {
    if auth_data.len() < 37 + 16 + 2 {
        return Err(AppError::BadRequest("authData too short for registration".to_string()));
    }

    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err(AppError::BadRequest("rpIdHash mismatch in registration".to_string()));
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(AppError::BadRequest("user presence flag not set".to_string()));
    }
    if (flags & FLAG_AT) == 0 {
        return Err(AppError::BadRequest(
            "attested credential data flag not set".to_string(),
        ));
    }
    let backup_eligible = (flags & FLAG_BE) != 0;
    let backup_state = (flags & FLAG_BS) != 0;

    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Attested credential data starts at offset 37:
    // 16 bytes AAGUID + 2 bytes credIdLen + credId + COSE public key CBOR
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_id_end = 55 + cred_id_len;
    if cred_id_len == 0 || auth_data.len() <= cred_id_end {
        return Err(AppError::BadRequest("invalid credentialId length".to_string()));
    }
    let credential_id = auth_data[55..cred_id_end].to_vec();

    // Decode exactly one CBOR object (the COSE public key); extensions may follow after it.
    let pk_slice = &auth_data[cred_id_end..];
    let (cose_val, _rest) = cbor::decode_prefix(pk_slice)
        .map_err(|e| AppError::BadRequest(format!("invalid COSE public key CBOR: {e}")))?;
    let public_key_cose = cbor::encode(&cose_val);

    Ok(ParsedRegistrationAuthData {
        credential_id,
        public_key_cose,
        sign_count,
        backup_eligible,
        backup_state,
    })
}

fn validate_cose_public_key(cose_bytes: &[u8]) -> AppResult<i64> {
    let cose = cbor::decode(cose_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid COSE key: {e}")))?;
    let kty = cose
        .map_get_int(1)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| AppError::BadRequest("missing COSE kty".to_string()))?;
    let alg = cose
        .map_get_int(3)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| AppError::BadRequest("missing COSE alg".to_string()))?;

    match (kty, alg) {
        (2, COSE_ALG_ES256) => {
            let crv = cose.map_get_int(-1).and_then(CborValue::as_i64);
            let x = cose.map_get_int(-2).and_then(CborValue::as_bytes);
            let y = cose.map_get_int(-3).and_then(CborValue::as_bytes);
            if crv != Some(1) {
                return Err(AppError::BadRequest("ES256 requires P-256 curve (crv=1)".to_string()));
            }
            let (Some(x), Some(y)) = (x, y) else {
                return Err(AppError::BadRequest("missing EC2 x/y coordinates".to_string()));
            };
            let _ = build_p256_verifying_key(x, y)?;
            Ok(COSE_ALG_ES256)
        }
        (1, COSE_ALG_EDDSA) => {
            let crv = cose.map_get_int(-1).and_then(CborValue::as_i64);
            let x = cose.map_get_int(-2).and_then(CborValue::as_bytes);
            if crv != Some(6) {
                return Err(AppError::BadRequest("EdDSA requires Ed25519 curve (crv=6)".to_string()));
            }
            let Some(x) = x else {
                return Err(AppError::BadRequest("missing Ed25519 public key bytes".to_string()));
            };
            let key_bytes: [u8; 32] = x
                .try_into()
                .map_err(|_| AppError::BadRequest("invalid Ed25519 public key length".to_string()))?;
            ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| AppError::BadRequest("invalid Ed25519 public key".to_string()))?;
            Ok(COSE_ALG_EDDSA)
        }
        (3, COSE_ALG_RS256) => {
            let n = cose.map_get_int(-1).and_then(CborValue::as_bytes);
            let e = cose.map_get_int(-2).and_then(CborValue::as_bytes);
            let (Some(n), Some(e)) = (n, e) else {
                return Err(AppError::BadRequest("missing RSA n/e components".to_string()));
            };
            let _ = build_rsa_public_key(n, e)?;
            Ok(COSE_ALG_RS256)
        }
        _ => Err(AppError::BadRequest(format!(
            "unsupported COSE key type/algorithm (kty={kty}, alg={alg})"
        ))),
    }
}

fn build_p256_verifying_key(x: &[u8], y: &[u8]) -> AppResult<p256::ecdsa::VerifyingKey> {
    if x.len() != 32 || y.len() != 32 {
        return Err(AppError::BadRequest("invalid P-256 coordinate length".to_string()));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(x);
    sec1[33..65].copy_from_slice(y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| AppError::BadRequest("invalid P-256 public key point".to_string()))
}

fn build_rsa_public_key(n: &[u8], e: &[u8]) -> AppResult<rsa::RsaPublicKey> {
    let n_big = rsa::BigUint::from_bytes_be(n);
    let e_big = rsa::BigUint::from_bytes_be(e);
    rsa::RsaPublicKey::new(n_big, e_big)
        .map_err(|_| AppError::BadRequest("invalid RSA public key".to_string()))
}

fn verify_cose_signature(cose_bytes: &[u8], signed_data: &[u8], signature: &[u8]) -> AppResult<()> {
    let cose = cbor::decode(cose_bytes)
        .map_err(|_| AppError::Internal(anyhow::anyhow!("corrupted stored COSE key")))?;
    let kty = cose.map_get_int(1).and_then(CborValue::as_i64);
    let alg = cose.map_get_int(3).and_then(CborValue::as_i64);

    match (kty, alg) {
        (Some(2), Some(COSE_ALG_ES256)) => {
            use p256::ecdsa::{Signature, signature::Verifier};
            let x = cose
                .map_get_int(-2)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| AppError::Unauthorized("missing P-256 x".to_string()))?;
            let y = cose
                .map_get_int(-3)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| AppError::Unauthorized("missing P-256 y".to_string()))?;
            let vk = build_p256_verifying_key(x, y)?;
            let sig = Signature::from_der(signature)
                .map_err(|_| AppError::Unauthorized("invalid ECDSA DER signature".to_string()))?;
            vk.verify(signed_data, &sig)
                .map_err(|_| AppError::Unauthorized("invalid ES256 passkey signature".to_string()))
        }
        (Some(1), Some(COSE_ALG_EDDSA)) => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let x = cose
                .map_get_int(-2)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| AppError::Unauthorized("missing Ed25519 key".to_string()))?;
            let key_bytes: [u8; 32] = x
                .try_into()
                .map_err(|_| AppError::Unauthorized("invalid Ed25519 key".to_string()))?;
            let vk = VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| AppError::Unauthorized("invalid Ed25519 key".to_string()))?;
            let sig = Signature::from_slice(signature)
                .map_err(|_| AppError::Unauthorized("invalid Ed25519 signature".to_string()))?;
            vk.verify(signed_data, &sig)
                .map_err(|_| AppError::Unauthorized("invalid EdDSA passkey signature".to_string()))
        }
        (Some(3), Some(COSE_ALG_RS256)) => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let n = cose
                .map_get_int(-1)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| AppError::Unauthorized("missing RSA n".to_string()))?;
            let e = cose
                .map_get_int(-2)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| AppError::Unauthorized("missing RSA e".to_string()))?;
            let pub_key = build_rsa_public_key(n, e)?;
            let vk = VerifyingKey::<Sha256>::new(pub_key);
            let sig = Signature::try_from(signature)
                .map_err(|_| AppError::Unauthorized("invalid RSA signature".to_string()))?;
            vk.verify(signed_data, &sig)
                .map_err(|_| AppError::Unauthorized("invalid RS256 passkey signature".to_string()))
        }
        _ => Err(AppError::Unauthorized("unsupported stored passkey algorithm".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::ensure_admin_user, config::AppConfig, db::init_pool};
    use p256::ecdsa::{SigningKey, signature::Signer};

    #[tokio::test]
    async fn full_es256_passkey_registration_and_login_ceremony() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let config = AppConfig::from_env();
        ensure_admin_user(&pool, &config).await.unwrap();
        let admin: UserRow = sqlx::query_as("SELECT * FROM users WHERE username = 'admin'")
            .fetch_one(&pool)
            .await
            .unwrap();

        let rp_id = "localhost";
        let origin = "http://localhost:8080";

        // 1. Start registration
        let reg_opts = start_registration(&pool, &admin, rp_id, origin, "Restic Backup Manager")
            .await
            .unwrap();
        assert_eq!(reg_opts.rp.id, rp_id);

        // Generate a real P-256 keypair simulating an authenticator
        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let verifying_key = signing_key.verifying_key();
        let point = verifying_key.to_encoded_point(false);
        let x = point.x().unwrap().as_slice().to_vec();
        let y = point.y().unwrap().as_slice().to_vec();

        let cose_key = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)), // kty: EC2
            (CborValue::Unsigned(3), CborValue::Negative(-7)), // alg: ES256
            (CborValue::Negative(-1), CborValue::Unsigned(1)), // crv: P-256
            (CborValue::Negative(-2), CborValue::Bytes(x)),
            (CborValue::Negative(-3), CborValue::Bytes(y)),
        ]);
        let cose_bytes = cbor::encode(&cose_key);

        let cred_id = b"test-credential-id-001".to_vec();
        let rp_hash = Sha256::digest(rp_id.as_bytes());
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(FLAG_UP | FLAG_AT | FLAG_BE | FLAG_BS);
        auth_data.extend_from_slice(&1u32.to_be_bytes()); // signCount = 1
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&cred_id);
        auth_data.extend_from_slice(&cose_bytes);

        let att_obj = cbor::encode(&CborValue::Map(vec![
            (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            (CborValue::Text("authData".into()), CborValue::Bytes(auth_data)),
        ]));

        let client_data = serde_json::json!({
            "type": "webauthn.create",
            "challenge": reg_opts.challenge,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();

        // 2. Finish registration
        let saved = finish_registration(
            &pool,
            &admin,
            RegisterFinishRequest {
                name: Some("My YubiKey".into()),
                raw_id: B64URL.encode(&cred_id),
                response: RegisterResponsePayload {
                    client_data_json: B64URL.encode(client_data.as_bytes()),
                    attestation_object: B64URL.encode(&att_obj),
                    transports: vec!["usb".into()],
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(saved.name, "My YubiKey");
        assert_eq!(saved.cose_alg, COSE_ALG_ES256);

        // 3. Start discoverable login (no username supplied)
        let auth_opts = start_authentication(&pool, None, rp_id, origin)
            .await
            .unwrap();
        assert!(auth_opts.allow_credentials.is_empty());

        let login_client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_opts.challenge,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();

        let mut assertion_auth_data = Vec::new();
        assertion_auth_data.extend_from_slice(&rp_hash);
        assertion_auth_data.push(FLAG_UP | FLAG_BS);
        assertion_auth_data.extend_from_slice(&2u32.to_be_bytes()); // signCount = 2 (> 1)

        let mut signed_payload = assertion_auth_data.clone();
        signed_payload.extend_from_slice(&Sha256::digest(login_client_data.as_bytes()));
        let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed_payload);

        // 4. Finish login
        let logged_in = finish_authentication(
            &pool,
            LoginFinishRequest {
                raw_id: B64URL.encode(&cred_id),
                response: LoginResponsePayload {
                    client_data_json: B64URL.encode(login_client_data.as_bytes()),
                    authenticator_data: B64URL.encode(&assertion_auth_data),
                    signature: B64URL.encode(sig.as_bytes()),
                    user_handle: Some(B64URL.encode(admin.id.as_bytes())),
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(logged_in.id, admin.id);

        // 5. Replay protection: reusing the same or lower signCount must fail
        let auth_opts2 = start_authentication(&pool, Some("admin"), rp_id, origin)
            .await
            .unwrap();
        assert_eq!(auth_opts2.allow_credentials.len(), 1);
        let login_client_data2 = serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_opts2.challenge,
            "origin": origin,
        })
        .to_string();
        let mut signed_payload2 = assertion_auth_data.clone(); // signCount still 2
        signed_payload2.extend_from_slice(&Sha256::digest(login_client_data2.as_bytes()));
        let sig2: p256::ecdsa::DerSignature = signing_key.sign(&signed_payload2);

        let err = finish_authentication(
            &pool,
            LoginFinishRequest {
                raw_id: B64URL.encode(&cred_id),
                response: LoginResponsePayload {
                    client_data_json: B64URL.encode(login_client_data2.as_bytes()),
                    authenticator_data: B64URL.encode(&assertion_auth_data),
                    signature: B64URL.encode(sig2.as_bytes()),
                    user_handle: None,
                },
            },
        )
        .await;
        assert!(err.is_err());
    }
}
