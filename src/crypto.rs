use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::RngCore;
use std::path::Path;

#[derive(Clone)]
pub struct SecretCipher {
    key: [u8; 32],
}

impl SecretCipher {
    pub fn from_key_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn load_or_create(data_dir: &Path, env_hex: Option<&str>) -> Result<Self> {
        if let Some(hex_str) = env_hex {
            let bytes = hex::decode(hex_str.trim())
                .context("APP_SECRET_KEY must be a 64-character hex string (32 bytes)")?;
            let key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow!("APP_SECRET_KEY must be exactly 32 bytes (64 hex chars)"))?;
            return Ok(Self { key });
        }

        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create data directory {}", data_dir.display()))?;
        let key_path = data_dir.join("secret.key");
        if key_path.exists() {
            let content = std::fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read {}", key_path.display()))?;
            let bytes = hex::decode(content.trim())
                .with_context(|| format!("invalid hex in {}", key_path.display()))?;
            let key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow!("secret.key must contain 32 bytes (64 hex chars)"))?;
            return Ok(Self { key });
        }

        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        std::fs::write(&key_path, hex::encode(key))
            .with_context(|| format!("failed to write {}", key_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }

        tracing::info!(path = %key_path.display(), "Generated new encryption key for stored repository secrets");
        Ok(Self { key })
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("invalid cipher key: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow!("encryption failed: {e}"))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("v1:{}", BASE64.encode(combined)))
    }

    pub fn decrypt(&self, encoded: &str) -> Result<String> {
        let payload = encoded
            .strip_prefix("v1:")
            .ok_or_else(|| anyhow!("unsupported ciphertext version"))?;
        let combined = BASE64.decode(payload).context("invalid base64 ciphertext")?;
        if combined.len() < 12 {
            return Err(anyhow!("ciphertext too short"));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("invalid cipher key: {e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|e| anyhow!("decryption failed: {e}"))?;
        String::from_utf8(plaintext).context("decrypted payload is not valid UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let cipher = SecretCipher::from_key_bytes([42u8; 32]);
        let secret = "super-secret-restic-password-!@#$%";
        let enc = cipher.encrypt(secret).unwrap();
        assert!(enc.starts_with("v1:"));
        assert_ne!(enc, secret);
        let dec = cipher.decrypt(&enc).unwrap();
        assert_eq!(dec, secret);
    }

    #[test]
    fn unique_nonces_per_encryption() {
        let cipher = SecretCipher::from_key_bytes([7u8; 32]);
        let enc1 = cipher.encrypt("same").unwrap();
        let enc2 = cipher.encrypt("same").unwrap();
        assert_ne!(enc1, enc2);
        assert_eq!(cipher.decrypt(&enc1).unwrap(), "same");
        assert_eq!(cipher.decrypt(&enc2).unwrap(), "same");
    }
}
