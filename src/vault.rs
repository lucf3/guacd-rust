use crate::error::AppError;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{password_hash::rand_core::OsRng, Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

const SCHED_AAD: &[u8] = b"guacd-rust-sched-pass-v1";

const VAULT_FORMAT: &str = "guacd-rust-vault";
const VAULT_VERSION: u32 = 1;
const VAULT_AAD: &[u8] = b"guacd-rust-vault-v1";
const DEFAULT_M_COST: u32 = 65_536; // 64 MiB
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 1;
const MIN_PASSPHRASE_LEN: usize = 8;

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub format: String,
    pub version: u32,
    pub kdf: String,
    pub cipher: String,
    pub kdf_params: KdfParams,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSections {
    #[serde(default)]
    pub connections: bool,
    #[serde(default)]
    pub ui: bool,
    #[serde(default)]
    pub security: bool,
    #[serde(default)]
    pub cloudflare: bool,
    #[serde(default)]
    pub accounts: bool,
}

impl VaultSections {
    pub fn all() -> Self {
        Self {
            connections: true,
            ui: true,
            security: true,
            cloudflare: true,
            accounts: true,
        }
    }

    pub fn any(&self) -> bool {
        self.connections || self.ui || self.security || self.cloudflare || self.accounts
    }

    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            connections: self.connections && other.connections,
            ui: self.ui && other.ui,
            security: self.security && other.security,
            cloudflare: self.cloudflare && other.cloudflare,
            accounts: self.accounts && other.accounts,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultUser {
    pub username: String,
    pub password_hash: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub can_manage_ui: bool,
    #[serde(default)]
    pub can_manage_connections: bool,
    #[serde(default)]
    pub can_manage_accounts: bool,
    #[serde(default)]
    pub can_manage_security: bool,
    #[serde(default)]
    pub can_backup_own: bool,
    #[serde(default)]
    pub can_backup_all: bool,
    #[serde(default)]
    pub can_restore: bool,
}

fn default_role() -> String {
    "user".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultAccounts {
    #[serde(default)]
    pub accounts_enabled: Option<bool>,
    #[serde(default)]
    pub users: Vec<VaultUser>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultSecurity {
    #[serde(default)]
    pub accounts_enabled: Option<bool>,
    #[serde(default)]
    pub backup_dir: Option<String>,
    #[serde(default)]
    pub schedule_enabled: Option<bool>,
    #[serde(default)]
    pub schedule_frequency: Option<String>,
    #[serde(default)]
    pub schedule_time: Option<String>,
    #[serde(default)]
    pub schedule_day_of_week: Option<u32>,
    #[serde(default)]
    pub schedule_day_of_month: Option<u32>,
    #[serde(default)]
    pub schedule_include_branding: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultCloudflare {
    #[serde(default)]
    pub cf_access_enabled: Option<bool>,
    #[serde(default)]
    pub cf_only_mode: Option<bool>,
    #[serde(default)]
    pub cf_access_team_domain: Option<String>,
    #[serde(default)]
    pub cf_access_aud: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultPayload {
    pub exported_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sections: Option<VaultSections>,
    #[serde(default)]
    pub connections: Vec<VaultConnection>,
    #[serde(default)]
    pub branding: Option<VaultBranding>,
    #[serde(default)]
    pub notes: Vec<VaultNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<VaultSecurity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<VaultCloudflare>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<VaultAccounts>,
}

impl VaultPayload {
    /// Returns the explicit `sections` metadata when present, or infers available
    /// categories for legacy `.guacvault` files that predate `sections`.
    pub fn detected_sections(&self) -> VaultSections {
        if let Some(ref s) = self.sections {
            return s.clone();
        }
        let has_other = self.branding.is_some()
            || self.security.is_some()
            || self.cloudflare.is_some()
            || self.accounts.is_some();
        VaultSections {
            connections: !self.connections.is_empty() || !self.notes.is_empty() || !has_other,
            ui: self.branding.is_some(),
            security: self.security.is_some(),
            cloudflare: self.cloudflare.is_some(),
            accounts: self.accounts.is_some(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultNote {
    pub title: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub sort_order: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultConnection {
    pub display_name: String,
    pub protocol: String,
    pub hostname: String,
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_security")]
    pub security: String,
    #[serde(default = "default_true")]
    pub ignore_cert: bool,
    #[serde(default)]
    pub disable_audio: bool,
    #[serde(default)]
    pub disable_copy: bool,
    #[serde(default)]
    pub disable_paste: bool,
    #[serde(default = "default_extra_params")]
    pub extra_params: String,
    #[serde(default)]
    pub description: String,
}

fn default_security() -> String {
    "any".to_string()
}

fn default_true() -> bool {
    true
}

fn default_extra_params() -> String {
    "{}".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultBranding {
    pub app_title: Option<String>,
    #[serde(default)]
    pub use_logo_as_favicon: bool,
    pub logo_ext: Option<String>,
    pub logo_b64: Option<String>,
    pub favicon_ext: Option<String>,
    pub favicon_b64: Option<String>,
}

fn derive_key(passphrase: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; 32], AppError> {
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| AppError::BadRequest(format!("Invalid vault KDF parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| AppError::internal_msg(format!("Key derivation failed: {e}")))?;
    Ok(key)
}

pub fn encrypt_vault(payload: &VaultPayload, passphrase: &str) -> Result<Vec<u8>, AppError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(AppError::BadRequest(format!(
            "Passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        )));
    }

    let plaintext = serde_json::to_vec(payload)
        .map_err(|e| AppError::internal_msg(format!("Failed to serialize vault payload: {e}")))?;

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let kdf_params = KdfParams {
        m_cost: DEFAULT_M_COST,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
    };

    let key = derive_key(passphrase, &salt, &kdf_params)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::internal_msg(format!("Failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: VAULT_AAD,
            },
        )
        .map_err(|_| AppError::internal_msg("Vault encryption failed"))?;

    let envelope = VaultEnvelope {
        format: VAULT_FORMAT.to_string(),
        version: VAULT_VERSION,
        kdf: "argon2id".to_string(),
        cipher: "aes-256-gcm".to_string(),
        kdf_params,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
    };

    serde_json::to_vec(&envelope)
        .map_err(|e| AppError::internal_msg(format!("Failed to serialize vault envelope: {e}")))
}

pub fn decrypt_vault(raw: &[u8], passphrase: &str) -> Result<VaultPayload, AppError> {
    if passphrase.is_empty() {
        return Err(AppError::BadRequest("Passphrase is required".into()));
    }

    let envelope: VaultEnvelope = serde_json::from_slice(raw)
        .map_err(|_| AppError::BadRequest("Invalid vault file format".into()))?;

    if envelope.format != VAULT_FORMAT || envelope.version != VAULT_VERSION {
        return Err(AppError::BadRequest("Unsupported vault format or version".into()));
    }
    if envelope.kdf != "argon2id" || envelope.cipher != "aes-256-gcm" {
        return Err(AppError::BadRequest("Unsupported vault encryption parameters".into()));
    }
    if envelope.kdf_params.m_cost > 262_144
        || envelope.kdf_params.t_cost == 0
        || envelope.kdf_params.t_cost > 10
        || envelope.kdf_params.p_cost == 0
        || envelope.kdf_params.p_cost > 4
    {
        return Err(AppError::BadRequest("Unsafe KDF parameters in vault file".into()));
    }

    let salt = B64
        .decode(&envelope.salt)
        .map_err(|_| AppError::BadRequest("Corrupted salt in vault file".into()))?;
    let nonce_bytes = B64
        .decode(&envelope.nonce)
        .map_err(|_| AppError::BadRequest("Corrupted nonce in vault file".into()))?;
    if nonce_bytes.len() != 12 {
        return Err(AppError::BadRequest("Invalid nonce length in vault file".into()));
    }
    let ciphertext = B64
        .decode(&envelope.ciphertext)
        .map_err(|_| AppError::BadRequest("Corrupted ciphertext in vault file".into()))?;

    let key = derive_key(passphrase, &salt, &envelope.kdf_params)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::internal_msg(format!("Failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: VAULT_AAD,
            },
        )
        .map_err(|_| AppError::BadRequest("Invalid passphrase or corrupted vault file".into()))?;

    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| AppError::BadRequest("Decrypted vault payload is invalid".into()))?;

    for conn in &payload.connections {
        if conn.display_name.trim().is_empty() || conn.hostname.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Vault contains a connection with missing name or hostname".into(),
            ));
        }
        if !matches!(conn.protocol.as_str(), "rdp" | "ssh" | "vnc") {
            return Err(AppError::BadRequest(
                "Vault contains a connection with an unsupported protocol".into(),
            ));
        }
        if !(1..=65535).contains(&conn.port) {
            return Err(AppError::BadRequest(
                "Vault contains a connection with an invalid port".into(),
            ));
        }
    }

    Ok(payload)
}

/// Loads a 32-byte master key from `BACKUP_MASTER_KEY` env var if set,
/// otherwise reads or generates `{data_dir}/.backup-key` (0600 on Unix).
pub fn load_or_create_master_key(data_dir: &Path) -> Result<[u8; 32], AppError> {
    if let Ok(env_key) = std::env::var("BACKUP_MASTER_KEY") {
        let trimmed = env_key.trim();
        if !trimmed.is_empty() {
            let hash = Sha256::digest(trimmed.as_bytes());
            let mut key = [0u8; 32];
            key.copy_from_slice(&hash);
            return Ok(key);
        }
    }

    let key_path = data_dir.join(".backup-key");
    if key_path.is_file() {
        let raw = std::fs::read_to_string(&key_path).map_err(|e| {
            AppError::internal_msg(format!("Failed to read backup master key file: {e}"))
        })?;
        let decoded = hex::decode(raw.trim()).map_err(|e| {
            AppError::internal_msg(format!("Invalid backup master key file: {e}"))
        })?;
        if decoded.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
        return Err(AppError::internal_msg(
            "Backup master key file does not contain 32 bytes",
        ));
    }

    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::internal_msg(format!("Failed to create directory for backup key: {e}"))
        })?;
    }

    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let hex_key = hex::encode(key);
    std::fs::write(&key_path, hex_key).map_err(|e| {
        AppError::internal_msg(format!("Failed to write backup master key file: {e}"))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(key)
}

/// Encrypts a secret string at rest with AES-256-GCM. Returns `base64(nonce):base64(ciphertext)`.
pub fn encrypt_secret(secret: &str, key: &[u8; 32]) -> Result<String, AppError> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::internal_msg(format!("Failed to initialize secret cipher: {e}")))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: secret.as_bytes(),
                aad: SCHED_AAD,
            },
        )
        .map_err(|_| AppError::internal_msg("Failed to encrypt scheduled backup passphrase"))?;
    Ok(format!("{}:{}", B64.encode(nonce_bytes), B64.encode(ciphertext)))
}

/// Decrypts a secret string produced by `encrypt_secret`.
pub fn decrypt_secret(blob: &str, key: &[u8; 32]) -> Result<String, AppError> {
    let (nonce_b64, ct_b64) = blob
        .split_once(':')
        .ok_or_else(|| AppError::internal_msg("Invalid encrypted passphrase format"))?;
    let nonce_bytes = B64
        .decode(nonce_b64)
        .map_err(|_| AppError::internal_msg("Invalid encrypted passphrase nonce"))?;
    if nonce_bytes.len() != 12 {
        return Err(AppError::internal_msg("Invalid encrypted passphrase nonce length"));
    }
    let ciphertext = B64
        .decode(ct_b64)
        .map_err(|_| AppError::internal_msg("Invalid encrypted passphrase ciphertext"))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::internal_msg(format!("Failed to initialize secret cipher: {e}")))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: SCHED_AAD,
            },
        )
        .map_err(|_| {
            AppError::internal_msg(
                "Failed to decrypt scheduled backup passphrase (master key may have changed)",
            )
        })?;
    String::from_utf8(plaintext)
        .map_err(|_| AppError::internal_msg("Decrypted passphrase is not valid UTF-8"))
}
