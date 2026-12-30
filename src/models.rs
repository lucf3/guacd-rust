use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Permissions {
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

impl Permissions {
    pub fn all() -> Self {
        Self {
            can_manage_ui: true,
            can_manage_connections: true,
            can_manage_accounts: true,
            can_manage_security: true,
            can_backup_own: true,
            can_backup_all: true,
            can_restore: true,
        }
    }

    pub fn from_flags(
        can_manage_ui: i64,
        can_manage_connections: i64,
        can_manage_accounts: i64,
        can_manage_security: i64,
        can_backup_own: i64,
        can_backup_all: i64,
        can_restore: i64,
    ) -> Self {
        Self {
            can_manage_ui: can_manage_ui != 0,
            can_manage_connections: can_manage_connections != 0,
            can_manage_accounts: can_manage_accounts != 0,
            can_manage_security: can_manage_security != 0,
            can_backup_own: can_backup_own != 0,
            can_backup_all: can_backup_all != 0,
            can_restore: can_restore != 0,
        }
    }
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: String,
    pub can_manage_ui: i64,
    pub can_manage_connections: i64,
    pub can_manage_accounts: i64,
    pub can_manage_security: i64,
    pub can_backup_own: i64,
    pub can_backup_all: i64,
    pub can_restore: i64,
}

impl User {
    pub fn permissions(&self) -> Permissions {
        Permissions::from_flags(
            self.can_manage_ui,
            self.can_manage_connections,
            self.can_manage_accounts,
            self.can_manage_security,
            self.can_backup_own,
            self.can_backup_all,
            self.can_restore,
        )
    }

    pub fn to_public(&self) -> UserPublic {
        UserPublic {
            id: self.id,
            username: self.username.clone(),
            role: self.role.clone(),
            created_at: self.created_at.clone(),
            has_local_password: !self.password_hash.starts_with('!'),
            permissions: self.permissions(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserPublic {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub created_at: String,
    pub has_local_password: bool,
    pub permissions: Permissions,
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct Connection {
    pub id: i64,
    pub display_name: String,
    pub protocol: String,
    pub hostname: String,
    pub port: i64,
    pub username: String,
    pub password: String,
    pub domain: String,
    pub security: String,
    pub ignore_cert: i64,
    pub disable_audio: i64,
    pub disable_copy: i64,
    pub disable_paste: i64,
    pub extra_params: String,
    pub description: String,
    pub owner_user_id: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// Public connection summary returned to authenticated users.
/// Deliberately omits hostname, port, username, password, and domain.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ConnectionSummary {
    pub id: i64,
    pub display_name: String,
    pub protocol: String,
    pub description: String,
}

/// Admin-only view used when editing a connection. Never returns the plaintext password.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionAdminView {
    pub id: i64,
    pub display_name: String,
    pub protocol: String,
    pub hostname: String,
    pub port: i64,
    pub username: String,
    pub has_password: bool,
    pub domain: String,
    pub security: String,
    pub ignore_cert: bool,
    pub disable_audio: bool,
    pub disable_copy: bool,
    pub disable_paste: bool,
    pub extra_params: String,
    pub description: String,
    pub owner_user_id: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<Connection> for ConnectionAdminView {
    fn from(c: Connection) -> Self {
        Self {
            id: c.id,
            display_name: c.display_name,
            protocol: c.protocol,
            hostname: c.hostname,
            port: c.port,
            username: c.username,
            has_password: !c.password.is_empty(),
            domain: c.domain,
            security: c.security,
            ignore_cert: c.ignore_cert != 0,
            disable_audio: c.disable_audio != 0,
            disable_copy: c.disable_copy != 0,
            disable_paste: c.disable_paste != 0,
            extra_params: c.extra_params,
            description: c.description,
            owner_user_id: c.owner_user_id,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Note {
    pub id: i64,
    pub title: String,
    pub content: String,
    pub sort_order: i64,
    pub updated_at: String,
}
