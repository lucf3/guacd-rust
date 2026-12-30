use crate::{
    cloudflare::CloudflareVerifier,
    config::Config,
    error::AppError,
    models::{Permissions, User},
    routes::security::{get_or_refresh_cf_verifier, is_accounts_enabled, resolve_security_config},
};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;

pub const SESSION_COOKIE_NAME: &str = "guac_session";

pub type CfVerifierCache = Arc<RwLock<Option<(String, String, Arc<CloudflareVerifier>)>>>;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<Config>,
    pub cf_verifier: CfVerifierCache,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub permissions: Permissions,
}

impl AuthUser {
    pub fn require(&self, allowed: bool, message: &str) -> Result<(), AppError> {
        if allowed {
            Ok(())
        } else {
            Err(AppError::Forbidden(message.to_string()))
        }
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::internal_msg(format!("Failed to hash password: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    if hash.starts_with('!') {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn build_session_cookie(token: String, config: &Config) -> Cookie<'static> {
    let max_age_secs = config.session_ttl_hours * 3600;
    Cookie::build((SESSION_COOKIE_NAME, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(config.cookie_secure)
        .max_age(time::Duration::seconds(max_age_secs))
        .build()
}

pub fn build_clear_cookie(config: &Config) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(config.cookie_secure)
        .max_age(time::Duration::seconds(0))
        .build()
}

pub async fn create_session(
    pool: &SqlitePool,
    user_id: i64,
    config: &Config,
) -> Result<Cookie<'static>, AppError> {
    let token = generate_session_token();
    let token_hash = hash_token(&token);
    let expires_at = unix_now() + (config.session_ttl_hours * 3600);

    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(&token_hash)
        .bind(user_id)
        .bind(expires_at)
        .execute(pool)
        .await?;

    Ok(build_session_cookie(token, config))
}

async fn ensure_external_admin(pool: &SqlitePool, username: &str) -> Result<AuthUser, AppError> {
    sqlx::query(
        r#"
        INSERT OR IGNORE INTO users
            (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore)
        VALUES (?, '!external-auth-only!', 'admin', 1, 1, 1, 1, 1, 1, 1)
        "#,
    )
    .bind(username)
    .execute(pool)
    .await?;

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(pool)
        .await?;

    Ok(AuthUser {
        id: user.id,
        username: user.username.clone(),
        role: user.role.clone(),
        permissions: user.permissions(),
    })
}

async fn extract_cf_token(parts: &mut Parts, state: &AppState) -> Option<String> {
    if let Some(t) = parts
        .headers
        .get("cf-access-jwt-assertion")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(t.to_string());
    }
    CookieJar::from_request_parts(parts, state)
        .await
        .ok()
        .and_then(|jar| {
            jar.get("CF_Authorization")
                .map(|c| c.value().trim().to_string())
        })
        .filter(|s| !s.is_empty())
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let sec = resolve_security_config(&state.pool, &state.config).await;
        let accounts_enabled = is_accounts_enabled(&state.pool, &state.config).await;

        // 1. Strict Cloudflare-only mode (fail-closed)
        if sec.cf_only_mode {
            if !sec.cf_access_enabled {
                return Err(AppError::Forbidden(
                    "Cloudflare Access is not configured properly".into(),
                ));
            }
            let verifier = get_or_refresh_cf_verifier(state, &sec)
                .await
                .ok_or_else(|| {
                    tracing::error!(
                        "Cloudflare-only mode is active but CF_ACCESS_TEAM_DOMAIN/CF_ACCESS_AUD is missing (fail-closed)"
                    );
                    AppError::Forbidden("Cloudflare Access is not configured properly".into())
                })?;
            let Some(token) = extract_cf_token(parts, state).await else {
                return Err(AppError::Forbidden(
                    "Cloudflare Access authentication required".into(),
                ));
            };
            let email = verifier.verify_token(&token).await?;
            return ensure_external_admin(&state.pool, &email).await;
        }

        // 2. Optional Cloudflare Access SSO (if header/cookie is present)
        if sec.cf_access_enabled {
            if let Some(token) = extract_cf_token(parts, state).await {
                let verifier = get_or_refresh_cf_verifier(state, &sec)
                    .await
                    .ok_or_else(|| {
                        AppError::Forbidden("Cloudflare Access is not configured properly".into())
                    })?;
                let email = verifier.verify_token(&token).await?;
                return ensure_external_admin(&state.pool, &email).await;
            }
        }

        // 3. Optional local multi-user accounts (session cookie)
        if accounts_enabled {
            let jar = CookieJar::from_request_parts(parts, state)
                .await
                .map_err(|_| AppError::Unauthorized("Invalid session cookie".into()))?;

            let cookie = jar
                .get(SESSION_COOKIE_NAME)
                .ok_or_else(|| AppError::Unauthorized("Not signed in".into()))?;

            let token = cookie.value();
            if token.is_empty() {
                return Err(AppError::Unauthorized("Not signed in".into()));
            }

            let token_hash = hash_token(token);
            let now = unix_now();

            let user = sqlx::query_as::<_, User>(
                r#"
                SELECT u.*
                FROM sessions s
                INNER JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                "#,
            )
            .bind(&token_hash)
            .bind(now)
            .fetch_optional(&state.pool)
            .await?;

            let user =
                user.ok_or_else(|| AppError::Unauthorized("Session expired or invalid".into()))?;

            return Ok(AuthUser {
                id: user.id,
                username: user.username.clone(),
                role: user.role.clone(),
                permissions: user.permissions(),
            });
        }

        // 4. Default single-user mode (no login required)
        ensure_external_admin(&state.pool, "local-admin").await
    }
}
