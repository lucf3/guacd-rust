use crate::{
    auth::{AppState, AuthUser},
    cloudflare::CloudflareVerifier,
    config::{AuthMode, Config},
    error::AppError,
    routes::settings::{delete_setting, get_setting, set_setting},
};
use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::sync::Arc;

pub const ACCOUNTS_ENABLED_KEY: &str = "accounts_enabled";
pub const CF_ACCESS_ENABLED_KEY: &str = "cf_access_enabled";
pub const CF_ONLY_MODE_KEY: &str = "cf_only_mode";
pub const CF_TEAM_DOMAIN_KEY: &str = "cf_access_team_domain";
pub const CF_AUD_KEY: &str = "cf_access_aud";

#[derive(Debug, Clone)]
pub struct EffectiveSecurityConfig {
    pub cf_access_enabled: bool,
    pub cf_only_mode: bool,
    pub cf_access_team_domain: Option<String>,
    pub cf_access_team_domain_source: &'static str,
    pub cf_access_aud: Option<String>,
    pub cf_access_aud_source: &'static str,
}

impl EffectiveSecurityConfig {
    pub fn cf_certs_url(&self) -> Option<String> {
        self.cf_access_team_domain
            .as_ref()
            .map(|d| format!("https://{d}/cdn-cgi/access/certs"))
    }

    pub fn cf_issuer(&self) -> Option<String> {
        self.cf_access_team_domain
            .as_ref()
            .map(|d| format!("https://{d}"))
    }
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn parse_bool(raw: &str) -> bool {
    matches!(raw.trim().to_lowercase().as_str(), "1" | "true" | "yes")
}

pub async fn is_accounts_enabled(pool: &SqlitePool, config: &Config) -> bool {
    if let Some(val) = get_setting(pool, ACCOUNTS_ENABLED_KEY).await {
        return parse_bool(&val);
    }
    config.auth_mode == AuthMode::Local
}

pub async fn resolve_security_config(
    pool: &SqlitePool,
    config: &Config,
) -> EffectiveSecurityConfig {
    let cf_access_enabled = match get_setting(pool, CF_ACCESS_ENABLED_KEY).await {
        Some(v) => parse_bool(&v),
        None => config.auth_mode == AuthMode::Cloudflare,
    };

    let cf_only_mode = match get_setting(pool, CF_ONLY_MODE_KEY).await {
        Some(v) => parse_bool(&v),
        None => config.auth_mode == AuthMode::Cloudflare,
    };

    let (cf_access_team_domain, cf_access_team_domain_source) =
        match get_setting(pool, CF_TEAM_DOMAIN_KEY)
            .await
            .and_then(|v| normalize_domain(&v))
        {
            Some(d) => (Some(d), "database"),
            None => match config.cf_access_team_domain.clone() {
                Some(d) => (Some(d), "env"),
                None => (None, "unset"),
            },
        };

    let (cf_access_aud, cf_access_aud_source) = match get_setting(pool, CF_AUD_KEY)
        .await
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        Some(a) => (Some(a), "database"),
        None => match config.cf_access_aud.clone() {
            Some(a) => (Some(a), "env"),
            None => (None, "unset"),
        },
    };

    EffectiveSecurityConfig {
        cf_access_enabled,
        cf_only_mode,
        cf_access_team_domain,
        cf_access_team_domain_source,
        cf_access_aud,
        cf_access_aud_source,
    }
}

pub async fn get_or_refresh_cf_verifier(
    state: &AppState,
    sec: &EffectiveSecurityConfig,
) -> Option<Arc<CloudflareVerifier>> {
    let (Some(certs_url), Some(issuer), Some(aud)) = (
        sec.cf_certs_url(),
        sec.cf_issuer(),
        sec.cf_access_aud.clone(),
    ) else {
        return None;
    };

    {
        let guard = state.cf_verifier.read().await;
        if let Some((cached_url, cached_aud, verifier)) = guard.as_ref() {
            if cached_url == &certs_url && cached_aud == &aud {
                return Some(Arc::clone(verifier));
            }
        }
    }

    let verifier = Arc::new(CloudflareVerifier::new(
        certs_url.clone(),
        issuer,
        aud.clone(),
    ));
    let mut guard = state.cf_verifier.write().await;
    *guard = Some((certs_url, aud, Arc::clone(&verifier)));
    Some(verifier)
}

#[derive(Deserialize)]
pub struct UpdateSecurityPayload {
    pub cf_access_enabled: bool,
    pub cf_only_mode: bool,
    #[serde(default)]
    pub cf_access_team_domain: Option<String>,
    #[serde(default)]
    pub cf_access_aud: Option<String>,
}

async fn build_security_json(state: &AppState) -> Value {
    let sec = resolve_security_config(&state.pool, &state.config).await;
    json!({
        "cf_access_enabled": sec.cf_access_enabled,
        "cf_only_mode": sec.cf_only_mode,
        "cf_access_team_domain": sec.cf_access_team_domain.unwrap_or_default(),
        "cf_access_team_domain_source": sec.cf_access_team_domain_source,
        "cf_access_aud": sec.cf_access_aud.unwrap_or_default(),
        "cf_access_aud_source": sec.cf_access_aud_source,
        "env_cf_access_team_domain": state.config.cf_access_team_domain.clone().unwrap_or_default(),
        "env_cf_access_aud": state.config.cf_access_aud.clone().unwrap_or_default(),
    })
}

pub async fn get_security(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_security,
        "Permission 'can_manage_security' is required",
    )?;
    Ok(Json(build_security_json(&state).await))
}

pub async fn update_security(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UpdateSecurityPayload>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_security,
        "Permission 'can_manage_security' is required",
    )?;

    if let Some(ref raw_domain) = payload.cf_access_team_domain {
        let trimmed = raw_domain.trim();
        if trimmed.is_empty() {
            delete_setting(&state.pool, CF_TEAM_DOMAIN_KEY).await?;
        } else {
            let normalized = normalize_domain(trimmed).ok_or_else(|| {
                AppError::BadRequest("Invalid Cloudflare Access Team Domain".into())
            })?;
            set_setting(&state.pool, CF_TEAM_DOMAIN_KEY, &normalized).await?;
        }
    }

    if let Some(ref raw_aud) = payload.cf_access_aud {
        let trimmed = raw_aud.trim();
        if trimmed.is_empty() {
            delete_setting(&state.pool, CF_AUD_KEY).await?;
        } else {
            set_setting(&state.pool, CF_AUD_KEY, trimmed).await?;
        }
    }

    if payload.cf_only_mode && !payload.cf_access_enabled {
        return Err(AppError::BadRequest(
            "Cloudflare Access must be enabled before activating Cloudflare-only mode".into(),
        ));
    }

    // Re-resolve after updating domain/aud so validation checks effective values (DB or env)
    let mut temp_sec = resolve_security_config(&state.pool, &state.config).await;
    temp_sec.cf_access_enabled = payload.cf_access_enabled;
    temp_sec.cf_only_mode = payload.cf_only_mode;

    if payload.cf_access_enabled || payload.cf_only_mode {
        if temp_sec.cf_access_team_domain.is_none() || temp_sec.cf_access_aud.is_none() {
            return Err(AppError::BadRequest(
                "CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD are required when Cloudflare Access is enabled".into(),
            ));
        }
    }

    set_setting(
        &state.pool,
        CF_ACCESS_ENABLED_KEY,
        if payload.cf_access_enabled {
            "true"
        } else {
            "false"
        },
    )
    .await?;
    set_setting(
        &state.pool,
        CF_ONLY_MODE_KEY,
        if payload.cf_only_mode {
            "true"
        } else {
            "false"
        },
    )
    .await?;

    // Refresh or clear verifier cache immediately
    if payload.cf_access_enabled {
        let _ = get_or_refresh_cf_verifier(&state, &temp_sec).await;
    } else {
        let mut guard = state.cf_verifier.write().await;
        *guard = None;
    }

    tracing::info!(
        cf_access_enabled = payload.cf_access_enabled,
        cf_only_mode = payload.cf_only_mode,
        "Security settings updated"
    );

    Ok(Json(build_security_json(&state).await))
}

#[derive(Deserialize)]
pub struct UpdateAccountsConfigPayload {
    pub accounts_enabled: bool,
}

pub async fn get_accounts_config(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;
    let enabled = is_accounts_enabled(&state.pool, &state.config).await;
    Ok(Json(json!({ "accounts_enabled": enabled })))
}

pub async fn update_accounts_config(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UpdateAccountsConfigPayload>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;

    if payload.accounts_enabled {
        let local_admins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1 AND password_hash NOT LIKE '!%'",
        )
        .fetch_one(&state.pool)
        .await?;
        if local_admins == 0 {
            return Err(AppError::BadRequest(
                "Create at least one local account with a password and 'can_manage_accounts' permission before enabling local accounts".into(),
            ));
        }
    }

    set_setting(
        &state.pool,
        ACCOUNTS_ENABLED_KEY,
        if payload.accounts_enabled {
            "true"
        } else {
            "false"
        },
    )
    .await?;

    tracing::info!(
        accounts_enabled = payload.accounts_enabled,
        "Local accounts mode updated"
    );

    Ok(Json(json!({ "accounts_enabled": payload.accounts_enabled })))
}
