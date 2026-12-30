use std::env;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Cloudflare,
    None,
    Local,
}

impl AuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMode::Cloudflare => "cloudflare",
            AuthMode::None => "none",
            AuthMode::Local => "local",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub guacd_host: String,
    pub guacd_port: u16,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub app_title: String,
    pub app_title_from_env: bool,
    pub branding_dir: String,
    pub backup_dir: String,
    pub backup_dir_from_env: bool,
    pub auth_mode: AuthMode,
    pub cf_access_team_domain: Option<String>,
    pub cf_access_aud: Option<String>,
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

impl Config {
    pub fn from_env() -> Self {
        let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let database_url =
            env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite:///data/guac.db".to_string());
        let guacd_host = env::var("GUACD_HOST").unwrap_or_else(|_| "guacd".to_string());
        let guacd_port = env::var("GUACD_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(4822);
        let session_ttl_hours = env::var("SESSION_TTL_HOURS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(24);
        let cookie_secure = env::var("COOKIE_SECURE")
            .ok()
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let env_title = env::var("APP_TITLE").ok().map(|v| v.trim().to_string());
        let (app_title, app_title_from_env) = match env_title {
            Some(t) if !t.is_empty() => (t, true),
            _ => ("Remote Gateway".to_string(), false),
        };
        let branding_dir = env::var("BRANDING_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/data/branding".to_string());
        let env_backup_dir = env::var("BACKUP_DIR").ok().map(|v| v.trim().to_string());
        let (backup_dir, backup_dir_from_env) = match env_backup_dir {
            Some(d) if !d.is_empty() => (d, true),
            _ => ("/data/backups".to_string(), false),
        };

        let auth_mode = match env::var("AUTH_MODE")
            .unwrap_or_else(|_| "local".to_string())
            .trim()
            .to_lowercase()
            .as_str()
        {
            "cloudflare" => AuthMode::Cloudflare,
            "none" => AuthMode::None,
            "local" => AuthMode::Local,
            other => {
                tracing::error!(
                    auth_mode = %other,
                    "Invalid AUTH_MODE value; allowed values are: cloudflare, none, local"
                );
                panic!("Invalid AUTH_MODE: {other}");
            }
        };

        let cf_access_team_domain = env::var("CF_ACCESS_TEAM_DOMAIN")
            .ok()
            .and_then(|v| normalize_domain(&v));
        let cf_access_aud = env::var("CF_ACCESS_AUD")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Self {
            bind_addr,
            database_url,
            guacd_host,
            guacd_port,
            session_ttl_hours,
            cookie_secure,
            app_title,
            app_title_from_env,
            branding_dir,
            backup_dir,
            backup_dir_from_env,
            auth_mode,
            cf_access_team_domain,
            cf_access_aud,
        }
    }

    pub fn guacd_addr(&self) -> String {
        format!("{}:{}", self.guacd_host, self.guacd_port)
    }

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
