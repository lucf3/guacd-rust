use crate::error::AppError;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
struct JwksResponse {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Deserialize)]
struct JwkKey {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CfAccessClaims {
    email: Option<String>,
    sub: Option<String>,
    exp: usize,
}

struct JwksCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Option<Instant>,
}

pub struct CloudflareVerifier {
    certs_url: String,
    issuer: String,
    aud: String,
    http: reqwest::Client,
    cache: RwLock<JwksCache>,
}

impl CloudflareVerifier {
    pub fn new(certs_url: String, issuer: String, aud: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .expect("Failed to initialize HTTP client for Cloudflare Access JWKS");

        Self {
            certs_url,
            issuer,
            aud,
            http,
            cache: RwLock::new(JwksCache {
                keys: HashMap::new(),
                fetched_at: None,
            }),
        }
    }

    async fn refresh_keys(&self) -> Result<(), AppError> {
        let resp = self
            .http
            .get(&self.certs_url)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(url = %self.certs_url, error = %e, "Failed to fetch Cloudflare Access JWKS");
                AppError::Forbidden("Cloudflare Access verification temporarily unavailable".into())
            })?;

        if !resp.status().is_success() {
            tracing::error!(
                url = %self.certs_url,
                status = %resp.status(),
                "Cloudflare Access JWKS endpoint returned an error status"
            );
            return Err(AppError::Forbidden(
                "Cloudflare Access verification failed".into(),
            ));
        }

        let jwks: JwksResponse = resp.json().await.map_err(|e| {
            tracing::error!(error = %e, "Invalid JSON in Cloudflare Access JWKS");
            AppError::Forbidden("Cloudflare Access verification failed".into())
        })?;

        let mut parsed = HashMap::new();
        for key in jwks.keys {
            if key.kty != "RSA" {
                continue;
            }
            if let (Some(kid), Some(n), Some(e)) = (key.kid, key.n, key.e) {
                match DecodingKey::from_rsa_components(&n, &e) {
                    Ok(decoding_key) => {
                        parsed.insert(kid, decoding_key);
                    }
                    Err(err) => {
                        tracing::warn!(kid = %kid, error = %err, "Failed to parse JWK key");
                    }
                }
            }
        }

        if parsed.is_empty() {
            tracing::error!(url = %self.certs_url, "No usable RSA keys found in Cloudflare JWKS");
            return Err(AppError::Forbidden(
                "Cloudflare Access verification failed".into(),
            ));
        }

        let mut cache = self.cache.write().await;
        cache.keys = parsed;
        cache.fetched_at = Some(Instant::now());
        Ok(())
    }

    async fn get_key(&self, kid: &str) -> Result<DecodingKey, AppError> {
        let needs_refresh = {
            let cache = self.cache.read().await;
            match cache.fetched_at {
                Some(ts) if ts.elapsed() < JWKS_CACHE_TTL => {
                    if let Some(key) = cache.keys.get(kid) {
                        return Ok(key.clone());
                    }
                    true
                }
                _ => true,
            }
        };

        if needs_refresh {
            self.refresh_keys().await?;
        }

        let cache = self.cache.read().await;
        cache.keys.get(kid).cloned().ok_or_else(|| {
            tracing::warn!(kid = %kid, "Cloudflare Access JWT uses an unknown key ID");
            AppError::Forbidden("Cloudflare Access verification failed".into())
        })
    }

    pub async fn verify_token(&self, token: &str) -> Result<String, AppError> {
        let header = decode_header(token).map_err(|e| {
            tracing::warn!(error = %e, "Invalid Cloudflare Access JWT header");
            AppError::Forbidden("Invalid Cloudflare Access token".into())
        })?;

        let kid = header.kid.ok_or_else(|| {
            tracing::warn!("Cloudflare Access JWT is missing kid header");
            AppError::Forbidden("Invalid Cloudflare Access token".into())
        })?;

        let decoding_key = self.get_key(&kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[&self.aud]);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_exp = true;

        let token_data = decode::<CfAccessClaims>(token, &decoding_key, &validation).map_err(|e| {
            tracing::warn!(error = %e, "Cloudflare Access JWT validation failed");
            AppError::Forbidden("Cloudflare Access verification failed".into())
        })?;

        let email = token_data
            .claims
            .email
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
            .ok_or_else(|| {
                tracing::warn!("Cloudflare Access JWT is missing email claim");
                AppError::Forbidden(
                    "No valid email address in Cloudflare Access token".into(),
                )
            })?;

        Ok(email)
    }
}
