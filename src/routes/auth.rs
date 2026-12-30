use crate::{
    auth::{
        build_clear_cookie, create_session, hash_password, hash_token, verify_password, AppState,
        AuthUser, SESSION_COOKIE_NAME,
    },
    config::AuthMode,
    error::AppError,
    models::User,
    routes::security::{is_accounts_enabled, resolve_security_config},
};
use axum::{extract::State, http::StatusCode, Json};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};

#[derive(Deserialize)]
pub struct CredentialsPayload {
    pub username: String,
    pub password: String,
}

pub async fn health(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();

    let guacd_addr = state.config.guacd_addr();
    let guacd_ok = timeout(Duration::from_secs(2), TcpStream::connect(&guacd_addr))
        .await
        .map(|res| res.is_ok())
        .unwrap_or(false);

    let status = if db_ok && guacd_ok {
        StatusCode::OK
    } else if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if db_ok && guacd_ok { "ok" } else { "degraded" },
            "db": if db_ok { "ok" } else { "error" },
            "guacd": if guacd_ok { "ok" } else { "unreachable" }
        })),
    )
}

pub async fn status(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let sec = resolve_security_config(&state.pool, &state.config).await;
    let accounts_enabled = is_accounts_enabled(&state.pool, &state.config).await;

    let needs_setup = if accounts_enabled && !sec.cf_only_mode && state.config.auth_mode == AuthMode::Local {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&state.pool)
            .await?;
        count == 0
    } else {
        false
    };

    let (app_title, _) =
        crate::routes::settings::resolve_effective_title(&state.pool, &state.config).await;

    Ok(Json(json!({
        "auth_mode": state.config.auth_mode.as_str(),
        "accounts_enabled": accounts_enabled,
        "cf_access_enabled": sec.cf_access_enabled,
        "cf_only_mode": sec.cf_only_mode,
        "needs_setup": needs_setup,
        "app_title": app_title
    })))
}

pub async fn setup(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(payload): Json<CredentialsPayload>,
) -> Result<(CookieJar, (StatusCode, Json<Value>)), AppError> {
    if state.config.auth_mode != AuthMode::Local {
        return Err(AppError::Forbidden(
            "Local sign-in is disabled".into(),
        ));
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await?;

    if count > 0 {
        return Err(AppError::Conflict(
            "Initial setup has already been completed".into(),
        ));
    }

    let username = payload.username.trim().to_string();
    if username.len() < 3 || username.len() > 64 {
        return Err(AppError::BadRequest(
            "Username must be between 3 and 64 characters".into(),
        ));
    }
    if payload.password.len() < 8 {
        return Err(AppError::BadRequest(
            "Password must be at least 8 characters".into(),
        ));
    }

    let password_hash = hash_password(&payload.password)?;

    let result = sqlx::query(
        r#"
        INSERT INTO users
            (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore)
        VALUES (?, ?, 'admin', 1, 1, 1, 1, 1, 1, 1)
        "#,
    )
    .bind(&username)
    .bind(&password_hash)
    .execute(&state.pool)
    .await?;

    let user_id = result.last_insert_rowid();
    let cookie = create_session(&state.pool, user_id, &state.config).await?;

    tracing::info!(username = %username, "Initial administrator account created");

    Ok((
        jar.add(cookie),
        (
            StatusCode::CREATED,
            Json(json!({
                "id": user_id,
                "username": username,
                "role": "admin"
            })),
        ),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(payload): Json<CredentialsPayload>,
) -> Result<(CookieJar, Json<Value>), AppError> {
    let sec = resolve_security_config(&state.pool, &state.config).await;
    let accounts_enabled = is_accounts_enabled(&state.pool, &state.config).await;
    if sec.cf_only_mode || !accounts_enabled {
        return Err(AppError::Forbidden(
            "Local sign-in is disabled".into(),
        ));
    }

    let username = payload.username.trim();
    if username.is_empty() || payload.password.is_empty() {
        return Err(AppError::BadRequest(
            "Please enter username and password".into(),
        ));
    }

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = ?")
        .bind(username)
        .fetch_optional(&state.pool)
        .await?;

    let Some(user) = user else {
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    };

    if !verify_password(&payload.password, &user.password_hash) {
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    }

    let cookie = create_session(&state.pool, user.id, &state.config).await?;
    Ok((
        jar.add(cookie),
        Json(json!({
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "permissions": user.permissions()
        })),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<Value>), AppError> {
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        let token_hash = hash_token(cookie.value());
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&state.pool)
            .await?;
    }

    let clear = build_clear_cookie(&state.config);
    Ok((jar.add(clear), Json(json!({ "ok": true }))))
}

pub async fn me(user: AuthUser) -> Json<AuthUser> {
    Json(user)
}
