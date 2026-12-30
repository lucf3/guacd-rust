use crate::{
    auth::{AppState, AuthUser},
    error::AppError,
    models::{Connection, ConnectionAdminView, ConnectionSummary},
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct ConnectionPayload {
    pub display_name: String,
    pub protocol: String,
    pub hostname: String,
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_security")]
    pub security: String,
    #[serde(default = "default_ignore_cert")]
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

fn default_ignore_cert() -> bool {
    true
}

fn default_extra_params() -> String {
    "{}".to_string()
}

fn validate_payload(p: &ConnectionPayload) -> Result<(), AppError> {
    if p.display_name.trim().is_empty() {
        return Err(AppError::BadRequest("Display name is required".into()));
    }
    if !matches!(p.protocol.as_str(), "rdp" | "ssh" | "vnc") {
        return Err(AppError::BadRequest(
            "Protocol must be 'rdp', 'ssh', or 'vnc'".into(),
        ));
    }
    if p.hostname.trim().is_empty() {
        return Err(AppError::BadRequest("Hostname or IP is required".into()));
    }
    if !(1..=65535).contains(&p.port) {
        return Err(AppError::BadRequest(
            "Port must be between 1 and 65535".into(),
        ));
    }
    if !p.extra_params.trim().is_empty() {
        let parsed: Value = serde_json::from_str(&p.extra_params).map_err(|_| {
            AppError::BadRequest("Extra parameters must be valid JSON".into())
        })?;
        if !parsed.is_object() {
            return Err(AppError::BadRequest(
                "Extra parameters must be a JSON object".into(),
            ));
        }
    }
    Ok(())
}

/// Returns ONLY display metadata (no hostname, IP, port, username, or password).
pub async fn list_connections(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<ConnectionSummary>>, AppError> {
    let items = sqlx::query_as::<_, ConnectionSummary>(
        "SELECT id, display_name, protocol, description FROM connections ORDER BY display_name ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(items))
}

pub async fn get_connection_admin(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<ConnectionAdminView>, AppError> {
    user.require(
        user.permissions.can_manage_connections,
        "Permission 'can_manage_connections' is required",
    )?;
    let conn = sqlx::query_as::<_, Connection>("SELECT * FROM connections WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Connection not found".into()))?;

    Ok(Json(ConnectionAdminView::from(conn)))
}

pub async fn create_connection(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<ConnectionPayload>,
) -> Result<(StatusCode, Json<ConnectionAdminView>), AppError> {
    user.require(
        user.permissions.can_manage_connections,
        "Permission 'can_manage_connections' is required",
    )?;
    validate_payload(&payload)?;
    let extra = if payload.extra_params.trim().is_empty() {
        "{}"
    } else {
        payload.extra_params.trim()
    };
    let password = payload.password.unwrap_or_default();

    let res = sqlx::query(
        r#"
        INSERT INTO connections
            (display_name, protocol, hostname, port, username, password, domain, security, ignore_cert, disable_audio, disable_copy, disable_paste, extra_params, description, owner_user_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(payload.display_name.trim())
    .bind(payload.protocol.trim())
    .bind(payload.hostname.trim())
    .bind(payload.port)
    .bind(payload.username.trim())
    .bind(&password)
    .bind(payload.domain.trim())
    .bind(payload.security.trim())
    .bind(if payload.ignore_cert { 1i64 } else { 0i64 })
    .bind(if payload.disable_audio { 1i64 } else { 0i64 })
    .bind(if payload.disable_copy { 1i64 } else { 0i64 })
    .bind(if payload.disable_paste { 1i64 } else { 0i64 })
    .bind(extra)
    .bind(payload.description.trim())
    .bind(user.id)
    .execute(&state.pool)
    .await?;

    let created = sqlx::query_as::<_, Connection>("SELECT * FROM connections WHERE id = ?")
        .bind(res.last_insert_rowid())
        .fetch_one(&state.pool)
        .await?;

    Ok((StatusCode::CREATED, Json(ConnectionAdminView::from(created))))
}

pub async fn update_connection(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<ConnectionPayload>,
) -> Result<Json<ConnectionAdminView>, AppError> {
    user.require(
        user.permissions.can_manage_connections,
        "Permission 'can_manage_connections' is required",
    )?;
    validate_payload(&payload)?;

    let existing = sqlx::query_as::<_, Connection>("SELECT * FROM connections WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Connection not found".into()))?;

    let password = match payload.password {
        Some(ref p) if !p.is_empty() => p.clone(),
        _ => existing.password,
    };
    let extra = if payload.extra_params.trim().is_empty() {
        "{}"
    } else {
        payload.extra_params.trim()
    };

    sqlx::query(
        r#"
        UPDATE connections
        SET display_name = ?, protocol = ?, hostname = ?, port = ?, username = ?,
            password = ?, domain = ?, security = ?, ignore_cert = ?,
            disable_audio = ?, disable_copy = ?, disable_paste = ?,
            extra_params = ?, description = ?, updated_at = datetime('now')
        WHERE id = ?
        "#,
    )
    .bind(payload.display_name.trim())
    .bind(payload.protocol.trim())
    .bind(payload.hostname.trim())
    .bind(payload.port)
    .bind(payload.username.trim())
    .bind(&password)
    .bind(payload.domain.trim())
    .bind(payload.security.trim())
    .bind(if payload.ignore_cert { 1i64 } else { 0i64 })
    .bind(if payload.disable_audio { 1i64 } else { 0i64 })
    .bind(if payload.disable_copy { 1i64 } else { 0i64 })
    .bind(if payload.disable_paste { 1i64 } else { 0i64 })
    .bind(extra)
    .bind(payload.description.trim())
    .bind(id)
    .execute(&state.pool)
    .await?;

    let updated = sqlx::query_as::<_, Connection>("SELECT * FROM connections WHERE id = ?")
        .bind(id)
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(ConnectionAdminView::from(updated)))
}

pub async fn delete_connection(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_connections,
        "Permission 'can_manage_connections' is required",
    )?;
    let res = sqlx::query("DELETE FROM connections WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Connection not found".into()));
    }

    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_drive_file(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((id, filename)): Path<(i64, String)>,
) -> Result<Json<Value>, AppError> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM connections WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound("Connection not found".into()));
    }

    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.starts_with('.')
        || trimmed == "Download"
    {
        return Err(AppError::BadRequest("Invalid filename".into()));
    }

    let target = std::path::PathBuf::from(crate::guacd::drive_base_dir())
        .join(format!("conn-{id}"))
        .join(trimmed);

    let meta = tokio::fs::symlink_metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("Drive file not found".into()))?;
    if !meta.is_file() {
        return Err(AppError::BadRequest("Target is not a regular file".into()));
    }

    tokio::fs::remove_file(&target)
        .await
        .map_err(AppError::internal)?;

    tracing::info!(conn_id = id, filename = %trimmed, "Deleted file from RDP virtual drive");
    Ok(Json(json!({ "ok": true })))
}
