use crate::{
    auth::{AppState, AuthUser},
    config::Config,
    error::AppError,
};
use axum::{
    extract::{Multipart, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::path::{Component, Path, PathBuf};

pub(crate) const LOGO_EXTS: &[&str] = &["svg", "png", "webp", "jpg", "jpeg"];
pub(crate) const FAVICON_EXTS: &[&str] = &["svg", "png", "ico", "webp", "jpg", "jpeg"];
const MAX_LOGO_BYTES: usize = 5 * 1024 * 1024;
const MAX_FAVICON_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
pub struct UpdateSettingsPayload {
    pub app_title: Option<String>,
    pub use_logo_as_favicon: Option<bool>,
    pub backup_dir: Option<String>,
}

fn mime_for_ext(ext: &str) -> &'static str {
    match ext {
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "webp" => "image/webp",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

pub(crate) async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO settings (key, value, updated_at)
        VALUES (?, ?, datetime('now'))
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
        "#,
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn delete_setting(pool: &SqlitePool, key: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(key)
        .execute(pool)
        .await?;
    Ok(())
}

/// Precedence for backup directory:
/// 1. Non-empty `backup_dir` saved in SQLite via GUI/API
/// 2. Explicit non-empty `BACKUP_DIR` env var
/// 3. Built-in default `"/data/backups"`
pub async fn resolve_effective_backup_dir(pool: &SqlitePool, config: &Config) -> (String, &'static str) {
    if let Some(db_dir) = get_setting(pool, "backup_dir").await {
        let trimmed = db_dir.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), "database");
        }
    }
    if config.backup_dir_from_env {
        return (config.backup_dir.clone(), "env");
    }
    ("/data/backups".to_string(), "default")
}

/// Validates that a backup directory is safe, creates it if missing, and verifies writability.
pub async fn validate_and_prepare_backup_dir(raw: &str) -> Result<PathBuf, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Backup directory cannot be empty".into()));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(AppError::BadRequest(
            "Backup directory must be an absolute path (e.g. /data/backups)".into(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::BadRequest(
            "Backup directory must not contain '..' path segments".into(),
        ));
    }

    let blocked = [
        "/", "/etc", "/proc", "/sys", "/dev", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot",
        "/root", "/var/run",
    ];
    let normalized = trimmed.trim_end_matches('/');
    let check_str = if normalized.is_empty() { "/" } else { normalized };
    if blocked.contains(&check_str) {
        return Err(AppError::BadRequest(format!(
            "Refusing to use protected system directory '{check_str}' as backup path"
        )));
    }

    tokio::fs::create_dir_all(&path).await.map_err(|e| {
        AppError::BadRequest(format!(
            "Cannot create backup directory '{trimmed}': {e}"
        ))
    })?;

    // Probe writability with a temporary file and remove it immediately
    let probe_path = path.join(format!(".guacd-write-probe-{}", std::process::id()));
    tokio::fs::write(&probe_path, b"").await.map_err(|e| {
        AppError::BadRequest(format!(
            "Backup directory '{trimmed}' is not writable: {e}"
        ))
    })?;
    let _ = tokio::fs::remove_file(&probe_path).await;

    Ok(path)
}

/// Precedence:
/// 1. Non-empty `app_title` saved in SQLite via GUI/API
/// 2. Explicit non-empty `APP_TITLE` env var
/// 3. Built-in default `"Remote Gateway"`
pub async fn resolve_effective_title(pool: &SqlitePool, config: &Config) -> (String, &'static str) {
    if let Some(db_title) = get_setting(pool, "app_title").await {
        let trimmed = db_title.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), "database");
        }
    }
    if config.app_title_from_env {
        return (config.app_title.clone(), "env");
    }
    ("Remote Gateway".to_string(), "default")
}

pub async fn get_use_logo_as_favicon(pool: &SqlitePool) -> bool {
    get_setting(pool, "use_logo_as_favicon")
        .await
        .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub(crate) fn find_branding_file_with_ext(
    branding_dir: &str,
    prefix: &str,
    exts: &[&'static str],
) -> Option<(PathBuf, &'static str, &'static str)> {
    let dir = Path::new(branding_dir);
    for ext in exts {
        let candidate = dir.join(format!("{prefix}.{ext}"));
        if candidate.is_file() {
            return Some((candidate, mime_for_ext(ext), *ext));
        }
    }
    None
}

fn find_branding_file(
    branding_dir: &str,
    prefix: &str,
    exts: &[&'static str],
) -> Option<(PathBuf, &'static str)> {
    find_branding_file_with_ext(branding_dir, prefix, exts).map(|(p, m, _)| (p, m))
}

pub(crate) async fn remove_branding_files(branding_dir: &str, prefix: &str, exts: &[&str]) {
    let dir = Path::new(branding_dir);
    for ext in exts {
        let candidate = dir.join(format!("{prefix}.{ext}"));
        if candidate.exists() {
            let _ = tokio::fs::remove_file(candidate).await;
        }
    }
}

async fn build_settings_json(state: &AppState) -> Value {
    let (app_title, app_title_source) = resolve_effective_title(&state.pool, &state.config).await;
    let (backup_dir, backup_dir_source) =
        resolve_effective_backup_dir(&state.pool, &state.config).await;
    let has_custom_logo =
        find_branding_file(&state.config.branding_dir, "logo", LOGO_EXTS).is_some();
    let has_custom_favicon =
        find_branding_file(&state.config.branding_dir, "favicon", FAVICON_EXTS).is_some();
    let use_logo_as_favicon = get_use_logo_as_favicon(&state.pool).await;

    json!({
        "app_title": app_title,
        "app_title_source": app_title_source,
        "env_app_title": state.config.app_title,
        "backup_dir": backup_dir,
        "backup_dir_source": backup_dir_source,
        "env_backup_dir": state.config.backup_dir,
        "has_custom_logo": has_custom_logo,
        "has_custom_favicon": has_custom_favicon,
        "use_logo_as_favicon": use_logo_as_favicon,
        "logo_url": "/branding/logo",
        "favicon_url": "/branding/favicon"
    })
}

pub async fn get_settings(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    let p = &user.permissions;
    user.require(
        p.can_manage_ui || p.can_backup_all || p.can_backup_own || p.can_restore,
        "Permission required to view settings",
    )?;
    Ok(Json(build_settings_json(&state).await))
}

pub async fn update_settings(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UpdateSettingsPayload>,
) -> Result<Json<Value>, AppError> {
    if payload.app_title.is_some() || payload.use_logo_as_favicon.is_some() {
        user.require(
            user.permissions.can_manage_ui,
            "Permission 'can_manage_ui' is required",
        )?;
    }
    if payload.backup_dir.is_some() {
        user.require(
            user.permissions.can_backup_all,
            "Permission 'can_backup_all' is required",
        )?;
    }
    if let Some(title) = payload.app_title {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            delete_setting(&state.pool, "app_title").await?;
        } else {
            if trimmed.chars().count() > 80 {
                return Err(AppError::BadRequest(
                    "App title must be at most 80 characters".into(),
                ));
            }
            set_setting(&state.pool, "app_title", trimmed).await?;
        }
    }

    if let Some(use_logo) = payload.use_logo_as_favicon {
        set_setting(
            &state.pool,
            "use_logo_as_favicon",
            if use_logo { "true" } else { "false" },
        )
        .await?;
    }

    if let Some(backup_dir) = payload.backup_dir {
        let trimmed = backup_dir.trim();
        if trimmed.is_empty() {
            delete_setting(&state.pool, "backup_dir").await?;
        } else {
            validate_and_prepare_backup_dir(trimmed).await?;
            set_setting(&state.pool, "backup_dir", trimmed).await?;
        }
    }

    Ok(Json(build_settings_json(&state).await))
}

async fn save_uploaded_asset(
    mut multipart: Multipart,
    branding_dir: &str,
    prefix: &str,
    allowed_exts: &[&str],
    max_bytes: usize,
) -> Result<String, AppError> {
    let mut saved_ext: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid upload: {e}")))?
    {
        let name = field.name().unwrap_or("");
        if name != "file" && name != prefix {
            continue;
        }

        let file_name = field
            .file_name()
            .unwrap_or("")
            .to_lowercase();
        let ext = Path::new(&file_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();

        if !allowed_exts.contains(&ext.as_str()) {
            return Err(AppError::BadRequest(format!(
                "Unsupported file type '.{ext}'. Allowed: {}",
                allowed_exts.join(", ")
            )));
        }

        let bytes = field
            .bytes()
            .await
            .map_err(|e| AppError::BadRequest(format!("Failed to read file: {e}")))?;

        if bytes.is_empty() {
            return Err(AppError::BadRequest("Uploaded file is empty".into()));
        }
        if bytes.len() > max_bytes {
            return Err(AppError::BadRequest(format!(
                "File is too large (max {} MB)",
                max_bytes / (1024 * 1024)
            )));
        }

        tokio::fs::create_dir_all(branding_dir)
            .await
            .map_err(AppError::internal)?;

        remove_branding_files(branding_dir, prefix, allowed_exts).await;

        let target = Path::new(branding_dir).join(format!("{prefix}.{ext}"));
        tokio::fs::write(&target, &bytes)
            .await
            .map_err(AppError::internal)?;

        saved_ext = Some(ext);
        break;
    }

    saved_ext.ok_or_else(|| {
        AppError::BadRequest("No file found in field 'file'".into())
    })
}

pub async fn upload_logo(
    user: AuthUser,
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_ui,
        "Permission 'can_manage_ui' is required",
    )?;
    let ext = save_uploaded_asset(
        multipart,
        &state.config.branding_dir,
        "logo",
        LOGO_EXTS,
        MAX_LOGO_BYTES,
    )
    .await?;
    tracing::info!(ext = %ext, "Custom logo saved");
    Ok(Json(build_settings_json(&state).await))
}

pub async fn upload_favicon(
    user: AuthUser,
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_ui,
        "Permission 'can_manage_ui' is required",
    )?;
    let ext = save_uploaded_asset(
        multipart,
        &state.config.branding_dir,
        "favicon",
        FAVICON_EXTS,
        MAX_FAVICON_BYTES,
    )
    .await?;
    set_setting(&state.pool, "use_logo_as_favicon", "false").await?;
    tracing::info!(ext = %ext, "Custom favicon saved");
    Ok(Json(build_settings_json(&state).await))
}

pub async fn delete_logo(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_ui,
        "Permission 'can_manage_ui' is required",
    )?;
    remove_branding_files(&state.config.branding_dir, "logo", LOGO_EXTS).await;
    Ok(Json(build_settings_json(&state).await))
}

pub async fn delete_favicon(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_ui,
        "Permission 'can_manage_ui' is required",
    )?;
    remove_branding_files(&state.config.branding_dir, "favicon", FAVICON_EXTS).await;
    Ok(Json(build_settings_json(&state).await))
}

pub async fn reset_settings(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_manage_ui,
        "Permission 'can_manage_ui' is required",
    )?;
    delete_setting(&state.pool, "app_title").await?;
    delete_setting(&state.pool, "use_logo_as_favicon").await?;
    remove_branding_files(&state.config.branding_dir, "logo", LOGO_EXTS).await;
    remove_branding_files(&state.config.branding_dir, "favicon", FAVICON_EXTS).await;
    tracing::info!("Branding settings reset to defaults");
    Ok(Json(build_settings_json(&state).await))
}

async fn serve_file_with_mime(path: PathBuf, content_type: &'static str) -> Response {
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "File not found").into_response(),
    }
}

pub async fn serve_logo(State(state): State<AppState>) -> Response {
    if let Some((path, mime)) = find_branding_file(&state.config.branding_dir, "logo", LOGO_EXTS) {
        return serve_file_with_mime(path, mime).await;
    }
    serve_file_with_mime(PathBuf::from("static/logo.svg"), "image/svg+xml").await
}

pub async fn serve_favicon(State(state): State<AppState>) -> Response {
    if let Some((path, mime)) =
        find_branding_file(&state.config.branding_dir, "favicon", FAVICON_EXTS)
    {
        return serve_file_with_mime(path, mime).await;
    }
    if get_use_logo_as_favicon(&state.pool).await {
        if let Some((path, mime)) =
            find_branding_file(&state.config.branding_dir, "logo", LOGO_EXTS)
        {
            return serve_file_with_mime(path, mime).await;
        }
    }
    serve_file_with_mime(PathBuf::from("static/favicon.svg"), "image/svg+xml").await
}

pub async fn serve_index(State(state): State<AppState>) -> Response {
    let (title, _) = resolve_effective_title(&state.pool, &state.config).await;
    let escaped = escape_html(&title);

    match tokio::fs::read_to_string("static/index.html").await {
        Ok(html) => {
            let rendered = html.replace(
                "<title>Remote Gateway</title>",
                &format!("<title>{escaped}</title>"),
            );
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                rendered,
            )
                .into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "index.html not found").into_response(),
    }
}
