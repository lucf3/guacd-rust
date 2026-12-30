use crate::{
    auth::{AppState, AuthUser},
    error::AppError,
    models::{Connection, Note, User},
    routes::{
        security::{
            ACCOUNTS_ENABLED_KEY, CF_ACCESS_ENABLED_KEY, CF_AUD_KEY, CF_ONLY_MODE_KEY,
            CF_TEAM_DOMAIN_KEY,
        },
        settings::{
            delete_setting, find_branding_file_with_ext, get_setting, get_use_logo_as_favicon,
            remove_branding_files, resolve_effective_backup_dir, set_setting,
            validate_and_prepare_backup_dir, FAVICON_EXTS, LOGO_EXTS,
        },
    },
    vault::{
        decrypt_vault, encrypt_secret, encrypt_vault, load_or_create_master_key, VaultAccounts,
        VaultBranding, VaultCloudflare, VaultConnection, VaultNote, VaultPayload, VaultSections,
        VaultSecurity, VaultUser,
    },
};
use axum::{
    extract::{Multipart, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

const MAX_VAULT_UPLOAD_BYTES: usize = 20 * 1024 * 1024;

#[derive(Deserialize)]
pub struct BackupRequestPayload {
    pub passphrase: String,
    #[serde(default)]
    pub include_branding: Option<bool>,
    #[serde(default)]
    pub sections: Option<VaultSections>,
}

fn default_true() -> bool {
    true
}

fn parse_bool_str(raw: &str) -> bool {
    matches!(raw.trim().to_lowercase().as_str(), "1" | "true" | "yes")
}

fn resolve_requested_sections(payload: &BackupRequestPayload, is_full: bool) -> Result<VaultSections, AppError> {
    let mut sections = match &payload.sections {
        Some(s) => s.clone(),
        None => VaultSections {
            connections: true,
            ui: payload.include_branding.unwrap_or(true),
            security: true,
            cloudflare: true,
            accounts: true,
        },
    };
    if !is_full {
        sections.ui = false;
        sections.security = false;
        sections.cloudflare = false;
        sections.accounts = false;
    }
    if !sections.any() {
        return Err(AppError::BadRequest(
            "Select at least one backup category".into(),
        ));
    }
    Ok(sections)
}

fn generate_backup_filename() -> String {
    let now = Utc::now();
    format!("guacd-rust-backup-{}.guacvault", now.format("%Y-%m-%d_%H-%M"))
}

pub(crate) async fn build_vault_payload(
    state: &AppState,
    sections: VaultSections,
    owner_filter: Option<i64>,
) -> Result<VaultPayload, AppError> {
    let (connections, notes) = if sections.connections {
        let rows = match owner_filter {
            Some(owner_id) => {
                sqlx::query_as::<_, Connection>(
                    "SELECT * FROM connections WHERE owner_user_id = ? ORDER BY id ASC",
                )
                .bind(owner_id)
                .fetch_all(&state.pool)
                .await?
            }
            None => {
                sqlx::query_as::<_, Connection>("SELECT * FROM connections ORDER BY id ASC")
                    .fetch_all(&state.pool)
                    .await?
            }
        };

        let conns: Vec<VaultConnection> = rows
            .into_iter()
            .map(|c| VaultConnection {
                display_name: c.display_name,
                protocol: c.protocol,
                hostname: c.hostname,
                port: c.port,
                username: c.username,
                password: c.password,
                domain: c.domain,
                security: c.security,
                ignore_cert: c.ignore_cert != 0,
                disable_audio: c.disable_audio != 0,
                disable_copy: c.disable_copy != 0,
                disable_paste: c.disable_paste != 0,
                extra_params: c.extra_params,
                description: c.description,
            })
            .collect();

        let ns: Vec<VaultNote> = if owner_filter.is_none() {
            sqlx::query_as::<_, Note>(
                "SELECT id, title, content, sort_order, updated_at FROM notes ORDER BY sort_order ASC, id ASC",
            )
            .fetch_all(&state.pool)
            .await?
            .into_iter()
            .map(|n| VaultNote {
                title: n.title,
                content: n.content,
                sort_order: n.sort_order,
            })
            .collect()
        } else {
            Vec::new()
        };

        (conns, ns)
    } else {
        (Vec::new(), Vec::new())
    };

    let branding = if sections.ui {
        let app_title = get_setting(&state.pool, "app_title").await;
        let use_logo_as_favicon = get_use_logo_as_favicon(&state.pool).await;

        let (logo_ext, logo_b64) = match find_branding_file_with_ext(
            &state.config.branding_dir,
            "logo",
            LOGO_EXTS,
        ) {
            Some((path, _, ext)) => match tokio::fs::read(&path).await {
                Ok(bytes) => (Some(ext.to_string()), Some(B64.encode(bytes))),
                Err(_) => (None, None),
            },
            None => (None, None),
        };

        let (favicon_ext, favicon_b64) = match find_branding_file_with_ext(
            &state.config.branding_dir,
            "favicon",
            FAVICON_EXTS,
        ) {
            Some((path, _, ext)) => match tokio::fs::read(&path).await {
                Ok(bytes) => (Some(ext.to_string()), Some(B64.encode(bytes))),
                Err(_) => (None, None),
            },
            None => (None, None),
        };

        Some(VaultBranding {
            app_title,
            use_logo_as_favicon,
            logo_ext,
            logo_b64,
            favicon_ext,
            favicon_b64,
        })
    } else {
        None
    };

    // Never include `backup_schedule_pass_enc` (bound to container master key).
    let security = if sections.security {
        Some(VaultSecurity {
            accounts_enabled: get_setting(&state.pool, ACCOUNTS_ENABLED_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
            backup_dir: get_setting(&state.pool, "backup_dir").await,
            schedule_enabled: get_setting(&state.pool, SCHED_ENABLED_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
            schedule_frequency: get_setting(&state.pool, SCHED_FREQ_KEY).await,
            schedule_time: get_setting(&state.pool, SCHED_TIME_KEY).await,
            schedule_day_of_week: get_setting(&state.pool, SCHED_DOW_KEY)
                .await
                .and_then(|v| v.parse::<u32>().ok()),
            schedule_day_of_month: get_setting(&state.pool, SCHED_DOM_KEY)
                .await
                .and_then(|v| v.parse::<u32>().ok()),
            schedule_include_branding: get_setting(&state.pool, SCHED_BRANDING_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
        })
    } else {
        None
    };

    let cloudflare = if sections.cloudflare {
        Some(VaultCloudflare {
            cf_access_enabled: get_setting(&state.pool, CF_ACCESS_ENABLED_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
            cf_only_mode: get_setting(&state.pool, CF_ONLY_MODE_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
            cf_access_team_domain: get_setting(&state.pool, CF_TEAM_DOMAIN_KEY).await,
            cf_access_aud: get_setting(&state.pool, CF_AUD_KEY).await,
        })
    } else {
        None
    };

    let accounts = if sections.accounts {
        let user_rows = sqlx::query_as::<_, User>("SELECT * FROM users ORDER BY id ASC")
            .fetch_all(&state.pool)
            .await?;
        let users: Vec<VaultUser> = user_rows
            .into_iter()
            .map(|u| VaultUser {
                username: u.username,
                password_hash: u.password_hash,
                role: u.role,
                can_manage_ui: u.can_manage_ui != 0,
                can_manage_connections: u.can_manage_connections != 0,
                can_manage_accounts: u.can_manage_accounts != 0,
                can_manage_security: u.can_manage_security != 0,
                can_backup_own: u.can_backup_own != 0,
                can_backup_all: u.can_backup_all != 0,
                can_restore: u.can_restore != 0,
            })
            .collect();
        Some(VaultAccounts {
            accounts_enabled: get_setting(&state.pool, ACCOUNTS_ENABLED_KEY)
                .await
                .map(|v| parse_bool_str(&v)),
            users,
        })
    } else {
        None
    };

    Ok(VaultPayload {
        exported_at: Utc::now().to_rfc3339(),
        sections: Some(sections),
        connections,
        branding,
        notes,
        security,
        cloudflare,
        accounts,
    })
}

async fn build_vault_bytes(
    state: &AppState,
    passphrase: &str,
    sections: VaultSections,
    owner_filter: Option<i64>,
) -> Result<(Vec<u8>, usize, usize, VaultSections), AppError> {
    let payload = build_vault_payload(state, sections.clone(), owner_filter).await?;
    let conn_count = payload.connections.len();
    let note_count = payload.notes.len();
    let bytes = encrypt_vault(&payload, passphrase)?;
    Ok((bytes, conn_count, note_count, sections))
}

pub(crate) const SCHED_ENABLED_KEY: &str = "backup_schedule_enabled";
pub(crate) const SCHED_FREQ_KEY: &str = "backup_schedule_frequency";
pub(crate) const SCHED_TIME_KEY: &str = "backup_schedule_time";
pub(crate) const SCHED_DOW_KEY: &str = "backup_schedule_day_of_week";
pub(crate) const SCHED_DOM_KEY: &str = "backup_schedule_day_of_month";
pub(crate) const SCHED_BRANDING_KEY: &str = "backup_schedule_include_branding";
pub(crate) const SCHED_PASS_ENC_KEY: &str = "backup_schedule_pass_enc";
pub(crate) const SCHED_LAST_RUN_KEY: &str = "backup_schedule_last_run_at";
pub(crate) const SCHED_LAST_FILE_KEY: &str = "backup_schedule_last_file";
pub(crate) const SCHED_LAST_ERROR_KEY: &str = "backup_schedule_last_error";

#[derive(Deserialize)]
pub struct UpdateSchedulePayload {
    pub enabled: bool,
    pub frequency: String,
    pub schedule_time: String,
    #[serde(default)]
    pub day_of_week: u32,
    #[serde(default = "default_day_of_month")]
    pub day_of_month: u32,
    #[serde(default = "default_true")]
    pub include_branding: bool,
    #[serde(default)]
    pub passphrase: Option<String>,
}

fn default_day_of_month() -> u32 {
    1
}

pub(crate) fn master_key_dir(state: &AppState) -> std::path::PathBuf {
    Path::new(&state.config.branding_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("/data"))
}

fn validate_schedule_time(s: &str) -> Result<String, AppError> {
    let trimmed = s.trim();
    let (hh, mm) = trimmed
        .split_once(':')
        .ok_or_else(|| AppError::BadRequest("Schedule time must be in HH:MM format".into()))?;
    if hh.len() != 2 || mm.len() != 2 {
        return Err(AppError::BadRequest("Schedule time must be in HH:MM format".into()));
    }
    let h: u32 = hh
        .parse()
        .map_err(|_| AppError::BadRequest("Invalid hour in schedule time".into()))?;
    let m: u32 = mm
        .parse()
        .map_err(|_| AppError::BadRequest("Invalid minute in schedule time".into()))?;
    if h > 23 || m > 59 {
        return Err(AppError::BadRequest("Schedule time must be between 00:00 and 23:59".into()));
    }
    Ok(format!("{h:02}:{m:02}"))
}

async fn build_schedule_json(state: &AppState) -> Value {
    let enabled = get_setting(&state.pool, SCHED_ENABLED_KEY)
        .await
        .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let frequency = get_setting(&state.pool, SCHED_FREQ_KEY)
        .await
        .unwrap_or_else(|| "daily".to_string());
    let schedule_time = get_setting(&state.pool, SCHED_TIME_KEY)
        .await
        .unwrap_or_else(|| "02:00".to_string());
    let day_of_week = get_setting(&state.pool, SCHED_DOW_KEY)
        .await
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|d| *d <= 6)
        .unwrap_or(0);
    let day_of_month = get_setting(&state.pool, SCHED_DOM_KEY)
        .await
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|d| (1..=28).contains(d))
        .unwrap_or(1);
    let include_branding = get_setting(&state.pool, SCHED_BRANDING_KEY)
        .await
        .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(true);
    let has_passphrase = get_setting(&state.pool, SCHED_PASS_ENC_KEY)
        .await
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let last_run_at = get_setting(&state.pool, SCHED_LAST_RUN_KEY).await;
    let last_file = get_setting(&state.pool, SCHED_LAST_FILE_KEY).await;
    let last_error = get_setting(&state.pool, SCHED_LAST_ERROR_KEY).await;

    json!({
        "enabled": enabled,
        "frequency": frequency,
        "schedule_time": schedule_time,
        "day_of_week": day_of_week,
        "day_of_month": day_of_month,
        "include_branding": include_branding,
        "has_passphrase": has_passphrase,
        "last_run_at": last_run_at,
        "last_file": last_file,
        "last_error": last_error
    })
}

pub async fn get_schedule(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_backup_all,
        "Permission 'can_backup_all' is required",
    )?;
    Ok(Json(build_schedule_json(&state).await))
}

pub async fn update_schedule(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UpdateSchedulePayload>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_backup_all,
        "Permission 'can_backup_all' is required",
    )?;
    let freq = payload.frequency.trim().to_lowercase();
    if !matches!(freq.as_str(), "daily" | "weekly" | "monthly") {
        return Err(AppError::BadRequest(
            "Frequency must be 'daily', 'weekly', or 'monthly'".into(),
        ));
    }
    let schedule_time = validate_schedule_time(&payload.schedule_time)?;
    if payload.day_of_week > 6 {
        return Err(AppError::BadRequest("Day of week must be between 0 (Sunday) and 6 (Saturday)".into()));
    }
    if !(1..=28).contains(&payload.day_of_month) {
        return Err(AppError::BadRequest("Day of month must be between 1 and 28".into()));
    }

    let existing_pass_enc = get_setting(&state.pool, SCHED_PASS_ENC_KEY)
        .await
        .filter(|v| !v.is_empty());

    let new_pass = payload
        .passphrase
        .as_deref()
        .filter(|p| !p.is_empty());

    if let Some(pass) = new_pass {
        if pass.chars().count() < 8 {
            return Err(AppError::BadRequest(
                "Encryption passphrase must be at least 8 characters".into(),
            ));
        }
        let key_dir = master_key_dir(&state);
        let master_key = load_or_create_master_key(&key_dir)?;
        let enc = encrypt_secret(pass, &master_key)?;
        set_setting(&state.pool, SCHED_PASS_ENC_KEY, &enc).await?;
    } else if payload.enabled && existing_pass_enc.is_none() {
        return Err(AppError::BadRequest(
            "An encryption passphrase (at least 8 characters) is required to enable automated backups".into(),
        ));
    }

    if payload.enabled {
        let (dir_str, _) = resolve_effective_backup_dir(&state.pool, &state.config).await;
        validate_and_prepare_backup_dir(&dir_str).await?;
    }

    set_setting(
        &state.pool,
        SCHED_ENABLED_KEY,
        if payload.enabled { "true" } else { "false" },
    )
    .await?;
    set_setting(&state.pool, SCHED_FREQ_KEY, &freq).await?;
    set_setting(&state.pool, SCHED_TIME_KEY, &schedule_time).await?;
    set_setting(&state.pool, SCHED_DOW_KEY, &payload.day_of_week.to_string()).await?;
    set_setting(&state.pool, SCHED_DOM_KEY, &payload.day_of_month.to_string()).await?;
    set_setting(
        &state.pool,
        SCHED_BRANDING_KEY,
        if payload.include_branding {
            "true"
        } else {
            "false"
        },
    )
    .await?;

    tracing::info!(
        enabled = payload.enabled,
        frequency = %freq,
        schedule_time = %schedule_time,
        "Automated backup schedule updated"
    );

    Ok(Json(build_schedule_json(&state).await))
}

/// Shared helper to write an encrypted `.guacvault` backup into the effective `BACKUP_DIR`.
pub async fn write_backup_to_dir(
    state: &AppState,
    passphrase: &str,
    sections: VaultSections,
    owner_filter: Option<i64>,
) -> Result<(String, String, usize, usize, usize, VaultSections), AppError> {
    let (vault_bytes, connections_count, notes_count, included_sections) =
        build_vault_bytes(state, passphrase, sections, owner_filter).await?;

    let (dir_str, _) = resolve_effective_backup_dir(&state.pool, &state.config).await;
    let dir_path = validate_and_prepare_backup_dir(&dir_str).await?;

    let mut filename = generate_backup_filename();
    let mut target_path = dir_path.join(&filename);
    if target_path.exists() {
        let now = Utc::now();
        filename = format!(
            "guacd-rust-backup-{}.guacvault",
            now.format("%Y-%m-%d_%H-%M-%S")
        );
        target_path = dir_path.join(&filename);
    }

    tokio::fs::write(&target_path, &vault_bytes)
        .await
        .map_err(|e| {
            AppError::BadRequest(format!(
                "Failed to write backup file to '{}': {e}",
                target_path.display()
            ))
        })?;

    Ok((
        filename,
        target_path.display().to_string(),
        connections_count,
        notes_count,
        vault_bytes.len(),
        included_sections,
    ))
}

/// Writes an encrypted `.guacvault` backup directly into the configured `BACKUP_DIR`.
pub async fn manual_backup(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<BackupRequestPayload>,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_backup_all || user.permissions.can_backup_own,
        "Permission 'can_backup_all' or 'can_backup_own' is required",
    )?;
    let is_full = user.permissions.can_backup_all;
    let owner_filter = if is_full { None } else { Some(user.id) };
    let sections = resolve_requested_sections(&payload, is_full)?;

    let (filename, full_path, connections_count, notes_count, size_bytes, included_sections) =
        write_backup_to_dir(&state, &payload.passphrase, sections, owner_filter).await?;

    tracing::info!(
        path = %full_path,
        connections = connections_count,
        notes = notes_count,
        ui = included_sections.ui,
        security = included_sections.security,
        cloudflare = included_sections.cloudflare,
        accounts = included_sections.accounts,
        size_bytes = size_bytes,
        "Manual encrypted vault backup saved"
    );

    Ok(Json(json!({
        "ok": true,
        "filename": filename,
        "path": full_path,
        "connections_count": connections_count,
        "notes_count": notes_count,
        "included_branding": included_sections.ui,
        "sections": included_sections,
        "size_bytes": size_bytes
    })))
}

/// Returns an encrypted `.guacvault` backup directly as a downloadable file.
pub async fn export_backup(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<BackupRequestPayload>,
) -> Result<Response, AppError> {
    user.require(
        user.permissions.can_backup_all || user.permissions.can_backup_own,
        "Permission 'can_backup_all' or 'can_backup_own' is required",
    )?;
    let is_full = user.permissions.can_backup_all;
    let owner_filter = if is_full { None } else { Some(user.id) };
    let sections = resolve_requested_sections(&payload, is_full)?;

    let (vault_bytes, connections_count, notes_count, included_sections) =
        build_vault_bytes(&state, &payload.passphrase, sections, owner_filter).await?;

    let filename = generate_backup_filename();
    let disposition = format!("attachment; filename=\"{filename}\"");

    tracing::info!(
        filename = %filename,
        connections = connections_count,
        notes = notes_count,
        ui = included_sections.ui,
        security = included_sections.security,
        cloudflare = included_sections.cloudflare,
        accounts = included_sections.accounts,
        size_bytes = vault_bytes.len(),
        "Encrypted vault backup exported"
    );

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        vault_bytes,
    )
        .into_response())
}

#[derive(Debug)]
pub(crate) struct RestoreSummary {
    pub restored_connections: usize,
    pub restored_notes: usize,
    pub restored_branding: bool,
    pub restored_security: bool,
    pub restored_cloudflare: bool,
    pub restored_accounts: usize,
    pub restored_sections: VaultSections,
}

async fn set_opt_bool_setting(
    pool: &sqlx::SqlitePool,
    key: &str,
    val: Option<bool>,
) -> Result<(), AppError> {
    match val {
        Some(b) => set_setting(pool, key, if b { "true" } else { "false" }).await,
        None => Ok(()),
    }
}

async fn set_opt_string_setting(
    pool: &sqlx::SqlitePool,
    key: &str,
    val: Option<&str>,
) -> Result<(), AppError> {
    match val {
        Some(s) if !s.trim().is_empty() => set_setting(pool, key, s.trim()).await,
        Some(_) => delete_setting(pool, key).await,
        None => Ok(()),
    }
}

pub(crate) async fn apply_vault_restore(
    state: &AppState,
    payload: VaultPayload,
    selected: VaultSections,
    mode: &str,
    restoring_user_id: i64,
) -> Result<RestoreSummary, AppError> {
    let available = payload.detected_sections();
    let effective = available.intersect(&selected);
    if !effective.any() {
        return Err(AppError::BadRequest(
            "Select at least one category present in this backup to restore".into(),
        ));
    }

    let mut restored_connections = 0usize;
    let mut restored_notes = 0usize;

    if effective.connections {
        let mut tx = state.pool.begin().await?;
        if mode == "replace" {
            sqlx::query("DELETE FROM connections")
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM notes")
                .execute(&mut *tx)
                .await?;
        }

        for conn in &payload.connections {
            let extra = if conn.extra_params.trim().is_empty() {
                "{}"
            } else {
                conn.extra_params.trim()
            };
            sqlx::query(
                r#"
                INSERT INTO connections
                    (display_name, protocol, hostname, port, username, password, domain, security, ignore_cert, disable_audio, disable_copy, disable_paste, extra_params, description, owner_user_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind(conn.display_name.trim())
            .bind(conn.protocol.trim())
            .bind(conn.hostname.trim())
            .bind(conn.port)
            .bind(conn.username.trim())
            .bind(&conn.password)
            .bind(conn.domain.trim())
            .bind(conn.security.trim())
            .bind(if conn.ignore_cert { 1i64 } else { 0i64 })
            .bind(if conn.disable_audio { 1i64 } else { 0i64 })
            .bind(if conn.disable_copy { 1i64 } else { 0i64 })
            .bind(if conn.disable_paste { 1i64 } else { 0i64 })
            .bind(extra)
            .bind(conn.description.trim())
            .bind(restoring_user_id)
            .execute(&mut *tx)
            .await?;
            restored_connections += 1;
        }

        for note in &payload.notes {
            sqlx::query(
                "INSERT INTO notes (title, content, sort_order, updated_at) VALUES (?, ?, ?, datetime('now'))",
            )
            .bind(note.title.trim())
            .bind(&note.content)
            .bind(note.sort_order)
            .execute(&mut *tx)
            .await?;
            restored_notes += 1;
        }

        tx.commit().await?;
    }

    let restored_branding = if effective.ui {
        if let Some(branding) = payload.branding {
            match branding.app_title {
                Some(ref title) if !title.trim().is_empty() => {
                    set_setting(&state.pool, "app_title", title.trim()).await?;
                }
                _ => {
                    delete_setting(&state.pool, "app_title").await?;
                }
            }
            set_setting(
                &state.pool,
                "use_logo_as_favicon",
                if branding.use_logo_as_favicon {
                    "true"
                } else {
                    "false"
                },
            )
            .await?;

            if let (Some(ext), Some(b64)) = (branding.logo_ext, branding.logo_b64) {
                if LOGO_EXTS.contains(&ext.as_str()) {
                    if let Ok(bytes) = B64.decode(&b64) {
                        tokio::fs::create_dir_all(&state.config.branding_dir)
                            .await
                            .map_err(AppError::internal)?;
                        remove_branding_files(&state.config.branding_dir, "logo", LOGO_EXTS).await;
                        let target =
                            Path::new(&state.config.branding_dir).join(format!("logo.{ext}"));
                        tokio::fs::write(&target, bytes)
                            .await
                            .map_err(AppError::internal)?;
                    }
                }
            }

            if let (Some(ext), Some(b64)) = (branding.favicon_ext, branding.favicon_b64) {
                if FAVICON_EXTS.contains(&ext.as_str()) {
                    if let Ok(bytes) = B64.decode(&b64) {
                        tokio::fs::create_dir_all(&state.config.branding_dir)
                            .await
                            .map_err(AppError::internal)?;
                        remove_branding_files(&state.config.branding_dir, "favicon", FAVICON_EXTS)
                            .await;
                        let target =
                            Path::new(&state.config.branding_dir).join(format!("favicon.{ext}"));
                        tokio::fs::write(&target, bytes)
                            .await
                            .map_err(AppError::internal)?;
                    }
                }
            }

            true
        } else {
            false
        }
    } else {
        false
    };

    let restored_security = if effective.security {
        if let Some(sec) = payload.security {
            if !effective.accounts {
                set_opt_bool_setting(&state.pool, ACCOUNTS_ENABLED_KEY, sec.accounts_enabled)
                    .await?;
            }
            set_opt_string_setting(&state.pool, "backup_dir", sec.backup_dir.as_deref()).await?;
            set_opt_bool_setting(&state.pool, SCHED_ENABLED_KEY, sec.schedule_enabled).await?;
            set_opt_string_setting(
                &state.pool,
                SCHED_FREQ_KEY,
                sec.schedule_frequency.as_deref(),
            )
            .await?;
            set_opt_string_setting(&state.pool, SCHED_TIME_KEY, sec.schedule_time.as_deref())
                .await?;
            if let Some(dow) = sec.schedule_day_of_week {
                set_setting(&state.pool, SCHED_DOW_KEY, &dow.to_string()).await?;
            }
            if let Some(dom) = sec.schedule_day_of_month {
                set_setting(&state.pool, SCHED_DOM_KEY, &dom.to_string()).await?;
            }
            set_opt_bool_setting(
                &state.pool,
                SCHED_BRANDING_KEY,
                sec.schedule_include_branding,
            )
            .await?;
            true
        } else {
            false
        }
    } else {
        false
    };

    let restored_cloudflare = if effective.cloudflare {
        if let Some(cf) = payload.cloudflare {
            set_opt_bool_setting(&state.pool, CF_ACCESS_ENABLED_KEY, cf.cf_access_enabled).await?;
            set_opt_bool_setting(&state.pool, CF_ONLY_MODE_KEY, cf.cf_only_mode).await?;
            set_opt_string_setting(
                &state.pool,
                CF_TEAM_DOMAIN_KEY,
                cf.cf_access_team_domain.as_deref(),
            )
            .await?;
            set_opt_string_setting(&state.pool, CF_AUD_KEY, cf.cf_access_aud.as_deref()).await?;

            // Clear cached Cloudflare JWT verifier so updated domain/AUD take effect immediately.
            let mut guard = state.cf_verifier.write().await;
            *guard = None;
            true
        } else {
            false
        }
    } else {
        false
    };

    let mut restored_accounts = 0usize;
    if effective.accounts {
        if let Some(accts) = payload.accounts {
            let mut tx = state.pool.begin().await?;
            for u in &accts.users {
                let username = u.username.trim();
                if username.is_empty() {
                    continue;
                }
                let role = if u.role.trim().is_empty() {
                    "user"
                } else {
                    u.role.trim()
                };
                sqlx::query(
                    r#"
                    INSERT INTO users
                        (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        password_hash = excluded.password_hash,
                        role = excluded.role,
                        can_manage_ui = excluded.can_manage_ui,
                        can_manage_connections = excluded.can_manage_connections,
                        can_manage_accounts = excluded.can_manage_accounts,
                        can_manage_security = excluded.can_manage_security,
                        can_backup_own = excluded.can_backup_own,
                        can_backup_all = excluded.can_backup_all,
                        can_restore = excluded.can_restore
                    "#,
                )
                .bind(username)
                .bind(&u.password_hash)
                .bind(role)
                .bind(if u.can_manage_ui { 1i64 } else { 0i64 })
                .bind(if u.can_manage_connections { 1i64 } else { 0i64 })
                .bind(if u.can_manage_accounts { 1i64 } else { 0i64 })
                .bind(if u.can_manage_security { 1i64 } else { 0i64 })
                .bind(if u.can_backup_own { 1i64 } else { 0i64 })
                .bind(if u.can_backup_all { 1i64 } else { 0i64 })
                .bind(if u.can_restore { 1i64 } else { 0i64 })
                .execute(&mut *tx)
                .await?;
                restored_accounts += 1;
            }
            tx.commit().await?;
            set_opt_bool_setting(&state.pool, ACCOUNTS_ENABLED_KEY, accts.accounts_enabled).await?;
        }
    }

    Ok(RestoreSummary {
        restored_connections,
        restored_notes,
        restored_branding,
        restored_security,
        restored_cloudflare,
        restored_accounts,
        restored_sections: effective,
    })
}

/// Decrypts an uploaded `.guacvault` file and returns ONLY metadata about which sections exist.
pub async fn inspect_backup(
    user: AuthUser,
    State(_state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_restore,
        "Permission 'can_restore' is required",
    )?;
    let mut vault_bytes: Option<Vec<u8>> = None;
    let mut passphrase: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid upload: {e}")))?
    {
        match field.name().unwrap_or("") {
            "file" => {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Failed to read vault file: {e}")))?;
                if bytes.is_empty() {
                    return Err(AppError::BadRequest("Uploaded vault file is empty".into()));
                }
                if bytes.len() > MAX_VAULT_UPLOAD_BYTES {
                    return Err(AppError::BadRequest(
                        "Vault file is too large (max 20 MB)".into(),
                    ));
                }
                vault_bytes = Some(bytes.to_vec());
            }
            "passphrase" => {
                passphrase = Some(
                    field
                        .text()
                        .await
                        .map_err(|e| AppError::BadRequest(format!("Invalid passphrase field: {e}")))?,
                );
            }
            _ => {}
        }
    }

    let raw = vault_bytes.ok_or_else(|| AppError::BadRequest("No vault file provided in 'file'".into()))?;
    let pass = passphrase.ok_or_else(|| AppError::BadRequest("Passphrase is required".into()))?;
    let payload = decrypt_vault(&raw, &pass)?;
    let legacy = payload.sections.is_none();
    let sections = payload.detected_sections();

    Ok(Json(json!({
        "ok": true,
        "exported_at": payload.exported_at,
        "legacy": legacy,
        "sections": sections,
        "counts": {
            "connections": payload.connections.len(),
            "notes": payload.notes.len(),
            "accounts": payload.accounts.as_ref().map(|a| a.users.len()).unwrap_or(0)
        }
    })))
}

/// Imports and restores selected categories from an encrypted `.guacvault` file.
pub async fn import_backup(
    user: AuthUser,
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    user.require(
        user.permissions.can_restore,
        "Permission 'can_restore' is required",
    )?;
    let mut vault_bytes: Option<Vec<u8>> = None;
    let mut passphrase: Option<String> = None;
    let mut mode = "merge".to_string();
    let mut sections_raw: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid upload: {e}")))?
    {
        match field.name().unwrap_or("") {
            "file" => {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Failed to read vault file: {e}")))?;
                if bytes.is_empty() {
                    return Err(AppError::BadRequest("Uploaded vault file is empty".into()));
                }
                if bytes.len() > MAX_VAULT_UPLOAD_BYTES {
                    return Err(AppError::BadRequest(
                        "Vault file is too large (max 20 MB)".into(),
                    ));
                }
                vault_bytes = Some(bytes.to_vec());
            }
            "passphrase" => {
                passphrase = Some(
                    field
                        .text()
                        .await
                        .map_err(|e| AppError::BadRequest(format!("Invalid passphrase field: {e}")))?,
                );
            }
            "mode" => {
                mode = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Invalid mode field: {e}")))?
                    .trim()
                    .to_lowercase();
            }
            "sections" => {
                sections_raw = Some(
                    field
                        .text()
                        .await
                        .map_err(|e| AppError::BadRequest(format!("Invalid sections field: {e}")))?,
                );
            }
            _ => {}
        }
    }

    let raw = vault_bytes.ok_or_else(|| AppError::BadRequest("No vault file provided in 'file'".into()))?;
    let pass = passphrase.ok_or_else(|| AppError::BadRequest("Passphrase is required".into()))?;
    if !matches!(mode.as_str(), "merge" | "replace") {
        return Err(AppError::BadRequest(
            "Import mode must be 'merge' or 'replace'".into(),
        ));
    }

    let payload = decrypt_vault(&raw, &pass)?;
    let selected = match sections_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(json_str) => serde_json::from_str::<VaultSections>(json_str)
            .map_err(|_| AppError::BadRequest("Invalid sections JSON".into()))?,
        None => payload.detected_sections(),
    };

    let summary = apply_vault_restore(&state, payload, selected, &mode, user.id).await?;

    tracing::info!(
        mode = %mode,
        restored_connections = summary.restored_connections,
        restored_notes = summary.restored_notes,
        restored_branding = summary.restored_branding,
        restored_security = summary.restored_security,
        restored_cloudflare = summary.restored_cloudflare,
        restored_accounts = summary.restored_accounts,
        "Encrypted vault backup restored"
    );

    Ok(Json(json!({
        "ok": true,
        "mode": mode,
        "restored_connections": summary.restored_connections,
        "restored_notes": summary.restored_notes,
        "restored_branding": summary.restored_branding,
        "restored_security": summary.restored_security,
        "restored_cloudflare": summary.restored_cloudflare,
        "restored_accounts": summary.restored_accounts,
        "restored_sections": summary.restored_sections
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthMode, Config};
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    async fn test_state(tag: &str) -> (AppState, i64) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let res = sqlx::query(
            "INSERT INTO users (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore) VALUES ('admin', '!', 'admin', 1, 1, 1, 1, 1, 1, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let user_id = res.last_insert_rowid();

        let branding_dir = std::env::temp_dir()
            .join(format!("guacd-rust-test-{tag}-{}", std::process::id()))
            .display()
            .to_string();
        let config = Arc::new(Config {
            bind_addr: "127.0.0.1:0".into(),
            database_url: "sqlite::memory:".into(),
            guacd_host: "127.0.0.1".into(),
            guacd_port: 4822,
            session_ttl_hours: 24,
            cookie_secure: false,
            auth_mode: AuthMode::None,
            cf_access_team_domain: None,
            cf_access_aud: None,
            app_title: "Remote Gateway".into(),
            app_title_from_env: false,
            branding_dir,
            backup_dir: "/data/backups".into(),
            backup_dir_from_env: false,
        });

        let state = AppState {
            pool,
            config,
            cf_verifier: Arc::new(RwLock::new(None)),
        };
        (state, user_id)
    }

    #[tokio::test]
    async fn test_export_subset_cloudflare_and_connections() {
        let (state, uid) = test_state("export-subset").await;

        sqlx::query(
            "INSERT INTO connections (display_name, protocol, hostname, port, username, password, owner_user_id) VALUES ('VM1', 'rdp', '10.0.0.10', 3389, 'user', 'pw', ?)",
        )
        .bind(uid)
        .execute(&state.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO notes (title, content, sort_order) VALUES ('N1', 'hello', 0)")
            .execute(&state.pool)
            .await
            .unwrap();
        set_setting(&state.pool, "app_title", "My UI Title").await.unwrap();
        set_setting(&state.pool, "backup_dir", "/data/custom-bak").await.unwrap();
        set_setting(&state.pool, CF_ACCESS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&state.pool, CF_ONLY_MODE_KEY, "true").await.unwrap();
        set_setting(&state.pool, CF_TEAM_DOMAIN_KEY, "team.cloudflareaccess.com")
            .await
            .unwrap();
        set_setting(&state.pool, CF_AUD_KEY, "aud-tag-123").await.unwrap();

        let subset = VaultSections {
            connections: true,
            ui: false,
            security: false,
            cloudflare: true,
            accounts: false,
        };
        let (bytes, conn_count, note_count, _) =
            build_vault_bytes(&state, "TestPass123!", subset.clone(), None)
                .await
                .unwrap();
        assert_eq!(conn_count, 1);
        assert_eq!(note_count, 1);

        let decoded = decrypt_vault(&bytes, "TestPass123!").unwrap();
        assert_eq!(decoded.sections, Some(subset));
        assert_eq!(decoded.connections.len(), 1);
        assert_eq!(decoded.notes.len(), 1);
        assert!(decoded.branding.is_none());
        assert!(decoded.security.is_none());
        let cf = decoded.cloudflare.unwrap();
        assert_eq!(cf.cf_access_enabled, Some(true));
        assert_eq!(cf.cf_only_mode, Some(true));
        assert_eq!(cf.cf_access_team_domain.as_deref(), Some("team.cloudflareaccess.com"));
        assert_eq!(cf.cf_access_aud.as_deref(), Some("aud-tag-123"));
    }

    #[tokio::test]
    async fn test_import_partial_preserves_untouched_categories() {
        let (src, uid_src) = test_state("partial-src").await;
        sqlx::query(
            "INSERT INTO connections (display_name, protocol, hostname, port, owner_user_id) VALUES ('ImportedVM', 'ssh', '10.0.0.20', 22, ?)",
        )
        .bind(uid_src)
        .execute(&src.pool)
        .await
        .unwrap();
        set_setting(&src.pool, "app_title", "Source UI").await.unwrap();
        set_setting(&src.pool, "backup_dir", "/data/source-bak").await.unwrap();
        set_setting(&src.pool, CF_ACCESS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&src.pool, CF_TEAM_DOMAIN_KEY, "newteam.cloudflareaccess.com")
            .await
            .unwrap();
        set_setting(&src.pool, CF_AUD_KEY, "new-aud-999").await.unwrap();

        let (bytes, _, _, _) =
            build_vault_bytes(&src, "TestPass123!", VaultSections::all(), None)
                .await
                .unwrap();

        let (dst, uid_dst) = test_state("partial-dst").await;
        set_setting(&dst.pool, "app_title", "Keep Me").await.unwrap();
        set_setting(&dst.pool, "backup_dir", "/data/keep-backups").await.unwrap();
        set_setting(&dst.pool, CF_ACCESS_ENABLED_KEY, "false").await.unwrap();

        let payload = decrypt_vault(&bytes, "TestPass123!").unwrap();
        let summary = apply_vault_restore(
            &dst,
            payload,
            VaultSections {
                connections: true,
                ui: false,
                security: false,
                cloudflare: true,
                accounts: false,
            },
            "merge",
            uid_dst,
        )
        .await
        .unwrap();

        assert_eq!(summary.restored_connections, 1);
        assert!(!summary.restored_branding);
        assert!(!summary.restored_security);
        assert!(summary.restored_cloudflare);

        assert_eq!(get_setting(&dst.pool, "app_title").await.as_deref(), Some("Keep Me"));
        assert_eq!(
            get_setting(&dst.pool, "backup_dir").await.as_deref(),
            Some("/data/keep-backups")
        );
        assert_eq!(get_setting(&dst.pool, CF_ACCESS_ENABLED_KEY).await.as_deref(), Some("true"));
        assert_eq!(
            get_setting(&dst.pool, CF_TEAM_DOMAIN_KEY).await.as_deref(),
            Some("newteam.cloudflareaccess.com")
        );
    }

    #[tokio::test]
    async fn test_import_legacy_backup_without_sections() {
        let (dst, uid) = test_state("legacy-dst").await;
        set_setting(&dst.pool, "backup_dir", "/data/stay-here").await.unwrap();
        set_setting(&dst.pool, CF_ACCESS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&dst.pool, CF_TEAM_DOMAIN_KEY, "keep.cloudflareaccess.com")
            .await
            .unwrap();

        let legacy = VaultPayload {
            exported_at: "2026-01-01T00:00:00Z".into(),
            sections: None,
            connections: vec![VaultConnection {
                display_name: "LegacyVM".into(),
                protocol: "rdp".into(),
                hostname: "10.0.0.30".into(),
                port: 3389,
                username: String::new(),
                password: String::new(),
                domain: String::new(),
                security: "any".into(),
                ignore_cert: true,
                disable_audio: false,
                disable_copy: false,
                disable_paste: false,
                extra_params: "{}".into(),
                description: String::new(),
            }],
            branding: Some(VaultBranding {
                app_title: Some("Legacy Gateway".into()),
                use_logo_as_favicon: false,
                logo_ext: None,
                logo_b64: None,
                favicon_ext: None,
                favicon_b64: None,
            }),
            notes: Vec::new(),
            security: None,
            cloudflare: None,
            accounts: None,
        };

        let raw_json = serde_json::to_vec(&legacy).unwrap();
        assert!(!String::from_utf8(raw_json).unwrap().contains("\"sections\""));

        let encrypted = encrypt_vault(&legacy, "TestPass123!").unwrap();
        let decoded = decrypt_vault(&encrypted, "TestPass123!").unwrap();
        let detected = decoded.detected_sections();
        assert!(detected.connections);
        assert!(detected.ui);
        assert!(!detected.security);
        assert!(!detected.cloudflare);

        let summary = apply_vault_restore(&dst, decoded, detected, "merge", uid)
            .await
            .unwrap();
        assert_eq!(summary.restored_connections, 1);
        assert!(summary.restored_branding);
        assert!(!summary.restored_security);
        assert!(!summary.restored_cloudflare);

        assert_eq!(
            get_setting(&dst.pool, "app_title").await.as_deref(),
            Some("Legacy Gateway")
        );
        assert_eq!(
            get_setting(&dst.pool, "backup_dir").await.as_deref(),
            Some("/data/stay-here")
        );
        assert_eq!(
            get_setting(&dst.pool, CF_TEAM_DOMAIN_KEY).await.as_deref(),
            Some("keep.cloudflareaccess.com")
        );
    }

    #[tokio::test]
    async fn test_import_with_cloudflare_unchecked_preserves_existing_cf_settings() {
        let (src, uid_src) = test_state("cf-unchecked-src").await;
        sqlx::query(
            "INSERT INTO connections (display_name, protocol, hostname, port, owner_user_id) VALUES ('ProdVM', 'rdp', '10.0.0.50', 3389, ?)",
        )
        .bind(uid_src)
        .execute(&src.pool)
        .await
        .unwrap();
        set_setting(&src.pool, "app_title", "Prod UI").await.unwrap();
        set_setting(&src.pool, "backup_dir", "/data/prod-bak").await.unwrap();
        set_setting(&src.pool, CF_ACCESS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&src.pool, CF_ONLY_MODE_KEY, "true").await.unwrap();
        set_setting(&src.pool, CF_TEAM_DOMAIN_KEY, "prod.cloudflareaccess.com")
            .await
            .unwrap();
        set_setting(&src.pool, CF_AUD_KEY, "example-prod-aud-tag").await.unwrap();

        let (bytes, _, _, _) =
            build_vault_bytes(&src, "TestPass123!", VaultSections::all(), None)
                .await
                .unwrap();

        let (dst, uid_dst) = test_state("cf-unchecked-dst").await;
        set_setting(&dst.pool, CF_ACCESS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&dst.pool, CF_ONLY_MODE_KEY, "false").await.unwrap();
        set_setting(&dst.pool, CF_TEAM_DOMAIN_KEY, "test.cloudflareaccess.com")
            .await
            .unwrap();
        set_setting(&dst.pool, CF_AUD_KEY, "example-test-aud-tag").await.unwrap();

        let payload = decrypt_vault(&bytes, "TestPass123!").unwrap();
        assert!(payload.cloudflare.is_some());

        let summary = apply_vault_restore(
            &dst,
            payload,
            VaultSections {
                connections: true,
                ui: true,
                security: true,
                cloudflare: false,
                accounts: false,
            },
            "merge",
            uid_dst,
        )
        .await
        .unwrap();

        assert_eq!(summary.restored_connections, 1);
        assert!(summary.restored_branding);
        assert!(summary.restored_security);
        assert!(!summary.restored_cloudflare);

        assert_eq!(get_setting(&dst.pool, CF_ACCESS_ENABLED_KEY).await.as_deref(), Some("true"));
        assert_eq!(get_setting(&dst.pool, CF_ONLY_MODE_KEY).await.as_deref(), Some("false"));
        assert_eq!(
            get_setting(&dst.pool, CF_TEAM_DOMAIN_KEY).await.as_deref(),
            Some("test.cloudflareaccess.com")
        );
        assert_eq!(
            get_setting(&dst.pool, CF_AUD_KEY).await.as_deref(),
            Some("example-test-aud-tag")
        );
    }

    #[tokio::test]
    async fn test_export_and_import_accounts_selective() {
        let (src, _) = test_state("accounts-src").await;
        sqlx::query(
            "INSERT INTO users (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore) VALUES ('operator', '$argon2id$dummyhash', 'user', 0, 1, 0, 0, 1, 0, 1)",
        )
        .execute(&src.pool)
        .await
        .unwrap();
        set_setting(&src.pool, ACCOUNTS_ENABLED_KEY, "true").await.unwrap();
        set_setting(&src.pool, "app_title", "Src Title").await.unwrap();

        let only_accounts = VaultSections {
            connections: false,
            ui: false,
            security: false,
            cloudflare: false,
            accounts: true,
        };
        let (bytes, _, _, _) = build_vault_bytes(&src, "TestPass123!", only_accounts.clone(), None)
            .await
            .unwrap();
        let decoded = decrypt_vault(&bytes, "TestPass123!").unwrap();
        assert_eq!(decoded.sections, Some(only_accounts));
        assert!(decoded.connections.is_empty());
        assert!(decoded.branding.is_none());
        assert!(decoded.security.is_none());
        assert!(decoded.cloudflare.is_none());
        assert_eq!(decoded.accounts.as_ref().unwrap().users.len(), 2);

        // Importing with accounts=false preserves existing users and accounts_enabled
        let (dst, uid_dst) = test_state("accounts-dst").await;
        set_setting(&dst.pool, ACCOUNTS_ENABLED_KEY, "false").await.unwrap();
        let summary_skip = apply_vault_restore(
            &dst,
            decrypt_vault(&bytes, "TestPass123!").unwrap(),
            VaultSections {
                connections: true,
                ui: false,
                security: false,
                cloudflare: false,
                accounts: false,
            },
            "merge",
            uid_dst,
        )
        .await;
        assert!(summary_skip.is_err());

        // Import full backup with accounts=false leaves target users intact
        let (full_bytes, _, _, _) =
            build_vault_bytes(&src, "TestPass123!", VaultSections::all(), None)
                .await
                .unwrap();
        let summary_no_accts = apply_vault_restore(
            &dst,
            decrypt_vault(&full_bytes, "TestPass123!").unwrap(),
            VaultSections {
                connections: false,
                ui: true,
                security: false,
                cloudflare: false,
                accounts: false,
            },
            "merge",
            uid_dst,
        )
        .await
        .unwrap();
        assert_eq!(summary_no_accts.restored_accounts, 0);
        let user_count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&dst.pool)
            .await
            .unwrap();
        assert_eq!(user_count_before, 1);
        assert_eq!(
            get_setting(&dst.pool, ACCOUNTS_ENABLED_KEY).await.as_deref(),
            Some("false")
        );

        // Importing with accounts=true restores operator user & accounts_enabled
        let summary_with_accts = apply_vault_restore(
            &dst,
            decrypt_vault(&bytes, "TestPass123!").unwrap(),
            VaultSections {
                connections: false,
                ui: false,
                security: false,
                cloudflare: false,
                accounts: true,
            },
            "merge",
            uid_dst,
        )
        .await
        .unwrap();
        assert_eq!(summary_with_accts.restored_accounts, 2);
        let op = sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = 'operator'")
            .fetch_one(&dst.pool)
            .await
            .unwrap();
        assert_eq!(op.password_hash, "$argon2id$dummyhash");
        assert_eq!(op.can_manage_connections, 1);
        assert_eq!(op.can_backup_own, 1);
        assert_eq!(op.can_restore, 1);
        assert_eq!(op.can_manage_accounts, 0);
        assert_eq!(
            get_setting(&dst.pool, ACCOUNTS_ENABLED_KEY).await.as_deref(),
            Some("true")
        );
    }
}
