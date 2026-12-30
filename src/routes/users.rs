use crate::{
    auth::{hash_password, AppState, AuthUser},
    error::AppError,
    models::{Permissions, User, UserPublic},
    routes::security::is_accounts_enabled,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct CreateUserPayload {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub permissions: Permissions,
}

#[derive(Deserialize)]
pub struct UpdateUserPayload {
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    pub permissions: Option<Permissions>,
}

fn role_for_permissions(p: &Permissions) -> &'static str {
    if p.can_manage_accounts || p.can_manage_security {
        "admin"
    } else {
        "user"
    }
}

pub async fn list_users(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<UserPublic>>, AppError> {
    user.require(
        user.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;
    let users = sqlx::query_as::<_, User>("SELECT * FROM users ORDER BY id ASC")
        .fetch_all(&state.pool)
        .await?;

    Ok(Json(users.iter().map(User::to_public).collect()))
}

pub async fn create_user(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<CreateUserPayload>,
) -> Result<(StatusCode, Json<UserPublic>), AppError> {
    user.require(
        user.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;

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

    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = ?")
        .bind(&username)
        .fetch_one(&state.pool)
        .await?;
    if exists > 0 {
        return Err(AppError::Conflict("This username already exists".into()));
    }

    let password_hash = hash_password(&payload.password)?;
    let p = &payload.permissions;
    let role = role_for_permissions(p);

    let res = sqlx::query(
        r#"
        INSERT INTO users
            (username, password_hash, role, can_manage_ui, can_manage_connections, can_manage_accounts, can_manage_security, can_backup_own, can_backup_all, can_restore)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&username)
    .bind(&password_hash)
    .bind(role)
    .bind(if p.can_manage_ui { 1i64 } else { 0i64 })
    .bind(if p.can_manage_connections { 1i64 } else { 0i64 })
    .bind(if p.can_manage_accounts { 1i64 } else { 0i64 })
    .bind(if p.can_manage_security { 1i64 } else { 0i64 })
    .bind(if p.can_backup_own { 1i64 } else { 0i64 })
    .bind(if p.can_backup_all { 1i64 } else { 0i64 })
    .bind(if p.can_restore { 1i64 } else { 0i64 })
    .execute(&state.pool)
    .await?;

    let created = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(res.last_insert_rowid())
        .fetch_one(&state.pool)
        .await?;

    Ok((StatusCode::CREATED, Json(created.to_public())))
}

pub async fn update_user(
    actor: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<UpdateUserPayload>,
) -> Result<Json<UserPublic>, AppError> {
    actor.require(
        actor.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;

    let current = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("User not found".into()))?;

    if let Some(ref p) = payload.permissions {
        if current.can_manage_accounts != 0 && !p.can_manage_accounts {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1")
                    .fetch_one(&state.pool)
                    .await?;
            if count <= 1 {
                return Err(AppError::BadRequest(
                    "Cannot remove 'can_manage_accounts' from the last administrator account".into(),
                ));
            }
            if is_accounts_enabled(&state.pool, &state.config).await
                && !current.password_hash.starts_with('!')
            {
                let local_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1 AND password_hash NOT LIKE '!%'",
                )
                .fetch_one(&state.pool)
                .await?;
                if local_count <= 1 {
                    return Err(AppError::BadRequest(
                        "Cannot remove 'can_manage_accounts' from the last local password administrator".into(),
                    ));
                }
            }
        }

        let role = role_for_permissions(p);
        sqlx::query(
            r#"
            UPDATE users
            SET role = ?,
                can_manage_ui = ?,
                can_manage_connections = ?,
                can_manage_accounts = ?,
                can_manage_security = ?,
                can_backup_own = ?,
                can_backup_all = ?,
                can_restore = ?
            WHERE id = ?
            "#,
        )
        .bind(role)
        .bind(if p.can_manage_ui { 1i64 } else { 0i64 })
        .bind(if p.can_manage_connections { 1i64 } else { 0i64 })
        .bind(if p.can_manage_accounts { 1i64 } else { 0i64 })
        .bind(if p.can_manage_security { 1i64 } else { 0i64 })
        .bind(if p.can_backup_own { 1i64 } else { 0i64 })
        .bind(if p.can_backup_all { 1i64 } else { 0i64 })
        .bind(if p.can_restore { 1i64 } else { 0i64 })
        .bind(id)
        .execute(&state.pool)
        .await?;
    }

    if payload.clear_password {
        let accounts_on = is_accounts_enabled(&state.pool, &state.config).await;
        if accounts_on {
            if actor.id == id {
                return Err(AppError::BadRequest(
                    "Cannot clear your own local password while Local Accounts mode is enabled. Disable Local Accounts first.".into(),
                ));
            }
            if current.can_manage_accounts != 0 && !current.password_hash.starts_with('!') {
                let local_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1 AND password_hash NOT LIKE '!%'",
                )
                .fetch_one(&state.pool)
                .await?;
                if local_count <= 1 {
                    return Err(AppError::BadRequest(
                        "Cannot clear the password of the last local administrator while Local Accounts mode is enabled".into(),
                    ));
                }
            }
        }
        sqlx::query("UPDATE users SET password_hash = '!external-auth-only!' WHERE id = ?")
            .bind(id)
            .execute(&state.pool)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(id)
            .execute(&state.pool)
            .await?;
    } else if let Some(new_password) = payload.password.as_deref() {
        if !new_password.is_empty() {
            if new_password.len() < 8 {
                return Err(AppError::BadRequest(
                    "Password must be at least 8 characters".into(),
                ));
            }
            let hash = hash_password(new_password)?;
            sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
                .bind(&hash)
                .bind(id)
                .execute(&state.pool)
                .await?;
        }
    }

    let updated = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(updated.to_public()))
}

pub async fn delete_user(
    actor: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, AppError> {
    actor.require(
        actor.permissions.can_manage_accounts,
        "Permission 'can_manage_accounts' is required",
    )?;

    if actor.id == id {
        return Err(AppError::BadRequest(
            "You cannot delete your own account".into(),
        ));
    }

    let target = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("User not found".into()))?;

    if target.can_manage_accounts != 0 {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1")
                .fetch_one(&state.pool)
                .await?;
        if count <= 1 {
            return Err(AppError::BadRequest(
                "Cannot delete the last account with 'can_manage_accounts' permission".into(),
            ));
        }
        if is_accounts_enabled(&state.pool, &state.config).await
            && !target.password_hash.starts_with('!')
        {
            let local_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE can_manage_accounts = 1 AND password_hash NOT LIKE '!%'",
            )
            .fetch_one(&state.pool)
            .await?;
            if local_count <= 1 {
                return Err(AppError::BadRequest(
                    "Cannot delete the last local password account with 'can_manage_accounts' permission".into(),
                ));
            }
        }
    }

    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await?;

    Ok(Json(json!({ "ok": true })))
}
