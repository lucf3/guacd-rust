use crate::{
    auth::{AppState, AuthUser},
    error::AppError,
    models::Note,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_TITLE_LEN: usize = 80;

#[derive(Deserialize)]
pub struct CreateNotePayload {
    pub title: Option<String>,
    pub content: Option<String>,
    pub sort_order: Option<i64>,
}

#[derive(Deserialize)]
pub struct UpdateNotePayload {
    pub title: Option<String>,
    pub content: Option<String>,
    pub sort_order: Option<i64>,
}

fn validate_title(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Note title cannot be empty".into()));
    }
    if trimmed.chars().count() > MAX_TITLE_LEN {
        return Err(AppError::BadRequest(format!(
            "Note title must be at most {MAX_TITLE_LEN} characters"
        )));
    }
    Ok(trimmed.to_string())
}

pub async fn list_notes(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<Note>>, AppError> {
    let notes = sqlx::query_as::<_, Note>(
        "SELECT id, title, content, sort_order, updated_at FROM notes ORDER BY sort_order ASC, id ASC",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(notes))
}

pub async fn create_note(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<CreateNotePayload>,
) -> Result<(StatusCode, Json<Note>), AppError> {
    let next_order: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(sort_order), -1) + 1 FROM notes")
        .fetch_one(&state.pool)
        .await?;

    let title = match payload.title {
        Some(ref t) if !t.trim().is_empty() => validate_title(t)?,
        _ => {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notes")
                .fetch_one(&state.pool)
                .await?;
            format!("Note {}", count + 1)
        }
    };

    let content = payload.content.unwrap_or_default();
    let sort_order = payload.sort_order.unwrap_or(next_order);

    let result = sqlx::query(
        "INSERT INTO notes (title, content, sort_order, updated_at) VALUES (?, ?, ?, datetime('now'))",
    )
    .bind(&title)
    .bind(&content)
    .bind(sort_order)
    .execute(&state.pool)
    .await?;

    let id = result.last_insert_rowid();
    let note = sqlx::query_as::<_, Note>(
        "SELECT id, title, content, sort_order, updated_at FROM notes WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;

    Ok((StatusCode::CREATED, Json(note)))
}

pub async fn update_note(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<UpdateNotePayload>,
) -> Result<Json<Note>, AppError> {
    let existing = sqlx::query_as::<_, Note>(
        "SELECT id, title, content, sort_order, updated_at FROM notes WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("Note not found".into()))?;

    let title = match payload.title {
        Some(ref t) => validate_title(t)?,
        None => existing.title,
    };
    let content = payload.content.unwrap_or(existing.content);
    let sort_order = payload.sort_order.unwrap_or(existing.sort_order);

    sqlx::query(
        "UPDATE notes SET title = ?, content = ?, sort_order = ?, updated_at = datetime('now') WHERE id = ?",
    )
    .bind(&title)
    .bind(&content)
    .bind(sort_order)
    .bind(id)
    .execute(&state.pool)
    .await?;

    let updated = sqlx::query_as::<_, Note>(
        "SELECT id, title, content, sort_order, updated_at FROM notes WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(updated))
}

pub async fn delete_note(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, AppError> {
    let result = sqlx::query("DELETE FROM notes WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Note not found".into()));
    }

    Ok(Json(json!({ "ok": true })))
}
