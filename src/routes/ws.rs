use crate::{
    auth::{AppState, AuthUser},
    error::AppError,
    guacd,
    models::Connection,
};
use axum::{
    extract::{ws::WebSocketUpgrade, Query, State},
    response::Response,
};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct TunnelQuery {
    pub id: i64,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default = "default_dpi")]
    pub dpi: u32,
    #[serde(default = "default_timezone")]
    pub timezone: String,
}

fn default_width() -> u32 {
    1280
}

fn default_height() -> u32 {
    720
}

fn default_dpi() -> u32 {
    96
}

fn default_timezone() -> String {
    "Europe/Amsterdam".to_string()
}

pub async fn tunnel(
    user: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<TunnelQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let conn = sqlx::query_as::<_, Connection>("SELECT * FROM connections WHERE id = ?")
        .bind(query.id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Connection not found".into()))?;

    let guacd_addr = state.config.guacd_addr();
    let timezone = query.timezone.trim_end_matches('?').to_string();
    tracing::info!(
        user = %user.username,
        conn_id = conn.id,
        protocol = %conn.protocol,
        width = query.width,
        height = query.height,
        "WebSocket tunnel requested"
    );

    Ok(ws
        .protocols(["guacamole"])
        .on_upgrade(move |socket| {
            guacd::proxy_websocket(
                socket,
                conn,
                guacd_addr,
                query.width,
                query.height,
                query.dpi,
                timezone,
            )
        }))
}
