mod auth;
mod cloudflare;
mod config;
mod db;
mod error;
mod guacd;
mod models;
mod routes;
mod scheduler;
mod vault;

use crate::{
    auth::{unix_now, AppState},
    config::Config,
};
use tokio::sync::RwLock;
use axum::{
    routing::{delete, get, patch, post, put},
    Router,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tower_http::{services::ServeDir, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("guacd_rust=info,tower_http=info")),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Arc::new(Config::from_env());
    tracing::info!(
        bind = %config.bind_addr,
        guacd = %config.guacd_addr(),
        auth_mode = %config.auth_mode.as_str(),
        "Starting guacd-rust"
    );

    let cf_verifier = Arc::new(RwLock::new(None));

    let pool = db::init_db(&config.database_url)
        .await
        .expect("Failed to initialize SQLite database");

    // Ensure shared RDP drive base directory exists and is writable by guacd (uid 1000)
    let drive_base = guacd::drive_base_dir();
    if let Err(err) = std::fs::create_dir_all(&drive_base) {
        tracing::warn!(path = %drive_base, error = %err, "Failed to create drive base directory");
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&drive_base, std::fs::Permissions::from_mode(0o777));
        }
    }

    // Periodically clean up expired sessions
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let now = unix_now();
            if let Err(err) = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
                .bind(now)
                .execute(&cleanup_pool)
                .await
            {
                tracing::warn!(error = %err, "Failed to clean up expired sessions");
            }
        }
    });

    let state = AppState {
        pool,
        config: Arc::clone(&config),
        cf_verifier,
    };

    tokio::spawn(scheduler::run_backup_scheduler(state.clone()));

    let static_dir = ServeDir::new("static");

    let app = Router::new()
        .route("/api/health", get(routes::auth::health))
        .route("/api/status", get(routes::auth::status))
        .route("/api/setup", post(routes::auth::setup))
        .route("/api/login", post(routes::auth::login))
        .route("/api/logout", post(routes::auth::logout))
        .route("/api/me", get(routes::auth::me))
        .route("/api/users", get(routes::users::list_users))
        .route("/api/users", post(routes::users::create_user))
        .route("/api/users/{id}", patch(routes::users::update_user))
        .route("/api/users/{id}", delete(routes::users::delete_user))
        .route(
            "/api/accounts/config",
            get(routes::security::get_accounts_config),
        )
        .route(
            "/api/accounts/config",
            put(routes::security::update_accounts_config),
        )
        .route("/api/security", get(routes::security::get_security))
        .route("/api/security", put(routes::security::update_security))
        .route("/api/settings", get(routes::settings::get_settings))
        .route("/api/settings", put(routes::settings::update_settings))
        .route("/api/settings/logo", post(routes::settings::upload_logo))
        .route("/api/settings/logo", delete(routes::settings::delete_logo))
        .route(
            "/api/settings/favicon",
            post(routes::settings::upload_favicon),
        )
        .route(
            "/api/settings/favicon",
            delete(routes::settings::delete_favicon),
        )
        .route(
            "/api/settings/reset",
            post(routes::settings::reset_settings),
        )
        .route("/branding/logo", get(routes::settings::serve_logo))
        .route("/branding/favicon", get(routes::settings::serve_favicon))
        .route("/api/backup/manual", post(routes::backup::manual_backup))
        .route("/api/backup/export", post(routes::backup::export_backup))
        .route("/api/backup/inspect", post(routes::backup::inspect_backup))
        .route("/api/backup/import", post(routes::backup::import_backup))
        .route("/api/backup/schedule", get(routes::backup::get_schedule))
        .route("/api/backup/schedule", put(routes::backup::update_schedule))
        .route(
            "/api/connections",
            get(routes::connections::list_connections),
        )
        .route(
            "/api/connections",
            post(routes::connections::create_connection),
        )
        .route(
            "/api/connections/{id}",
            get(routes::connections::get_connection_admin),
        )
        .route(
            "/api/connections/{id}",
            put(routes::connections::update_connection),
        )
        .route(
            "/api/connections/{id}",
            delete(routes::connections::delete_connection),
        )
        .route(
            "/api/connections/{id}/drive/{filename}",
            delete(routes::connections::delete_drive_file),
        )
        .route("/api/notes", get(routes::notes::list_notes))
        .route("/api/notes", post(routes::notes::create_note))
        .route("/api/notes/{id}", put(routes::notes::update_note))
        .route("/api/notes/{id}", delete(routes::notes::delete_note))
        .route("/api/ws/tunnel", get(routes::ws::tunnel))
        .nest_service("/static", static_dir)
        .fallback(get(routes::settings::serve_index))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = config
        .bind_addr
        .parse()
        .expect("BIND_ADDR is not a valid socket address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP port");

    tracing::info!(addr = %addr, "Web gateway listening");
    axum::serve(listener, app)
        .await
        .expect("HTTP server stopped unexpectedly");
}
