use crate::{
    auth::AppState,
    routes::{
        backup::{
            master_key_dir, write_backup_to_dir, SCHED_BRANDING_KEY, SCHED_DOM_KEY,
            SCHED_DOW_KEY, SCHED_ENABLED_KEY, SCHED_FREQ_KEY, SCHED_LAST_ERROR_KEY,
            SCHED_LAST_FILE_KEY, SCHED_LAST_RUN_KEY, SCHED_PASS_ENC_KEY, SCHED_TIME_KEY,
        },
        settings::{delete_setting, get_setting, set_setting},
    },
    vault::{decrypt_secret, load_or_create_master_key, VaultSections},
};
use chrono::{Datelike, Timelike, Utc};
use std::time::Duration;

fn already_ran_this_minute(last_run_at: Option<&str>, now_minute_prefix: &str) -> bool {
    match last_run_at {
        Some(ts) => ts.starts_with(now_minute_prefix),
        None => false,
    }
}

pub async fn run_backup_scheduler(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;

        let enabled = get_setting(&state.pool, SCHED_ENABLED_KEY)
            .await
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !enabled {
            continue;
        }

        let frequency = get_setting(&state.pool, SCHED_FREQ_KEY)
            .await
            .unwrap_or_else(|| "daily".to_string());
        let schedule_time = get_setting(&state.pool, SCHED_TIME_KEY)
            .await
            .unwrap_or_else(|| "02:00".to_string());
        let day_of_week = get_setting(&state.pool, SCHED_DOW_KEY)
            .await
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let day_of_month = get_setting(&state.pool, SCHED_DOM_KEY)
            .await
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1);

        let now = Utc::now();
        let current_time = format!("{:02}:{:02}", now.hour(), now.minute());
        if current_time != schedule_time {
            continue;
        }

        let day_matches = match frequency.as_str() {
            "daily" => true,
            "weekly" => now.weekday().num_days_from_sunday() == day_of_week,
            "monthly" => now.day() == day_of_month,
            _ => false,
        };
        if !day_matches {
            continue;
        }

        let minute_prefix = now.format("%Y-%m-%dT%H:%M").to_string();
        let last_run = get_setting(&state.pool, SCHED_LAST_RUN_KEY).await;
        if already_ran_this_minute(last_run.as_deref(), &minute_prefix) {
            continue;
        }

        let include_branding = get_setting(&state.pool, SCHED_BRANDING_KEY)
            .await
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);

        let Some(pass_enc) = get_setting(&state.pool, SCHED_PASS_ENC_KEY)
            .await
            .filter(|v| !v.is_empty())
        else {
            let msg = "Scheduled backup passphrase is missing";
            tracing::error!("{msg}");
            let _ = set_setting(&state.pool, SCHED_LAST_ERROR_KEY, msg).await;
            continue;
        };

        let key_dir = master_key_dir(&state);
        let passphrase = match load_or_create_master_key(&key_dir)
            .and_then(|key| decrypt_secret(&pass_enc, &key))
        {
            Ok(p) => p,
            Err(err) => {
                let msg = err.to_string();
                tracing::error!(error = %msg, "Scheduled backup failed to decrypt passphrase");
                let _ = set_setting(&state.pool, SCHED_LAST_ERROR_KEY, &msg).await;
                continue;
            }
        };

        let sections = VaultSections {
            connections: true,
            ui: include_branding,
            security: true,
            cloudflare: true,
            accounts: true,
        };
        match write_backup_to_dir(&state, &passphrase, sections, None).await {
            Ok((filename, full_path, connections_count, _notes_count, size_bytes, _sections)) => {
                let run_ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
                let _ = set_setting(&state.pool, SCHED_LAST_RUN_KEY, &run_ts).await;
                let _ = set_setting(&state.pool, SCHED_LAST_FILE_KEY, &filename).await;
                let _ = delete_setting(&state.pool, SCHED_LAST_ERROR_KEY).await;
                tracing::info!(
                    path = %full_path,
                    connections = connections_count,
                    size_bytes = size_bytes,
                    "Automated scheduled backup completed"
                );
            }
            Err(err) => {
                let msg = err.to_string();
                tracing::error!(error = %msg, "Automated scheduled backup failed");
                let _ = set_setting(&state.pool, SCHED_LAST_ERROR_KEY, &msg).await;
            }
        }
    }
}
