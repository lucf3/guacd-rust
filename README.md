# guacd-rust

A lightweight, browser-based remote desktop and SSH gateway built with **Rust** (`axum` + `tokio` + `sqlx`/SQLite) and a **Stealth Monochrome** vanilla JS frontend over **Apache Guacamole (`guacd:1.6.0`)** — designed as a fast, single-binary replacement for the Java/Tomcat `guacamole/guacamole` web client.

## Key Features

- **Multi-Session Tabbed Workspace:** Open multiple simultaneous RDP, SSH, and VNC connections in a top-left tab bar with `+` to launch more connections without closing active sessions.
- **Zero-Scrollbar Auto-Scaling:** Automatically scales the remote display to fit the viewport using `ResizeObserver`, `resize`, `visibilitychange`, and `fullscreenchange`, with automatic modifier-key (`Ctrl`/`Alt`/`Shift`) reset on blur, hide, and tab switch.
- **Mobile & Touch Support:** Dynamic viewport sizing (`100dvh`) with DPR-scaled resolution (up to `1920px` long edge, using `resize-method=reconnect`), swipe-as-mouse touchpad gestures (`Guacamole.Mouse.Touchpad`), 2-finger remote scrolling alongside `1×–4×` pinch-to-zoom (with a quick zoom reset button), a true tap-toggle on-screen **Keyboard** button (auto-unchecks on swipe-dismiss, safe clipboard paste), compact mobile icon toolbar, and one-click **`Reconnect`** inside the same tab on tunnel errors or unexpected disconnects.
- **Stealth Monochrome UI & Dual-Mode Branding:** Sharp matte-black, silver, and white design. Customize the app title, logo, and favicon via **Settings → UI** (persisted to SQLite and `/data/branding/`) or via environment variables and mounted files.
- **One-Click Screenshots:** Icon-only camera button in the session toolbar captures and downloads the active session display as `<ConnectionName>-YYYY-MM-DD_HH-MM-SS.png`.
- **Collapsible Multi-Tab Notepad:** Slide-over right-edge notepad persisted in SQLite (`notes` table), shared across active connection tabs, with inline tab renaming, debounced auto-save, and delete confirmation.
- **Clipboard & Image Transfer (Unified Clipboard Modal):**
  - Fast bidirectional **`text/plain`** clipboard sync over Guacamole's `CLIPRDR` channel.
  - Bidirectional **Images (RDP Drive)** section inside the **Clipboard** modal using the shared `guacd_drives` volume (`\\tsclient\Clipboard\` on Windows, `~/thinclient_drives/Clipboard` on Linux `xrdp`). Paste (`Ctrl+V`), drag-and-drop, or select an image to preview and upload as `.png` (with `×` clear button before sending), **Copy**/**Download** files back to your laptop, or safely delete files with **`×`**.
  - *Note:* Upstream `guacamole/guacd:1.6.0` only supports Unicode/text over RDP `CLIPRDR` (`Ignoring unsupported clipboard data. Only Unicode and text clipboard formats are currently supported.`), which is why image transfer uses RDP Drive Redirection instead.
- **Per-Connection Controls:** Hide hostnames/IPs from the dashboard and browser tab title, and toggle `disable-audio`, `disable-copy`, and `disable-paste` per connection.
- **Selective Encrypted Vault Backup & Restore (`.guacvault`):**
  - Uses **Argon2id + AES-256-GCM** encryption (passphrases are never stored in plaintext or logged).
  - Select individual categories on both export and restore with **All / None** quick toggles:
    - **Connections & notes** (`connections` and `notes` tables)
    - **UI / Appearance settings** (`app_title`, `use_logo_as_favicon`, logo & favicon files)
    - **Security & backup schedule** (`backup_dir`, schedule settings — excludes encrypted schedule passphrase bound to the container key)
    - **Cloudflare settings** (`cf_access_enabled`, `cf_only_mode`, `cf_access_team_domain`, `cf_access_aud`)
    - **Accounts & permissions** (`users` table and `accounts_enabled`)
  - Separate **Inspect Backup** (preview detected categories & counts) and **Import Backup** buttons, merge or replace mode, backwards compatibility with legacy `.guacvault` files, and an optional background scheduler (Daily / Weekly / Monthly).
- **Authentication & Security:**
  - Three modes via `AUTH_MODE`: `cloudflare` (Zero Trust SSO JWT validation against `cdn-cgi/access/certs`), `local` (Argon2id accounts), or `none` (local testing only).
  - Optional multi-user accounts with 7 granular `can_*` permissions (`can_manage_ui`, `can_manage_connections`, `can_manage_accounts`, `can_manage_security`, `can_backup_own`, `can_backup_all`, `can_restore`) and a **Cloudflare-only mode** (fail-closed `403 Forbidden`).
  - Safe path-traversal-protected `DELETE /api/connections/{id}/drive/{filename}` endpoint for removing files from the shared RDP drive.

## Quick Start

1. Copy the example compose file and review the environment variables:
   ```bash
   cp docker-compose.example.yml docker-compose.yml
   ```
   Edit `AUTH_MODE`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `COOKIE_SECURE` as needed.

2. Start both `guacd` and `guacd-rust`:
   ```bash
   docker compose -f docker-compose.example.yml up -d
   ```

3. Verify the gateway is healthy:
   ```bash
   curl http://localhost:8080/api/health
   # Expected: {"db":"ok","guacd":"ok","status":"ok"}
   ```

4. Open `http://localhost:8080` in your browser.

### Persistent Volumes
- `guacd-rust-data:/data` — SQLite database (`/data/guac.db`), branding assets (`/data/branding/`), default backups (`/data/backups/`), and the auto-generated scheduled-backup key (`/data/.backup-key`).
- `guacd_drives:/tmp/guacd-drives` — Shared between **`guacd`** and **`guacd-rust`** so RDP Drive Redirection uploads and safe file deletions work out of the box.

## Windows & Linux RDP Drive Notes

- **Windows (`\\tsclient\Clipboard\`):**
  - The virtual drive appears in File Explorer under **This PC** as `Clipboard on Guacamole RDP` (`\\tsclient\Clipboard\`).
  - Windows Explorer does **not** always auto-refresh RDPDR shares when a new file arrives — press **`F5`** in Explorer after uploading from the browser.
  - Files placed into `\\tsclient\Clipboard\Download\` inside Windows automatically trigger a browser download.
- **Linux (`~/thinclient_drives/Clipboard` with `xrdp`):**
  - Ensure `xrdp-chansrv` is running in the session and `fuse` or `fuse3` is installed so `xrdp` can mount `~/thinclient_drives/Clipboard`.
  - Refresh the directory listing to see newly uploaded files.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `BIND_ADDR` | `0.0.0.0:8080` | HTTP server bind address |
| `DATABASE_URL` | `sqlite:///data/guac.db` | SQLite database path |
| `GUACD_HOST` | `guacd` | Hostname of `guacd` |
| `GUACD_PORT` | `4822` | Port of `guacd` |
| `AUTH_MODE` | `local` | `cloudflare`, `local`, or `none` (local testing only) |
| `CF_ACCESS_TEAM_DOMAIN` | *(unset)* | Cloudflare Access team domain (`yourteam.cloudflareaccess.com`) |
| `CF_ACCESS_AUD` | *(unset)* | Cloudflare Access Application Audience (AUD) tag |
| `SESSION_TTL_HOURS` | `24` | Session cookie lifetime (hours) |
| `COOKIE_SECURE` | `false` | Set `true` when serving over HTTPS |
| `APP_TITLE` | `Remote Gateway` | Default header and tab title (overridable in Settings → UI) |
| `BRANDING_DIR` | `/data/branding` | Directory for custom logo & favicon files |
| `BACKUP_DIR` | `/data/backups` | Default directory for encrypted `.guacvault` backups |
| `BACKUP_MASTER_KEY` | *(auto-generated)* | Optional key encrypting the scheduled backup passphrase at rest |
| `DRIVE_BASE_DIR` | `/tmp/guacd-drives` | Base directory for per-connection RDP drives (must match `guacd`) |
| `RUST_LOG` | `guacd_rust=info,tower_http=info` | Tracing log filter |

## Development

```bash
cargo test
node --check static/app.js
```
