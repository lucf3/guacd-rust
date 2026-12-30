use crate::models::Connection;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    io,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Encodes a Guacamole protocol instruction using Unicode code-point lengths.
pub fn encode_instruction(elements: &[&str]) -> String {
    let mut out = String::new();
    for (i, el) in elements.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&el.chars().count().to_string());
        out.push('.');
        out.push_str(el);
    }
    out.push(';');
    out
}

/// Reads a single complete Guacamole instruction from an async stream.
/// Returns `(raw_instruction, parsed_elements)`, or `Ok(None)` on clean EOF.
pub async fn read_instruction<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> io::Result<Option<(String, Vec<String>)>> {
    let mut raw = String::new();
    let mut elements = Vec::new();

    loop {
        let mut len_buf = String::new();
        loop {
            let b = match reader.read_u8().await {
                Ok(byte) => byte,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    if raw.is_empty() && len_buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Incomplete Guacamole instruction",
                    ));
                }
                Err(e) => return Err(e),
            };
            let ch = b as char;
            raw.push(ch);
            if ch == '.' {
                break;
            }
            if !ch.is_ascii_digit() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid length character in Guacamole instruction: {ch:?}"),
                ));
            }
            len_buf.push(ch);
            if len_buf.len() > 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Guacamole element length exceeds limit",
                ));
            }
        }

        let char_count: usize = len_buf.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Invalid Guacamole element length")
        })?;

        let mut value = String::with_capacity(char_count);
        for _ in 0..char_count {
            let ch = read_utf8_char(reader).await?;
            value.push(ch);
            raw.push(ch);
        }
        elements.push(value);

        let delim = reader.read_u8().await? as char;
        raw.push(delim);
        match delim {
            ',' => continue,
            ';' => return Ok(Some((raw, elements))),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid delimiter in Guacamole instruction: {other:?}"),
                ));
            }
        }
    }
}

async fn read_utf8_char<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> io::Result<char> {
    let first = reader.read_u8().await?;
    let width = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid UTF-8 lead byte in Guacamole stream",
        ));
    };

    let mut bytes = [0u8; 4];
    bytes[0] = first;
    if width > 1 {
        reader.read_exact(&mut bytes[1..width]).await?;
    }
    let s = std::str::from_utf8(&bytes[..width]).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid UTF-8 sequence in Guacamole stream",
        )
    })?;
    s.chars()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Empty UTF-8 character"))
}

/// Returns the shared base directory where per-connection RDP virtual drives live.
pub fn drive_base_dir() -> String {
    std::env::var("DRIVE_BASE_DIR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/tmp/guacd-drives".to_string())
}

fn build_param_map(conn: &Connection) -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert("hostname".to_string(), conn.hostname.clone());
    map.insert("port".to_string(), conn.port.to_string());

    if !conn.username.is_empty() {
        map.insert("username".to_string(), conn.username.clone());
    }
    if !conn.password.is_empty() {
        map.insert("password".to_string(), conn.password.clone());
    }
    if !conn.domain.is_empty() {
        map.insert("domain".to_string(), conn.domain.clone());
    }

    if conn.protocol == "rdp" {
        if !conn.security.is_empty() {
            map.insert("security".to_string(), conn.security.clone());
        }
        map.insert(
            "ignore-cert".to_string(),
            if conn.ignore_cert != 0 {
                "true".to_string()
            } else {
                "false".to_string()
            },
        );
        // Use `reconnect` instead of `display-update` because guacd 1.6.0 can crash
        // in `guac_rdp_gdi_desktop_resize()` (gdi.c:169) on dynamic display-update resize.
        // `reconnect` safely resizes on orientation/window changes; users can still
        // override via extra_params.
        map.insert("resize-method".to_string(), "reconnect".to_string());
        // Normalize line endings to Windows CRLF for CLIPRDR stability with cbdhsvc/rdpclip.
        // Users can still override per connection via extra_params.
        map.insert("normalize-clipboard".to_string(), "windows".to_string());
        map.insert("enable-drive".to_string(), "true".to_string());
        map.insert("create-drive-path".to_string(), "true".to_string());
        map.insert("drive-name".to_string(), "Clipboard".to_string());
        map.insert(
            "drive-path".to_string(),
            format!("{}/conn-{}", drive_base_dir(), conn.id),
        );
    }

    if conn.disable_audio != 0 {
        map.insert("disable-audio".to_string(), "true".to_string());
    }
    if conn.disable_copy != 0 {
        map.insert("disable-copy".to_string(), "true".to_string());
    }
    if conn.disable_paste != 0 {
        map.insert("disable-paste".to_string(), "true".to_string());
    }

    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&conn.extra_params) {
        for (k, v) in obj {
            let val = match v {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            map.insert(k, val);
        }
    }

    map
}

fn build_error_instruction(msg: &str, code: &str) -> String {
    encode_instruction(&["error", msg, code])
}

/// Checks if a WebSocket message is an internal Guacamole tunnel instruction (e.g. `0.,...;`)
/// that should not be forwarded verbatim to guacd.
fn is_internal_instruction(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty() || trimmed.starts_with("0.,")
}

/// Parses up to `max_els` elements from a Guacamole instruction prefix for metadata logging.
/// Never logs raw blob payload contents.
fn parse_guac_elements_prefix(raw: &str, max_els: usize) -> Vec<(usize, Option<String>)> {
    let mut out = Vec::with_capacity(max_els);
    let mut bytes = raw.as_bytes();

    for _ in 0..max_els {
        let Some(dot_pos) = bytes.iter().position(|&b| b == b'.') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&bytes[..dot_pos]) else {
            break;
        };
        let Ok(char_len) = len_str.parse::<usize>() else {
            break;
        };
        let rest = &bytes[dot_pos + 1..];
        let Ok(rest_str) = std::str::from_utf8(rest) else {
            break;
        };
        let mut byte_len = 0usize;
        let mut chars_seen = 0usize;
        for ch in rest_str.chars() {
            if chars_seen == char_len {
                break;
            }
            byte_len += ch.len_utf8();
            chars_seen += 1;
        }
        if chars_seen < char_len {
            break;
        }
        let val = if char_len <= 128 {
            Some(rest_str[..byte_len].to_string())
        } else {
            None
        };
        out.push((char_len, val));

        let after = &rest[byte_len..];
        match after.first().copied() {
            Some(b',') => bytes = &after[1..],
            _ => break,
        }
    }
    out
}

fn log_clipboard_instruction(
    conn_id: i64,
    direction: &str,
    raw: &str,
    own_streams: &mut HashSet<String>,
    peer_streams: &HashSet<String>,
) {
    // Fast skip for non-clipboard opcodes
    let els = parse_guac_elements_prefix(raw, 4);
    let Some((_, Some(opcode))) = els.first() else {
        return;
    };
    match opcode.as_str() {
        "clipboard" => {
            if let Some((_, Some(stream_idx))) = els.get(1) {
                let mimetype = els
                    .get(2)
                    .and_then(|(_, v)| v.as_deref())
                    .unwrap_or("");
                own_streams.insert(stream_idx.clone());
                tracing::debug!(
                    conn_id = conn_id,
                    direction = direction,
                    opcode = "clipboard",
                    stream = %stream_idx,
                    mimetype = %mimetype,
                    "Clipboard stream opened"
                );
            }
        }
        "blob" => {
            if let Some((_, Some(stream_idx))) = els.get(1) {
                if own_streams.contains(stream_idx) {
                    let data_len = els.get(2).map(|(len, _)| *len).unwrap_or(0);
                    tracing::debug!(
                        conn_id = conn_id,
                        direction = direction,
                        opcode = "blob",
                        stream = %stream_idx,
                        data_len = data_len,
                        "Clipboard blob"
                    );
                }
            }
        }
        "end" => {
            if let Some((_, Some(stream_idx))) = els.get(1) {
                if own_streams.remove(stream_idx) {
                    tracing::debug!(
                        conn_id = conn_id,
                        direction = direction,
                        opcode = "end",
                        stream = %stream_idx,
                        "Clipboard stream ended"
                    );
                }
            }
        }
        "ack" => {
            if let Some((_, Some(stream_idx))) = els.get(1) {
                if peer_streams.contains(stream_idx) {
                    let code = els
                        .get(3)
                        .and_then(|(_, v)| v.as_deref())
                        .unwrap_or("");
                    tracing::debug!(
                        conn_id = conn_id,
                        direction = direction,
                        opcode = "ack",
                        stream = %stream_idx,
                        code = %code,
                        "Clipboard ack"
                    );
                }
            }
        }
        _ => {}
    }
}

pub async fn proxy_websocket(
    ws: WebSocket,
    conn: Connection,
    guacd_addr: String,
    width: u32,
    height: u32,
    dpi: u32,
    timezone: String,
) {
    let (mut ws_sender, mut ws_receiver) = ws.split();

    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(&guacd_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::error!(addr = %guacd_addr, error = %e, "Failed to connect to guacd");
            let _ = ws_sender
                .send(Message::Text(
                    build_error_instruction("Failed to connect to guacd", "514").into(),
                ))
                .await;
            let _ = ws_sender.close().await;
            return;
        }
        Err(_) => {
            tracing::error!(addr = %guacd_addr, "Timed out connecting to guacd");
            let _ = ws_sender
                .send(Message::Text(
                    build_error_instruction("Timed out connecting to guacd", "514").into(),
                ))
                .await;
            let _ = ws_sender.close().await;
            return;
        }
    };

    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);

    // 1. Send `select`
    let select_instr = encode_instruction(&["select", &conn.protocol]);
    if let Err(e) = write_half.write_all(select_instr.as_bytes()).await {
        tracing::error!(error = %e, "Failed to send select instruction to guacd");
        let _ = ws_sender.close().await;
        return;
    }

    // 2. Read `args`
    let args = match timeout(HANDSHAKE_TIMEOUT, read_instruction(&mut reader)).await {
        Ok(Ok(Some((_, els)))) if els.first().map(String::as_str) == Some("args") => els,
        Ok(Ok(Some((raw, els)))) if els.first().map(String::as_str) == Some("error") => {
            tracing::warn!(conn_id = conn.id, "guacd returned an error during handshake");
            let _ = ws_sender.send(Message::Text(raw.into())).await;
            let _ = ws_sender.close().await;
            return;
        }
        Ok(Ok(other)) => {
            tracing::error!(?other, "Unexpected response from guacd after select");
            let _ = ws_sender
                .send(Message::Text(
                    build_error_instruction("Unexpected handshake response from guacd", "516")
                        .into(),
                ))
                .await;
            let _ = ws_sender.close().await;
            return;
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "Failed to read args from guacd");
            let _ = ws_sender.close().await;
            return;
        }
        Err(_) => {
            tracing::error!("Timed out waiting for args from guacd");
            let _ = ws_sender.close().await;
            return;
        }
    };

    // 3. Send client capability instructions
    // Align dimensions (width multiple of 4, height multiple of 2) for FreeRDP GDI compatibility
    let w_val = (width.clamp(320, 7680) / 4) * 4;
    let h_val = (height.clamp(240, 4320) / 2) * 2;
    let w = w_val.to_string();
    let h = h_val.to_string();
    let d = dpi.clamp(72, 300).to_string();
    let tz = if timezone.trim().is_empty() {
        "Europe/Amsterdam"
    } else {
        timezone.trim()
    };

    let mut handshake_buf = String::new();
    handshake_buf.push_str(&encode_instruction(&["size", &w, &h, &d]));
    if conn.disable_audio != 0 {
        handshake_buf.push_str(&encode_instruction(&["audio"]));
    } else {
        handshake_buf.push_str(&encode_instruction(&["audio", "audio/L8", "audio/L16"]));
    }
    handshake_buf.push_str(&encode_instruction(&["video"]));
    handshake_buf.push_str(&encode_instruction(&[
        "image",
        "image/jpeg",
        "image/png",
        "image/webp",
    ]));
    handshake_buf.push_str(&encode_instruction(&["timezone", tz]));

    // 4. Build and send `connect` matching `args`
    let param_map = build_param_map(&conn);
    let mut connect_els: Vec<String> = Vec::with_capacity(args.len());
    connect_els.push("connect".to_string());

    for (idx, arg_name) in args.iter().enumerate().skip(1) {
        if idx == 1 && arg_name.starts_with("VERSION_") {
            connect_els.push(arg_name.clone());
        } else {
            let val = param_map.get(arg_name).cloned().unwrap_or_default();
            connect_els.push(val);
        }
    }

    let connect_refs: Vec<&str> = connect_els.iter().map(String::as_str).collect();
    handshake_buf.push_str(&encode_instruction(&connect_refs));

    if let Err(e) = write_half.write_all(handshake_buf.as_bytes()).await {
        tracing::error!(error = %e, "Failed to send connect instruction to guacd");
        let _ = ws_sender.close().await;
        return;
    }

    // 5. Read `ready`
    let connection_uuid = match timeout(HANDSHAKE_TIMEOUT, read_instruction(&mut reader)).await {
        Ok(Ok(Some((_, els)))) if els.first().map(String::as_str) == Some("ready") => {
            els.get(1).cloned().unwrap_or_default()
        }
        Ok(Ok(Some((raw, els)))) if els.first().map(String::as_str) == Some("error") => {
            tracing::warn!(conn_id = conn.id, "guacd rejected connection");
            let _ = ws_sender.send(Message::Text(raw.into())).await;
            let _ = ws_sender.close().await;
            return;
        }
        Ok(Ok(other)) => {
            tracing::error!(?other, "Unexpected response from guacd after connect");
            let _ = ws_sender
                .send(Message::Text(
                    build_error_instruction("Failed to start session", "516").into(),
                ))
                .await;
            let _ = ws_sender.close().await;
            return;
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "Failed waiting for ready from guacd");
            let _ = ws_sender.close().await;
            return;
        }
        Err(_) => {
            tracing::error!("Timed out waiting for ready from guacd");
            let _ = ws_sender
                .send(Message::Text(
                    build_error_instruction("Timed out starting session", "519").into(),
                ))
                .await;
            let _ = ws_sender.close().await;
            return;
        }
    };

    tracing::info!(
        conn_id = conn.id,
        protocol = %conn.protocol,
        security = %conn.security,
        ignore_cert = (conn.ignore_cert != 0),
        "Guacamole tunnel active"
    );

    // 6. Send internal tunnel UUID instruction to guacamole-common-js
    let tunnel_id_instr = encode_instruction(&["", &connection_uuid]);
    if ws_sender
        .send(Message::Text(tunnel_id_instr.into()))
        .await
        .is_err()
    {
        let _ = write_half
            .write_all(encode_instruction(&["disconnect"]).as_bytes())
            .await;
        return;
    }

    // 7. Bidirectional relay (cancel-safe: run read_instruction in its own task so
    // incoming WebSocket messages can never cancel a partial Guacamole instruction read)
    let (guacd_tx, mut guacd_rx) = tokio::sync::mpsc::channel::<io::Result<Option<String>>>(256);
    let reader_task = tokio::spawn(async move {
        loop {
            match read_instruction(&mut reader).await {
                Ok(Some((raw, _))) => {
                    if guacd_tx.send(Ok(Some(raw))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = guacd_tx.send(Ok(None)).await;
                    break;
                }
                Err(e) => {
                    let _ = guacd_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let mut from_guacd: u64 = 0;
    let mut from_client: u64 = 0;
    let mut clip_from_guacd: HashSet<String> = HashSet::new();
    let mut clip_from_client: HashSet<String> = HashSet::new();
    let last_err: Option<String>;

    loop {
        tokio::select! {
            res = guacd_rx.recv() => {
                match res {
                    Some(Ok(Some(raw))) => {
                        from_guacd += 1;
                        log_clipboard_instruction(
                            conn.id,
                            "guacd->browser",
                            &raw,
                            &mut clip_from_guacd,
                            &clip_from_client,
                        );
                        if ws_sender.send(Message::Text(raw.into())).await.is_err() {
                            last_err = Some("ws send failed".to_string());
                            break;
                        }
                    }
                    Some(Ok(None)) | None => {
                        last_err = Some("guacd EOF".to_string());
                        break;
                    }
                    Some(Err(e)) => {
                        last_err = Some(format!("guacd read error: {e}"));
                        tracing::debug!(conn_id = conn.id, error = %e, "guacd stream ended");
                        break;
                    }
                }
            }
            msg = ws_receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        if !is_internal_instruction(&text) {
                            from_client += 1;
                            log_clipboard_instruction(
                                conn.id,
                                "browser->guacd",
                                &text,
                                &mut clip_from_client,
                                &clip_from_guacd,
                            );
                            if write_half.write_all(text.as_bytes()).await.is_err() {
                                last_err = Some("guacd write failed".to_string());
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(data))) => {
                        if let Ok(text) = std::str::from_utf8(&data) {
                            if !is_internal_instruction(text) {
                                from_client += 1;
                                log_clipboard_instruction(
                                    conn.id,
                                    "browser->guacd",
                                    text,
                                    &mut clip_from_client,
                                    &clip_from_guacd,
                                );
                                if write_half.write_all(text.as_bytes()).await.is_err() {
                                    last_err = Some("guacd write failed".to_string());
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_sender.send(Message::Pong(payload)).await.is_err() {
                            last_err = Some("ws pong failed".to_string());
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        last_err = Some(format!("ws close: {frame:?}"));
                        break;
                    }
                    None => {
                        last_err = Some("ws stream ended".to_string());
                        break;
                    }
                    Some(Err(e)) => {
                        last_err = Some(format!("ws recv error: {e}"));
                        tracing::debug!(conn_id = conn.id, error = %e, "WebSocket error");
                        break;
                    }
                }
            }
        }
    }

    reader_task.abort();
    let _ = write_half
        .write_all(encode_instruction(&["disconnect"]).as_bytes())
        .await;
    let _ = ws_sender.close().await;
    tracing::info!(
        conn_id = conn.id,
        from_guacd = from_guacd,
        from_client = from_client,
        reason = ?last_err,
        "Guacamole tunnel closed"
    );
}
