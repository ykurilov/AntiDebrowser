//! Lightweight raw Chrome DevTools Protocol (CDP) client built on `tokio-tungstenite`.
//!
//! Keeps CDP hygiene strict:
//! - never attaches `Runtime.enable` to user tabs,
//! - `window_fit` runs purely over the browser-level WebSocket,
//! - fingerprint capture opens an isolated background tab fulfilled locally via `Fetch.fulfillRequest`
//!   (0 bytes of external network traffic, real Secure Context) and always closes the tab on exit.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

use crate::models::{ObservedFingerprint, UaChBrand};

const PROBE_ORIGIN: &str = "https://fingerprint.antidebrowser.invalid/";
const PROBE_URL: &str = "https://fingerprint.antidebrowser.invalid/?probe=1";
const PROBE_HTML: &str =
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Probe</title></head><body></body></html>";

/// Errors returned by CDP HTTP discovery or WebSocket protocol operations.
#[derive(Debug, Error)]
pub enum CdpError {
    #[error("CDP HTTP error: {0}")]
    Http(String),
    #[error("CDP WebSocket error: {0}")]
    WebSocket(String),
    #[error("CDP protocol error for '{method}': {message}")]
    Protocol { method: String, message: String },
    #[error("CDP operation timed out: {0}")]
    Timeout(String),
    #[error("browser process exited before CDP became ready")]
    ProcessExited,
    #[error("invalid CDP response: {0}")]
    InvalidResponse(String),
    #[error("CDP JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Subset of Chromium `/json/version` metadata needed for CDP connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpVersionInfo {
    #[serde(rename = "Browser", alias = "browser")]
    pub browser: String,
    #[serde(rename = "webSocketDebuggerUrl", alias = "web_socket_debugger_url")]
    pub web_socket_debugger_url: String,
    #[serde(rename = "User-Agent", alias = "user_agent", default)]
    pub user_agent: Option<String>,
}

/// Fetches `http://127.0.0.1:<debug_port>/json/version` bypassing any system proxy.
pub async fn fetch_cdp_version(
    debug_port: u16,
    timeout: Duration,
) -> Result<CdpVersionInfo, CdpError> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| CdpError::Http(e.to_string()))?;

    let url = format!("http://127.0.0.1:{debug_port}/json/version");
    let resp = tokio::time::timeout(timeout, client.get(&url).send())
        .await
        .map_err(|_| CdpError::Timeout(format!("GET {url}")))?
        .map_err(|e| CdpError::Http(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(CdpError::Http(format!(
            "GET {url} returned HTTP {}",
            resp.status()
        )));
    }

    let info: CdpVersionInfo = tokio::time::timeout(timeout, resp.json())
        .await
        .map_err(|_| CdpError::Timeout(format!("reading JSON from {url}")))?
        .map_err(|e| CdpError::InvalidResponse(e.to_string()))?;

    if !info.web_socket_debugger_url.starts_with("ws://")
        && !info.web_socket_debugger_url.starts_with("wss://")
    {
        return Err(CdpError::InvalidResponse(format!(
            "unexpected webSocketDebuggerUrl: '{}'",
            info.web_socket_debugger_url
        )));
    }

    Ok(info)
}

/// Polls `http://127.0.0.1:<debug_port>/json/version` every 200ms (with an 800ms per-request timeout)
/// until Chromium exposes a valid browser-level WebSocket URL, `check_alive` returns `false`,
/// or `total_timeout` expires.
pub async fn wait_for_cdp_ready(
    debug_port: u16,
    total_timeout: Duration,
    mut check_alive: impl FnMut() -> bool,
) -> Result<CdpVersionInfo, CdpError> {
    let deadline = Instant::now() + total_timeout;
    let poll_interval = Duration::from_millis(200);
    let per_request_cap = Duration::from_millis(800);

    loop {
        if !check_alive() {
            return Err(CdpError::ProcessExited);
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(CdpError::Timeout(format!(
                "CDP on 127.0.0.1:{debug_port} did not become ready within {:?}",
                total_timeout
            )));
        }

        let remaining = deadline.saturating_duration_since(now);
        let req_timeout = remaining.min(per_request_cap);

        match fetch_cdp_version(debug_port, req_timeout).await {
            Ok(info) => return Ok(info),
            Err(_) => {
                if !check_alive() {
                    return Err(CdpError::ProcessExited);
                }
                let rem_after = deadline.saturating_duration_since(Instant::now());
                if rem_after.is_zero() {
                    return Err(CdpError::Timeout(format!(
                        "CDP on 127.0.0.1:{debug_port} did not become ready within {:?}",
                        total_timeout
                    )));
                }
                tokio::time::sleep(poll_interval.min(rem_after)).await;
            }
        }
    }
}

/// Gracefully closes a running Chromium instance via browser-level CDP `Browser.close`,
/// flushing cookies and session state cleanly to disk and bypassing `beforeunload` prompts.
pub async fn graceful_browser_close(debug_port: u16, timeout: Duration) -> Result<(), CdpError> {
    let deadline = Instant::now() + timeout;
    let version = fetch_cdp_version(debug_port, timeout.min(Duration::from_millis(1500))).await?;
    let rem = remaining_or_timeout(deadline, "Browser.close connect")?;
    let mut conn = CdpConnection::connect(&version.web_socket_debugger_url, rem).await?;

    let rem = remaining_or_timeout(deadline, "Browser.close send")?;
    match conn.send_command("Browser.close", json!({}), None, rem).await {
        Ok(_) => Ok(()),
        // Chromium frequently terminates the WebSocket immediately upon handling Browser.close.
        Err(CdpError::WebSocket(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Brings a profile's Chromium browser window to the foreground.
/// If all windows were closed on macOS (0 `page` targets while the Chromium process stays alive),
/// creates a fresh `chrome://newtab` window before focusing it.
/// Should only be called on explicit user action (never automatically during background tasks).
pub async fn raise_browser_window(debug_port: u16, pid: Option<u32>) -> Result<(), CdpError> {
    let timeout = Duration::from_secs(5);
    let version = fetch_cdp_version(debug_port, Duration::from_secs(2)).await?;
    let mut conn = CdpConnection::connect(&version.web_socket_debugger_url, timeout).await?;

    let targets_val = conn
        .send_command("Target.getTargets", json!({}), None, timeout)
        .await?;

    let (target_id, created_new) = match pick_page_target_id(&targets_val) {
        Some(existing_id) => (existing_id, false),
        None => {
            let created = match conn
                .send_command(
                    "Target.createTarget",
                    json!({ "url": "chrome://newtab", "newWindow": true }),
                    None,
                    timeout,
                )
                .await
            {
                Ok(val) => val,
                Err(_) => {
                    conn.send_command(
                        "Target.createTarget",
                        json!({ "url": "chrome://newtab" }),
                        None,
                        timeout,
                    )
                    .await?
                }
            };
            let new_id = created
                .get("targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::InvalidResponse("Target.createTarget missing targetId".to_owned())
                })?
                .to_owned();
            (new_id, true)
        }
    };

    if let Ok(win_val) = conn
        .send_command(
            "Browser.getWindowForTarget",
            json!({ "targetId": target_id }),
            None,
            timeout,
        )
        .await
    {
        if let Some(window_id) = win_val.get("windowId").and_then(Value::as_i64) {
            let current_state = win_val
                .pointer("/bounds/windowState")
                .and_then(Value::as_str)
                .unwrap_or("normal");

            if current_state != "normal" {
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "windowState": "normal" }
                        }),
                        None,
                        timeout,
                    )
                    .await;
            } else if !created_new {
                // macOS reliable un-backgrounding trick for an already-open normal window:
                // minimized -> 120ms -> normal + activateTarget.
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "windowState": "minimized" }
                        }),
                        None,
                        timeout,
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "windowState": "normal" }
                        }),
                        None,
                        timeout,
                    )
                    .await;
            }
        }
    }

    conn.send_command(
        "Target.activateTarget",
        json!({ "targetId": target_id }),
        None,
        timeout,
    )
    .await?;

    #[cfg(target_os = "macos")]
    if let Some(process_pid) = pid.filter(|&p| p > 0) {
        activate_macos_process(process_pid).await;
    }

    #[cfg(not(target_os = "macos"))]
    let _ = pid;

    Ok(())
}

#[cfg(target_os = "macos")]
async fn activate_macos_process(pid: u32) {
    let script = format!(
        "tell application \"System Events\" to set frontmost of first process whose unix id is {pid} to true"
    );
    let mut cmd = tokio::process::Command::new("osascript");
    cmd.args(["-e", &script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);

    match tokio::time::timeout(Duration::from_millis(1500), cmd.status()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => {
            tracing::debug!(pid, code = ?status.code(), "osascript frontmost returned non-zero (non-fatal)");
        }
        Ok(Err(err)) => {
            tracing::debug!(pid, error = %err, "osascript frontmost failed to spawn (non-fatal)");
        }
        Err(_) => {
            tracing::debug!(pid, "osascript frontmost timed out after 1.5s (non-fatal)");
        }
    }
}

/// Consecutive `Target.getTargets` failures tolerated by the window_fit watcher (a busy browser
/// may miss a 2 s deadline) before it gives up.
const WINDOW_FIT_MAX_CONSECUTIVE_ERRORS: u32 = 5;

/// The watcher stops when the WebSocket is gone or after too many failures in a row.
fn window_fit_should_stop(err: &CdpError, consecutive_errors: u32) -> bool {
    matches!(err, CdpError::WebSocket(_)) || consecutive_errors >= WINDOW_FIT_MAX_CONSECUTIVE_ERRORS
}

/// Spawns a stealth browser-level CDP watcher (never attaches to pages!) that checks window bounds
/// every 2 seconds and shrinks the window if it exceeds `max_width x max_height`.
///
/// - Never touches `minimized` or `fullscreen` windows.
/// - Waits for 4 consecutive identical ticks in `normal` state before resizing so it never fights
///   with manual mouse dragging.
/// - Resizes immediately when `maximized` exceeds the declared screen bounds.
pub fn spawn_window_fit_watcher(
    debug_port: u16,
    max_width: u32,
    max_height: u32,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if max_width == 0 || max_height == 0 {
            return;
        }

        const POLL_INTERVAL: Duration = Duration::from_secs(2);
        const SETTLE_READS: u32 = 4;
        const CMD_TIMEOUT: Duration = Duration::from_secs(2);

        let ws_url = match fetch_cdp_version(debug_port, Duration::from_secs(2)).await {
            Ok(info) => info.web_socket_debugger_url,
            Err(err) => {
                tracing::debug!(debug_port, error = %err, "window_fit failed to fetch CDP version");
                return;
            }
        };

        let mut conn = match CdpConnection::connect(&ws_url, Duration::from_secs(3)).await {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!(debug_port, error = %err, "window_fit failed to connect browser WS");
                return;
            }
        };

        let mut last_oversized: Option<(u32, u32)> = None;
        let mut stable_ticks: u32 = 0;
        let mut give_up_size: Option<(u32, u32)> = None;
        let mut consecutive_errors: u32 = 0;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }

            let targets = match conn
                .send_command("Target.getTargets", json!({}), None, CMD_TIMEOUT)
                .await
            {
                Ok(v) => {
                    consecutive_errors = 0;
                    v
                }
                Err(err) => {
                    consecutive_errors += 1;
                    if window_fit_should_stop(&err, consecutive_errors) {
                        tracing::debug!(debug_port, error = %err, "window_fit stopped");
                        break;
                    }
                    continue;
                }
            };

            let Some(target_id) = pick_page_target_id(&targets) else {
                continue;
            };

            let win_for_target = match conn
                .send_command(
                    "Browser.getWindowForTarget",
                    json!({ "targetId": target_id }),
                    None,
                    CMD_TIMEOUT,
                )
                .await
            {
                Ok(v) => v,
                Err(_) => continue,
            };

            let Some(window_id) = win_for_target.get("windowId").and_then(Value::as_i64) else {
                continue;
            };

            let bounds_resp = match conn
                .send_command(
                    "Browser.getWindowBounds",
                    json!({ "windowId": window_id }),
                    None,
                    CMD_TIMEOUT,
                )
                .await
            {
                Ok(v) => v,
                Err(_) => continue,
            };

            let bounds = bounds_resp.get("bounds").unwrap_or(&Value::Null);
            let window_state = bounds
                .get("windowState")
                .and_then(Value::as_str)
                .unwrap_or("normal");

            if window_state == "minimized" || window_state == "fullscreen" {
                last_oversized = None;
                stable_ticks = 0;
                continue;
            }

            let width = bounds.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
            let height = bounds.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;

            if width <= max_width && height <= max_height {
                last_oversized = None;
                stable_ticks = 0;
                give_up_size = None;
                continue;
            }

            if give_up_size == Some((width, height)) {
                continue;
            }

            let target_w = width.min(max_width);
            let target_h = height.min(max_height);

            if window_state == "maximized" {
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "windowState": "normal" }
                        }),
                        None,
                        CMD_TIMEOUT,
                    )
                    .await;
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "width": target_w, "height": target_h }
                        }),
                        None,
                        CMD_TIMEOUT,
                    )
                    .await;
                last_oversized = None;
                stable_ticks = 0;
                continue;
            }

            if last_oversized == Some((width, height)) {
                stable_ticks = stable_ticks.saturating_add(1);
            } else {
                last_oversized = Some((width, height));
                stable_ticks = 1;
            }

            if stable_ticks >= SETTLE_READS {
                let _ = conn
                    .send_command(
                        "Browser.setWindowBounds",
                        json!({
                            "windowId": window_id,
                            "bounds": { "width": target_w, "height": target_h }
                        }),
                        None,
                        CMD_TIMEOUT,
                    )
                    .await;

                // Verify whether the WM actually accepted the resize to prevent infinite loops.
                if let Ok(after) = conn
                    .send_command(
                        "Browser.getWindowBounds",
                        json!({ "windowId": window_id }),
                        None,
                        CMD_TIMEOUT,
                    )
                    .await
                {
                    let aw = after
                        .pointer("/bounds/width")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32;
                    let ah = after
                        .pointer("/bounds/height")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32;
                    if aw == width && ah == height {
                        give_up_size = Some((width, height));
                    }
                }
                stable_ticks = 0;
            }
        }
    })
}

/// Captures a 23-field [`ObservedFingerprint`] inside a freshly created, isolated background tab
/// navigated to a locally fulfilled HTTPS Secure Context (`0` bytes sent to the network).
///
/// The background target is ALWAYS closed before returning, even on timeout or protocol failure.
pub async fn capture_fingerprint_via_cdp(
    debug_port: u16,
    timeout: Duration,
) -> Result<ObservedFingerprint, CdpError> {
    let deadline = Instant::now() + timeout;
    let version = fetch_cdp_version(debug_port, timeout.min(Duration::from_secs(3))).await?;
    let rem = remaining_or_timeout(deadline, "connect browser WS")?;
    let mut conn = CdpConnection::connect(&version.web_socket_debugger_url, rem).await?;

    let rem = remaining_or_timeout(deadline, "Target.createTarget")?;
    let created = conn
        .send_command(
            "Target.createTarget",
            json!({ "url": "about:blank", "background": true }),
            None,
            rem,
        )
        .await?;
    let target_id = created
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| CdpError::InvalidResponse("Target.createTarget missing targetId".to_owned()))?
        .to_owned();

    let probe_result = run_probe_in_target(&mut conn, &target_id, deadline).await;

    // Guaranteed cleanup of the background tab even if the probe timed out or errored.
    let _ = conn
        .send_command(
            "Target.closeTarget",
            json!({ "targetId": target_id }),
            None,
            Duration::from_secs(2),
        )
        .await;

    probe_result
}

async fn run_probe_in_target(
    conn: &mut CdpConnection,
    target_id: &str,
    deadline: Instant,
) -> Result<ObservedFingerprint, CdpError> {
    let rem = remaining_or_timeout(deadline, "Target.attachToTarget")?;
    let attached = conn
        .send_command(
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            None,
            rem,
        )
        .await?;
    let session_id = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CdpError::InvalidResponse("Target.attachToTarget missing sessionId".to_owned())
        })?
        .to_owned();

    let rem = remaining_or_timeout(deadline, "Fetch.enable")?;
    conn.send_command(
        "Fetch.enable",
        json!({ "patterns": [{ "urlPattern": "*" }] }),
        Some(&session_id),
        rem,
    )
    .await?;

    let rem = remaining_or_timeout(deadline, "Page.enable")?;
    conn.send_command("Page.enable", json!({}), Some(&session_id), rem)
        .await?;

    // Send Page.navigate without blocking on its response yet, because Chromium pauses the
    // document request via Fetch.requestPaused before answering Page.navigate!
    let nav_cmd_id = conn
        .send_raw_command(
            "Page.navigate",
            json!({ "url": PROBE_URL }),
            Some(&session_id),
        )
        .await?;

    let html_b64 = BASE64_STANDARD.encode(PROBE_HTML.as_bytes());
    let mut loaded = false;
    while !loaded {
        let rem = remaining_or_timeout(deadline, "waiting for probe Page.loadEventFired")?;
        let msg = conn.next_message(rem).await?;

        if msg.get("id").and_then(Value::as_u64) == Some(nav_cmd_id) {
            if let Some(err) = msg.get("error") {
                return Err(CdpError::Protocol {
                    method: "Page.navigate".to_owned(),
                    message: err.to_string(),
                });
            }
            continue;
        }

        let msg_session = msg.get("sessionId").and_then(Value::as_str);
        if msg_session != Some(session_id.as_str()) {
            continue;
        }

        match msg.get("method").and_then(Value::as_str) {
            Some("Fetch.requestPaused") => {
                handle_probe_fetch_paused(conn, &session_id, &msg, &html_b64).await?;
            }
            Some("Page.loadEventFired") => {
                loaded = true;
            }
            _ => {}
        }
    }

    // Evaluate the 23-field fingerprint probe JS while continuing to abort any stray Fetch requests.
    let eval_cmd_id = conn
        .send_raw_command(
            "Runtime.evaluate",
            json!({
                "expression": FINGERPRINT_PROBE_JS,
                "awaitPromise": true,
                "returnByValue": true
            }),
            Some(&session_id),
        )
        .await?;

    let eval_result = loop {
        let rem = remaining_or_timeout(deadline, "Runtime.evaluate fingerprint probe")?;
        let msg = conn.next_message(rem).await?;

        if msg.get("id").and_then(Value::as_u64) == Some(eval_cmd_id) {
            if let Some(err) = msg.get("error") {
                return Err(CdpError::Protocol {
                    method: "Runtime.evaluate".to_owned(),
                    message: err.to_string(),
                });
            }
            break msg.get("result").cloned().unwrap_or(Value::Null);
        }

        if msg.get("sessionId").and_then(Value::as_str) == Some(session_id.as_str())
            && msg.get("method").and_then(Value::as_str) == Some("Fetch.requestPaused")
        {
            handle_probe_fetch_paused(conn, &session_id, &msg, &html_b64).await?;
        }
    };

    if let Some(exc) = eval_result.get("exceptionDetails") {
        return Err(CdpError::Protocol {
            method: "Runtime.evaluate".to_owned(),
            message: exc.to_string(),
        });
    }

    let value = eval_result
        .pointer("/result/value")
        .cloned()
        .ok_or_else(|| {
            CdpError::InvalidResponse("Runtime.evaluate did not return a JSON value".to_owned())
        })?;

    parse_observed_fingerprint(&value)
}

async fn handle_probe_fetch_paused(
    conn: &mut CdpConnection,
    session_id: &str,
    event: &Value,
    html_b64: &str,
) -> Result<(), CdpError> {
    let Some(request_id) = event
        .pointer("/params/requestId")
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    let req_url = event
        .pointer("/params/request/url")
        .and_then(Value::as_str)
        .unwrap_or("");

    if req_url.starts_with(PROBE_ORIGIN) {
        let _ = conn
            .send_raw_command(
                "Fetch.fulfillRequest",
                json!({
                    "requestId": request_id,
                    "responseCode": 200,
                    "responseHeaders": [
                        { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                    ],
                    "body": html_b64
                }),
                Some(session_id),
            )
            .await?;
    } else {
        let _ = conn
            .send_raw_command(
                "Fetch.failRequest",
                json!({
                    "requestId": request_id,
                    "errorReason": "Aborted"
                }),
                Some(session_id),
            )
            .await?;
    }

    Ok(())
}

/// Queries Chromium's browser-level `Browser.getHistograms` and returns the `sum` of the
/// exact histogram named `histogram_name` (or `None` if Chromium has not recorded it).
pub async fn get_browser_histogram_sum(
    debug_port: u16,
    histogram_name: &str,
) -> Result<Option<i64>, CdpError> {
    let timeout = Duration::from_secs(5);
    let version = fetch_cdp_version(debug_port, Duration::from_secs(2)).await?;
    let mut conn = CdpConnection::connect(&version.web_socket_debugger_url, timeout).await?;

    let result = conn
        .send_command(
            "Browser.getHistograms",
            json!({ "query": histogram_name }),
            None,
            timeout,
        )
        .await?;

    let histograms = result
        .get("histograms")
        .and_then(Value::as_array)
        .ok_or_else(|| CdpError::InvalidResponse("missing histograms array".to_owned()))?;

    for entry in histograms {
        if entry.get("name").and_then(Value::as_str) == Some(histogram_name) {
            return Ok(entry.get("sum").and_then(Value::as_i64));
        }
    }

    Ok(None)
}

// ============================================================================
// Internal WebSocket Connection & Parsing Helpers
// ============================================================================

struct CdpConnection {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    buffered_events: VecDeque<Value>,
}

impl CdpConnection {
    async fn connect(ws_url: &str, timeout: Duration) -> Result<Self, CdpError> {
        let (ws, _) = tokio::time::timeout(timeout, connect_async(ws_url))
            .await
            .map_err(|_| CdpError::Timeout(format!("WS connect to {ws_url}")))?
            .map_err(|e| CdpError::WebSocket(e.to_string()))?;

        Ok(Self {
            ws,
            next_id: 1,
            buffered_events: VecDeque::new(),
        })
    }

    async fn send_raw_command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CdpError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            payload["sessionId"] = Value::String(sid.to_owned());
        }

        self.ws
            .send(Message::Text(payload.to_string().into()))
            .await
            .map_err(|e| CdpError::WebSocket(e.to_string()))?;

        Ok(id)
    }

    async fn send_command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        let id = self.send_raw_command(method, params, session_id).await?;
        let deadline = Instant::now() + timeout;

        loop {
            let rem = remaining_or_timeout(deadline, method)?;
            let msg = self.read_socket_json(rem).await?;

            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = msg.get("error") {
                    return Err(CdpError::Protocol {
                        method: method.to_owned(),
                        message: err.to_string(),
                    });
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }

            if msg.get("method").is_some() {
                self.buffered_events.push_back(msg);
            }
        }
    }

    async fn next_message(&mut self, timeout: Duration) -> Result<Value, CdpError> {
        if let Some(ev) = self.buffered_events.pop_front() {
            return Ok(ev);
        }
        self.read_socket_json(timeout).await
    }

    async fn read_socket_json(&mut self, timeout: Duration) -> Result<Value, CdpError> {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = remaining_or_timeout(deadline, "WS read")?;
            let frame = tokio::time::timeout(rem, self.ws.next())
                .await
                .map_err(|_| CdpError::Timeout("WS read timed out".to_owned()))?;

            match frame {
                Some(Ok(Message::Text(text))) => {
                    let parsed: Value = serde_json::from_str(text.as_ref())?;
                    return Ok(parsed);
                }
                Some(Ok(Message::Binary(bin))) => {
                    let parsed: Value = serde_json::from_slice(&bin)?;
                    return Ok(parsed);
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = self.ws.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    return Err(CdpError::WebSocket("CDP WebSocket closed".to_owned()));
                }
                Some(Err(err)) => {
                    return Err(CdpError::WebSocket(err.to_string()));
                }
            }
        }
    }
}

fn remaining_or_timeout(deadline: Instant, context: &str) -> Result<Duration, CdpError> {
    let now = Instant::now();
    if now >= deadline {
        Err(CdpError::Timeout(context.to_owned()))
    } else {
        Ok(deadline.saturating_duration_since(now))
    }
}

fn pick_page_target_id(targets_result: &Value) -> Option<String> {
    let infos = targets_result.get("targetInfos")?.as_array()?;
    let page = infos
        .iter()
        .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))?;
    page.get("targetId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn parse_observed_fingerprint(val: &Value) -> Result<ObservedFingerprint, CdpError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CdpError::InvalidResponse("probe result is not a JSON object".to_owned()))?;

    let parse_brands = |key: &str| -> Vec<UaChBrand> {
        obj.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let brand = item.get("brand")?.as_str()?.to_owned();
                        let version = item.get("version")?.as_str()?.to_owned();
                        Some(UaChBrand { brand, version })
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    let languages = obj
        .get("languages")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let errors = obj
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Ok(ObservedFingerprint {
        ua: opt_str(obj, "ua"),
        chrome: opt_str(obj, "chrome"),
        platform: opt_str(obj, "platform"),
        language: opt_str(obj, "language"),
        languages,
        timezone: opt_str(obj, "timezone"),
        hardware_concurrency: obj
            .get("hardwareConcurrency")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        device_memory: obj.get("deviceMemory").and_then(Value::as_f64),
        webgl_vendor: opt_str(obj, "webglVendor"),
        webgl_renderer: opt_str(obj, "webglRenderer"),
        canvas: opt_str(obj, "canvas"),
        audio: opt_str(obj, "audio"),
        screen: opt_str(obj, "screen"),
        available_screen: opt_str(obj, "availableScreen"),
        color_depth: obj
            .get("colorDepth")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        device_pixel_ratio: obj.get("devicePixelRatio").and_then(Value::as_f64),
        ua_ch_platform: opt_str(obj, "uaChPlatform"),
        ua_ch_platform_version: opt_str(obj, "uaChPlatformVersion"),
        ua_ch_brands: parse_brands("uaChBrands"),
        ua_ch_full_version_list: parse_brands("uaChFullVersionList"),
        webrtc: opt_str(obj, "webrtc"),
        webdriver: obj.get("webdriver").and_then(Value::as_bool),
        geolocation: opt_str(obj, "geolocation"),
        captured_at: obj
            .get("capturedAt")
            .and_then(Value::as_i64)
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
        errors,
    })
}

fn opt_str(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

const FINGERPRINT_PROBE_JS: &str = r#"(async () => {
  const errors = [];
  const toHex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  const sha256Bytes = async (u8) => {
    const digest = await crypto.subtle.digest('SHA-256', u8);
    return toHex(digest);
  };
  const sha256Text = async (str) => sha256Bytes(new TextEncoder().encode(str));

  const ua = navigator.userAgent || null;
  let chrome = null;
  if (ua) {
    const m = ua.match(/Chrome\/([0-9.]+)/);
    if (m) chrome = m[1];
  }

  let timezone = null;
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch (e) {
    errors.push('timezone:' + String(e));
  }

  // Canvas 240x60 SHA-256
  let canvasHash = null;
  try {
    const c = document.createElement('canvas');
    c.width = 240;
    c.height = 60;
    const ctx = c.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#f6f7f9';
      ctx.fillRect(0, 0, 240, 60);
      ctx.fillStyle = '#069';
      ctx.fillRect(10, 8, 80, 22);
      ctx.fillStyle = '#112233';
      ctx.font = '14px sans-serif';
      ctx.fillText('AntiDebrowser fp 🎨 012345', 8, 42);
      ctx.strokeStyle = 'rgba(102, 204, 0, 0.7)';
      ctx.beginPath();
      ctx.arc(200, 30, 18, 0, Math.PI * 2);
      ctx.stroke();
      canvasHash = await sha256Text(c.toDataURL('image/png'));
    }
  } catch (e) {
    errors.push('canvas:' + String(e));
  }

  // Audio OfflineAudioContext SHA-256
  let audioHash = null;
  try {
    const AudioCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (AudioCtx) {
      const ctx = new AudioCtx(1, 5000, 44100);
      const osc = ctx.createOscillator();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(10000, ctx.currentTime);
      const comp = ctx.createDynamicsCompressor();
      comp.threshold.setValueAtTime(-50, ctx.currentTime);
      comp.knee.setValueAtTime(40, ctx.currentTime);
      comp.ratio.setValueAtTime(12, ctx.currentTime);
      comp.attack.setValueAtTime(0, ctx.currentTime);
      comp.release.setValueAtTime(0.25, ctx.currentTime);
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      const rendered = await ctx.startRendering();
      const ch = rendered.getChannelData(0);
      const slice = new Float32Array(ch.subarray(0, Math.min(1000, ch.length)));
      audioHash = await sha256Bytes(new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength));
    }
  } catch (e) {
    errors.push('audio:' + String(e));
  }

  // WebGL vendor / renderer
  let webglVendor = null;
  let webglRenderer = null;
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl2') || c.getContext('webgl') || c.getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        webglVendor = gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || null;
        webglRenderer = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || null;
      } else {
        webglVendor = gl.getParameter(gl.VENDOR) || null;
        webglRenderer = gl.getParameter(gl.RENDERER) || null;
      }
    }
  } catch (e) {
    errors.push('webgl:' + String(e));
  }

  // User-Agent Client Hints
  let uaChPlatform = null;
  let uaChPlatformVersion = null;
  let uaChBrands = [];
  let uaChFullVersionList = [];
  try {
    if (navigator.userAgentData) {
      uaChPlatform = navigator.userAgentData.platform || null;
      if (Array.isArray(navigator.userAgentData.brands)) {
        uaChBrands = navigator.userAgentData.brands.map((b) => ({
          brand: String(b.brand || ''),
          version: String(b.version || ''),
        }));
      }
      if (typeof navigator.userAgentData.getHighEntropyValues === 'function') {
        const hi = await navigator.userAgentData.getHighEntropyValues([
          'platform',
          'platformVersion',
          'fullVersionList',
        ]);
        if (hi.platform) uaChPlatform = hi.platform;
        if (hi.platformVersion) uaChPlatformVersion = hi.platformVersion;
        if (Array.isArray(hi.fullVersionList)) {
          uaChFullVersionList = hi.fullVersionList.map((b) => ({
            brand: String(b.brand || ''),
            version: String(b.version || ''),
          }));
        }
      }
    }
  } catch (e) {
    errors.push('uaCh:' + String(e));
  }

  // Geolocation (strictly without triggering permission prompt)
  let geolocation = null;
  try {
    if (navigator.permissions && navigator.geolocation) {
      const perm = await navigator.permissions.query({ name: 'geolocation' });
      if (perm && perm.state === 'granted') {
        geolocation = await new Promise((resolve) => {
          const timer = setTimeout(() => resolve(null), 150);
          navigator.geolocation.getCurrentPosition(
            (pos) => {
              clearTimeout(timer);
              resolve(`${pos.coords.latitude.toFixed(4)},${pos.coords.longitude.toFixed(4)}`);
            },
            () => {
              clearTimeout(timer);
              resolve(null);
            },
            { timeout: 120, maximumAge: 60000 }
          );
        });
      }
    }
  } catch (_) {}

  // WebRTC local ICE probe (no external STUN traffic)
  let webrtc = 'unavailable';
  try {
    if (typeof RTCPeerConnection !== 'undefined') {
      webrtc = await new Promise((resolve) => {
        const pc = new RTCPeerConnection({ iceServers: [] });
        const candidates = [];
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          try { pc.close(); } catch (_) {}
          resolve(candidates.length > 0 ? candidates.join(';') : 'none');
        };
        const timer = setTimeout(finish, 250);
        pc.onicecandidate = (ev) => {
          if (ev.candidate && ev.candidate.candidate) {
            candidates.push(ev.candidate.candidate);
          } else {
            clearTimeout(timer);
            finish();
          }
        };
        pc.createDataChannel('probe');
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .catch(() => {
            clearTimeout(timer);
            finish();
          });
      });
    }
  } catch (e) {
    webrtc = 'blocked';
    errors.push('webrtc:' + String(e));
  }

  return {
    ua,
    chrome,
    platform: navigator.platform || null,
    language: navigator.language || null,
    languages: Array.isArray(navigator.languages) ? Array.from(navigator.languages) : [],
    timezone,
    hardwareConcurrency: typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null,
    deviceMemory: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
    webglVendor,
    webglRenderer,
    canvas: canvasHash,
    audio: audioHash,
    screen: `${screen.width}x${screen.height}`,
    availableScreen: `${screen.availWidth}x${screen.availHeight}`,
    colorDepth: typeof screen.colorDepth === 'number' ? screen.colorDepth : null,
    devicePixelRatio: typeof window.devicePixelRatio === 'number' ? window.devicePixelRatio : null,
    uaChPlatform,
    uaChPlatformVersion,
    uaChBrands,
    uaChFullVersionList,
    webrtc,
    webdriver: Boolean(navigator.webdriver),
    geolocation,
    capturedAt: Date.now(),
    errors,
  };
})()"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_observed_fingerprint_maps_all_fields_cleanly() {
        let raw = json!({
            "ua": "Mozilla/5.0 Chrome/136.0.0.0",
            "chrome": "136.0.0.0",
            "platform": "MacIntel",
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "Asia/Singapore",
            "hardwareConcurrency": 8,
            "deviceMemory": 8,
            "webglVendor": "Google Inc. (Apple)",
            "webglRenderer": "ANGLE (Apple, Apple M1)",
            "canvas": "abcd1234",
            "audio": "ef567890",
            "screen": "1440x900",
            "availableScreen": "1440x875",
            "colorDepth": 24,
            "devicePixelRatio": 2.0,
            "uaChPlatform": "macOS",
            "uaChPlatformVersion": "15.2.0",
            "uaChBrands": [{"brand": "Chromium", "version": "136"}],
            "uaChFullVersionList": [{"brand": "Chromium", "version": "136.0.0.0"}],
            "webrtc": "none",
            "webdriver": false,
            "geolocation": null,
            "capturedAt": 1700000000000i64,
            "errors": []
        });

        let parsed = parse_observed_fingerprint(&raw).expect("parse observed fp");
        assert_eq!(parsed.platform.as_deref(), Some("MacIntel"));
        assert_eq!(parsed.timezone.as_deref(), Some("Asia/Singapore"));
        assert_eq!(parsed.hardware_concurrency, Some(8));
        assert_eq!(parsed.webdriver, Some(false));
        assert_eq!(parsed.screen.as_deref(), Some("1440x900"));
        assert_eq!(parsed.ua_ch_brands.len(), 1);
        assert_eq!(parsed.ua_ch_full_version_list.len(), 1);
    }

    #[tokio::test]
    async fn wait_for_cdp_ready_exits_immediately_when_process_dies() {
        let mut calls = 0;
        let err = wait_for_cdp_ready(59_991, Duration::from_secs(10), || {
            calls += 1;
            false
        })
        .await
        .unwrap_err();
        assert!(matches!(err, CdpError::ProcessExited));
        assert_eq!(calls, 1);
    }

    #[test]
    fn pick_page_target_id_ignores_empty_and_non_page_targets() {
        assert_eq!(pick_page_target_id(&json!({ "targetInfos": [] })), None);
        assert_eq!(
            pick_page_target_id(&json!({
                "targetInfos": [
                    { "targetId": "sw-1", "type": "service_worker", "url": "chrome-extension://abc/bg.js" },
                    { "targetId": "other-1", "type": "other", "url": "" }
                ]
            })),
            None
        );
        assert_eq!(
            pick_page_target_id(&json!({
                "targetInfos": [
                    { "targetId": "sw-1", "type": "service_worker", "url": "chrome-extension://abc/bg.js" },
                    { "targetId": "page-42", "type": "page", "url": "chrome://newtab/" }
                ]
            })),
            Some("page-42".to_owned())
        );
    }

    #[test]
    fn window_fit_survives_transient_timeouts_but_stops_on_closed_socket() {
        let timeout = CdpError::Timeout("Target.getTargets".to_owned());
        for n in 1..WINDOW_FIT_MAX_CONSECUTIVE_ERRORS {
            assert!(!window_fit_should_stop(&timeout, n), "timeout #{n} must be retried");
        }
        assert!(window_fit_should_stop(&timeout, WINDOW_FIT_MAX_CONSECUTIVE_ERRORS));
        let closed = CdpError::WebSocket("CDP WebSocket closed".to_owned());
        assert!(window_fit_should_stop(&closed, 1));
    }
}
