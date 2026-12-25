//! Lightweight raw Chrome DevTools Protocol (CDP) client built on `tokio-tungstenite`.
//! Keeps CDP hygiene strict: never attaches `Runtime.enable` to user tabs, runs `window_fit`
//! over the browser-level WebSocket, and captures fingerprints in an isolated background tab
//! fulfilled locally via `Fetch.fulfillRequest` (0 bytes of external traffic).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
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

use crate::credentials::{origin_matches_pattern, parse_origin_pattern_spec};
use crate::models::{CredentialFillMode, CredentialFillResult, CredentialRecord, ObservedFingerprint, UaChBrand};
use crate::session_restore::{
    normalize_url_for_dedup, SavedSession, SavedWindow, MAX_ANCHOR_URLS,
    MAX_PROTOCOL_ERROR_ATTEMPTS, MAX_RESTORED_TABS, MAX_RESTORED_WINDOWS,
};

const PROBE_ORIGIN: &str = "https://fingerprint.antidebrowser.invalid/";
const PROBE_URL: &str = "https://fingerprint.antidebrowser.invalid/?probe=1";
const PROBE_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Probe</title></head><body></body></html>";
const WINDOW_FIT_MAX_CONSECUTIVE_ERRORS: u32 = 5;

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
    #[error("origin mismatch: page URL '{actual_url}' does not match credential pattern '{origin_pattern}'")]
    OriginMismatch { actual_url: String, origin_pattern: String },
    #[error("CDP target not found: {0}")]
    TargetNotFound(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpVersionInfo {
    #[serde(rename = "Browser", alias = "browser")]
    pub browser: String,
    #[serde(rename = "webSocketDebuggerUrl", alias = "web_socket_debugger_url")]
    pub web_socket_debugger_url: String,
    #[serde(rename = "User-Agent", alias = "user_agent", default)]
    pub user_agent: Option<String>,
}

/// Strictly validates that `webSocketDebuggerUrl` uses `ws://`, a literal loopback IP (`127.0.0.1` or `::1`),
/// no credentials, and the exact expected `debug_port`.
pub fn validate_cdp_ws_url(raw_url: &str, expected_port: u16) -> Result<url::Url, CdpError> {
    let parsed = url::Url::parse(raw_url.trim())
        .map_err(|e| CdpError::InvalidResponse(format!("invalid webSocketDebuggerUrl '{raw_url}': {e}")))?;
    if parsed.scheme() != "ws" {
        return Err(CdpError::InvalidResponse(format!("disallowed webSocketDebuggerUrl scheme '{}'", parsed.scheme())));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CdpError::InvalidResponse("webSocketDebuggerUrl must not contain userinfo".into()));
    }
    let is_loopback_ip = matches!(
        parsed.host(),
        Some(url::Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST
    ) || matches!(
        parsed.host(),
        Some(url::Host::Ipv6(ip)) if ip == std::net::Ipv6Addr::LOCALHOST
    );
    if !is_loopback_ip {
        return Err(CdpError::InvalidResponse(format!("non-loopback host in webSocketDebuggerUrl: {:?}", parsed.host_str())));
    }
    if parsed.port() != Some(expected_port) {
        return Err(CdpError::InvalidResponse(format!(
            "webSocketDebuggerUrl port {:?} does not match expected debug_port {expected_port}",
            parsed.port()
        )));
    }
    Ok(parsed)
}

/// Fetches `http://127.0.0.1:<debug_port>/json/version` bypassing any system proxy.
pub async fn fetch_cdp_version(debug_port: u16, timeout: Duration) -> Result<CdpVersionInfo, CdpError> {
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
        return Err(CdpError::Http(format!("GET {url} returned HTTP {}", resp.status())));
    }
    let info: CdpVersionInfo = tokio::time::timeout(timeout, resp.json())
        .await
        .map_err(|_| CdpError::Timeout(format!("reading JSON from {url}")))?
        .map_err(|e| CdpError::InvalidResponse(e.to_string()))?;
    validate_cdp_ws_url(&info.web_socket_debugger_url, debug_port)?;
    Ok(info)
}

/// Polls `/json/version` every 200ms (800ms cap) until ready, `check_alive` returns `false`, or timeout.
pub async fn wait_for_cdp_ready(
    debug_port: u16,
    total_timeout: Duration,
    mut check_alive: impl FnMut() -> bool,
) -> Result<CdpVersionInfo, CdpError> {
    let deadline = Instant::now() + total_timeout;
    let err_to = || CdpError::Timeout(format!("CDP on 127.0.0.1:{debug_port} did not become ready within {total_timeout:?}"));
    loop {
        if !check_alive() {
            return Err(CdpError::ProcessExited);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(err_to());
        }
        if let Ok(info) = fetch_cdp_version(debug_port, rem.min(Duration::from_millis(800))).await {
            return Ok(info);
        }
        if !check_alive() {
            return Err(CdpError::ProcessExited);
        }
        let rem_after = deadline.saturating_duration_since(Instant::now());
        if rem_after.is_zero() {
            return Err(err_to());
        }
        tokio::time::sleep(Duration::from_millis(200).min(rem_after)).await;
    }
}

/// Gracefully closes a running Chromium instance via browser-level CDP `Browser.close`.
pub async fn graceful_browser_close(debug_port: u16, timeout: Duration) -> Result<(), CdpError> {
    let deadline = Instant::now() + timeout;
    let mut conn = CdpConnection::connect_port(debug_port, timeout.min(Duration::from_millis(1500)), deadline).await?;
    match conn.call("Browser.close", json!({}), None, deadline).await {
        Ok(_) | Err(CdpError::WebSocket(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Result of restoring a saved session via CDP.
/// `pending` holds the exact remainder of windows/tabs that could not be opened due to a
/// CDP transport disconnect, timeout, cancellation, protocol error (within retry limit),
/// or single-launch batch limit so the next launch can finish restoring them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionRestoreOutcome {
    pub pending: SavedSession,
}

const MANUAL_RESTORE_STABILIZE_MAX: Duration = Duration::from_millis(3000);
const MANUAL_RESTORE_STABILIZE_POLL: Duration = Duration::from_millis(200);
const RESTORE_YIELD_BATCH_SIZE: usize = 25;
const MASS_PROTOCOL_ERROR_THRESHOLD: usize = 2;

/// Strips path, query string, fragment, and credentials from a URL so logs only expose `scheme://host`.
pub(crate) fn redact_url_for_log(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) if !host.is_empty() => format!("{}://{host}", parsed.scheme()),
            _ => format!("{}://<redacted>", parsed.scheme()),
        },
        Err(_) => "<redacted-url>".to_owned(),
    }
}

#[derive(Debug, Clone, Copy)]
enum RestoreMode {
    BackgroundWindow,
    ManualExistingWindow { stabilize_max: Duration },
}

/// Spawns a long-lived background watcher that connects to the browser-level CDP WebSocket,
/// enables `Target.setAutoAttach({ autoAttach: true, waitForDebuggerOnStart: false, flatten: true })`
/// (without `Runtime.enable`), applies `Emulation.setGeolocationOverride` to all current and newly
/// created non-DevTools page targets, and keeps the flattened sessions alive so Chromium does not
/// reset the override on detach. Stops cleanly when `cancel_token` is cancelled.
pub fn spawn_geolocation_watcher(
    debug_port: u16,
    latitude: f64,
    longitude: f64,
    accuracy: f64,
    cancel_token: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let safe_accuracy = if accuracy.is_finite() && accuracy > 0.0 {
        accuracy
    } else {
        35.0
    };
    tokio::spawn(async move {
        let mut consecutive_connect_failures = 0u32;
        while !cancel_token.is_cancelled() {
            let connect_deadline = Instant::now() + Duration::from_secs(5);
            let conn_res = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => break,
                res = CdpConnection::connect_port(debug_port, Duration::from_secs(2), connect_deadline) => res,
            };
            let mut conn = match conn_res {
                Ok(c) => {
                    consecutive_connect_failures = 0;
                    c
                }
                Err(err) => {
                    consecutive_connect_failures += 1;
                    tracing::debug!(
                        debug_port,
                        attempt = consecutive_connect_failures,
                        error = %err,
                        "geolocation watcher failed to connect to CDP"
                    );
                    if consecutive_connect_failures >= 5 {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                    }
                }
            };

            let init_deadline = Instant::now() + Duration::from_secs(5);
            let auto_attach_res = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => break,
                res = conn.call(
                    "Target.setAutoAttach",
                    json!({
                        "autoAttach": true,
                        "waitForDebuggerOnStart": false,
                        "flatten": true,
                    }),
                    None,
                    init_deadline,
                ) => res,
            };
            if let Err(err) = auto_attach_res {
                tracing::debug!(
                    debug_port,
                    error = %err,
                    "geolocation watcher Target.setAutoAttach failed"
                );
                tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            }

            let mut applied_sessions: HashSet<String> = HashSet::new();
            let mut attached_targets: HashSet<String> = HashSet::new();

            // Drain any Target.attachedToTarget events buffered during Target.setAutoAttach.
            let mut buffered_failed = false;
            let mut buffered = std::mem::take(&mut conn.buffered_events);
            while let Some(ev) = buffered.pop_front() {
                if handle_geo_watcher_event(
                    &mut conn,
                    &ev,
                    latitude,
                    longitude,
                    safe_accuracy,
                    &mut applied_sessions,
                    &mut attached_targets,
                )
                .await
                .is_err()
                {
                    buffered_failed = true;
                    break;
                }
            }
            if buffered_failed {
                if !cancel_token.is_cancelled() {
                    tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                    }
                }
                break;
            }

            // Also attach any already-open non-DevTools page targets not yet reported by setAutoAttach.
            let targets_deadline = Instant::now() + Duration::from_secs(5);
            let targets_res = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => break,
                res = conn.call("Target.getTargets", json!({}), None, targets_deadline) => res,
            };
            if let Ok(targets) = targets_res {
                for (target_id, _) in list_non_devtools_pages(&targets) {
                    if attached_targets.contains(&target_id) {
                        continue;
                    }
                    let attach_deadline = Instant::now() + Duration::from_secs(5);
                    let attached = tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => break,
                        res = conn.call(
                            "Target.attachToTarget",
                            json!({ "targetId": target_id, "flatten": true }),
                            None,
                            attach_deadline,
                        ) => res,
                    };
                    if let Ok(val) = attached {
                        if let Some(sid) = val.get("sessionId").and_then(Value::as_str) {
                            attached_targets.insert(target_id);
                            if applied_sessions.insert(sid.to_owned()) {
                                let _ = conn
                                    .send_raw_command(
                                        "Emulation.setGeolocationOverride",
                                        json!({
                                            "latitude": latitude,
                                            "longitude": longitude,
                                            "accuracy": safe_accuracy,
                                        }),
                                        Some(sid),
                                    )
                                    .await;
                            }
                        }
                    }
                }
            }

            // Stay attached and listen for newly created page targets until cancelled or socket closes.
            while !cancel_token.is_cancelled() {
                let msg = tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => break,
                    res = conn.next_message(Duration::from_secs(60)) => res,
                };
                match msg {
                    Ok(ev) => {
                        if handle_geo_watcher_event(
                            &mut conn,
                            &ev,
                            latitude,
                            longitude,
                            safe_accuracy,
                            &mut applied_sessions,
                            &mut attached_targets,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(CdpError::Timeout(_)) => continue,
                    Err(_) => break,
                }
            }

            if !cancel_token.is_cancelled() {
                tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
        }
    })
}

async fn handle_geo_watcher_event(
    conn: &mut CdpConnection,
    ev: &Value,
    latitude: f64,
    longitude: f64,
    accuracy: f64,
    applied_sessions: &mut HashSet<String>,
    attached_targets: &mut HashSet<String>,
) -> Result<(), CdpError> {
    let method = ev.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "Target.attachedToTarget" => {
            let params = ev.get("params");
            let session_id = params.and_then(|p| p.get("sessionId")).and_then(Value::as_str);
            let target_info = params.and_then(|p| p.get("targetInfo"));
            let target_type = target_info.and_then(|t| t.get("type")).and_then(Value::as_str);
            let target_url = target_info.and_then(|t| t.get("url")).and_then(Value::as_str).unwrap_or("");
            let target_id = target_info.and_then(|t| t.get("targetId")).and_then(Value::as_str);
            if target_type == Some("page") && !target_url.starts_with("devtools://") {
                if let Some(tid) = target_id {
                    attached_targets.insert(tid.to_owned());
                }
                if let Some(sid) = session_id {
                    if applied_sessions.insert(sid.to_owned()) {
                        conn.send_raw_command(
                            "Emulation.setGeolocationOverride",
                            json!({
                                "latitude": latitude,
                                "longitude": longitude,
                                "accuracy": accuracy,
                            }),
                            Some(sid),
                        )
                        .await?;
                    }
                }
            } else if let Some(sid) = session_id {
                // Immediately detach non-page / DevTools targets (workers, service workers, etc.)
                // so we never accumulate leaked sessions.
                conn.send_raw_command(
                    "Target.detachFromTarget",
                    json!({ "sessionId": sid }),
                    None,
                )
                .await?;
            }
        }
        "Target.detachedFromTarget" => {
            if let Some(sid) = ev.pointer("/params/sessionId").and_then(Value::as_str) {
                applied_sessions.remove(sid);
            }
            if let Some(tid) = ev.pointer("/params/targetId").and_then(Value::as_str) {
                attached_targets.remove(tid);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Applies `Emulation.setGeolocationOverride` across all open non-DevTools page targets
/// on `debug_port` so `navigator.geolocation` returns profile coordinates even on patched
/// Chromium runtimes where no JS injection is loaded.
pub async fn apply_geolocation_override_via_cdp(
    debug_port: u16,
    latitude: f64,
    longitude: f64,
    accuracy: f64,
    timeout: Duration,
) -> Result<usize, CdpError> {
    let deadline = Instant::now() + timeout;
    let mut conn = CdpConnection::connect_port(debug_port, timeout.min(Duration::from_secs(2)), deadline).await?;
    let targets = conn.call("Target.getTargets", json!({}), None, deadline).await?;
    let pages = list_non_devtools_pages(&targets);
    let safe_accuracy = if accuracy.is_finite() && accuracy > 0.0 { accuracy } else { 35.0 };
    let mut applied = 0usize;
    for (target_id, _) in pages {
        let Ok(attached) = conn
            .call("Target.attachToTarget", json!({ "targetId": target_id, "flatten": true }), None, deadline)
            .await
        else {
            continue;
        };
        let Some(sid) = attached.get("sessionId").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        let set_res = conn
            .call(
                "Emulation.setGeolocationOverride",
                json!({
                    "latitude": latitude,
                    "longitude": longitude,
                    "accuracy": safe_accuracy,
                }),
                Some(&sid),
                deadline,
            )
            .await;
        if set_res.is_ok() {
            applied += 1;
        }
        let _ = conn.call("Target.detachFromTarget", json!({ "sessionId": sid }), None, deadline).await;
    }
    Ok(applied)
}

/// Ensures a Chromium instance launched with `--no-startup-window` has background page windows
/// without stealing OS focus, restoring `saved_session` tabs (up to batch limits, returning any
/// overflow/interrupted remainder in `pending`) or falling back to a single `about:blank` window.
pub async fn ensure_background_window_via_cdp(
    debug_port: u16,
    saved_session: &SavedSession,
    timeout: Duration,
    cancel: CancellationToken,
) -> Result<SessionRestoreOutcome, CdpError> {
    restore_session_via_cdp_inner(
        debug_port,
        saved_session,
        timeout,
        cancel,
        RestoreMode::BackgroundWindow,
    )
    .await
}

/// Replays leftover pending tabs during a manual (foreground) launch into the user's existing
/// Chromium window without `newWindow: true`, waiting briefly for `--restore-last-session` to
/// populate tabs and NEVER closing any existing `about:blank` or loading user tabs.
pub async fn restore_pending_tabs_in_existing_window(
    debug_port: u16,
    saved_session: &SavedSession,
    timeout: Duration,
    cancel: CancellationToken,
) -> Result<SessionRestoreOutcome, CdpError> {
    restore_session_via_cdp_inner(
        debug_port,
        saved_session,
        timeout,
        cancel,
        RestoreMode::ManualExistingWindow {
            stabilize_max: MANUAL_RESTORE_STABILIZE_MAX,
        },
    )
    .await
}

async fn cdp_call_cancellable(
    conn: &mut CdpConnection,
    method: &str,
    params: Value,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Option<Result<Value, CdpError>> {
    if cancel.is_cancelled() {
        return None;
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        res = conn.call(method, params, None, deadline) => Some(res),
    }
}

async fn wait_for_manual_targets_stabilized(
    conn: &mut CdpConnection,
    deadline: Instant,
    stabilize_max: Duration,
    cancel: &CancellationToken,
) -> Option<Result<Vec<(String, String)>, CdpError>> {
    let stabilize_deadline = Instant::now() + stabilize_max;
    let mut last_non_blank: Option<Vec<String>> = None;
    let mut last_non_blank_count: usize = 0;
    let mut stable_non_growing_polls: u32 = 0;

    loop {
        let targets = match cdp_call_cancellable(conn, "Target.getTargets", json!({}), deadline, cancel).await {
            Some(Ok(v)) => v,
            Some(Err(err)) => return Some(Err(err)),
            None => return None,
        };
        let pages = list_non_devtools_pages(&targets);
        let mut non_blank: Vec<String> = pages
            .iter()
            .filter(|(_, url)| !is_blank_placeholder_url(url))
            .map(|(_, url)| normalize_url_for_dedup(url))
            .collect();
        non_blank.sort();

        let has_blank = pages.iter().any(|(_, url)| is_blank_placeholder_url(url));
        if non_blank.is_empty() || has_blank {
            stable_non_growing_polls = 0;
            last_non_blank_count = 0;
            last_non_blank = None;
        } else if last_non_blank_count > 0
            && non_blank.len() <= last_non_blank_count
            && last_non_blank.as_ref() == Some(&non_blank)
        {
            stable_non_growing_polls = stable_non_growing_polls.saturating_add(1);
        } else {
            stable_non_growing_polls = 0;
            last_non_blank_count = non_blank.len();
            last_non_blank = Some(non_blank);
        }

        if stable_non_growing_polls >= 2
            || Instant::now() >= stabilize_deadline
            || Instant::now() >= deadline
        {
            return Some(Ok(pages));
        }

        let wait_until = stabilize_deadline.min(deadline);
        let sleep_dur = wait_until
            .saturating_duration_since(Instant::now())
            .min(MANUAL_RESTORE_STABILIZE_POLL);
        if sleep_dur.is_zero() {
            return Some(Ok(pages));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

async fn restore_session_via_cdp_inner(
    debug_port: u16,
    saved_session: &SavedSession,
    timeout: Duration,
    cancel: CancellationToken,
    mode: RestoreMode,
) -> Result<SessionRestoreOutcome, CdpError> {
    let is_manual = matches!(mode, RestoreMode::ManualExistingWindow { .. });
    if is_manual && saved_session.is_empty() {
        return Ok(SessionRestoreOutcome::default());
    }
    if cancel.is_cancelled() {
        return Ok(SessionRestoreOutcome {
            pending: saved_session.clone(),
        });
    }

    let deadline = Instant::now() + timeout;
    let mut conn = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Ok(SessionRestoreOutcome { pending: saved_session.clone() });
        }
        res = CdpConnection::connect_port(debug_port, timeout.min(Duration::from_secs(2)), deadline) => res?,
    };

    let existing_pages = match mode {
        RestoreMode::BackgroundWindow => {
            let Some(targets_res) =
                cdp_call_cancellable(&mut conn, "Target.getTargets", json!({}), deadline, &cancel).await
            else {
                return Ok(SessionRestoreOutcome {
                    pending: saved_session.clone(),
                });
            };
            list_non_devtools_pages(&targets_res?)
        }
        RestoreMode::ManualExistingWindow { stabilize_max } => {
            match wait_for_manual_targets_stabilized(&mut conn, deadline, stabilize_max, &cancel).await {
                Some(Ok(pages)) => pages,
                Some(Err(err)) => return Err(err),
                None => {
                    return Ok(SessionRestoreOutcome {
                        pending: saved_session.clone(),
                    });
                }
            }
        }
    };

    if saved_session.is_empty() {
        if is_manual || !existing_pages.is_empty() {
            return Ok(SessionRestoreOutcome::default());
        }
        if let Some(res) = cdp_call_cancellable(
            &mut conn,
            "Target.createTarget",
            json!({ "url": "about:blank", "newWindow": true, "background": true }),
            deadline,
            &cancel,
        )
        .await
        {
            res?;
        }
        return Ok(SessionRestoreOutcome::default());
    }

    // Partition existing pages into blank placeholders (eligible for cleanup in background mode
    // once real tabs open and after re-verifying they are still blank) and a normalized URL
    // multiset of non-blank pages (skipped to prevent duplicating already-open tabs).
    let mut placeholder_ids = Vec::new();
    let mut existing_counts: HashMap<String, usize> = HashMap::new();
    for (id, url) in existing_pages {
        if is_blank_placeholder_url(&url) {
            placeholder_ids.push(id);
        } else {
            *existing_counts.entry(normalize_url_for_dedup(&url)).or_insert(0) += 1;
        }
    }
    let has_non_blank_pages = !existing_counts.is_empty();

    let mut created_any = false;
    let mut created_windows = 0usize;
    let mut created_tabs = 0usize;
    let mut aborted = false;
    let mut batch_limit_reached = false;
    let mut consecutive_protocol_errors = 0usize;
    let mut mass_protocol_error = false;
    let mut pending_windows: Vec<SavedWindow> = Vec::new();
    let mut next_failed_attempts: BTreeMap<String, u32> = BTreeMap::new();
    let mut window_anchors: Vec<Vec<String>> = Vec::with_capacity(saved_session.windows.len());

    'outer: for (window_index, window) in saved_session.windows.iter().enumerate() {
        let mut window_opened = false;
        let mut opened_anchors: Vec<String> = Vec::new();
        let mut remaining_in_window: Vec<String> = Vec::new();
        for (tab_index, url) in window.tabs.iter().enumerate() {
            let norm = normalize_url_for_dedup(url);
            if !(is_manual && saved_session.is_unopened_remainder) {
                if let Some(count) = existing_counts.get_mut(&norm) {
                    if *count > 0 {
                        *count -= 1;
                        if opened_anchors.len() < MAX_ANCHOR_URLS {
                            opened_anchors.push(url.clone());
                        }
                        continue;
                    }
                }
            }

            if !aborted && cancel.is_cancelled() {
                tracing::warn!(
                    debug_port,
                    window_index,
                    tab_index,
                    origin = %redact_url_for_log(url),
                    "aborting session restore due to cancellation; preserving full snapshot for multiplicity dedup"
                );
                aborted = true;
            }

            if aborted || batch_limit_reached {
                remaining_in_window.push(url.clone());
                if let Some(&prev) = saved_session.failed_attempts.get(&norm) {
                    if prev > 0 && prev < MAX_PROTOCOL_ERROR_ATTEMPTS {
                        next_failed_attempts
                            .entry(norm)
                            .and_modify(|v| *v = (*v).max(prev))
                            .or_insert(prev);
                    }
                }
                continue;
            }

            let exceeds_window_limit = !is_manual && !window_opened && created_windows >= MAX_RESTORED_WINDOWS;
            let exceeds_tab_limit = created_tabs >= MAX_RESTORED_TABS;
            if exceeds_window_limit || exceeds_tab_limit {
                batch_limit_reached = true;
                remaining_in_window.push(url.clone());
                if let Some(&prev) = saved_session.failed_attempts.get(&norm) {
                    if prev > 0 && prev < MAX_PROTOCOL_ERROR_ATTEMPTS {
                        next_failed_attempts
                            .entry(norm)
                            .and_modify(|v| *v = (*v).max(prev))
                            .or_insert(prev);
                    }
                }
                continue;
            }

            let params = if !is_manual && !window_opened {
                json!({ "url": url, "newWindow": true, "background": true })
            } else {
                json!({ "url": url, "background": true })
            };
            match cdp_call_cancellable(&mut conn, "Target.createTarget", params, deadline, &cancel).await {
                None => {
                    tracing::warn!(
                        debug_port,
                        window_index,
                        tab_index,
                        origin = %redact_url_for_log(url),
                        "aborting session restore due to cancellation; preserving full snapshot for multiplicity dedup"
                    );
                    aborted = true;
                    remaining_in_window.push(url.clone());
                    if let Some(&prev) = saved_session.failed_attempts.get(&norm) {
                        if prev > 0 && prev < MAX_PROTOCOL_ERROR_ATTEMPTS {
                            next_failed_attempts
                                .entry(norm)
                                .and_modify(|v| *v = (*v).max(prev))
                                .or_insert(prev);
                        }
                    }
                }
                Some(Ok(_)) => {
                    if !is_manual && !window_opened {
                        created_windows += 1;
                    }
                    window_opened = true;
                    created_any = true;
                    created_tabs += 1;
                    consecutive_protocol_errors = 0;
                    if opened_anchors.len() < MAX_ANCHOR_URLS {
                        opened_anchors.push(url.clone());
                    }
                    if created_tabs % RESTORE_YIELD_BATCH_SIZE == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                Some(Err(err @ (CdpError::WebSocket(_) | CdpError::Timeout(_)))) => {
                    tracing::warn!(
                        debug_port,
                        window_index,
                        tab_index,
                        origin = %redact_url_for_log(url),
                        error = %err,
                        "aborting session restore due to CDP transport/timeout error; preserving full snapshot for multiplicity dedup"
                    );
                    aborted = true;
                    remaining_in_window.push(url.clone());
                    if let Some(&prev) = saved_session.failed_attempts.get(&norm) {
                        if prev > 0 && prev < MAX_PROTOCOL_ERROR_ATTEMPTS {
                            next_failed_attempts
                                .entry(norm)
                                .and_modify(|v| *v = (*v).max(prev))
                                .or_insert(prev);
                        }
                    }
                }
                Some(Err(err)) => {
                    consecutive_protocol_errors += 1;
                    if !created_any && consecutive_protocol_errors >= MASS_PROTOCOL_ERROR_THRESHOLD {
                        let probe_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
                        let probe_params = if !is_manual && !window_opened {
                            json!({ "url": "about:blank", "newWindow": true, "background": true })
                        } else {
                            json!({ "url": "about:blank", "background": true })
                        };
                        match cdp_call_cancellable(&mut conn, "Target.createTarget", probe_params, probe_deadline, &cancel).await {
                            None => {
                                aborted = true;
                                remaining_in_window.push(url.clone());
                                if let Some(&prev) = saved_session.failed_attempts.get(&norm) {
                                    if prev > 0 && prev < MAX_PROTOCOL_ERROR_ATTEMPTS {
                                        next_failed_attempts
                                            .entry(norm)
                                            .and_modify(|v| *v = (*v).max(prev))
                                            .or_insert(prev);
                                    }
                                }
                                continue;
                            }
                            Some(Ok(probe_res)) => {
                                if let Some(tid) = probe_res.get("targetId").and_then(Value::as_str) {
                                    let _ = cdp_call_cancellable(
                                        &mut conn,
                                        "Target.closeTarget",
                                        json!({ "targetId": tid }),
                                        deadline.min(Instant::now() + Duration::from_secs(1)),
                                        &cancel,
                                    )
                                    .await;
                                }
                                consecutive_protocol_errors = 0;
                                tracing::warn!(
                                    debug_port,
                                    window_index,
                                    tab_index,
                                    origin = %redact_url_for_log(url),
                                    error = %err,
                                    "CDP liveness probe succeeded after consecutive createTarget protocol errors; treating as per-URL failure and continuing"
                                );
                            }
                            Some(Err(probe_err)) => {
                                tracing::warn!(
                                    debug_port,
                                    window_index,
                                    tab_index,
                                    consecutive_protocol_errors,
                                    error = %err,
                                    probe_error = %probe_err,
                                    "detected global transient CDP protocol failure (0 created tabs and liveness probe failed); preserving all tabs without incrementing failed_attempts"
                                );
                                mass_protocol_error = true;
                                break 'outer;
                            }
                        }
                    }
                    let prev = saved_session.failed_attempts.get(&norm).copied().unwrap_or(0);
                    let next_attempt = prev.saturating_add(1);
                    if next_attempt < MAX_PROTOCOL_ERROR_ATTEMPTS {
                        tracing::warn!(
                            debug_port,
                            window_index,
                            tab_index,
                            origin = %redact_url_for_log(url),
                            attempt = next_attempt,
                            max_attempts = MAX_PROTOCOL_ERROR_ATTEMPTS,
                            error = %err,
                            "failed to restore saved tab via CDP; preserving in pending restore for retry"
                        );
                        remaining_in_window.push(url.clone());
                        next_failed_attempts.insert(norm, next_attempt);
                    } else {
                        tracing::warn!(
                            debug_port,
                            window_index,
                            tab_index,
                            origin = %redact_url_for_log(url),
                            attempt = next_attempt,
                            max_attempts = MAX_PROTOCOL_ERROR_ATTEMPTS,
                            error = %err,
                            "dropping saved tab after reaching max CDP protocol-error attempts"
                        );
                    }
                }
            }
        }
        let anchor_urls = if !opened_anchors.is_empty() {
            opened_anchors
        } else {
            window.anchor_urls.clone()
        };
        window_anchors.push(anchor_urls.clone());
        if !remaining_in_window.is_empty() {
            pending_windows.push(SavedWindow {
                tabs: remaining_in_window,
                anchor_urls,
            });
        }
    }

    if mass_protocol_error {
        return Ok(SessionRestoreOutcome {
            pending: saved_session.clone(),
        });
    }

    if aborted {
        let aborted_windows: Vec<SavedWindow> = saved_session
            .windows
            .iter()
            .enumerate()
            .filter(|(_, w)| !w.tabs.is_empty())
            .map(|(idx, w)| SavedWindow {
                tabs: w.tabs.clone(),
                anchor_urls: window_anchors
                    .get(idx)
                    .cloned()
                    .filter(|a| !a.is_empty())
                    .unwrap_or_else(|| w.anchor_urls.clone()),
            })
            .collect();
        let mut merged_failed = saved_session.failed_attempts.clone();
        for (k, v) in next_failed_attempts {
            merged_failed
                .entry(k)
                .and_modify(|prev| *prev = (*prev).max(v))
                .or_insert(v);
        }
        let pending = SavedSession {
            windows: aborted_windows,
            failed_attempts: merged_failed,
            is_unopened_remainder: !created_any && saved_session.is_unopened_remainder,
        };
        return Ok(SessionRestoreOutcome { pending });
    }

    let pending_has_tabs = !pending_windows.is_empty();
    let pending = SavedSession {
        windows: pending_windows,
        failed_attempts: next_failed_attempts,
        is_unopened_remainder: pending_has_tabs,
    };
    if is_manual {
        return Ok(SessionRestoreOutcome { pending });
    }

    if created_any {
        if !placeholder_ids.is_empty() && !cancel.is_cancelled() {
            if let Some(Ok(refreshed)) =
                cdp_call_cancellable(&mut conn, "Target.getTargets", json!({}), deadline, &cancel).await
            {
                let current_urls: HashMap<String, String> =
                    list_non_devtools_pages(&refreshed).into_iter().collect();
                for blank_id in placeholder_ids {
                    if current_urls
                        .get(&blank_id)
                        .is_some_and(|u| is_blank_placeholder_url(u))
                    {
                        let _ = cdp_call_cancellable(
                            &mut conn,
                            "Target.closeTarget",
                            json!({ "targetId": blank_id }),
                            deadline,
                            &cancel,
                        )
                        .await;
                    }
                }
            }
        }
        return Ok(SessionRestoreOutcome { pending });
    }

    if !has_non_blank_pages && placeholder_ids.is_empty() && !cancel.is_cancelled() {
        if let Some(res) = cdp_call_cancellable(
            &mut conn,
            "Target.createTarget",
            json!({ "url": "about:blank", "newWindow": true, "background": true }),
            deadline,
            &cancel,
        )
        .await
        {
            res?;
        }
    }
    Ok(SessionRestoreOutcome { pending })
}

/// Brings a profile's window to the foreground, recreating `chrome://newtab` when 0 pages exist.
/// When `debug_port == 0` (protected profile with CDP disabled), activates the OS process directly by PID.
pub async fn raise_browser_window(debug_port: u16, pid: Option<u32>) -> Result<(), CdpError> {
    if debug_port == 0 {
        activate_process_by_pid(pid).await;
        return Ok(());
    }
    let timeout = Duration::from_secs(5);
    let mut conn = CdpConnection::connect_port(debug_port, Duration::from_secs(2), Instant::now() + timeout).await?;
    let targets = conn.send_command("Target.getTargets", json!({}), None, timeout).await?;

    let (target_id, created_new) = match pick_page_target_id(&targets) {
        Some(id) => (id, false),
        None => {
            let created = match conn.send_command("Target.createTarget", json!({ "url": "chrome://newtab", "newWindow": true }), None, timeout).await {
                Ok(v) => v,
                Err(_) => conn.send_command("Target.createTarget", json!({ "url": "chrome://newtab" }), None, timeout).await?,
            };
            (req_str(&created, "targetId", "Target.createTarget")?, true)
        }
    };

    if let Ok(win) = conn.send_command("Browser.getWindowForTarget", json!({ "targetId": target_id }), None, timeout).await {
        if let Some(wid) = win.get("windowId").and_then(Value::as_i64) {
            let state = win.pointer("/bounds/windowState").and_then(Value::as_str).unwrap_or("normal");
            if state != "normal" {
                set_window_bounds(&mut conn, wid, json!({ "windowState": "normal" }), timeout).await;
            } else if !created_new {
                // macOS reliable un-backgrounding trick: minimized -> 120ms -> normal.
                set_window_bounds(&mut conn, wid, json!({ "windowState": "minimized" }), timeout).await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                set_window_bounds(&mut conn, wid, json!({ "windowState": "normal" }), timeout).await;
            }
        }
    }

    conn.send_command("Target.activateTarget", json!({ "targetId": target_id }), None, timeout).await?;
    activate_process_by_pid(pid).await;
    Ok(())
}

async fn activate_process_by_pid(pid: Option<u32>) {
    #[cfg(target_os = "macos")]
    if let Some(p) = pid.filter(|&p| p > 0) {
        let script = format!("tell application \"System Events\" to set frontmost of first process whose unix id is {p} to true");
        let mut cmd = tokio::process::Command::new("osascript");
        cmd.args(["-e", &script]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_millis(1500), cmd.status()).await;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = pid;
}

fn window_fit_should_stop(err: &CdpError, consecutive_errors: u32) -> bool {
    matches!(err, CdpError::WebSocket(_)) || consecutive_errors >= WINDOW_FIT_MAX_CONSECUTIVE_ERRORS
}

/// Spawns a browser-level CDP watcher (never attaches to pages) shrinking oversized windows.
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
        const CMD_TIMEOUT: Duration = Duration::from_secs(2);
        let Ok(mut conn) = CdpConnection::connect_port(debug_port, CMD_TIMEOUT, Instant::now() + Duration::from_secs(5)).await else { return };

        let (mut last_oversized, mut stable_ticks, mut give_up_size, mut errs) = (None, 0u32, None, 0u32);
        loop {
            tokio::select! { _ = cancel.cancelled() => break, _ = tokio::time::sleep(Duration::from_secs(2)) => {} }
            let targets = match conn.send_command("Target.getTargets", json!({}), None, CMD_TIMEOUT).await {
                Ok(v) => { errs = 0; v }
                Err(e) => { errs += 1; if window_fit_should_stop(&e, errs) { break; } continue; }
            };
            let Some(tid) = pick_page_target_id(&targets) else { continue };
            let Ok(win) = conn.send_command("Browser.getWindowForTarget", json!({ "targetId": tid }), None, CMD_TIMEOUT).await else { continue };
            let Some(wid) = win.get("windowId").and_then(Value::as_i64) else { continue };
            let Ok(b_resp) = conn.send_command("Browser.getWindowBounds", json!({ "windowId": wid }), None, CMD_TIMEOUT).await else { continue };

            let b = b_resp.get("bounds").unwrap_or(&Value::Null);
            let st = b.get("windowState").and_then(Value::as_str).unwrap_or("normal");
            if st == "minimized" || st == "fullscreen" {
                (last_oversized, stable_ticks) = (None, 0);
                continue;
            }
            let (w, h) = (
                b.get("width").and_then(Value::as_u64).unwrap_or(0) as u32,
                b.get("height").and_then(Value::as_u64).unwrap_or(0) as u32,
            );
            if w <= max_width && h <= max_height {
                (last_oversized, stable_ticks, give_up_size) = (None, 0, None);
                continue;
            }
            if give_up_size == Some((w, h)) {
                continue;
            }

            let (tw, th) = (w.min(max_width), h.min(max_height));
            if st == "maximized" {
                set_window_bounds(&mut conn, wid, json!({ "windowState": "normal" }), CMD_TIMEOUT).await;
                set_window_bounds(&mut conn, wid, json!({ "width": tw, "height": th }), CMD_TIMEOUT).await;
                (last_oversized, stable_ticks) = (None, 0);
                continue;
            }
            if last_oversized == Some((w, h)) { stable_ticks = stable_ticks.saturating_add(1); } else { last_oversized = Some((w, h)); stable_ticks = 1; }
            if stable_ticks >= 4 {
                set_window_bounds(&mut conn, wid, json!({ "width": tw, "height": th }), CMD_TIMEOUT).await;
                if let Ok(after) = conn.send_command("Browser.getWindowBounds", json!({ "windowId": wid }), None, CMD_TIMEOUT).await {
                    let aw = after.pointer("/bounds/width").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let ah = after.pointer("/bounds/height").and_then(Value::as_u64).unwrap_or(0) as u32;
                    if (aw, ah) == (w, h) { give_up_size = Some((w, h)); }
                }
                stable_ticks = 0;
            }
        }
    })
}

/// Captures a 23-field [`ObservedFingerprint`] in a locally fulfilled Secure Context background tab
/// (0 bytes of external traffic), always closing the tab before returning.
pub async fn capture_fingerprint_via_cdp(debug_port: u16, timeout: Duration) -> Result<ObservedFingerprint, CdpError> {
    let deadline = Instant::now() + timeout;
    let mut conn = CdpConnection::connect_port(debug_port, timeout.min(Duration::from_secs(3)), deadline).await?;
    let created = conn.call("Target.createTarget", json!({ "url": "about:blank", "background": true }), None, deadline).await?;
    let target_id = req_str(&created, "targetId", "Target.createTarget")?;
    let res = run_probe_in_target(&mut conn, &target_id, deadline).await;
    let _ = conn.send_command("Target.closeTarget", json!({ "targetId": target_id }), None, Duration::from_secs(2)).await;
    res
}

async fn run_probe_in_target(conn: &mut CdpConnection, target_id: &str, deadline: Instant) -> Result<ObservedFingerprint, CdpError> {
    let attached = conn.call("Target.attachToTarget", json!({ "targetId": target_id, "flatten": true }), None, deadline).await?;
    let sid = req_str(&attached, "sessionId", "Target.attachToTarget")?;
    conn.call("Fetch.enable", json!({ "patterns": [{ "urlPattern": "*" }] }), Some(&sid), deadline).await?;
    conn.call("Page.enable", json!({}), Some(&sid), deadline).await?;

    let html_b64 = BASE64_STANDARD.encode(PROBE_HTML.as_bytes());
    let nav_id = conn.send_raw_command("Page.navigate", json!({ "url": PROBE_URL }), Some(&sid)).await?;
    pump_probe_until(conn, &sid, &html_b64, deadline, Some(nav_id), true).await?;

    let eval_id = conn
        .send_raw_command("Runtime.evaluate", json!({ "expression": FINGERPRINT_PROBE_JS, "awaitPromise": true, "returnByValue": true }), Some(&sid))
        .await?;
    let eval_res = pump_probe_until(conn, &sid, &html_b64, deadline, Some(eval_id), false).await?;
    if let Some(exc) = eval_res.get("exceptionDetails") {
        return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: exc.to_string() });
    }
    let val = eval_res.pointer("/result/value").ok_or_else(|| CdpError::InvalidResponse("Runtime.evaluate missing value".into()))?;
    parse_observed_fingerprint(val)
}

async fn pump_probe_until(
    conn: &mut CdpConnection,
    sid: &str,
    html_b64: &str,
    deadline: Instant,
    cmd_id: Option<u64>,
    wait_load: bool,
) -> Result<Value, CdpError> {
    loop {
        let msg = conn.next_message(remaining_or_timeout(deadline, if wait_load { "probe load" } else { "probe eval" })?).await?;
        if msg.get("id").and_then(Value::as_u64) == cmd_id {
            if let Some(err) = msg.get("error") {
                return Err(CdpError::Protocol { method: if wait_load { "Page.navigate" } else { "Runtime.evaluate" }.into(), message: err.to_string() });
            }
            if !wait_load {
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            continue;
        }
        if msg.get("sessionId").and_then(Value::as_str) != Some(sid) {
            continue;
        }
        match msg.get("method").and_then(Value::as_str) {
            Some("Fetch.requestPaused") => {
                if let Some(req_id) = msg.pointer("/params/requestId").and_then(Value::as_str) {
                    let req_url = msg.pointer("/params/request/url").and_then(Value::as_str).unwrap_or("");
                    let (m, p) = if req_url.starts_with(PROBE_ORIGIN) {
                        ("Fetch.fulfillRequest", json!({ "requestId": req_id, "responseCode": 200, "responseHeaders": [{ "name": "Content-Type", "value": "text/html; charset=utf-8" }], "body": html_b64 }))
                    } else {
                        ("Fetch.failRequest", json!({ "requestId": req_id, "errorReason": "Aborted" }))
                    };
                    conn.send_raw_command(m, p, Some(sid)).await?;
                }
            }
            Some("Page.loadEventFired") if wait_load => return Ok(Value::Null),
            _ => {}
        }
    }
}

/// Queries `Browser.getHistograms` and returns `sum` for `histogram_name`.
pub async fn get_browser_histogram_sum(debug_port: u16, histogram_name: &str) -> Result<Option<i64>, CdpError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut conn = CdpConnection::connect_port(debug_port, Duration::from_secs(2), deadline).await?;
    let res = conn.call("Browser.getHistograms", json!({ "query": histogram_name }), None, deadline).await?;
    let list = res.get("histograms").and_then(Value::as_array).ok_or_else(|| CdpError::InvalidResponse("missing histograms array".into()))?;
    Ok(list.iter().find(|e| e.get("name").and_then(Value::as_str) == Some(histogram_name)).and_then(|e| e.get("sum")?.as_i64()))
}

/// Safely fills a saved [`CredentialRecord`] over CDP with double origin verification
/// (`Target.getTargets` + live `window.location.href`) before transmitting any password bytes,
/// never calling `Runtime.enable`, and always detaching via `Target.detachFromTarget`.
/// Supports single-step and two-step login forms via [`CredentialFillMode`].
#[allow(clippy::too_many_arguments)]
pub async fn fill_credential_via_cdp(
    debug_port: u16,
    target_id: Option<&str>,
    credential: &CredentialRecord,
    username_selector: Option<&str>,
    password_selector: Option<&str>,
    submit: bool,
    mode: CredentialFillMode,
    timeout: Duration,
) -> Result<CredentialFillResult, CdpError> {
    let deadline = Instant::now() + timeout;
    let mut conn = CdpConnection::connect_port(debug_port, timeout.min(Duration::from_secs(3)), deadline).await?;
    let targets = conn.call("Target.getTargets", json!({}), None, deadline).await?;
    let (resolved_id, url_hint) = pick_credential_page_target(&targets, target_id)?;
    if !url_hint.is_empty() && !origin_matches_pattern(&url_hint, &credential.origin_pattern) {
        return Err(CdpError::OriginMismatch { actual_url: url_hint, origin_pattern: credential.origin_pattern.clone() });
    }

    let attached = conn.call("Target.attachToTarget", json!({ "targetId": resolved_id, "flatten": true }), None, deadline).await?;
    let sid = req_str(&attached, "sessionId", "Target.attachToTarget")?;
    let res = fill_credential_in_session(&mut conn, &sid, credential, username_selector, password_selector, submit, mode, deadline).await;
    let _ = conn.send_command("Target.detachFromTarget", json!({ "sessionId": sid }), None, Duration::from_secs(2)).await;
    res
}

const CREDENTIAL_PREFLIGHT_JS: &str = r#"(() => {
  const href = String(window.location.href || '');
  let hasVisiblePassword = false;
  try {
    const roots = [document], seen = new Set([document]);
    const walk = (r) => { try { for (const e of r.querySelectorAll('*')) if (e.shadowRoot && !seen.has(e.shadowRoot)) { seen.add(e.shadowRoot); roots.push(e.shadowRoot); walk(e.shadowRoot); } } catch (_) {} };
    walk(document);
    const isVis = (el) => {
      if (!el || el.disabled || el.readOnly || el.hidden) return false;
      const st = window.getComputedStyle(el);
      if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    };
    for (const root of roots) {
      for (const el of root.querySelectorAll('input[type="password"]')) {
        if (isVis(el)) { hasVisiblePassword = true; break; }
      }
      if (hasVisiblePassword) break;
    }
  } catch (_) {}
  return { href, hasVisiblePassword };
})()"#;

#[allow(clippy::too_many_arguments)]
async fn fill_credential_in_session(
    conn: &mut CdpConnection,
    sid: &str,
    credential: &CredentialRecord,
    username_selector: Option<&str>,
    password_selector: Option<&str>,
    submit: bool,
    mode: CredentialFillMode,
    deadline: Instant,
) -> Result<CredentialFillResult, CdpError> {
    let frame_id = fetch_main_frame_id_with_retry(conn, sid, deadline).await?;
    let world = conn
        .call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": "antidebrowser_cred_fill",
                "grantUniveralAccess": false,
            }),
            Some(sid),
            deadline,
        )
        .await?;
    let context_id = world
        .get("executionContextId")
        .and_then(Value::as_i64)
        .ok_or_else(|| CdpError::InvalidResponse("Page.createIsolatedWorld missing executionContextId".into()))?;

    let has_explicit_password_selector = password_selector.map(str::trim).is_some_and(|s| !s.is_empty());
    let probe_expr = if mode == CredentialFillMode::Auto && !has_explicit_password_selector {
        CREDENTIAL_PREFLIGHT_JS
    } else {
        "String(window.location.href || '')"
    };

    let href_eval = conn
        .call(
            "Runtime.evaluate",
            json!({ "expression": probe_expr, "contextId": context_id, "returnByValue": true }),
            Some(sid),
            deadline,
        )
        .await?;
    if let Some(exc) = href_eval.get("exceptionDetails") {
        return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: exc.to_string() });
    }
    let preflight_val = href_eval.pointer("/result/value");
    let (actual_url, has_visible_password) = if let Some(s) = preflight_val.and_then(Value::as_str) {
        (s.to_owned(), true)
    } else if let Some(obj) = preflight_val.and_then(Value::as_object) {
        let href = obj.get("href").and_then(Value::as_str).unwrap_or("").to_owned();
        let has_pw = obj.get("hasVisiblePassword").and_then(Value::as_bool).unwrap_or(false);
        (href, has_pw)
    } else {
        (String::new(), false)
    };
    if !origin_matches_pattern(&actual_url, &credential.origin_pattern) {
        return Err(CdpError::OriginMismatch { actual_url, origin_pattern: credential.origin_pattern.clone() });
    }
    let origin = url::Url::parse(&actual_url).ok().map(|u| u.origin().ascii_serialization()).filter(|s| !s.is_empty() && s != "null").unwrap_or(actual_url);

    let (effective_mode, auto_fallback_no_pw) = match mode {
        CredentialFillMode::Auto if has_explicit_password_selector => (CredentialFillMode::Both, false),
        CredentialFillMode::Auto if !has_visible_password => {
            if credential.username.trim().is_empty() {
                return Err(CdpError::Protocol {
                    method: "Runtime.evaluate".into(),
                    message: "password_not_found: no visible <input type=\"password\"> found on page and credential has no username".into(),
                });
            }
            (CredentialFillMode::UsernameOnly, true)
        }
        CredentialFillMode::Auto => (CredentialFillMode::Auto, false),
        CredentialFillMode::UsernameOnly => {
            if credential.username.trim().is_empty() {
                return Err(CdpError::Protocol {
                    method: "Runtime.evaluate".into(),
                    message: "login_field_not_found: credential has no username to fill".into(),
                });
            }
            (CredentialFillMode::UsernameOnly, false)
        }
        CredentialFillMode::PasswordOnly => (CredentialFillMode::PasswordOnly, false),
        CredentialFillMode::Both => (CredentialFillMode::Both, false),
    };

    let expr = build_credential_fill_js(credential, username_selector, password_selector, submit, effective_mode, auto_fallback_no_pw)?;
    let fill_eval = conn
        .call(
            "Runtime.evaluate",
            json!({ "expression": expr, "contextId": context_id, "returnByValue": true }),
            Some(sid),
            deadline,
        )
        .await?;
    if let Some(exc) = fill_eval.get("exceptionDetails") {
        let msg = exc.pointer("/exception/description").or_else(|| exc.get("text")).and_then(Value::as_str).unwrap_or("credential fill script threw");
        return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: msg.into() });
    }
    let val = fill_eval.pointer("/result/value").and_then(Value::as_object)
        .ok_or_else(|| CdpError::InvalidResponse("credential fill did not return a JSON object".into()))?;
    if val.get("status").and_then(Value::as_str) == Some("origin_mismatch") {
        let actual_url = val.get("actualUrl").and_then(Value::as_str).unwrap_or("").to_owned();
        return Err(CdpError::OriginMismatch { actual_url, origin_pattern: credential.origin_pattern.clone() });
    }
    if let Some(err_msg) = val.get("error").and_then(Value::as_str) {
        return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: err_msg.into() });
    }
    let origin = val
        .get("actualOrigin")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "null")
        .map(str::to_owned)
        .unwrap_or(origin);

    let flag = |k: &str| val.get(k).and_then(Value::as_bool).unwrap_or(false);

    let mut username_filled = flag("usernameFilled");
    let mut password_filled = flag("passwordFilled");
    let mut submitted = flag("submitted");
    let has_user = flag("hasUser");
    let has_pw = flag("hasPw");
    let needs_submit_probe = flag("needsSubmitProbe");

    let needs_native_steps = (!username_filled && has_user && effective_mode != CredentialFillMode::PasswordOnly && !credential.username.is_empty())
        || (!password_filled && has_pw && effective_mode != CredentialFillMode::UsernameOnly)
        || (submit && needs_submit_probe && !submitted);

    if needs_native_steps {
        let focus_emulation_enabled = conn
            .call(
                "Emulation.setFocusEmulationEnabled",
                json!({ "enabled": true }),
                Some(sid),
                deadline,
            )
            .await
            .is_ok();

        let step_res: Result<(), CdpError> = async {
            // Step 1: Username — scrollIntoView -> rect -> native click -> el.select()/clear -> Backspace -> insertText -> strict verify.
            if !username_filled && has_user && effective_mode != CredentialFillMode::PasswordOnly && !credential.username.is_empty() {
                let u_lit = js_lit(&credential.username)?;
                let prep_expr = format!(
                    r#"(() => {{
  const st = globalThis.__adbCredState;
  if (!st || !st.userEl || !st.userEl.isConnected) return {{ missing: true }};
  const rc = st.rectOf(st.userEl);
  if (rc) return {{ x: rc.x, y: rc.y }};
  const expected = {u_lit};
  st.setVal(st.userEl, expected);
  return {{ fallbackFilled: String(st.userEl.value || '') === expected, fallbackAttempted: true }};
}})()"#
                );
                let prep = eval_isolated_json(conn, sid, context_id, &prep_expr, deadline).await?;
                if prep.get("missing").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: "username_not_found: username input is no longer connected".into(),
                    });
                }
                if prep.get("fallbackFilled").and_then(Value::as_bool).unwrap_or(false) {
                    username_filled = true;
                } else if prep.get("fallbackAttempted").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: "username_insert_failed: username field value did not match expected value".into(),
                    });
                } else if let Some((x, y)) = extract_xy(&prep) {
                    cdp_native_click(conn, sid, x, y, deadline).await?;
                    let clear_res = eval_isolated_json(
                        conn,
                        sid,
                        context_id,
                        r#"(() => {
  const st = globalThis.__adbCredState;
  if (!st || !st.userEl || !st.userEl.isConnected) return { ok: false };
  const cur = String(st.userEl.value || '');
  if (cur.length > 0) {
    let allSelected = false;
    if (typeof st.userEl.select === 'function') {
      try {
        st.userEl.select();
        allSelected = st.userEl.selectionStart === 0 && st.userEl.selectionEnd === cur.length;
      } catch (_) {}
    }
    if (!allSelected) {
      st.setVal(st.userEl, '');
      try { st.userEl.focus(); } catch (_) {}
    }
  } else if (typeof st.userEl.select === 'function') {
    try { st.userEl.select(); } catch (_) {}
  }
  return { ok: true };
})()"#,
                        deadline,
                    )
                    .await?;
                    if !clear_res.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                        return Err(CdpError::Protocol {
                            method: "Runtime.evaluate".into(),
                            message: "username_not_found: username input detached before native input".into(),
                        });
                    }
                    cdp_native_backspace_and_insert(conn, sid, &credential.username, deadline).await?;
                    let verify_expr = format!(
                        r#"(() => {{
  const st = globalThis.__adbCredState;
  if (!st || !st.userEl || !st.userEl.isConnected) return {{ filled: false }};
  const expected = {u_lit};
  if (String(st.userEl.value || '') === expected) {{
    return {{ filled: true }};
  }}
  st.setVal(st.userEl, expected);
  return {{ filled: String(st.userEl.value || '') === expected }};
}})()"#
                    );
                    let ver = eval_isolated_json(conn, sid, context_id, &verify_expr, deadline).await?;
                    if !ver.get("filled").and_then(Value::as_bool).unwrap_or(false) {
                        return Err(CdpError::Protocol {
                            method: "Runtime.evaluate".into(),
                            message: "username_insert_failed: username field value did not match expected value after native input".into(),
                        });
                    }
                    username_filled = true;
                }
            }

            // Step 2: Password — re-verify origin -> scrollIntoView -> rect -> native click -> verify activeElement === pwEl && type === 'password' -> pwEl.select()/clear -> Backspace -> insertText -> verify exact UTF-16 length.
            if !password_filled && has_pw && effective_mode != CredentialFillMode::UsernameOnly {
                let prep_pw = eval_isolated_json(
                    conn,
                    sid,
                    context_id,
                    r#"(() => {
  const href = String(window.location.href || '');
  const st = globalThis.__adbCredState;
  if (!st || !st.pwEl || !st.pwEl.isConnected || !st.isPwInput(st.pwEl)) {
    return { href, ok: false };
  }
  const rc = st.rectOf(st.pwEl);
  if (!rc) return { href, ok: true, noRect: true };
  return { href, ok: true, x: rc.x, y: rc.y };
})()"#,
                    deadline,
                )
                .await?;
                let pw_href = prep_pw.get("href").and_then(Value::as_str).unwrap_or("").to_owned();
                if !origin_matches_pattern(&pw_href, &credential.origin_pattern) {
                    return Err(CdpError::OriginMismatch {
                        actual_url: pw_href,
                        origin_pattern: credential.origin_pattern.clone(),
                    });
                }
                if !prep_pw.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: "password_not_found: password input is no longer available or not an <input type=\"password\">".into(),
                    });
                }
                let Some((x, y)) = extract_xy(&prep_pw) else {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: "password_not_found: password input has no visible viewport coordinates".into(),
                    });
                };

                cdp_native_click(conn, sid, x, y, deadline).await?;

                let focus_check = eval_isolated_json(
                    conn,
                    sid,
                    context_id,
                    r#"(() => {
  const st = globalThis.__adbCredState;
  if (!st || !st.pwEl || !st.pwEl.isConnected || !st.isPwInput(st.pwEl)) return { focused: false };
  const deepActive = () => {
    let active = document.activeElement;
    while (active && active.shadowRoot && active.shadowRoot.activeElement) {
      active = active.shadowRoot.activeElement;
    }
    return active;
  };
  let ok = deepActive() === st.pwEl && st.isPwInput(st.pwEl);
  if (ok) {
    const cur = String(st.pwEl.value || '');
    if (cur.length > 0) {
      let allSelected = false;
      if (typeof st.pwEl.select === 'function') {
        try {
          st.pwEl.select();
          allSelected = st.pwEl.selectionStart === 0 && st.pwEl.selectionEnd === cur.length;
        } catch (_) {}
      }
      if (!allSelected) {
        st.setVal(st.pwEl, '');
        try { st.pwEl.focus(); } catch (_) {}
        ok = deepActive() === st.pwEl && st.isPwInput(st.pwEl);
      }
    } else if (typeof st.pwEl.select === 'function') {
      try { st.pwEl.select(); } catch (_) {}
    }
  }
  return { focused: ok };
})()"#,
                    deadline,
                )
                .await?;
                if !focus_check.get("focused").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: "password_focus_failed: password input did not receive focus after native click".into(),
                    });
                }

                let pw_plain = credential.password.expose();
                cdp_native_backspace_and_insert(conn, sid, pw_plain, deadline).await?;

                let verify_pw = eval_isolated_json(
                    conn,
                    sid,
                    context_id,
                    r#"(() => {
  const st = globalThis.__adbCredState;
  const len = (st && st.pwEl && st.pwEl.isConnected) ? String(st.pwEl.value || '').length : 0;
  return { len };
})()"#,
                    deadline,
                )
                .await?;
                let actual_len = verify_pw.get("len").and_then(Value::as_u64).unwrap_or(0);
                let expected_len = pw_plain.encode_utf16().count() as u64;
                if actual_len != expected_len {
                    return Err(CdpError::Protocol {
                        method: "Runtime.evaluate".into(),
                        message: format!(
                            "password_insert_failed: password field length mismatch after native input (expected {expected_len}, got {actual_len})"
                        ),
                    });
                }
                password_filled = true;
            }

            // Step 3: Submit — discover active (!disabled) submit button AFTER filling fields.
            let filled_now = username_filled || password_filled;
            if submit && filled_now && !submitted && needs_submit_probe {
                let sub = eval_isolated_json(
                    conn,
                    sid,
                    context_id,
                    r#"(() => {
  const st = globalThis.__adbCredState;
  if (!st) return { kind: 'none' };
  const anchor = st.pwEl || st.userEl;
  const form = st.formOf(st.pwEl) || st.formOf(st.userEl);
  const btn = (form && st.findFormSubmitBtn(form)) || st.findSpaSubmitBtn(anchor, !form) || null;
  if (btn && !btn.disabled) {
    const rc = st.rectOf(btn);
    if (rc) return { kind: 'button', x: rc.x, y: rc.y };
    try { btn.click(); return { kind: 'clicked' }; } catch (_) { return { kind: 'none' }; }
  }
  const hasDisabled = Boolean((form && st.hasDisabledSubmitBtn(form)) || st.hasDisabledSubmitBtnNear(anchor, !form));
  if (hasDisabled) {
    return { kind: 'disabled' };
  }
  if (anchor) {
    try { anchor.focus(); } catch (_) {}
    return { kind: 'enter' };
  }
  return { kind: 'none' };
})()"#,
                    deadline,
                )
                .await?;
                match sub.get("kind").and_then(Value::as_str).unwrap_or("none") {
                    "button" => {
                        if let Some((x, y)) = extract_xy(&sub) {
                            cdp_native_click(conn, sid, x, y, deadline).await?;
                            submitted = true;
                        }
                    }
                    "clicked" => {
                        submitted = true;
                    }
                    "enter" => {
                        cdp_native_press_enter(conn, sid, deadline).await?;
                        submitted = true;
                    }
                    _ => {
                        // "disabled" or "none": intentionally do NOT claim submitted = true
                    }
                }
            }

            Ok(())
        }
        .await;

        let _ = conn
            .send_command(
                "Runtime.evaluate",
                json!({ "expression": "delete globalThis.__adbCredState", "contextId": context_id }),
                Some(sid),
                Duration::from_secs(1),
            )
            .await;
        if focus_emulation_enabled {
            let _ = conn
                .send_command(
                    "Emulation.setFocusEmulationEnabled",
                    json!({ "enabled": false }),
                    Some(sid),
                    Duration::from_secs(2),
                )
                .await;
        }
        step_res?;
    }

    let filled = username_filled || password_filled;

    if submit && filled && !submitted && flag("needsEnterKey") {
        cdp_native_press_enter(conn, sid, deadline).await?;
        submitted = true;
    }

    let step = val
        .get("step")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            if username_filled && password_filled {
                Some("both".to_owned())
            } else if password_filled {
                Some("password_only".to_owned())
            } else if username_filled {
                Some("username_only".to_owned())
            } else {
                None
            }
        });
    let next_step = if step.as_deref() == Some("username_only") {
        Some(if submitted {
            "Step 1 (username/email) submitted. Wait for the password field to appear, then call browser_fill_credential again to fill the password.".to_owned()
        } else {
            "Step 1 (username/email) filled without submitting. Submit step 1 (click Next/Continue or call with submit=true), wait for the password field to appear, then call browser_fill_credential again to fill the password.".to_owned()
        })
    } else {
        None
    };

    Ok(CredentialFillResult {
        filled,
        username_filled,
        password_filled,
        submitted,
        origin,
        label: credential.label.clone(),
        step,
        next_step,
    })
}

fn extract_xy(val: &Value) -> Option<(f64, f64)> {
    let x = val.get("x")?.as_f64()?;
    let y = val.get("y")?.as_f64()?;
    if x.is_finite() && y.is_finite() { Some((x, y)) } else { None }
}

async fn eval_isolated_json(
    conn: &mut CdpConnection,
    sid: &str,
    context_id: i64,
    expression: &str,
    deadline: Instant,
) -> Result<Value, CdpError> {
    let resp = conn
        .call(
            "Runtime.evaluate",
            json!({ "expression": expression, "contextId": context_id, "returnByValue": true }),
            Some(sid),
            deadline,
        )
        .await?;
    if let Some(exc) = resp.get("exceptionDetails") {
        let msg = exc
            .pointer("/exception/description")
            .or_else(|| exc.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("isolated credential step threw");
        return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: msg.into() });
    }
    resp.pointer("/result/value")
        .cloned()
        .ok_or_else(|| CdpError::InvalidResponse("isolated credential step missing result.value".into()))
}

async fn cdp_native_press_enter(
    conn: &mut CdpConnection,
    sid: &str,
    deadline: Instant,
) -> Result<(), CdpError> {
    for (kind, text) in [("keyDown", Some("\r")), ("keyUp", None)] {
        let mut p = json!({
            "type": kind,
            "key": "Enter",
            "code": "Enter",
            "windowsVirtualKeyCode": 13,
            "nativeVirtualKeyCode": 13,
        });
        if let Some(t) = text {
            p["text"] = Value::String(t.into());
        }
        conn.call("Input.dispatchKeyEvent", p, Some(sid), deadline).await?;
    }
    Ok(())
}

async fn cdp_native_click(
    conn: &mut CdpConnection,
    sid: &str,
    x: f64,
    y: f64,
    deadline: Instant,
) -> Result<(), CdpError> {
    conn.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseMoved", "x": x, "y": y }),
        Some(sid),
        deadline,
    )
    .await?;
    conn.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1 }),
        Some(sid),
        deadline,
    )
    .await?;
    conn.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1 }),
        Some(sid),
        deadline,
    )
    .await?;
    Ok(())
}

async fn cdp_native_backspace_and_insert(
    conn: &mut CdpConnection,
    sid: &str,
    text: &str,
    deadline: Instant,
) -> Result<(), CdpError> {
    conn.call(
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyDown",
            "key": "Backspace",
            "code": "Backspace",
            "windowsVirtualKeyCode": 8,
            "nativeVirtualKeyCode": 8,
        }),
        Some(sid),
        deadline,
    )
    .await?;
    conn.call(
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyUp",
            "key": "Backspace",
            "code": "Backspace",
            "windowsVirtualKeyCode": 8,
            "nativeVirtualKeyCode": 8,
        }),
        Some(sid),
        deadline,
    )
    .await?;
    if !text.is_empty() {
        conn.call(
            "Input.insertText",
            json!({ "text": text }),
            Some(sid),
            deadline,
        )
        .await?;
    }
    Ok(())
}

async fn fetch_main_frame_id_with_retry(
    conn: &mut CdpConnection,
    sid: &str,
    deadline: Instant,
) -> Result<String, CdpError> {
    let mut last_err = String::new();
    for attempt in 0..2 {
        match conn.call("Page.getFrameTree", json!({}), Some(sid), deadline).await {
            Ok(tree) => {
                if let Some(id) = tree
                    .pointer("/frameTree/frame/id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(id.to_owned());
                }
                last_err = "Page.getFrameTree response missing frameTree.frame.id".to_owned();
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
        if attempt == 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200).min(rem)).await;
        }
    }
    Err(CdpError::Protocol {
        method: "Page.getFrameTree".into(),
        message: format!("failed to resolve main frame for isolated credential fill: {last_err}"),
    })
}

fn pick_credential_page_target(targets: &Value, requested_id: Option<&str>) -> Result<(String, String), CdpError> {
    let infos = targets.get("targetInfos").and_then(Value::as_array)
        .ok_or_else(|| CdpError::InvalidResponse("Target.getTargets missing targetInfos".into()))?;
    let is_page = |t: &&Value| t.get("type").and_then(Value::as_str) == Some("page");
    let target = match requested_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => infos.iter().find(|t| is_page(t) && t.get("targetId").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| CdpError::TargetNotFound(format!("page target '{id}' not found")))?,
        None => infos.iter().find(is_page).ok_or_else(|| CdpError::TargetNotFound("no open page target found".into()))?,
    };
    Ok((req_str(target, "targetId", "target info")?, target.get("url").and_then(Value::as_str).unwrap_or("").to_owned()))
}

fn js_lit<T: Serialize + ?Sized>(v: &T) -> Result<String, CdpError> {
    Ok(serde_json::to_string(v)?.replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029"))
}

fn build_credential_fill_js(
    cred: &CredentialRecord,
    u_sel: Option<&str>,
    p_sel: Option<&str>,
    submit: bool,
    mode: CredentialFillMode,
    auto_no_pw: bool,
) -> Result<String, CdpError> {
    let origin_spec = parse_origin_pattern_spec(&cred.origin_pattern).map_err(|_| CdpError::OriginMismatch {
        actual_url: String::new(),
        origin_pattern: cred.origin_pattern.clone(),
    })?;
    let spec_js = js_lit(&origin_spec)?;
    let u = match mode {
        CredentialFillMode::PasswordOnly => "null".to_owned(),
        _ => js_lit(&cred.username)?,
    };
    let has_pw_secret = match mode {
        CredentialFillMode::UsernameOnly => false,
        _ => true,
    };
    let (us, ps) = (
        js_lit(&u_sel.map(str::trim).filter(|s| !s.is_empty()))?,
        js_lit(&p_sel.map(str::trim).filter(|s| !s.is_empty()))?,
    );
    let mode_js = js_lit(mode.as_str())?;
    Ok(format!(
        r#"((originSpec, u, hasPwSecret, uSel, pSel, doSubmit, mode, autoNoPw) => {{
  try {{
    const href = String(window.location.href || '');
    let parsedUrl;
    try {{ parsedUrl = new URL(href); }} catch (_) {{ return {{ status: 'origin_mismatch', actualUrl: href }}; }}
    const scheme = String(parsedUrl.protocol || '').replace(/:$/, '').toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') return {{ status: 'origin_mismatch', actualUrl: href }};
    if (originSpec.requiredScheme && scheme !== originSpec.requiredScheme) return {{ status: 'origin_mismatch', actualUrl: href }};
    const port = parsedUrl.port ? Number(parsedUrl.port) : (scheme === 'https' ? 443 : 80);
    if (originSpec.requiredPort != null && port !== originSpec.requiredPort) return {{ status: 'origin_mismatch', actualUrl: href }};
    const host = String(parsedUrl.hostname || '').replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
    const expectedHost = String(originSpec.host || '').replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
    if (!host || !expectedHost) return {{ status: 'origin_mismatch', actualUrl: href }};
    const hostOk = originSpec.isIp ? (host === expectedHost) : (host === expectedHost || host.endsWith('.' + expectedHost));
    if (!hostOk) return {{ status: 'origin_mismatch', actualUrl: href }};

    const roots = [document], seen = new Set([document]);
    const walk = (r) => {{ try {{ for (const e of r.querySelectorAll('*')) if (e.shadowRoot && !seen.has(e.shadowRoot)) {{ seen.add(e.shadowRoot); roots.push(e.shadowRoot); walk(e.shadowRoot); }} }} catch (_) {{}} }};
    walk(document);
    const isVis = (el) => {{
      if (!el || el.disabled || el.hidden || (el.tagName === 'INPUT' && String(el.type || '').toLowerCase() === 'hidden')) return false;
      const st = window.getComputedStyle(el);
      if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
      const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0;
    }};
    const isVisEvenDisabled = (el) => {{
      if (!el || el.hidden || (el.tagName === 'INPUT' && String(el.type || '').toLowerCase() === 'hidden')) return false;
      const st = window.getComputedStyle(el);
      if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
      const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0;
    }};
    const isEditable = (el) => Boolean(el && isVis(el) && !el.readOnly);
    const qDeep = (rs, sel) => rs.flatMap((r) => {{ try {{ return Array.from(r.querySelectorAll(sel)); }} catch (_) {{ return []; }} }});
    const pickSel = (rs, sel) => {{ const m = qDeep(rs, sel); return m.find(isVis) || m[0] || null; }};
    const formOf = (el) => el && (el.form || (typeof el.closest === 'function' ? el.closest('form') : null));
    const isPwInput = (el) => Boolean(el && el.tagName === 'INPUT' && String(el.type || '').toLowerCase() === 'password');

    let pwEl = null;
    if (mode !== 'username_only') {{
      const rawPwEl = pSel ? pickSel(roots, pSel) : (qDeep(roots, 'input[type="password"]').find(isEditable) || null);
      if (pSel && !rawPwEl) return {{ status: 'password_not_found', error: 'password_not_found: password selector did not match any element' }};
      if (rawPwEl && !isPwInput(rawPwEl)) return {{ status: 'password_not_found', error: 'password_not_found: target element is not an <input type="password">' }};
      if ((mode === 'both' || mode === 'password_only') && !rawPwEl) {{
        return {{ status: 'password_not_found', error: 'password_not_found: no visible <input type="password"> found on page' }};
      }}
      pwEl = rawPwEl;
    }}

    const submitKeywords = ['next', 'continue', 'sign in', 'log in', 'login', 'submit', 'далее', 'продолжить', 'войти'];
    const normBtnText = (el) => String(el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || '').trim().toLowerCase().replace(/\s+/g, ' ').replace(/^[^a-zа-яё0-9]+|[^a-zа-яё0-9]+$/gi, '');
    const isOAuthOrNonSubmit = (txt) => /(?:^|[\s\-_/])(?:google|apple|github|facebook|microsoft|vk|yandex|telegram|sso|oauth|passkey|forgot|cancel|back|sign up|create account|отмен|назад|через|with|забыл)/i.test(txt);
    const isActionBtnText = (el) => {{
      const txt = normBtnText(el);
      if (!txt || txt.length > 48 || isOAuthOrNonSubmit(txt)) return false;
      return submitKeywords.some((kw) => txt === kw || txt.startsWith(kw + ' ') || txt.endsWith(' ' + kw));
    }};
    const isActionBtn = (el) => Boolean(el && !el.disabled && isVis(el) && isActionBtnText(el));
    const isDisabledActionBtn = (el) => Boolean(el && el.disabled && isVisEvenDisabled(el) && isActionBtnText(el));
    const findFormSubmitBtn = (form) => {{
      if (!form) return null;
      const explicit = Array.from(form.querySelectorAll('button[type="submit"], input[type="submit"]')).find((b) => !b.disabled && isVis(b));
      if (explicit) return explicit;
      const labeled = Array.from(form.querySelectorAll('button:not([type]), button[type="button"], input[type="button"], [role="button"]')).find(isActionBtn);
      if (labeled) return labeled;
      return Array.from(form.querySelectorAll('button:not([type])')).find((b) => !b.disabled && isVis(b) && !isOAuthOrNonSubmit(normBtnText(b))) || null;
    }};
    const hasDisabledSubmitBtn = (form) => {{
      if (!form) return false;
      const explicit = Array.from(form.querySelectorAll('button[type="submit"], input[type="submit"]')).some((b) => b.disabled && isVisEvenDisabled(b));
      if (explicit) return true;
      return Array.from(form.querySelectorAll('button:not([type]), button[type="button"], input[type="button"], [role="button"]')).some(isDisabledActionBtn);
    }};
    const findSpaSubmitBtn = (anchor, allowWholeDoc) => {{
      let cur = anchor && anchor.parentElement;
      for (let depth = 0; depth < 6 && cur && cur !== document.body && cur !== document.documentElement; depth++, cur = cur.parentElement) {{
        const btns = Array.from(cur.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')).filter(isActionBtn);
        if (btns.length) {{
          const after = anchor ? btns.filter((b) => {{ try {{ return Boolean(anchor.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING); }} catch (_) {{ return false; }} }}) : [];
          return after[0] || btns[0];
        }}
      }}
      if (!allowWholeDoc) return null;
      const allBtns = qDeep(roots, 'button, input[type="submit"], input[type="button"], [role="button"]').filter(isActionBtn);
      if (!allBtns.length) return null;
      const after = anchor ? allBtns.filter((b) => {{ try {{ return Boolean(anchor.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING); }} catch (_) {{ return false; }} }}) : [];
      return after[0] || allBtns[0];
    }};
    const hasDisabledSubmitBtnNear = (anchor, allowWholeDoc) => {{
      let cur = anchor && anchor.parentElement;
      for (let depth = 0; depth < 6 && cur && cur !== document.body && cur !== document.documentElement; depth++, cur = cur.parentElement) {{
        if (Array.from(cur.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')).some(isDisabledActionBtn)) return true;
      }}
      if (!allowWholeDoc) return false;
      return qDeep(roots, 'button, input[type="submit"], input[type="button"], [role="button"]').some(isDisabledActionBtn);
    }};

    const skip = new Set(['password','hidden','checkbox','radio','submit','button','file','reset','image','search','range','color','date','time','datetime-local','month','week']);
    const isUserCandidate = (el) => {{
      if (!el || el === pwEl || el.tagName !== 'INPUT' || !isEditable(el)) return false;
      return !skip.has(String(el.type || 'text').toLowerCase());
    }};
    const userHintRe = /(email|mail|login|user|account|phone|почт|логин|телефон)/i;
    const hasUserHint = (el) => {{
      const parts = [el.getAttribute('name'), el.getAttribute('id'), el.getAttribute('placeholder'), el.getAttribute('aria-label'), el.getAttribute('autocomplete')].filter(Boolean).join(' ');
      return userHintRe.test(parts);
    }};
    const isPrimaryUserInput = (el) => {{
      if (!isUserCandidate(el)) return false;
      const t = String(el.type || 'text').toLowerCase();
      const ac = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
      return t === 'email' || ac.includes('username') || ac.includes('email');
    }};
    const isSecondaryUserInput = (el) => {{
      if (!isUserCandidate(el)) return false;
      const t = String(el.type || 'text').toLowerCase();
      return (t === 'text' || t === 'tel' || t === 'email') && hasUserHint(el);
    }};
    const preferBeforePw = (cs) => {{
      if (!cs.length) return null;
      if (pwEl) {{
        const bef = cs.filter((c) => {{ try {{ return Boolean(c.compareDocumentPosition(pwEl) & Node.DOCUMENT_POSITION_FOLLOWING); }} catch (_) {{ return false; }} }});
        if (bef.length) return bef[bef.length - 1];
      }}
      return cs[0];
    }};
    const pickUserInScope = (scope, allowGeneric) => {{
      const allInputs = qDeep(scope, 'input').filter(isUserCandidate);
      const p1 = allInputs.filter(isPrimaryUserInput);
      if (p1.length) return preferBeforePw(p1);
      const p2 = allInputs.filter(isSecondaryUserInput);
      if (p2.length) return preferBeforePw(p2);
      if (allowGeneric) {{
        const p3 = allInputs.filter((el) => {{ const t = String(el.type || 'text').toLowerCase(); return t === 'text' || t === 'tel'; }});
        if (p3.length) return preferBeforePw(p3);
      }}
      return null;
    }};
    const pickStep1FormInput = () => {{
      for (const form of qDeep(roots, 'form')) {{
        if (!findFormSubmitBtn(form) && !hasDisabledSubmitBtn(form)) continue;
        const texts = Array.from(form.querySelectorAll('input')).filter((el) => {{
          if (!isUserCandidate(el)) return false;
          const t = String(el.type || 'text').toLowerCase();
          return t === 'text' || t === 'tel';
        }});
        if (texts.length === 1) return texts[0];
      }}
      return null;
    }};

    let userEl = null;
    if (mode !== 'password_only') {{
      if (uSel) {{
        const picked = pickSel(roots, uSel);
        userEl = (picked && picked !== pwEl) ? picked : null;
      }} else if (pwEl) {{
        const pwForm = formOf(pwEl);
        userEl = (pwForm && pickUserInScope([pwForm], true)) || pickUserInScope(roots, true);
      }} else {{
        userEl = pickUserInScope(roots, false) || pickStep1FormInput();
      }}
    }}

    if (mode === 'username_only' && !userEl) {{
      if (autoNoPw) return {{ status: 'password_not_found', error: 'password_not_found: no visible <input type="password"> or login/email field found on page' }};
      return {{ status: 'login_field_not_found', error: uSel ? 'login_field_not_found: username selector did not match any element' : 'login_field_not_found: no visible login/email field found on page' }};
    }}
    if (!pwEl && (!userEl || !u)) {{
      return {{ status: 'password_not_found', error: 'password_not_found: no visible <input type="password"> or login/email field found on page' }};
    }}

    const rectOf = (el) => {{
      if (!el) return null;
      try {{ if (typeof el.scrollIntoView === 'function') el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }}); }} catch (_) {{}}
      const r = el.getBoundingClientRect();
      if (!r || !(r.width > 0 && r.height > 0)) return null;
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      if (
        !Number.isFinite(cx) || !Number.isFinite(cy)
        || cx < 0 || cy < 0
        || cx > window.innerWidth || cy > window.innerHeight
      ) return null;
      return {{ x: Math.round(cx * 100) / 100, y: Math.round(cy * 100) / 100 }};
    }};
    const setVal = (el, val) => {{
      try {{ el.focus(); }} catch (_) {{}}
      const proto = el instanceof HTMLTextAreaElement ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
      const d = Object.getOwnPropertyDescriptor(proto, 'value');
      if (d && typeof d.set === 'function') d.set.call(el, val); else el.value = val;
      el.dispatchEvent(new Event('input', {{ bubbles: true, composed: true }}));
      el.dispatchEvent(new Event('change', {{ bubbles: true, composed: true }}));
    }};
    // Keep references and helpers inside the isolated world for stepwise native CDP input
    // (avoids calling scrollIntoView on multiple elements before clicking, and supports post-fill requestSubmit / submit button lookup).
    const hasUser = Boolean(userEl && mode !== 'password_only' && u);
    const hasPw = Boolean(pwEl && mode !== 'username_only' && hasPwSecret);
    globalThis.__adbCredState = {{
      userEl,
      pwEl,
      rectOf,
      setVal,
      isPwInput,
      formOf,
      findFormSubmitBtn,
      findSpaSubmitBtn,
      hasDisabledSubmitBtn,
      hasDisabledSubmitBtnNear,
    }};
    const needsSubmitProbe = Boolean(doSubmit && (hasUser || hasPw));
    const step = (hasUser && hasPw) ? 'both' : (hasPw ? 'password_only' : (hasUser ? 'username_only' : null));
    return {{
      hasUser,
      hasPw,
      needsSubmitProbe,
      usernameFilled: false,
      passwordFilled: false,
      submitted: false,
      needsEnterKey: false,
      step,
      actualOrigin: parsedUrl.origin,
    }};
  }} catch (e) {{ return {{ error: String(e && e.message ? e.message : e) }}; }}
}})({spec_js}, {u}, {has_pw_secret}, {us}, {ps}, {submit}, {mode_js}, {auto_no_pw})"#
    ))
}

struct CdpConnection {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    buffered_events: VecDeque<Value>,
}

impl CdpConnection {
    async fn connect_port(debug_port: u16, ver_to: Duration, deadline: Instant) -> Result<Self, CdpError> {
        let ver = fetch_cdp_version(debug_port, ver_to).await?;
        let validated_ws_url = validate_cdp_ws_url(&ver.web_socket_debugger_url, debug_port)?;
        let rem = remaining_or_timeout(deadline, "WS connect")?;
        let (ws, _) = tokio::time::timeout(rem, connect_async(validated_ws_url.as_str()))
            .await
            .map_err(|_| CdpError::Timeout(format!("WS connect to {}", validated_ws_url)))?
            .map_err(|e| CdpError::WebSocket(e.to_string()))?;
        Ok(Self { ws, next_id: 1, buffered_events: VecDeque::new() })
    }

    async fn send_raw_command(&mut self, method: &str, params: Value, sid: Option<&str>) -> Result<u64, CdpError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut payload = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = sid { payload["sessionId"] = Value::String(s.to_owned()); }
        self.ws.send(Message::Text(payload.to_string().into())).await.map_err(|e| CdpError::WebSocket(e.to_string()))?;
        Ok(id)
    }

    async fn call(&mut self, method: &str, params: Value, sid: Option<&str>, deadline: Instant) -> Result<Value, CdpError> {
        self.send_command(method, params, sid, remaining_or_timeout(deadline, method)?).await
    }

    async fn send_command(&mut self, method: &str, params: Value, sid: Option<&str>, timeout: Duration) -> Result<Value, CdpError> {
        let id = self.send_raw_command(method, params, sid).await?;
        let deadline = Instant::now() + timeout;
        loop {
            let msg = self.read_socket_json(remaining_or_timeout(deadline, method)?).await?;
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = msg.get("error") {
                    return Err(CdpError::Protocol { method: method.into(), message: err.to_string() });
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            if msg.get("method").is_some() { self.buffered_events.push_back(msg); }
        }
    }

    async fn next_message(&mut self, timeout: Duration) -> Result<Value, CdpError> {
        if let Some(ev) = self.buffered_events.pop_front() { return Ok(ev); }
        self.read_socket_json(timeout).await
    }

    async fn read_socket_json(&mut self, timeout: Duration) -> Result<Value, CdpError> {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = remaining_or_timeout(deadline, "WS read")?;
            match tokio::time::timeout(rem, self.ws.next()).await.map_err(|_| CdpError::Timeout("WS read timed out".into()))? {
                Some(Ok(Message::Text(t))) => return Ok(serde_json::from_str(t.as_ref())?),
                Some(Ok(Message::Binary(b))) => return Ok(serde_json::from_slice(&b)?),
                Some(Ok(Message::Ping(p))) => { let _ = self.ws.send(Message::Pong(p)).await; }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => return Err(CdpError::WebSocket("CDP WebSocket closed".into())),
                Some(Err(e)) => return Err(CdpError::WebSocket(e.to_string())),
            }
        }
    }
}

async fn set_window_bounds(conn: &mut CdpConnection, wid: i64, bounds: Value, timeout: Duration) {
    let _ = conn.send_command("Browser.setWindowBounds", json!({ "windowId": wid, "bounds": bounds }), None, timeout).await;
}

fn req_str(val: &Value, key: &str, ctx: &str) -> Result<String, CdpError> {
    val.get(key).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| CdpError::InvalidResponse(format!("{ctx} missing {key}")))
}

fn remaining_or_timeout(deadline: Instant, ctx: &str) -> Result<Duration, CdpError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { Err(CdpError::Timeout(ctx.into())) } else { Ok(rem) }
}

fn pick_page_target_id(targets: &Value) -> Option<String> {
    targets.get("targetInfos")?.as_array()?.iter()
        .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))?
        .get("targetId")?.as_str().map(str::to_owned)
}

fn list_non_devtools_pages(targets: &Value) -> Vec<(String, String)> {
    targets
        .get("targetInfos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            if t.get("type").and_then(Value::as_str) != Some("page") {
                return None;
            }
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            if url.starts_with("devtools://") {
                return None;
            }
            let id = t.get("targetId").and_then(Value::as_str)?.to_owned();
            Some((id, url.to_owned()))
        })
        .collect()
}

fn is_blank_placeholder_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank")
}

fn parse_observed_fingerprint(val: &Value) -> Result<ObservedFingerprint, CdpError> {
    let o = val.as_object().ok_or_else(|| CdpError::InvalidResponse("probe result is not a JSON object".into()))?;
    let s = |k: &str| o.get(k)?.as_str().filter(|v| !v.is_empty()).map(str::to_owned);
    let sv = |k: &str| o.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    let brands = |k: &str| o.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|i| Some(UaChBrand { brand: i.get("brand")?.as_str()?.into(), version: i.get("version")?.as_str()?.into() })).collect()).unwrap_or_default();

    Ok(ObservedFingerprint {
        ua: s("ua"), chrome: s("chrome"), platform: s("platform"), language: s("language"), languages: sv("languages"),
        timezone: s("timezone"), hardware_concurrency: o.get("hardwareConcurrency").and_then(Value::as_u64).map(|v| v as u32),
        device_memory: o.get("deviceMemory").and_then(Value::as_f64), webgl_vendor: s("webglVendor"), webgl_renderer: s("webglRenderer"),
        canvas: s("canvas"), audio: s("audio"), screen: s("screen"), available_screen: s("availableScreen"),
        color_depth: o.get("colorDepth").and_then(Value::as_u64).map(|v| v as u32),
        device_pixel_ratio: o.get("devicePixelRatio").and_then(Value::as_f64),
        ua_ch_platform: s("uaChPlatform"), ua_ch_platform_version: s("uaChPlatformVersion"),
        ua_ch_brands: brands("uaChBrands"), ua_ch_full_version_list: brands("uaChFullVersionList"),
        webrtc: s("webrtc"), webdriver: o.get("webdriver").and_then(Value::as_bool), geolocation: s("geolocation"),
        captured_at: o.get("capturedAt").and_then(Value::as_i64).unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
        errors: sv("errors"),
    })
}

const FINGERPRINT_PROBE_JS: &str = r#"(async () => {
  const errors = [];
  const sha = async (u8) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', u8))).map((x) => x.toString(16).padStart(2, '0')).join('');
  const ua = navigator.userAgent || null;
  const chrome = (ua && ua.match(/Chrome\/([0-9.]+)/)?.[1]) || null;
  let timezone = null, canvas = null, audio = null, webglVendor = null, webglRenderer = null, geolocation = null;
  let uaChPlatform = null, uaChPlatformVersion = null, uaChBrands = [], uaChFullVersionList = [], webrtc = 'unavailable';

  try { timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null; } catch (e) { errors.push('timezone:' + e); }
  try {
    const c = document.createElement('canvas'); c.width = 240; c.height = 60;
    const x = c.getContext('2d');
    if (x) {
      x.fillStyle = '#f6f7f9'; x.fillRect(0, 0, 240, 60); x.fillStyle = '#069'; x.fillRect(10, 8, 80, 22);
      x.fillStyle = '#112233'; x.font = '14px sans-serif'; x.fillText('AntiDebrowser fp 🎨 012345', 8, 42);
      x.strokeStyle = 'rgba(102, 204, 0, 0.7)'; x.beginPath(); x.arc(200, 30, 18, 0, Math.PI * 2); x.stroke();
      canvas = await sha(new TextEncoder().encode(c.toDataURL('image/png')));
    }
  } catch (e) { errors.push('canvas:' + e); }

  try {
    const AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (AC) {
      const ctx = new AC(1, 5000, 44100), osc = ctx.createOscillator(), comp = ctx.createDynamicsCompressor();
      osc.type = 'triangle'; osc.frequency.setValueAtTime(10000, ctx.currentTime);
      comp.threshold.setValueAtTime(-50, ctx.currentTime); comp.knee.setValueAtTime(40, ctx.currentTime);
      comp.ratio.setValueAtTime(12, ctx.currentTime); comp.attack.setValueAtTime(0, ctx.currentTime); comp.release.setValueAtTime(0.25, ctx.currentTime);
      osc.connect(comp); comp.connect(ctx.destination); osc.start(0);
      const ch = (await ctx.startRendering()).getChannelData(0);
      const sl = new Float32Array(ch.subarray(0, Math.min(1000, ch.length)));
      audio = await sha(new Uint8Array(sl.buffer, sl.byteOffset, sl.byteLength));
    }
  } catch (e) { errors.push('audio:' + e); }

  try {
    const gl = document.createElement('canvas').getContext('webgl2') || document.createElement('canvas').getContext('webgl') || document.createElement('canvas').getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      webglVendor = gl.getParameter(dbg ? dbg.UNMASKED_VENDOR_WEBGL : gl.VENDOR) || null;
      webglRenderer = gl.getParameter(dbg ? dbg.UNMASKED_RENDERER_WEBGL : gl.RENDERER) || null;
    }
  } catch (e) { errors.push('webgl:' + e); }

  const mapB = (l) => Array.isArray(l) ? l.map((b) => ({ brand: String(b.brand || ''), version: String(b.version || '') })) : [];
  try {
    if (navigator.userAgentData) {
      uaChPlatform = navigator.userAgentData.platform || null;
      uaChBrands = mapB(navigator.userAgentData.brands);
      if (typeof navigator.userAgentData.getHighEntropyValues === 'function') {
        const hi = await navigator.userAgentData.getHighEntropyValues(['platform', 'platformVersion', 'fullVersionList']);
        if (hi.platform) uaChPlatform = hi.platform;
        if (hi.platformVersion) uaChPlatformVersion = hi.platformVersion;
        uaChFullVersionList = mapB(hi.fullVersionList);
      }
    }
  } catch (e) { errors.push('uaCh:' + e); }

  try {
    if (navigator.permissions && navigator.geolocation) {
      const perm = await navigator.permissions.query({ name: 'geolocation' });
      if (perm && perm.state === 'granted') {
        geolocation = await new Promise((res) => {
          const t = setTimeout(() => res(null), 150);
          navigator.geolocation.getCurrentPosition(
            (p) => { clearTimeout(t); res(`${p.coords.latitude.toFixed(4)},${p.coords.longitude.toFixed(4)}`); },
            () => { clearTimeout(t); res(null); }, { timeout: 120, maximumAge: 60000 }
          );
        });
      }
    }
  } catch (_) {}

  try {
    if (typeof RTCPeerConnection !== 'undefined') {
      webrtc = await new Promise((res) => {
        const pc = new RTCPeerConnection({ iceServers: [] }), cs = [];
        let ok = false;
        const done = () => { if (ok) return; ok = true; try { pc.close(); } catch (_) {} res(cs.length ? cs.join(';') : 'none'); };
        const t = setTimeout(done, 250);
        pc.onicecandidate = (ev) => { if (ev.candidate && ev.candidate.candidate) cs.push(ev.candidate.candidate); else { clearTimeout(t); done(); } };
        pc.createDataChannel('probe');
        pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => { clearTimeout(t); done(); });
      });
    }
  } catch (e) { webrtc = 'blocked'; errors.push('webrtc:' + e); }

  return {
    ua, chrome, platform: navigator.platform || null, language: navigator.language || null,
    languages: Array.isArray(navigator.languages) ? Array.from(navigator.languages) : [],
    timezone, hardwareConcurrency: typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null,
    deviceMemory: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
    webglVendor, webglRenderer, canvas, audio, screen: `${screen.width}x${screen.height}`,
    availableScreen: `${screen.availWidth}x${screen.availHeight}`,
    colorDepth: typeof screen.colorDepth === 'number' ? screen.colorDepth : null,
    devicePixelRatio: typeof window.devicePixelRatio === 'number' ? window.devicePixelRatio : null,
    uaChPlatform, uaChPlatformVersion, uaChBrands, uaChFullVersionList,
    webrtc, webdriver: Boolean(navigator.webdriver), geolocation, capturedAt: Date.now(), errors,
  };
})()"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_validate_cdp_ws_url_enforces_ws_loopback_and_exact_port() {
        assert!(validate_cdp_ws_url("ws://127.0.0.1:9333/devtools/browser/abc", 9333).is_ok());
        assert!(validate_cdp_ws_url("ws://[::1]:9333/devtools/browser/abc", 9333).is_ok());

        for bad in [
            "wss://127.0.0.1:9333/devtools/browser/abc",
            "http://127.0.0.1:9333/devtools/browser/abc",
            "ws://evil.example.com:9333/devtools/browser/abc",
            "ws://localhost:9333/devtools/browser/abc",
            "ws://127.0.0.2:9333/devtools/browser/abc",
            "ws://127.0.0.1:9444/devtools/browser/abc",
            "ws://127.0.0.1/devtools/browser/abc",
            "ws://user:pass@127.0.0.1:9333/devtools/browser/abc",
            "not-a-url",
        ] {
            assert!(
                matches!(validate_cdp_ws_url(bad, 9333), Err(CdpError::InvalidResponse(_))),
                "must reject unsafe webSocketDebuggerUrl: {bad}"
            );
        }
    }

    #[test]
    fn parse_observed_fingerprint_targets_and_window_fit_stop() {
        let p = parse_observed_fingerprint(&json!({
            "ua": "Mozilla/5.0 Chrome/136.0.0.0", "chrome": "136.0.0.0", "platform": "MacIntel",
            "language": "en-US", "languages": ["en-US", "en"], "timezone": "Asia/Singapore",
            "hardwareConcurrency": 8, "deviceMemory": 8, "webglVendor": "Google Inc. (Apple)",
            "webglRenderer": "ANGLE (Apple, Apple M1)", "canvas": "abcd1234", "audio": "ef567890",
            "screen": "1440x900", "availableScreen": "1440x875", "colorDepth": 24, "devicePixelRatio": 2.0,
            "uaChPlatform": "macOS", "uaChPlatformVersion": "15.2.0",
            "uaChBrands": [{"brand": "Chromium", "version": "136"}],
            "uaChFullVersionList": [{"brand": "Chromium", "version": "136.0.0.0"}],
            "webrtc": "none", "webdriver": false, "geolocation": null, "capturedAt": 1700000000000i64, "errors": []
        })).unwrap();
        assert_eq!((p.platform.as_deref(), p.timezone.as_deref(), p.hardware_concurrency, p.webdriver, p.screen.as_deref()),
            (Some("MacIntel"), Some("Asia/Singapore"), Some(8), Some(false), Some("1440x900")));
        assert_eq!((p.ua_ch_brands.len(), p.ua_ch_full_version_list.len()), (1, 1));
        assert_eq!(pick_page_target_id(&json!({ "targetInfos": [{ "targetId": "sw-1", "type": "service_worker" }] })), None);
        assert_eq!(pick_page_target_id(&json!({ "targetInfos": [{ "targetId": "sw-1", "type": "service_worker" }, { "targetId": "page-42", "type": "page" }] })), Some("page-42".into()));

        let to = CdpError::Timeout("Target.getTargets".into());
        for n in 1..WINDOW_FIT_MAX_CONSECUTIVE_ERRORS { assert!(!window_fit_should_stop(&to, n)); }
        assert!(window_fit_should_stop(&to, WINDOW_FIT_MAX_CONSECUTIVE_ERRORS));
        assert!(window_fit_should_stop(&CdpError::WebSocket("closed".into()), 1));
    }

    async fn spawn_mock_cdp(target_url: &'static str, live_href: &'static str, fill_resp: Value) -> (u16, tokio::sync::oneshot::Receiver<Vec<String>>) {
        spawn_mock_cdp_with_pw(target_url, live_href, true, fill_resp).await
    }

    async fn accept_single_port_cdp_ws(listener: tokio::net::TcpListener, port: u16) -> Option<WebSocketStream<TcpStream>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return None };
            let mut peek = [0u8; 512];
            let n = s.peek(&mut peek).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&peek[..n]);
            if head.starts_with("GET /json/version") {
                let _ = s.read(&mut [0u8; 1024]).await;
                let body = json!({
                    "Browser": "Chrome/155.0.0.0",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/mock")
                })
                .to_string();
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                continue;
            }
            return tokio_tungstenite::accept_async(s).await.ok();
        }
    }

    async fn spawn_mock_cdp_with_pw(
        target_url: &'static str,
        live_href: &'static str,
        has_visible_password: bool,
        fill_resp: Value,
    ) -> (u16, tokio::sync::oneshot::Receiver<Vec<String>>) {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut recorded = Vec::new();
            if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    recorded.push(text.to_string());
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                    let result = match method {
                        "Target.getTargets" => json!({ "targetInfos": [{ "targetId": "page-1", "type": "page", "url": target_url }] }),
                        "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
                        "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "frame-1" } } }),
                        "Page.createIsolatedWorld" => json!({ "executionContextId": 42 }),
                        "Runtime.evaluate" => {
                            let expr = req.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
                            let val = if expr == "String(window.location.href || '')" {
                                json!(live_href)
                            } else if expr == CREDENTIAL_PREFLIGHT_JS {
                                json!({ "href": live_href, "hasVisiblePassword": has_visible_password })
                            } else {
                                fill_resp.clone()
                            };
                            json!({ "result": { "value": val } })
                        }
                        _ => json!({}),
                    };
                    let _ = ws.send(Message::Text(json!({ "id": id, "result": result }).to_string().into())).await;
                    if method == "Target.detachFromTarget" { break; }
                }
            }
            let _ = tx.send(recorded);
        });
        (port, rx)
    }

    #[tokio::test]
    async fn wait_for_ready_exits_on_death_and_fill_credential_enforces_origin_and_detach() {
        let mut calls = 0;
        assert!(matches!(wait_for_cdp_ready(59_991, Duration::from_secs(10), || { calls += 1; false }).await, Err(CdpError::ProcessExited)) && calls == 1);

        let cred = CredentialRecord {
            id: "c_0123456789ab".into(), profile_id: "p_0123456789ab".into(), label: "Suno".into(),
            origin_pattern: "suno.com".into(), username: "artist@example.com".into(),
            password: crate::models::RedactedString::new("ULTRA_SECRET_PW_9876"), notes: String::new(), created_at: 1, updated_at: 1,
        };
        let (p1, rx1) = spawn_mock_cdp("https://suno.com/login", "https://evil-suno.com/phish", json!({})).await;
        assert!(matches!(fill_credential_via_cdp(p1, Some("page-1"), &cred, None, None, true, CredentialFillMode::Auto, Duration::from_secs(5)).await, Err(CdpError::OriginMismatch { .. })));
        let sent1 = rx1.await.unwrap();
        assert!(sent1.iter().all(|m| !m.contains("ULTRA_SECRET_PW_9876")) && sent1.iter().any(|m| m.contains("\"Target.detachFromTarget\"")));

        let (p2, rx2) = spawn_mock_cdp("https://app.suno.com/login", "https://app.suno.com/login", json!({ "usernameFilled": true, "passwordFilled": true, "submitted": false, "needsEnterKey": true })).await;
        let res = fill_credential_via_cdp(p2, None, &cred, None, None, true, CredentialFillMode::Auto, Duration::from_secs(5)).await.unwrap();
        assert!(res.filled && res.username_filled && res.password_filled && res.submitted && res.origin == "https://app.suno.com" && res.label == "Suno");
        assert!(!serde_json::to_string(&res).unwrap().contains("ULTRA_SECRET_PW_9876"));
        let sent2 = rx2.await.unwrap();
        assert!(sent2.iter().any(|m| m.contains("\"Input.dispatchKeyEvent\"")) && sent2.iter().any(|m| m.contains("\"Target.detachFromTarget\"")) && !sent2.iter().any(|m| m.contains("\"Runtime.enable\"")));
    }

    #[tokio::test]
    async fn apply_geolocation_override_via_cdp_applies_to_open_pages() {
        let (port, rx) = spawn_mock_cdp("https://example.com/", "https://example.com/", json!({})).await;
        let applied = apply_geolocation_override_via_cdp(port, 52.52, 13.405, 35.0, Duration::from_secs(5)).await.unwrap();
        assert_eq!(applied, 1);
        let sent = rx.await.unwrap();
        assert!(sent.iter().any(|m| m.contains("\"Emulation.setGeolocationOverride\"") && m.contains("52.52") && m.contains("13.405") && m.contains("35.0")));
        assert!(sent.iter().any(|m| m.contains("\"Target.detachFromTarget\"")));
    }

    #[tokio::test]
    async fn audit2_atomic_origin_check_strict_password_input_and_secret_marker() {
        let cred = CredentialRecord {
            id: "c_0123456789ab".into(), profile_id: "p_0123456789ab".into(), label: "Suno".into(),
            origin_pattern: "https://*.suno.com:8443".into(), username: "artist@example.com".into(),
            password: crate::models::RedactedString::new("SECRET_PW"), notes: String::new(), created_at: 1, updated_at: 1,
        };
        let js = build_credential_fill_js(&cred, None, Some("#pw"), false, CredentialFillMode::Both, false).unwrap();
        assert!(js.contains("origin_mismatch"), "JS must include atomic origin check");
        assert!(!js.contains("data-adb-secret-filled"), "JS must NOT leave data-adb-secret-filled DOM marker on page");
        assert!(js.contains("password_not_found"), "JS must reject non-password elements");
        assert!(js.contains("\"host\":\"suno.com\"") && js.contains("\"requiredScheme\":\"https\"") && js.contains("\"requiredPort\":8443"));
        assert!(js.find("origin_mismatch").unwrap() < js.find("setVal").unwrap(), "origin check must run before filling");

        let cred2 = CredentialRecord { origin_pattern: "suno.com".into(), ..cred.clone() };
        let (p_redir, _rx) = spawn_mock_cdp(
            "https://suno.com/login",
            "https://suno.com/login",
            json!({ "status": "origin_mismatch", "actualUrl": "https://evil.example/sso" }),
        ).await;
        match fill_credential_via_cdp(p_redir, Some("page-1"), &cred2, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await {
            Err(CdpError::OriginMismatch { actual_url, origin_pattern }) => {
                assert_eq!(actual_url, "https://evil.example/sso");
                assert_eq!(origin_pattern, "suno.com");
            }
            other => panic!("expected OriginMismatch on atomic redirect, got {other:?}"),
        }

        let (p_nonpw, _rx2) = spawn_mock_cdp(
            "https://suno.com/login",
            "https://suno.com/login",
            json!({ "status": "password_not_found", "error": "password_not_found: target element is not an <input type=\"password\">" }),
        ).await;
        match fill_credential_via_cdp(p_nonpw, Some("page-1"), &cred2, None, Some("#text-input"), false, CredentialFillMode::Auto, Duration::from_secs(5)).await {
            Err(CdpError::Protocol { message, .. }) => assert!(message.contains("password_not_found")),
            other => panic!("expected Protocol(password_not_found), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn audit3_isolated_world_context_id_and_ipv6_host_normalization() {
        let cred = CredentialRecord {
            id: "c_ipv600000001".into(), profile_id: "p_0123456789ab".into(), label: "LocalIPv6".into(),
            origin_pattern: "http://[::1]:8080".into(), username: "admin".into(),
            password: crate::models::RedactedString::new("IPV6_SECRET_PW"), notes: String::new(), created_at: 1, updated_at: 1,
        };
        let js = build_credential_fill_js(&cred, None, None, false, CredentialFillMode::Auto, false).unwrap();
        assert!(js.contains("\"host\":\"::1\""), "originSpec.host must be bracket-stripped IPv6: {js}");
        assert!(js.contains("replace(/^\\[|\\]$/g"), "JS must strip brackets from parsedUrl.hostname");

        let (port, rx) = spawn_mock_cdp(
            "http://[::1]:8080/login",
            "http://[::1]:8080/login",
            json!({ "usernameFilled": true, "passwordFilled": true, "submitted": false, "needsEnterKey": false, "actualOrigin": "http://[::1]:8080" }),
        ).await;
        let res = fill_credential_via_cdp(port, Some("page-1"), &cred, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await.unwrap();
        assert!(res.filled && res.password_filled);
        let sent = rx.await.unwrap();
        assert!(sent.iter().any(|m| m.contains("\"Page.createIsolatedWorld\"") && m.contains("\"antidebrowser_cred_fill\"") && m.contains("\"grantUniveralAccess\":false")));
        let eval_msgs: Vec<Value> = sent.iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .filter(|v| v.get("method").and_then(Value::as_str) == Some("Runtime.evaluate"))
            .collect();
        assert_eq!(eval_msgs.len(), 2, "expected href check + fill eval");
        for ev in eval_msgs {
            assert!(ev.pointer("/params/contextId").and_then(Value::as_i64).is_some(), "Runtime.evaluate must pass isolated contextId: {ev}");
        }
    }

    #[tokio::test]
    async fn two_step_login_modes_security_and_step_hints() {
        let cred = CredentialRecord {
            id: "c_twostep00001".into(),
            profile_id: "p_0123456789ab".into(),
            label: "TwoStepApp".into(),
            origin_pattern: "accounts.example.com".into(),
            username: "alice@example.com".into(),
            password: crate::models::RedactedString::new("SUPER_SECRET_TWO_STEP_PW_777"),
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        };

        // 1. mode="auto" step 1 (no visible <input type="password">):
        //    password MUST NOT appear anywhere in WebSocket traffic or JS; returns step="username_only" + next_step.
        let (p_step1, rx_step1) = spawn_mock_cdp_with_pw(
            "https://accounts.example.com/signin",
            "https://accounts.example.com/signin",
            false,
            json!({
                "usernameFilled": true, "passwordFilled": false, "submitted": true,
                "needsEnterKey": false, "step": "username_only", "actualOrigin": "https://accounts.example.com"
            }),
        ).await;
        let r1 = fill_credential_via_cdp(
            p_step1, Some("page-1"), &cred, None, None, true, CredentialFillMode::Auto, Duration::from_secs(5),
        ).await.unwrap();
        assert!(r1.filled && r1.username_filled && !r1.password_filled && r1.submitted);
        assert_eq!(r1.step.as_deref(), Some("username_only"));
        assert!(r1.next_step.as_deref().is_some_and(|s| s.contains("browser_fill_credential")));
        let sent1 = rx_step1.await.unwrap();
        assert!(sent1.iter().all(|m| !m.contains("SUPER_SECRET_TWO_STEP_PW_777")), "password must NEVER be transmitted on step 1 in auto mode");
        let step1_exprs: Vec<String> = sent1.iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .filter_map(|v| v.pointer("/params/expression").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert!(
            step1_exprs.iter().any(|e| e.contains("\"username_only\"") && e.contains("origin_mismatch")),
            "step 1 JS must run username_only with atomic origin check"
        );

        // 2. mode="auto" step 2 & mode="password_only" (only <input type="password"> visible, no username field):
        for mode in [CredentialFillMode::Auto, CredentialFillMode::PasswordOnly] {
            let (p_s2, rx_s2) = spawn_mock_cdp_with_pw(
                "https://accounts.example.com/signin/password",
                "https://accounts.example.com/signin/password",
                true,
                json!({
                    "usernameFilled": false, "passwordFilled": true, "submitted": true,
                    "needsEnterKey": false, "step": "password_only", "actualOrigin": "https://accounts.example.com"
                }),
            ).await;
            let r2 = fill_credential_via_cdp(
                p_s2, Some("page-1"), &cred, None, None, true, mode, Duration::from_secs(5),
            ).await.unwrap();
            assert!(r2.filled && !r2.username_filled && r2.password_filled && r2.submitted);
            assert_eq!(r2.step.as_deref(), Some("password_only"));
            assert!(r2.next_step.is_none());
            let sent2 = rx_s2.await.unwrap();
            if mode == CredentialFillMode::PasswordOnly {
                assert!(sent2.iter().all(|m| !m.contains("alice@example.com")), "password_only should not send username into JS");
            }
        }

        // 3. mode="username_only" even when a visible <input type="password"> exists on the page:
        //    password MUST NOT be sent over CDP WebSocket.
        let (p_uonly, rx_uonly) = spawn_mock_cdp_with_pw(
            "https://accounts.example.com/login",
            "https://accounts.example.com/login",
            true,
            json!({
                "usernameFilled": true, "passwordFilled": false, "submitted": true,
                "needsEnterKey": false, "step": "username_only", "actualOrigin": "https://accounts.example.com"
            }),
        ).await;
        let r_u = fill_credential_via_cdp(
            p_uonly, Some("page-1"), &cred, None, None, true, CredentialFillMode::UsernameOnly, Duration::from_secs(5),
        ).await.unwrap();
        assert!(r_u.filled && r_u.username_filled && !r_u.password_filled);
        assert_eq!(r_u.step.as_deref(), Some("username_only"));
        let sent_u = rx_uonly.await.unwrap();
        assert!(sent_u.iter().all(|m| !m.contains("SUPER_SECRET_TWO_STEP_PW_777")), "username_only must NEVER transmit password bytes");

        // 4. mode="auto" with explicit password_selector pointing to non-password input -> strict password_not_found (no username_only fallback).
        let (p_strict_sel, rx_strict_sel) = spawn_mock_cdp_with_pw(
            "https://accounts.example.com/login",
            "https://accounts.example.com/login",
            false,
            json!({ "status": "password_not_found", "error": "password_not_found: target element is not an <input type=\"password\">" }),
        ).await;
        let err_sel = fill_credential_via_cdp(
            p_strict_sel, Some("page-1"), &cred, None, Some("#text-input"), false, CredentialFillMode::Auto, Duration::from_secs(5),
        ).await;
        assert!(matches!(err_sel, Err(CdpError::Protocol { ref message, .. }) if message.contains("password_not_found")), "got {err_sel:?}");
        let sent_strict = rx_strict_sel.await.unwrap();
        let strict_exprs: Vec<String> = sent_strict.iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .filter_map(|v| v.pointer("/params/expression").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert!(
            strict_exprs.iter().any(|e| e.contains("\"both\"")),
            "auto with explicit password_selector must execute in strict 'both' mode"
        );

        // 5. mode="both" without <input type="password"> -> strict password_not_found.
        let (p_both_missing, _rx_both) = spawn_mock_cdp_with_pw(
            "https://accounts.example.com/signin",
            "https://accounts.example.com/signin",
            false,
            json!({ "status": "password_not_found", "error": "password_not_found: no visible <input type=\"password\"> found on page" }),
        ).await;
        let err_both = fill_credential_via_cdp(
            p_both_missing, Some("page-1"), &cred, None, None, false, CredentialFillMode::Both, Duration::from_secs(5),
        ).await;
        assert!(matches!(err_both, Err(CdpError::Protocol { ref message, .. }) if message.contains("password_not_found")), "got {err_both:?}");

        // 6. Generated JS invariants across modes.
        let js_u = build_credential_fill_js(&cred, None, None, true, CredentialFillMode::UsernameOnly, true).unwrap();
        assert!(!js_u.contains("SUPER_SECRET_TWO_STEP_PW_777"), "username_only JS must not embed password");
        assert!(js_u.find("origin_mismatch").unwrap() < js_u.find("setVal").unwrap());
        assert!(js_u.contains("почт") && js_u.contains("продолжить") && js_u.contains("requestSubmit"));
    }

    #[tokio::test]
    async fn audit4_fill_credential_retries_frame_tree_and_refuses_target_id_fallback() {
        use tokio::net::TcpListener;

        async fn spawn_frame_tree_cdp(fail_count: usize) -> (u16, tokio::sync::oneshot::Receiver<Vec<String>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut recorded = Vec::new();
                let mut ft_calls = 0usize;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        recorded.push(text.to_string());
                        let req: Value = serde_json::from_str(&text).unwrap();
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => json!({ "id": id, "result": { "targetInfos": [{ "targetId": "target-99", "type": "page", "url": "https://suno.com/login" }] } }),
                            "Target.attachToTarget" => json!({ "id": id, "result": { "sessionId": "sess-1" } }),
                            "Page.getFrameTree" => {
                                ft_calls += 1;
                                if ft_calls <= fail_count {
                                    json!({ "id": id, "error": { "code": -32000, "message": "Frame tree unavailable" } })
                                } else {
                                    json!({ "id": id, "result": { "frameTree": { "frame": { "id": "real-frame-1" } } } })
                                }
                            }
                            "Page.createIsolatedWorld" => json!({ "id": id, "result": { "executionContextId": 77 } }),
                            "Runtime.evaluate" => {
                                let expr = req.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
                                let val = if expr == "String(window.location.href || '')" {
                                    json!("https://suno.com/login")
                                } else if expr == CREDENTIAL_PREFLIGHT_JS {
                                    json!({ "href": "https://suno.com/login", "hasVisiblePassword": true })
                                } else {
                                    json!({ "usernameFilled": true, "passwordFilled": true, "submitted": false, "needsEnterKey": false, "actualOrigin": "https://suno.com" })
                                };
                                json!({ "id": id, "result": { "result": { "value": val } } })
                            }
                            _ => json!({ "id": id, "result": {} }),
                        };
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        if method == "Target.detachFromTarget" { break; }
                    }
                }
                let _ = tx.send(recorded);
            });
            (port, rx)
        }

        let cred = CredentialRecord {
            id: "c_retry0000001".into(), profile_id: "p_0123456789ab".into(), label: "Suno".into(),
            origin_pattern: "suno.com".into(), username: "artist@example.com".into(),
            password: crate::models::RedactedString::new("SECRET_RETRY_PW"), notes: String::new(), created_at: 1, updated_at: 1,
        };

        // Transient failure (1st fails, 2nd succeeds): must succeed with real-frame-1 (never target-99)
        let (p_ok, rx_ok) = spawn_frame_tree_cdp(1).await;
        let res_ok = fill_credential_via_cdp(p_ok, Some("target-99"), &cred, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await.unwrap();
        assert!(res_ok.filled && res_ok.password_filled);
        let sent_ok = rx_ok.await.unwrap();
        assert!(sent_ok.iter().any(|m| m.contains("\"Page.createIsolatedWorld\"") && m.contains("\"real-frame-1\"")));
        assert!(!sent_ok.iter().any(|m| m.contains("\"Page.createIsolatedWorld\"") && m.contains("\"target-99\"")));

        // Persistent failure (both attempts fail): must return Protocol error, never createIsolatedWorld or evaluate, and still detach
        let (p_err, rx_err) = spawn_frame_tree_cdp(5).await;
        let err = fill_credential_via_cdp(p_err, Some("target-99"), &cred, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await;
        assert!(
            matches!(err, Err(CdpError::Protocol { ref method, .. }) if method == "Page.getFrameTree"),
            "expected Page.getFrameTree Protocol error, got {err:?}"
        );
        let sent_err = rx_err.await.unwrap();
        assert!(!sent_err.iter().any(|m| m.contains("\"Page.createIsolatedWorld\"")), "must not pass targetId to createIsolatedWorld");
        assert!(!sent_err.iter().any(|m| m.contains("\"Runtime.evaluate\"")), "must not fall back to MAIN world evaluate");
        assert!(sent_err.iter().any(|m| m.contains("\"Target.detachFromTarget\"")), "must still detach session");
    }

    #[tokio::test]
    async fn ensure_background_window_restores_saved_session_or_falls_back_to_about_blank() {
        use crate::session_restore::SavedWindow;
        use tokio::net::TcpListener;

        async fn spawn_bg_cdp(
            initial_targets: Value,
            fail_urls: Vec<&'static str>,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<Value>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut calls = Vec::new();
                let mut counter = 0u32;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        calls.push(req.clone());
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => json!({ "id": id, "result": { "targetInfos": initial_targets } }),
                            "Target.createTarget" => {
                                let url = req.pointer("/params/url").and_then(Value::as_str).unwrap_or("");
                                if fail_urls.contains(&url) {
                                    json!({ "id": id, "error": { "code": -32000, "message": "failed to create target" } })
                                } else {
                                    counter += 1;
                                    json!({ "id": id, "result": { "targetId": format!("t-{counter}") } })
                                }
                            }
                            "Target.closeTarget" => json!({ "id": id, "result": { "success": true } }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                    }
                }
                let _ = tx.send(calls);
            });
            (port, rx)
        }

        // 1. Empty saved session -> creates single about:blank background window
        let (p1, rx1) = spawn_bg_cdp(json!([]), vec![]).await;
        ensure_background_window_via_cdp(p1, &SavedSession::default(), Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls1 = rx1.await.unwrap();
        let creates1: Vec<_> = calls1.iter().filter(|c| c["method"] == "Target.createTarget").collect();
        assert_eq!(creates1.len(), 1);
        assert_eq!(creates1[0]["params"], json!({ "url": "about:blank", "newWindow": true, "background": true }));

        // 2. Saved multi-window session -> opens each window with newWindow:true for first tab and background:true for rest, no about:blank
        let saved = SavedSession::from_windows(vec![
            SavedWindow::new(vec!["https://example.com/".into(), "https://example.org/".into()]),
            SavedWindow::new(vec!["https://iana.org/".into()]),
        ]);
        let (p2, rx2) = spawn_bg_cdp(json!([]), vec![]).await;
        ensure_background_window_via_cdp(p2, &saved, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls2 = rx2.await.unwrap();
        let creates2: Vec<_> = calls2.iter().filter(|c| c["method"] == "Target.createTarget").collect();
        assert_eq!(creates2.len(), 3);
        assert_eq!(creates2[0]["params"], json!({ "url": "https://example.com/", "newWindow": true, "background": true }));
        assert_eq!(creates2[1]["params"], json!({ "url": "https://example.org/", "background": true }));
        assert_eq!(creates2[2]["params"], json!({ "url": "https://iana.org/", "newWindow": true, "background": true }));

        // 3. Existing stray about:blank gets closed after restoring real tabs (and re-checking Target.getTargets)
        let (p3, rx3) = spawn_bg_cdp(
            json!([{ "targetId": "blank-0", "type": "page", "url": "about:blank" }]),
            vec![],
        )
        .await;
        ensure_background_window_via_cdp(p3, &saved, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls3 = rx3.await.unwrap();
        assert!(calls3.iter().any(|c| c["method"] == "Target.closeTarget" && c["params"]["targetId"] == "blank-0"));
        assert!(calls3.iter().filter(|c| c["method"] == "Target.getTargets").count() >= 2);

        // 4. If every saved tab fails with protocol error, falls back to about:blank AND keeps URL in pending with attempt=1
        let fail_saved = SavedSession::from_windows(vec![SavedWindow::new(vec!["https://bad.example/".into()])]);
        let (p4, rx4) = spawn_bg_cdp(json!([]), vec!["https://bad.example/"]).await;
        let out4 = ensure_background_window_via_cdp(p4, &fail_saved, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls4 = rx4.await.unwrap();
        let creates4: Vec<_> = calls4.iter().filter(|c| c["method"] == "Target.createTarget").collect();
        assert_eq!(creates4.len(), 2);
        assert_eq!(creates4[1]["params"], json!({ "url": "about:blank", "newWindow": true, "background": true }));
        assert_eq!(out4.pending.windows.len(), 1);
        assert_eq!(out4.pending.windows[0].tabs, vec!["https://bad.example/"]);
        assert_eq!(out4.pending.failed_attempts.get("https://bad.example/"), Some(&1));

        // Attempt 2 keeps it in pending (attempt=2); attempt 3 drops it permanently
        let (p4b, _rx4b) = spawn_bg_cdp(json!([]), vec!["https://bad.example/"]).await;
        let out4b = ensure_background_window_via_cdp(p4b, &out4.pending, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out4b.pending.failed_attempts.get("https://bad.example/"), Some(&2));
        let (p4c, _rx4c) = spawn_bg_cdp(json!([]), vec!["https://bad.example/"]).await;
        let out4c = ensure_background_window_via_cdp(p4c, &out4b.pending, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert!(out4c.pending.is_empty(), "URL failing 3 times with protocol error must be dropped");
    }

    #[tokio::test]
    async fn audit5_extension_tab_does_not_cancel_restore_and_deduplicates_with_multiplicity() {
        use crate::session_restore::SavedWindow;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_custom_cdp(
            initial_targets: Value,
            disconnect_after_create: Option<usize>,
            stall_on_create: Option<usize>,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<Value>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut calls = Vec::new();
                let mut creates = 0usize;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        calls.push(req.clone());
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => json!({ "id": id, "result": { "targetInfos": initial_targets } }),
                            "Target.createTarget" => {
                                creates += 1;
                                if disconnect_after_create == Some(creates) {
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                if stall_on_create == Some(creates) {
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    break;
                                }
                                json!({ "id": id, "result": { "targetId": format!("t-{creates}") } })
                            }
                            "Target.closeTarget" => json!({ "id": id, "result": { "success": true } }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = tx.send(calls);
            });
            (port, rx)
        }

        // (a) Extension changelog tab + stray about:blank -> both saved tabs open, blank closed, extension tab NEVER closed
        let saved_two = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://example.com/".into(),
            "https://example.org/".into(),
        ])]);
        let (p1, rx1) = spawn_custom_cdp(
            json!([
                { "targetId": "ext-1", "type": "page", "url": "chrome-extension://abc/changelog.html" },
                { "targetId": "blank-0", "type": "page", "url": "about:blank" }
            ]),
            None,
            None,
        )
        .await;
        let out1 = ensure_background_window_via_cdp(p1, &saved_two, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert!(out1.pending.is_empty());
        let calls1 = rx1.await.unwrap();
        let created1: Vec<&str> = calls1
            .iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .filter_map(|c| c.pointer("/params/url").and_then(Value::as_str))
            .collect();
        assert_eq!(created1, vec!["https://example.com/", "https://example.org/"]);
        assert!(calls1.iter().any(|c| c["method"] == "Target.closeTarget" && c["params"]["targetId"] == "blank-0"));
        assert!(!calls1.iter().any(|c| c["method"] == "Target.closeTarget" && c["params"]["targetId"] == "ext-1"));

        // (b) 1 of 2 duplicate URLs already open (without trailing slash) -> opens only the missing copies
        let saved_dup = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://example.com/".into(),
            "https://example.com/".into(),
            "https://other.example/page?q=1".into(),
        ])]);
        let (p2, rx2) = spawn_custom_cdp(
            json!([
                { "targetId": "ext-1", "type": "page", "url": "chrome-extension://abc/changelog.html" },
                { "targetId": "open-1", "type": "page", "url": "https://example.com" }
            ]),
            None,
            None,
        )
        .await;
        let out2 = ensure_background_window_via_cdp(p2, &saved_dup, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert!(out2.pending.is_empty());
        let calls2 = rx2.await.unwrap();
        let created2: Vec<&str> = calls2
            .iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .filter_map(|c| c.pointer("/params/url").and_then(Value::as_str))
            .collect();
        assert_eq!(created2, vec!["https://example.com/", "https://other.example/page?q=1"]);
        assert!(!calls2.iter().any(|c| c["method"] == "Target.closeTarget"));

        // (c) CDP disconnect midway returns multiplicity-deduped snapshot with anchor_urls on broken window
        let saved_multi = SavedSession::from_windows(vec![
            SavedWindow::new(vec![
                "https://w1-a.example/".into(),
                "https://w1-b.example/".into(),
                "https://w1-c.example/".into(),
            ]),
            SavedWindow::new(vec!["https://w2-a.example/".into()]),
        ]);
        let (p3, _rx3) = spawn_custom_cdp(json!([]), Some(2), None).await;
        let out3 = ensure_background_window_via_cdp(p3, &saved_multi, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            out3.pending,
            SavedSession {
                windows: vec![
                    SavedWindow {
                        tabs: vec![
                            "https://w1-a.example/".into(),
                            "https://w1-b.example/".into(),
                            "https://w1-c.example/".into(),
                        ],
                        anchor_urls: vec!["https://w1-a.example/".into()],
                    },
                    SavedWindow::new(vec!["https://w2-a.example/".into()]),
                ],
                failed_attempts: BTreeMap::new(),
                is_unopened_remainder: false,
            }
        );

        // (d) CDP timeout midway returns multiplicity-deduped snapshot with anchor_urls on broken window
        let (p4, _rx4) = spawn_custom_cdp(json!([]), None, Some(2)).await;
        let out4 = ensure_background_window_via_cdp(p4, &saved_multi, Duration::from_millis(350), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            out4.pending,
            SavedSession {
                windows: vec![
                    SavedWindow {
                        tabs: vec![
                            "https://w1-a.example/".into(),
                            "https://w1-b.example/".into(),
                            "https://w1-c.example/".into(),
                        ],
                        anchor_urls: vec!["https://w1-a.example/".into()],
                    },
                    SavedWindow::new(vec!["https://w2-a.example/".into()]),
                ],
                failed_attempts: BTreeMap::new(),
                is_unopened_remainder: false,
            }
        );
    }

    #[tokio::test]
    async fn audit6_manual_restore_placeholder_recheck_batch_overflow_cancel_and_log_redaction() {
        use tokio::net::TcpListener;

        // 1. Log URL redaction strips path, query, fragment, and credentials
        assert_eq!(
            redact_url_for_log("https://user:pass@secret.example.com/private/path?token=xyz#hash"),
            "https://secret.example.com"
        );
        assert_eq!(
            redact_url_for_log("chrome-extension://abcdefghijklmnop/options.html?k=1"),
            "chrome-extension://abcdefghijklmnop"
        );
        assert_eq!(redact_url_for_log("not a url"), "<redacted-url>");

        // Helper mock server with sequential Target.getTargets responses + optional delay per createTarget
        async fn spawn_seq_cdp(
            target_snapshots: Vec<Value>,
            delay_on_create: Duration,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<Value>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut calls = Vec::new();
                let mut get_idx = 0usize;
                let mut creates = 0usize;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        calls.push(req.clone());
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => {
                                let snap = target_snapshots
                                    .get(get_idx)
                                    .or_else(|| target_snapshots.last())
                                    .cloned()
                                    .unwrap_or_else(|| json!([]));
                                get_idx += 1;
                                json!({ "id": id, "result": { "targetInfos": snap } })
                            }
                            "Target.createTarget" => {
                                if !delay_on_create.is_zero() {
                                    tokio::time::sleep(delay_on_create).await;
                                }
                                creates += 1;
                                json!({ "id": id, "result": { "targetId": format!("t-{creates}") } })
                            }
                            "Target.closeTarget" => json!({ "id": id, "result": { "success": true } }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = tx.send(calls);
            });
            (port, rx)
        }

        // 2. Manual restore: waits for --restore-last-session to populate tabs, opens missing WITHOUT newWindow:true, NEVER closes user's about:blank!
        let (p_man, rx_man) = spawn_seq_cdp(
            vec![
                json!([{ "targetId": "user-blank", "type": "page", "url": "about:blank" }]),
                json!([
                    { "targetId": "user-blank", "type": "page", "url": "about:blank" },
                    { "targetId": "restored-1", "type": "page", "url": "https://already.example/" }
                ]),
            ],
            Duration::ZERO,
        )
        .await;
        let manual_session = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://already.example/".into(),
            "https://missing.example/".into(),
        ])]);
        let out_man = restore_session_via_cdp_inner(
            p_man,
            &manual_session,
            Duration::from_secs(5),
            CancellationToken::new(),
            RestoreMode::ManualExistingWindow {
                stabilize_max: Duration::from_millis(250),
            },
        )
        .await
        .unwrap();
        assert!(out_man.pending.is_empty());
        let calls_man = rx_man.await.unwrap();
        let creates_man: Vec<_> = calls_man.iter().filter(|c| c["method"] == "Target.createTarget").collect();
        assert_eq!(creates_man.len(), 1);
        assert_eq!(creates_man[0]["params"], json!({ "url": "https://missing.example/", "background": true }));
        assert!(
            !calls_man.iter().any(|c| c["method"] == "Target.closeTarget"),
            "manual launch must NEVER close user's about:blank or loading tabs"
        );

        // 3. Background restore re-checks Target.getTargets before closing placeholders: if blank-0 navigated, keep it!
        let (p_rechk, rx_rechk) = spawn_seq_cdp(
            vec![
                json!([
                    { "targetId": "blank-stay", "type": "page", "url": "about:blank" },
                    { "targetId": "blank-close", "type": "page", "url": "about:blank" }
                ]),
                json!([
                    { "targetId": "blank-stay", "type": "page", "url": "https://user-opened.example/" },
                    { "targetId": "blank-close", "type": "page", "url": "about:blank" }
                ]),
            ],
            Duration::ZERO,
        )
        .await;
        let one_tab = SavedSession::from_windows(vec![SavedWindow::new(vec!["https://one.example/".into()])]);
        ensure_background_window_via_cdp(p_rechk, &one_tab, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls_rechk = rx_rechk.await.unwrap();
        assert!(calls_rechk.iter().any(|c| c["method"] == "Target.closeTarget" && c["params"]["targetId"] == "blank-close"));
        assert!(!calls_rechk.iter().any(|c| c["method"] == "Target.closeTarget" && c["params"]["targetId"] == "blank-stay"));

        // 4. Batch limit (200 tabs) stops creating after MAX_RESTORED_TABS and puts remaining tabs in pending with anchor_urls
        let big_tabs: Vec<String> = (0..(MAX_RESTORED_TABS + 5))
            .map(|i| format!("https://tab{i}.example/"))
            .collect();
        let big_session = SavedSession::from_windows(vec![SavedWindow::new(big_tabs)]);
        let (p_big, rx_big) = spawn_seq_cdp(vec![json!([])], Duration::ZERO).await;
        let out_big = ensure_background_window_via_cdp(p_big, &big_session, Duration::from_secs(10), CancellationToken::new())
            .await
            .unwrap();
        let calls_big = rx_big.await.unwrap();
        let created_big_count = calls_big.iter().filter(|c| c["method"] == "Target.createTarget").count();
        assert_eq!(created_big_count, MAX_RESTORED_TABS);
        assert_eq!(out_big.pending.tab_count(), 5);
        assert!(out_big.pending.is_unopened_remainder);
        assert_eq!(
            out_big.pending.windows[0].anchor_urls,
            vec!["https://tab0.example/".to_owned(), "https://tab1.example/".to_owned()]
        );
        assert!(out_big.pending.failed_attempts.is_empty());

        // 5. CancellationToken immediately aborts restore and preserves remaining tabs in pending
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel_trigger.cancel();
        });
        let cancel_session = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://c1.example/".into(),
            "https://c2.example/".into(),
            "https://c3.example/".into(),
        ])]);
        let (p_can, _rx_can) = spawn_seq_cdp(vec![json!([])], Duration::from_millis(200)).await;
        let t0 = Instant::now();
        let out_can = ensure_background_window_via_cdp(p_can, &cancel_session, Duration::from_secs(5), cancel)
            .await
            .unwrap();
        assert!(t0.elapsed() < Duration::from_millis(500), "cancellation must abort promptly");
        assert_eq!(out_can.pending.tab_count(), 3);
        assert!(out_can.pending.failed_attempts.is_empty());
    }

    #[tokio::test]
    async fn audit7_mass_protocol_error_stabilize_3s_anchor_and_abort_dedup() {
        use crate::session_restore::{merge_saved_sessions, SavedWindow};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert_eq!(MANUAL_RESTORE_STABILIZE_MAX, Duration::from_millis(3000));

        async fn spawn_mock_cdp(
            target_snapshots: Vec<Value>,
            fail_all_creates: bool,
            disconnect_on_create: Option<usize>,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<Value>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut calls = Vec::new();
                let mut get_idx = 0usize;
                let mut creates = 0usize;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        calls.push(req.clone());
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => {
                                let snap = target_snapshots
                                    .get(get_idx)
                                    .or_else(|| target_snapshots.last())
                                    .cloned()
                                    .unwrap_or_else(|| json!([]));
                                get_idx += 1;
                                json!({ "id": id, "result": { "targetInfos": snap } })
                            }
                            "Target.createTarget" => {
                                creates += 1;
                                if disconnect_on_create == Some(creates) {
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                if fail_all_creates {
                                    json!({ "id": id, "error": { "code": -32000, "message": "transient browser error" } })
                                } else {
                                    json!({ "id": id, "result": { "targetId": format!("t-{creates}") } })
                                }
                            }
                            _ => json!({ "id": id, "result": { "success": true } }),
                        };
                        if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = tx.send(calls);
            });
            (port, rx)
        }

        // 1. Mass protocol error (0 successes, >= 2 consecutive errors) must NOT increment failed_attempts or drop tabs
        let mut mass_session = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://m1.example/".into(),
            "https://m2.example/".into(),
            "https://m3.example/".into(),
        ])]);
        mass_session.failed_attempts.insert("https://m1.example/".into(), 2);
        let (p_mass, _rx_mass) = spawn_mock_cdp(vec![json!([])], true, None).await;
        let out_mass = ensure_background_window_via_cdp(p_mass, &mass_session, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out_mass.pending.tab_count(), 3, "mass protocol error must never drop tabs");
        assert_eq!(
            out_mass.pending.failed_attempts.get("https://m1.example/"),
            Some(&2),
            "mass protocol error must not increment failed_attempts"
        );
        assert_eq!(out_mass.pending.failed_attempts.get("https://m2.example/"), None);

        // 2. Manual stabilization waits while non-blank pages grow and blanks resolve, then exits early after 2 consecutive stable polls
        let (p_stab, rx_stab) = spawn_mock_cdp(
            vec![
                json!([{ "targetId": "b0", "type": "page", "url": "about:blank" }]),
                json!([
                    { "targetId": "b0", "type": "page", "url": "about:blank" },
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" }
                ]),
                json!([
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" },
                    { "targetId": "r2", "type": "page", "url": "https://r2.example/" }
                ]),
            ],
            false,
            None,
        )
        .await;
        let t0 = Instant::now();
        let out_stab = restore_pending_tabs_in_existing_window(
            p_stab,
            &SavedSession::from_windows(vec![SavedWindow::new(vec![
                "https://r2.example/".into(),
                "https://pending-only.example/".into(),
            ])]),
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(out_stab.pending.is_empty());
        assert!(
            t0.elapsed() < Duration::from_millis(2000),
            "manual stabilization must exit early once non-blank count stops growing for 2 polls, took {:?}",
            t0.elapsed()
        );
        let calls_stab = rx_stab.await.unwrap();
        let created_urls: Vec<&str> = calls_stab
            .iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .filter_map(|c| c.pointer("/params/url").and_then(Value::as_str))
            .collect();
        assert_eq!(created_urls, vec!["https://pending-only.example/"]);

        // 3. Disconnect midway returns multiplicity-deduped pending (is_unopened_remainder=false) with anchor_urls so neither crash-before-SNSS nor partial-SNSS duplicates or loses tabs
        let multi = SavedSession::from_windows(vec![
            SavedWindow::new(vec![
                "https://w1-a.example/".into(),
                "https://w1-b.example/".into(),
                "https://w1-c.example/".into(),
            ]),
            SavedWindow::new(vec!["https://w2-a.example/".into()]),
        ]);
        let (p_disc, _rx_disc) = spawn_mock_cdp(vec![json!([])], false, Some(2)).await;
        let out_disc = ensure_background_window_via_cdp(p_disc, &multi, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert!(!out_disc.pending.is_unopened_remainder, "abort pending must deduplicate by multiplicity");
        assert_eq!(out_disc.pending.windows[0].anchor_urls, vec!["https://w1-a.example/"]);

        // Case A: Crash before SNSS overwritten (SNSS still has full original session) -> zero duplicates!
        let merged_unoverwritten = merge_saved_sessions(multi.clone(), out_disc.pending.clone());
        assert_eq!(merged_unoverwritten.windows, multi.windows);

        // Case B: SNSS has partial [w1-a] + user opened new window [w3] -> w1-b, w1-c attach to w1 via anchor_urls!
        let snss_partial = SavedSession::from_windows(vec![
            SavedWindow::new(vec!["https://w1-a.example/".into()]),
            SavedWindow::new(vec!["https://w3-user.example/".into()]),
        ]);
        let merged_partial = merge_saved_sessions(snss_partial, out_disc.pending.clone());
        assert_eq!(merged_partial.windows.len(), 3);
        assert_eq!(
            merged_partial.windows[0].tabs,
            vec!["https://w1-a.example/", "https://w1-b.example/", "https://w1-c.example/"]
        );
        assert_eq!(merged_partial.windows[1].tabs, vec!["https://w3-user.example/"]);
        assert_eq!(merged_partial.windows[2].tabs, vec!["https://w2-a.example/"]);

        // Case C: SNSS wiped to empty before crash -> nothing lost (w1-a preserved too!)
        let merged_empty = merge_saved_sessions(SavedSession::default(), out_disc.pending.clone());
        assert_eq!(merged_empty.windows, multi.windows);
    }

    #[tokio::test]
    async fn audit8_c3_bad_urls_probe_manual_remainder_dedup_and_blank_stabilization() {
        use tokio::net::TcpListener;

        async fn spawn_c3_mock_cdp(
            target_snapshots: Vec<Value>,
            bad_urls: Vec<String>,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<Value>>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut calls = Vec::new();
                let mut get_idx = 0usize;
                let mut creates = 0usize;
                if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        calls.push(req.clone());
                        let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                        let resp = match method {
                            "Target.getTargets" => {
                                let snap = target_snapshots
                                    .get(get_idx)
                                    .or_else(|| target_snapshots.last())
                                    .cloned()
                                    .unwrap_or_else(|| json!([]));
                                get_idx += 1;
                                json!({ "id": id, "result": { "targetInfos": snap } })
                            }
                            "Target.createTarget" => {
                                let url = req.pointer("/params/url").and_then(Value::as_str).unwrap_or("");
                                if bad_urls.iter().any(|b| b == url) {
                                    json!({ "id": id, "error": { "code": -32000, "message": "bad url protocol error" } })
                                } else {
                                    creates += 1;
                                    json!({ "id": id, "result": { "targetId": format!("t-{creates}") } })
                                }
                            }
                            "Target.closeTarget" => json!({ "id": id, "result": { "success": true } }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = tx.send(calls);
            });
            (port, rx)
        }

        // 1. C3 #2/#16/#17: Two bad URLs at the start with alive CDP must NOT block 3rd good URL,
        // and must increment failed_attempts until dropped on 3rd launch.
        let bad = vec!["https://bad1.example/".to_owned(), "https://bad2.example/".to_owned()];
        let initial = SavedSession::from_windows(vec![SavedWindow::new(vec![
            "https://bad1.example/".into(),
            "https://bad2.example/".into(),
            "https://good3.example/".into(),
        ])]);

        let (p1, rx1) = spawn_c3_mock_cdp(vec![json!([])], bad.clone()).await;
        let out1 = ensure_background_window_via_cdp(p1, &initial, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        let calls1 = rx1.await.unwrap();
        assert!(
            calls1.iter().any(|c| c["method"] == "Target.createTarget" && c["params"]["url"] == "https://good3.example/"),
            "3rd good URL must still be opened after 2 bad URLs when CDP is alive"
        );
        assert_eq!(out1.pending.windows.len(), 1);
        assert_eq!(
            out1.pending.windows[0].tabs,
            vec!["https://bad1.example/", "https://bad2.example/"]
        );
        assert_eq!(out1.pending.failed_attempts.get("https://bad1.example/"), Some(&1));
        assert_eq!(out1.pending.failed_attempts.get("https://bad2.example/"), Some(&1));

        // 2nd launch -> failed_attempts becomes 2
        let (p2, _rx2) = spawn_c3_mock_cdp(vec![json!([])], bad.clone()).await;
        let out2 = ensure_background_window_via_cdp(p2, &out1.pending, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out2.pending.failed_attempts.get("https://bad1.example/"), Some(&2));
        assert_eq!(out2.pending.failed_attempts.get("https://bad2.example/"), Some(&2));

        // 3rd launch -> both bad URLs reach MAX_PROTOCOL_ERROR_ATTEMPTS (3) and are dropped!
        let (p3, _rx3) = spawn_c3_mock_cdp(vec![json!([])], bad).await;
        let out3 = ensure_background_window_via_cdp(p3, &out2.pending, Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap();
        assert!(
            out3.pending.is_empty(),
            "poison URLs must be dropped on 3rd launch when CDP is alive, got: {:?}",
            out3.pending
        );

        // 2. C3 #6: Manual launch with is_unopened_remainder=true must NOT subtract existing_counts
        let remainder_dup = SavedSession {
            windows: vec![SavedWindow::new(vec!["https://dup.example/".into()])],
            failed_attempts: BTreeMap::new(),
            is_unopened_remainder: true,
        };
        let (p_rem, rx_rem) = spawn_c3_mock_cdp(
            vec![json!([{ "targetId": "existing-1", "type": "page", "url": "https://dup.example/" }])],
            vec![],
        )
        .await;
        let out_rem = restore_session_via_cdp_inner(
            p_rem,
            &remainder_dup,
            Duration::from_secs(5),
            CancellationToken::new(),
            RestoreMode::ManualExistingWindow {
                stabilize_max: Duration::from_millis(500),
            },
        )
        .await
        .unwrap();
        assert!(out_rem.pending.is_empty());
        let calls_rem = rx_rem.await.unwrap();
        let created_rem: Vec<&str> = calls_rem
            .iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .filter_map(|c| c.pointer("/params/url").and_then(Value::as_str))
            .collect();
        assert_eq!(
            created_rem,
            vec!["https://dup.example/"],
            "is_unopened_remainder=true must open duplicate URL without subtracting existing SNSS tabs"
        );

        // Contrast: full snapshot (is_unopened_remainder=false) still deduplicates against existing_counts
        let snapshot_dup = SavedSession::from_windows(vec![SavedWindow::new(vec!["https://dup.example/".into()])]);
        let (p_snap, rx_snap) = spawn_c3_mock_cdp(
            vec![json!([{ "targetId": "existing-1", "type": "page", "url": "https://dup.example/" }])],
            vec![],
        )
        .await;
        let out_snap = restore_session_via_cdp_inner(
            p_snap,
            &snapshot_dup,
            Duration::from_secs(5),
            CancellationToken::new(),
            RestoreMode::ManualExistingWindow {
                stabilize_max: Duration::from_millis(500),
            },
        )
        .await
        .unwrap();
        assert!(out_snap.pending.is_empty());
        let calls_snap = rx_snap.await.unwrap();
        assert!(
            !calls_snap.iter().any(|c| c["method"] == "Target.createTarget"),
            "full snapshot (is_unopened_remainder=false) must skip already-open tab"
        );

        // 3. C3 #12: Manual stabilization must NOT exit early while about:blank placeholder is still present
        assert_eq!(MANUAL_RESTORE_STABILIZE_POLL, Duration::from_millis(200));
        let (p_blank, rx_blank) = spawn_c3_mock_cdp(
            vec![
                // Polls 1-3: r1 is open, but b0 is still an unloaded about:blank placeholder!
                json!([
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" },
                    { "targetId": "b0", "type": "page", "url": "about:blank" }
                ]),
                json!([
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" },
                    { "targetId": "b0", "type": "page", "url": "about:blank" }
                ]),
                json!([
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" },
                    { "targetId": "b0", "type": "page", "url": "about:blank" }
                ]),
                // Poll 4: b0 finishes loading https://r2.example/
                json!([
                    { "targetId": "r1", "type": "page", "url": "https://r1.example/" },
                    { "targetId": "b0", "type": "page", "url": "https://r2.example/" }
                ]),
            ],
            vec![],
        )
        .await;
        let out_blank = restore_pending_tabs_in_existing_window(
            p_blank,
            &SavedSession::from_windows(vec![SavedWindow::new(vec![
                "https://r2.example/".into(),
                "https://only-pending.example/".into(),
            ])]),
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(out_blank.pending.is_empty());
        let calls_blank = rx_blank.await.unwrap();
        let created_blank: Vec<&str> = calls_blank
            .iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .filter_map(|c| c.pointer("/params/url").and_then(Value::as_str))
            .collect();
        assert_eq!(
            created_blank,
            vec!["https://only-pending.example/"],
            "must wait until about:blank placeholder resolves so r2 is not duplicated"
        );
    }

    #[tokio::test]
    async fn spawn_geolocation_watcher_auto_attaches_and_keeps_sessions_open() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (applied_tx, applied_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let mut recorded = Vec::new();
            let mut applied_tx = Some(applied_tx);
            let mut geo_sessions = Vec::new();
            if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    recorded.push(text.to_string());
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "Target.setAutoAttach" => {
                            // Emit existing page target attached event + response
                            let ev1 = json!({
                                "method": "Target.attachedToTarget",
                                "params": {
                                    "sessionId": "sess-existing",
                                    "targetInfo": { "targetId": "page-1", "type": "page", "url": "https://example.com/" }
                                }
                            });
                            let _ = ws.send(Message::Text(ev1.to_string().into())).await;
                            let resp = json!({ "id": id, "result": {} });
                            let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        }
                        "Target.getTargets" => {
                            let resp = json!({
                                "id": id,
                                "result": { "targetInfos": [{ "targetId": "page-1", "type": "page", "url": "https://example.com/" }] }
                            });
                            let _ = ws.send(Message::Text(resp.to_string().into())).await;
                            // Now simulate a newly opened tab
                            let ev2 = json!({
                                "method": "Target.attachedToTarget",
                                "params": {
                                    "sessionId": "sess-new-tab",
                                    "targetInfo": { "targetId": "page-2", "type": "page", "url": "https://maps.example/" }
                                }
                            });
                            let _ = ws.send(Message::Text(ev2.to_string().into())).await;
                        }
                        "Emulation.setGeolocationOverride" => {
                            if let Some(sid) = req.get("sessionId").and_then(Value::as_str) {
                                geo_sessions.push(sid.to_owned());
                            }
                            let resp = json!({ "id": id, "result": {} });
                            let _ = ws.send(Message::Text(resp.to_string().into())).await;
                            if geo_sessions.len() >= 2 {
                                if let Some(tx) = applied_tx.take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                        _ => {
                            let resp = json!({ "id": id, "result": {} });
                            let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        }
                    }
                }
            }
            let _ = done_tx.send(recorded);
        });

        let cancel = CancellationToken::new();
        let handle = spawn_geolocation_watcher(port, 52.52, 13.405, 35.0, cancel.clone());
        tokio::time::timeout(Duration::from_secs(5), applied_rx)
            .await
            .expect("watcher should apply geolocation to both existing and newly opened tabs")
            .unwrap();
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        let sent = tokio::time::timeout(Duration::from_secs(2), done_rx)
            .await
            .unwrap()
            .unwrap();

        assert!(sent.iter().any(|m| m.contains("\"Target.setAutoAttach\"") && m.contains("\"flatten\":true")));
        assert!(sent.iter().any(|m| m.contains("\"Emulation.setGeolocationOverride\"") && m.contains("\"sess-existing\"")));
        assert!(sent.iter().any(|m| m.contains("\"Emulation.setGeolocationOverride\"") && m.contains("\"sess-new-tab\"")));
        assert!(sent.iter().all(|m| !m.contains("\"Runtime.enable\"")), "watcher must never call Runtime.enable");
        assert!(sent.iter().all(|m| !m.contains("\"Target.detachFromTarget\"")), "watcher must keep sessions open");
    }

    async fn spawn_stepwise_mock_cdp<F>(
        target_url: &'static str,
        live_href: &'static str,
        mut on_eval: F,
    ) -> (u16, tokio::sync::oneshot::Receiver<Vec<String>>)
    where
        F: FnMut(usize, &str) -> Value + Send + 'static,
    {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut recorded = Vec::new();
            let mut eval_idx = 0usize;
            if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    recorded.push(text.to_string());
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                    let result = match method {
                        "Target.getTargets" => json!({ "targetInfos": [{ "targetId": "page-1", "type": "page", "url": target_url }] }),
                        "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
                        "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "frame-1" } } }),
                        "Page.createIsolatedWorld" => json!({ "executionContextId": 42 }),
                        "Runtime.evaluate" => {
                            let expr = req.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
                            let val = if expr == "String(window.location.href || '')" {
                                json!(live_href)
                            } else if expr == CREDENTIAL_PREFLIGHT_JS {
                                json!({ "href": live_href, "hasVisiblePassword": true })
                            } else if expr == "delete globalThis.__adbCredState" {
                                json!(true)
                            } else {
                                let v = on_eval(eval_idx, expr);
                                eval_idx += 1;
                                v
                            };
                            json!({ "result": { "value": val } })
                        }
                        _ => json!({}),
                    };
                    let _ = ws.send(Message::Text(json!({ "id": id, "result": result }).to_string().into())).await;
                    if method == "Target.detachFromTarget" { break; }
                }
            }
            let _ = tx.send(recorded);
        });
        (port, rx)
    }

    #[tokio::test]
    async fn fill_credential_via_cdp_uses_native_trusted_input_when_coords_available() {
        let cred = CredentialRecord {
            id: "c_native000001".into(),
            profile_id: "p_0123456789ab".into(),
            label: "NativeLogin".into(),
            origin_pattern: "app.example.com".into(),
            username: "user@example.com".into(),
            password: crate::models::RedactedString::new("NATIVE_TRUSTED_SECRET_42"),
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        };
        let (port, rx) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _expr| match idx {
                0 => json!({
                    "hasUser": true,
                    "hasPw": true,
                    "needsSubmitProbe": true,
                    "usernameFilled": false,
                    "passwordFilled": false,
                    "submitted": false,
                    "needsEnterKey": false,
                    "step": "both",
                    "actualOrigin": "https://app.example.com"
                }),
                // Step 1: prepare user rect, select user, verify user
                1 => json!({ "x": 120.5, "y": 210.0 }),
                2 => json!({ "ok": true }),
                3 => json!({ "filled": true }),
                // Step 2: prepare pw rect (+ href), verify pw focus + select, verify pw len
                4 => json!({ "href": "https://app.example.com/login", "ok": true, "x": 120.5, "y": 260.0 }),
                5 => json!({ "focused": true }),
                6 => json!({ "len": 24 }),
                // Step 3: post-fill submit button probe
                7 => json!({ "kind": "button", "x": 150.0, "y": 320.0 }),
                _ => json!({}),
            },
        )
        .await;

        let res = fill_credential_via_cdp(
            port,
            Some("page-1"),
            &cred,
            None,
            None,
            true,
            CredentialFillMode::Auto,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(res.filled && res.username_filled && res.password_filled && res.submitted);
        assert_eq!(res.step.as_deref(), Some("both"));
        assert!(!serde_json::to_string(&res).unwrap().contains("NATIVE_TRUSTED_SECRET_42"));

        let sent = rx.await.unwrap();
        assert!(sent.iter().any(|m| m.contains("\"Emulation.setFocusEmulationEnabled\"") && m.contains("\"enabled\":true")));
        assert!(sent.iter().any(|m| m.contains("\"Emulation.setFocusEmulationEnabled\"") && m.contains("\"enabled\":false")));
        assert!(sent.iter().all(|m| !m.contains("\"selectAll\"")), "must use el.select() instead of macOS-only commands:[\"selectAll\"]");
        assert!(sent.iter().any(|m| m.contains(".select()")));
        assert!(sent.iter().any(|m| m.contains("\"Input.insertText\"") && m.contains("user@example.com")));
        assert!(sent.iter().any(|m| m.contains("\"Input.insertText\"") && m.contains("NATIVE_TRUSTED_SECRET_42")));
        assert!(sent.iter().any(|m| m.contains("\"mousePressed\"") && m.contains("150.0") && m.contains("320.0")));
        assert!(sent.iter().all(|m| !m.contains("\"Runtime.enable\"")));
    }

    #[tokio::test]
    async fn audit10_fill_credential_blocks_redirect_and_focus_miss_and_disabled_submit() {
        let cred = CredentialRecord {
            id: "c_audit10_001".into(),
            profile_id: "p_0123456789ab".into(),
            label: "SecureApp".into(),
            origin_pattern: "app.example.com".into(),
            username: "user@example.com".into(),
            password: crate::models::RedactedString::new("DO_NOT_LEAK_AUDIT10_PW"),
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        };

        // 1. Redirect between username and password (#11) -> OriginMismatch, password NEVER sent, focus emulation reset to false (#10)
        let (p_redir, rx_redir) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _| match idx {
                0 => json!({ "hasUser": true, "hasPw": true, "needsSubmitProbe": false, "step": "both", "actualOrigin": "https://app.example.com" }),
                1 => json!({ "x": 100.0, "y": 100.0 }),
                2 => json!({ "ok": true }),
                3 => json!({ "filled": true }),
                4 => json!({ "href": "https://evil-phish.example/steal", "ok": true, "x": 100.0, "y": 150.0 }),
                _ => json!({}),
            },
        ).await;
        let err_redir = fill_credential_via_cdp(p_redir, Some("page-1"), &cred, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await;
        assert!(matches!(err_redir, Err(CdpError::OriginMismatch { .. })), "expected OriginMismatch, got {err_redir:?}");
        let sent_redir = rx_redir.await.unwrap();
        assert!(sent_redir.iter().all(|m| !m.contains("DO_NOT_LEAK_AUDIT10_PW")));
        assert!(sent_redir.iter().any(|m| m.contains("\"Emulation.setFocusEmulationEnabled\"") && m.contains("\"enabled\":false")));

        // 2. Focus miss on password input (#2, #11) -> password_focus_failed, password NEVER sent, focus emulation reset to false (#10)
        let (p_focus, rx_focus) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _| match idx {
                0 => json!({ "hasUser": false, "hasPw": true, "needsSubmitProbe": false, "step": "password_only", "actualOrigin": "https://app.example.com" }),
                1 => json!({ "href": "https://app.example.com/login", "ok": true, "x": 100.0, "y": 150.0 }),
                2 => json!({ "focused": false }),
                _ => json!({}),
            },
        ).await;
        let err_focus = fill_credential_via_cdp(p_focus, Some("page-1"), &cred, None, None, false, CredentialFillMode::PasswordOnly, Duration::from_secs(5)).await;
        assert!(matches!(err_focus, Err(CdpError::Protocol { ref message, .. }) if message.contains("password_focus_failed")), "got {err_focus:?}");
        let sent_focus = rx_focus.await.unwrap();
        assert!(sent_focus.iter().all(|m| !m.contains("DO_NOT_LEAK_AUDIT10_PW")));
        assert!(sent_focus.iter().any(|m| m.contains("\"Emulation.setFocusEmulationEnabled\"") && m.contains("\"enabled\":false")));

        // 3. Disabled submit button (#12) -> submitted == false and NO Enter key dispatched
        let (p_dis, rx_dis) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _| match idx {
                0 => json!({ "hasUser": false, "hasPw": true, "needsSubmitProbe": true, "step": "password_only", "actualOrigin": "https://app.example.com" }),
                1 => json!({ "href": "https://app.example.com/login", "ok": true, "x": 100.0, "y": 150.0 }),
                2 => json!({ "focused": true }),
                3 => json!({ "len": 22 }),
                4 => json!({ "kind": "disabled" }),
                _ => json!({}),
            },
        ).await;
        let res_dis = fill_credential_via_cdp(p_dis, Some("page-1"), &cred, None, None, true, CredentialFillMode::PasswordOnly, Duration::from_secs(5)).await.unwrap();
        assert!(res_dis.filled && res_dis.password_filled && !res_dis.submitted);
        let sent_dis = rx_dis.await.unwrap();
        assert!(sent_dis.iter().all(|m| !m.contains("\"key\":\"Enter\"")), "must not press Enter when submit button is explicitly disabled");
    }

    #[tokio::test]
    async fn audit10_geo_watcher_detaches_non_page_targets() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (detached_tx, detached_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let mut recorded = Vec::new();
            let mut detached_tx = Some(detached_tx);
            if let Some(mut ws) = accept_single_port_cdp_ws(listener, port).await {
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    recorded.push(text.to_string());
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "Target.setAutoAttach" => {
                            let ev_worker = json!({
                                "method": "Target.attachedToTarget",
                                "params": {
                                    "sessionId": "sess-sw-1",
                                    "targetInfo": { "targetId": "sw-1", "type": "service_worker", "url": "https://example.com/sw.js" }
                                }
                            });
                            let _ = ws.send(Message::Text(ev_worker.to_string().into())).await;
                            let _ = ws.send(Message::Text(json!({ "id": id, "result": {} }).to_string().into())).await;
                        }
                        "Target.detachFromTarget" => {
                            let _ = ws.send(Message::Text(json!({ "id": id, "result": {} }).to_string().into())).await;
                            if req.pointer("/params/sessionId").and_then(Value::as_str) == Some("sess-sw-1") {
                                if let Some(tx) = detached_tx.take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                        "Target.getTargets" => {
                            let _ = ws.send(Message::Text(json!({ "id": id, "result": { "targetInfos": [] } }).to_string().into())).await;
                        }
                        _ => {
                            let _ = ws.send(Message::Text(json!({ "id": id, "result": {} }).to_string().into())).await;
                        }
                    }
                }
            }
            let _ = done_tx.send(recorded);
        });

        let cancel = CancellationToken::new();
        let handle = spawn_geolocation_watcher(port, 52.52, 13.405, 35.0, cancel.clone());
        tokio::time::timeout(Duration::from_secs(5), detached_rx)
            .await
            .expect("watcher should immediately detach service_worker targets")
            .unwrap();
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        let sent = tokio::time::timeout(Duration::from_secs(2), done_rx).await.unwrap().unwrap();
        assert!(sent.iter().any(|m| m.contains("\"Target.detachFromTarget\"") && m.contains("\"sess-sw-1\"")));
        assert!(sent.iter().all(|m| !(m.contains("\"Emulation.setGeolocationOverride\"") && m.contains("\"sess-sw-1\""))));
    }

    #[tokio::test]
    async fn audit11_cdp_strict_username_password_utf16_length_and_instant_scroll() {
        let cred = CredentialRecord {
            id: "c_audit11_001".into(),
            profile_id: "p_0123456789ab".into(),
            label: "StrictApp".into(),
            origin_pattern: "app.example.com".into(),
            username: "user@example.com".into(),
            password: crate::models::RedactedString::new("a🔑b"), // UTF-8 len=6, chars=3, UTF-16 len=4
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        };

        // 1. Password length mismatch (e.g. maxlength truncated or leftover chars) -> Err without submitting or leaking secret
        let (p_pw_bad, rx_pw_bad) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _| match idx {
                0 => json!({ "hasUser": false, "hasPw": true, "needsSubmitProbe": true, "step": "password_only", "actualOrigin": "https://app.example.com" }),
                1 => json!({ "href": "https://app.example.com/login", "ok": true, "x": 100.0, "y": 150.0 }),
                2 => json!({ "focused": true }),
                3 => json!({ "len": 3 }), // wrong UTF-16 length (expected 4)
                _ => json!({}),
            },
        ).await;
        let err_pw = fill_credential_via_cdp(p_pw_bad, Some("page-1"), &cred, None, None, true, CredentialFillMode::PasswordOnly, Duration::from_secs(5)).await;
        assert!(
            matches!(err_pw, Err(CdpError::Protocol { ref message, .. }) if message.contains("password_insert_failed") && !message.contains("a🔑b")),
            "expected password_insert_failed without leaking password, got {err_pw:?}"
        );
        let sent_pw_bad = rx_pw_bad.await.unwrap();
        assert!(sent_pw_bad.iter().all(|m| !m.contains("\"key\":\"Enter\"")), "must not submit on password length mismatch");

        // 2. Exact UTF-16 length (4 for "a🔑b") succeeds, and verify generated JS invariants (#12 & #17)
        let (p_ok, rx_ok) = spawn_stepwise_mock_cdp(
            "https://app.example.com/login",
            "https://app.example.com/login",
            |idx, _| match idx {
                0 => json!({ "hasUser": true, "hasPw": true, "needsSubmitProbe": false, "step": "both", "actualOrigin": "https://app.example.com" }),
                1 => json!({ "x": 100.0, "y": 100.0 }),
                2 => json!({ "ok": true }),
                3 => json!({ "filled": true }),
                4 => json!({ "href": "https://app.example.com/login", "ok": true, "x": 100.0, "y": 150.0 }),
                5 => json!({ "focused": true }),
                6 => json!({ "len": 4 }), // exact UTF-16 length of "a🔑b"
                _ => json!({}),
            },
        ).await;
        let res_ok = fill_credential_via_cdp(p_ok, Some("page-1"), &cred, None, None, false, CredentialFillMode::Auto, Duration::from_secs(5)).await.unwrap();
        assert!(res_ok.filled && res_ok.username_filled && res_ok.password_filled);
        let sent_ok = rx_ok.await.unwrap();
        assert!(sent_ok.iter().any(|m| m.contains("behavior: 'instant'")), "rectOf must use behavior: 'instant'");
        assert!(sent_ok.iter().any(|m| m.contains("window.innerWidth") && m.contains("window.innerHeight")), "rectOf must check viewport bounds");
        assert!(sent_ok.iter().any(|m| m.contains("st.userEl.isConnected")), "username step must check userEl.isConnected");
        assert!(sent_ok.iter().any(|m| m.contains("selectionStart") && m.contains("st.setVal(st.userEl, '')")), "username step must handle email input clearing");
        assert!(sent_ok.iter().all(|m| !m.contains("|| String(st.userEl.value || '').length > 0")), "verify_expr must NOT accept arbitrary non-empty username");
    }
}
