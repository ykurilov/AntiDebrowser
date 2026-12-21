//! Raw Chrome DevTools Protocol (CDP) driver for `antidebrowser-mcp`.
//!
//! Critical performance and focus invariants (see `docs/research/chromium-and-shell.md` §7.2):
//! 1. NEVER calls `Page.bringToFront` or `Target.activateTarget`.
//! 2. NEVER enables persistent `Emulation.setFocusEmulationEnabled(true)` on idle tabs.
//! 3. Enables focus emulation strictly through a nestable scoped focus guard (`FocusDepthTracker`)
//!    around concrete input operations (`click`, `type_text`, `press_key`) and ALWAYS disables it
//!    when the outermost scope exits, even on error.
//! 4. Creates new tabs strictly via `Target.createTarget { background: true }`.
//! 5. `select_tab` updates only MCP's internal `active_target_id`, never raising OS windows.
//! 6. Enforces per-target attach and command timeouts so one hung tab cannot stall the session.
//! 7. NEVER keeps `Runtime.enable` on user tabs: the Runtime domain is enabled only for the
//!    duration of `console_messages()`, which reads the console messages V8 replays on enable.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::time::{Duration, Instant};

use antidebrowser_core::cdp::fetch_cdp_version;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ATTACH_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_NAV_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONSOLE_ENTRIES_PER_TARGET: usize = 500;
const MAX_BUFFERED_LOAD_EVENTS: usize = 128;
/// Upper bound for one `browser_wait_for` page check; the overall deadline still wins.
const WAIT_CHECK_MAX_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to read already-queued socket frames before a navigation.
const STALE_EVENT_DRAIN: Duration = Duration::from_millis(10);

/// Errors returned by [`CdpBrowserSession`].
#[derive(Debug, Error)]
pub enum CdpSessionError {
    #[error("CDP connection error: {0}")]
    Connection(String),
    #[error("CDP WebSocket error: {0}")]
    WebSocket(String),
    #[error("CDP protocol error in '{method}': {message}")]
    Protocol { method: String, message: String },
    #[error("CDP operation timed out: {0}")]
    Timeout(String),
    #[error("CDP JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("tab not found: {0}")]
    TabNotFound(String),
    #[error("element not found: {0}")]
    ElementNotFound(String),
    #[error("JavaScript evaluation error: {0}")]
    JsException(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Summary of an open browser page tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabInfo {
    pub index: usize,
    pub target_id: String,
    pub title: String,
    pub url: String,
    pub active: bool,
}

/// Captured console or runtime exception message from a page target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: String,
    pub text: String,
    pub timestamp_ms: Option<i64>,
}

/// Compact DOM/accessibility snapshot returned by `snapshot()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageSnapshot {
    pub target_id: String,
    pub url: String,
    pub title: String,
    pub refs_count: usize,
    pub text: String,
}

/// Result of a navigation action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigateResult {
    pub target_id: String,
    pub url: String,
    pub title: String,
}

/// Result of a screenshot capture.
#[derive(Debug, Clone)]
pub struct ScreenshotResult {
    pub target_id: String,
    pub png_bytes: Vec<u8>,
    pub base64_png: String,
}

// ============================================================================
// Scoped Focus Emulation Tracker & Guard (Nestable, Zero Idle GPU Overhead)
// ============================================================================

/// Tracks per-target nesting depth of `Emulation.setFocusEmulationEnabled` so focus emulation
/// is enabled only on `0 -> 1` transition and disabled on `1 -> 0` transition.
#[derive(Debug, Default)]
pub struct FocusDepthTracker {
    depths: HashMap<String, usize>,
}

impl FocusDepthTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments focus depth for `target_key`. Returns `true` iff focus emulation must now be enabled.
    pub fn acquire(&mut self, target_key: &str) -> bool {
        let entry = self.depths.entry(target_key.to_owned()).or_insert(0);
        *entry += 1;
        *entry == 1
    }

    /// Decrements focus depth for `target_key`. Returns `true` iff focus emulation must now be disabled.
    pub fn release(&mut self, target_key: &str) -> bool {
        if let Some(depth) = self.depths.get_mut(target_key) {
            if *depth > 1 {
                *depth -= 1;
                return false;
            }
            self.depths.remove(target_key);
            return true;
        }
        false
    }

    /// Current nesting depth for `target_key`.
    pub fn depth(&self, target_key: &str) -> usize {
        self.depths.get(target_key).copied().unwrap_or(0)
    }

    /// Removes tracking state for a detached/closed target.
    pub fn clear_target(&mut self, target_key: &str) {
        self.depths.remove(target_key);
    }
}

/// Synchronous RAII guard around [`FocusDepthTracker`] that guarantees balanced enable/disable
/// transitions across nested scopes and early returns / errors.
pub struct ScopedFocusGuard<'a, F: FnMut(bool)> {
    tracker: &'a mut FocusDepthTracker,
    target_key: String,
    on_toggle: F,
    released: bool,
}

impl<'a, F: FnMut(bool)> ScopedFocusGuard<'a, F> {
    pub fn enter(
        tracker: &'a mut FocusDepthTracker,
        target_key: impl Into<String>,
        mut on_toggle: F,
    ) -> Self {
        let key = target_key.into();
        if tracker.acquire(&key) {
            on_toggle(true);
        }
        Self {
            tracker,
            target_key: key,
            on_toggle,
            released: false,
        }
    }

    /// Explicitly exits the guard early (Drop also guarantees release).
    pub fn exit(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.released {
            self.released = true;
            if self.tracker.release(&self.target_key) {
                (self.on_toggle)(false);
            }
        }
    }
}

impl<F: FnMut(bool)> Drop for ScopedFocusGuard<'_, F> {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Async helper guaranteeing balanced `enable(true)` on `0 -> 1` and `enable(false)` on `1 -> 0`
/// even across nested calls and when the inner operation returns `Err(...)`.
pub async fn run_with_scoped_focus<T, E, ToggleFn, ToggleFut, BodyFut>(
    tracker: &std::sync::Mutex<FocusDepthTracker>,
    target_key: &str,
    mut toggle: ToggleFn,
    body: BodyFut,
) -> Result<T, E>
where
    ToggleFn: FnMut(bool) -> ToggleFut,
    ToggleFut: Future<Output = Result<(), E>>,
    BodyFut: Future<Output = Result<T, E>>,
{
    let should_enable = tracker
        .lock()
        .expect("focus tracker mutex")
        .acquire(target_key);
    if should_enable {
        if let Err(err) = toggle(true).await {
            tracker
                .lock()
                .expect("focus tracker mutex")
                .release(target_key);
            return Err(err);
        }
    }

    let result = body.await;

    let should_disable = tracker
        .lock()
        .expect("focus tracker mutex")
        .release(target_key);
    if should_disable {
        let _ = toggle(false).await;
    }

    result
}

// ============================================================================
// Raw CDP Browser Session
// ============================================================================

/// Direct browser-level CDP WebSocket session driving tabs without ever stealing OS focus.
pub struct CdpBrowserSession {
    ws_url: String,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    active_target_id: Option<String>,
    /// `target_id` -> `session_id` (flatten mode).
    attached_sessions: HashMap<String, String>,
    /// `session_id` -> `target_id`.
    session_to_target: HashMap<String, String>,
    /// Per-target console / exception ring buffers.
    console_logs: HashMap<String, VecDeque<ConsoleEntry>>,
    /// Per-session scoped focus emulation depth tracker.
    focus_tracker: FocusDepthTracker,
    /// Page load events (`Page.loadEventFired` / `Page.domContentEventFired`) received while
    /// awaiting other command responses; consumed by navigation waits.
    buffered_events: VecDeque<Value>,
}

impl CdpBrowserSession {
    /// Connects to a browser-level CDP WebSocket URL (or discovers it from `debug_port` if `ws_url` is empty).
    pub async fn connect(ws_url: &str, debug_port: Option<u16>) -> Result<Self, CdpSessionError> {
        let resolved_ws = if !ws_url.trim().is_empty() {
            ws_url.trim().to_owned()
        } else if let Some(port) = debug_port {
            fetch_cdp_version(port, CONNECT_TIMEOUT)
                .await
                .map_err(|e| CdpSessionError::Connection(e.to_string()))?
                .web_socket_debugger_url
        } else {
            return Err(CdpSessionError::Connection(
                "neither ws_url nor debug_port was provided".to_owned(),
            ));
        };

        let (ws, _) = tokio::time::timeout(CONNECT_TIMEOUT, connect_async(&resolved_ws))
            .await
            .map_err(|_| CdpSessionError::Timeout(format!("WS connect to {resolved_ws}")))?
            .map_err(|e| CdpSessionError::WebSocket(e.to_string()))?;

        Ok(Self {
            ws_url: resolved_ws,
            ws,
            next_id: 1,
            active_target_id: None,
            attached_sessions: HashMap::new(),
            session_to_target: HashMap::new(),
            console_logs: HashMap::new(),
            focus_tracker: FocusDepthTracker::new(),
            buffered_events: VecDeque::new(),
        })
    }

    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn active_target_id(&self) -> Option<&str> {
        self.active_target_id.as_deref()
    }

    /// Lists all open page tabs and ensures `active_target_id` points to a live tab if one exists.
    pub async fn list_tabs(&mut self) -> Result<Vec<TabInfo>, CdpSessionError> {
        let res = self
            .send_command("Target.getTargets", json!({}), None, DEFAULT_CMD_TIMEOUT)
            .await?;

        let infos = res
            .get("targetInfos")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut pages: Vec<(String, String, String)> = Vec::new();
        for info in infos {
            let kind = info.get("type").and_then(Value::as_str).unwrap_or("");
            if kind != "page" {
                continue;
            }
            let Some(target_id) = info.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            let url = info
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if url.starts_with("devtools://") {
                continue;
            }
            let title = info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            pages.push((target_id.to_owned(), title, url));
        }

        // Keep active_target_id valid if the previously active tab was closed externally.
        if let Some(ref cur) = self.active_target_id {
            if !pages.iter().any(|(tid, _, _)| tid == cur) {
                self.active_target_id = None;
            }
        }
        if self.active_target_id.is_none() {
            if let Some((first_tid, _, _)) = pages.first() {
                self.active_target_id = Some(first_tid.clone());
            }
        }

        let active = self.active_target_id.as_deref();
        Ok(pages
            .into_iter()
            .enumerate()
            .map(|(index, (target_id, title, url))| TabInfo {
                index,
                active: active == Some(target_id.as_str()),
                target_id,
                title,
                url,
            })
            .collect())
    }

    /// Opens a new background tab strictly via `Target.createTarget { background: true }`,
    /// selects it internally for subsequent MCP commands, and never raises OS windows.
    pub async fn new_tab(&mut self, url: Option<&str>) -> Result<TabInfo, CdpSessionError> {
        let target_url = url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("about:blank");

        let created = self
            .send_command(
                "Target.createTarget",
                json!({
                    "url": target_url,
                    "background": true,
                }),
                None,
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;

        let target_id = created
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "Target.createTarget".to_owned(),
                message: "missing targetId".to_owned(),
            })?
            .to_owned();

        self.active_target_id = Some(target_id.clone());
        let session_id = self.attach_target(&target_id).await?;

        if target_url != "about:blank" {
            let _ = self
                .wait_document_ready(&session_id, Duration::from_secs(10))
                .await;
        }

        let tabs = self.list_tabs().await?;
        tabs.into_iter()
            .find(|t| t.target_id == target_id)
            .ok_or_else(|| CdpSessionError::TabNotFound(target_id))
    }

    /// Selects a tab internally inside the MCP session (does NOT call `Target.activateTarget`).
    pub async fn select_tab(
        &mut self,
        index: Option<usize>,
        target_id: Option<&str>,
    ) -> Result<TabInfo, CdpSessionError> {
        let tabs = self.list_tabs().await?;
        let chosen = resolve_tab_choice(&tabs, index, target_id)?;
        let chosen_id = chosen.target_id.clone();
        self.active_target_id = Some(chosen_id.clone());

        Ok(TabInfo {
            active: true,
            ..chosen
        })
    }

    /// Closes a tab by `index` or `target_id` (or the active tab if neither is specified).
    pub async fn close_tab(
        &mut self,
        index: Option<usize>,
        target_id: Option<&str>,
    ) -> Result<String, CdpSessionError> {
        let tabs = self.list_tabs().await?;
        let chosen_id = if index.is_none() && target_id.is_none() {
            self.active_target_id
                .clone()
                .or_else(|| tabs.first().map(|t| t.target_id.clone()))
                .ok_or_else(|| CdpSessionError::TabNotFound("no open tabs".to_owned()))?
        } else {
            resolve_tab_choice(&tabs, index, target_id)?.target_id
        };

        let _ = self
            .send_command(
                "Target.closeTarget",
                json!({ "targetId": chosen_id }),
                None,
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;

        self.cleanup_target_state(&chosen_id);
        if self.active_target_id.as_deref() == Some(chosen_id.as_str()) {
            self.active_target_id = None;
            let _ = self.list_tabs().await;
        }

        Ok(chosen_id)
    }

    /// Navigates the active tab to `url` and waits until the page finishes loading.
    pub async fn navigate(
        &mut self,
        url: &str,
        timeout: Option<Duration>,
    ) -> Result<NavigateResult, CdpSessionError> {
        let target_url = url.trim();
        if target_url.is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "url must not be empty".to_owned(),
            ));
        }

        let (target_id, session_id) = self.ensure_active_session().await?;
        let nav_timeout = timeout.unwrap_or(DEFAULT_NAV_TIMEOUT);
        let deadline = Instant::now() + nav_timeout;
        self.discard_stale_load_events(&session_id).await;

        let nav_res = self
            .send_command(
                "Page.navigate",
                json!({ "url": target_url }),
                Some(&session_id),
                nav_timeout,
            )
            .await?;

        if let Some(err_text) = nav_res
            .get("errorText")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Err(CdpSessionError::Protocol {
                method: "Page.navigate".to_owned(),
                message: err_text.to_owned(),
            });
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
            let _ = self.wait_for_navigation_settle(&session_id, rem).await;
        }

        let (final_url, title) = self.read_url_and_title(&session_id).await?;
        Ok(NavigateResult {
            target_id,
            url: final_url,
            title,
        })
    }

    /// Navigates the active tab back one step in history.
    pub async fn navigate_back(&mut self) -> Result<NavigateResult, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        let history = self
            .send_command(
                "Page.getNavigationHistory",
                json!({}),
                Some(&session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;

        let current_index = history
            .get("currentIndex")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if current_index <= 0 {
            return Err(CdpSessionError::InvalidArgument(
                "no previous page in navigation history".to_owned(),
            ));
        }

        let entries = history
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "Page.getNavigationHistory".to_owned(),
                message: "missing entries".to_owned(),
            })?;

        let prev_entry_id = entries
            .get((current_index - 1) as usize)
            .and_then(|e| e.get("id"))
            .and_then(Value::as_i64)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "Page.getNavigationHistory".to_owned(),
                message: "missing previous entry id".to_owned(),
            })?;

        self.discard_stale_load_events(&session_id).await;
        self.send_command(
            "Page.navigateToHistoryEntry",
            json!({ "entryId": prev_entry_id }),
            Some(&session_id),
            DEFAULT_NAV_TIMEOUT,
        )
        .await?;

        let _ = self
            .wait_for_navigation_settle(&session_id, Duration::from_secs(10))
            .await;

        let (final_url, title) = self.read_url_and_title(&session_id).await?;
        Ok(NavigateResult {
            target_id,
            url: final_url,
            title,
        })
    }

    /// Captures a compact DOM/accessibility snapshot and stamps visible interactive elements
    /// with `data-adb-ref="e1"`, `"e2"`, ... for subsequent `click`/`type` calls.
    pub async fn snapshot(&mut self) -> Result<PageSnapshot, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        let val = self.eval_value_in_session(&session_id, SNAPSHOT_JS).await?;

        let url = val
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let title = val
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let refs_count = val
            .get("refsCount")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let text = val
            .get("snapshot")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        Ok(PageSnapshot {
            target_id,
            url,
            title,
            refs_count,
            text,
        })
    }

    /// Scrolls an element into view and performs a native CDP mouse click under scoped focus emulation.
    pub async fn click(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Value, CdpSessionError> {
        let resolved_selector = build_element_selector(ref_id, selector)?;
        let (target_id, session_id) = self.ensure_active_session().await?;

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            let (x, y, tag) = self
                .locate_and_scroll_element(&session_id, &resolved_selector)
                .await?;
            self.dispatch_mouse_click(&session_id, x, y).await?;
            Ok(json!({
                "clicked": true,
                "target_id": target_id,
                "selector": resolved_selector,
                "tag": tag,
                "x": x,
                "y": y,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;

        op_res
    }

    /// Focuses an element (if specified), optionally clears it, inserts `text` via CDP
    /// `Input.insertText`, and optionally presses `Enter`, all under scoped focus emulation.
    pub async fn type_text(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Value, CdpSessionError> {
        let resolved_selector = if ref_id.is_some() || selector.is_some() {
            Some(build_element_selector(ref_id, selector)?)
        } else {
            None
        };
        let (target_id, session_id) = self.ensure_active_session().await?;

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            if let Some(ref sel) = resolved_selector {
                let (x, y, _) = self.locate_and_scroll_element(&session_id, sel).await?;
                self.dispatch_mouse_click(&session_id, x, y).await?;
                self.focus_element_js(&session_id, sel, clear).await?;
                if clear {
                    let _ = self.dispatch_named_key(&session_id, "Backspace").await;
                }
            } else if clear {
                let _ = self
                    .eval_value_in_session(
                        &session_id,
                        r#"(() => {
                            const el = document.activeElement;
                            if (!el) return false;
                            if ('value' in el) { el.value = ''; el.dispatchEvent(new Event('input', { bubbles: true })); return true; }
                            if (el.isContentEditable) { el.textContent = ''; el.dispatchEvent(new Event('input', { bubbles: true })); return true; }
                            return false;
                        })()"#,
                    )
                    .await;
            }

            if !text.is_empty() {
                self.send_command(
                    "Input.insertText",
                    json!({ "text": text }),
                    Some(&session_id),
                    DEFAULT_CMD_TIMEOUT,
                )
                .await?;
            }

            if submit {
                self.dispatch_named_key(&session_id, "Enter").await?;
            }

            Ok(json!({
                "typed": true,
                "target_id": target_id,
                "selector": resolved_selector,
                "chars": text.chars().count(),
                "submitted": submit,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;

        op_res
    }

    /// Dispatches a keyboard key press under scoped focus emulation.
    pub async fn press_key(&mut self, key: &str) -> Result<Value, CdpSessionError> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "key must not be empty".to_owned(),
            ));
        }

        let (target_id, session_id) = self.ensure_active_session().await?;
        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            self.dispatch_named_key(&session_id, trimmed).await?;
            Ok(json!({
                "pressed": true,
                "target_id": target_id,
                "key": trimmed,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;

        op_res
    }

    /// Evaluates a JavaScript expression in the active tab (`awaitPromise: true`, `returnByValue: true`).
    pub async fn evaluate(&mut self, expression: &str) -> Result<Value, CdpSessionError> {
        if expression.trim().is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "expression must not be empty".to_owned(),
            ));
        }
        let (_, session_id) = self.ensure_active_session().await?;
        self.eval_value_in_session(&session_id, expression).await
    }

    /// Captures a PNG screenshot via `Page.captureScreenshot` without bringing the window to front.
    pub async fn take_screenshot(
        &mut self,
        full_page: bool,
    ) -> Result<ScreenshotResult, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        let res = self
            .send_command(
                "Page.captureScreenshot",
                json!({
                    "format": "png",
                    "captureBeyondViewport": full_page,
                }),
                Some(&session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;

        let base64_png = res
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "Page.captureScreenshot".to_owned(),
                message: "missing base64 PNG data".to_owned(),
            })?
            .to_owned();

        let png_bytes = BASE64_STANDARD
            .decode(&base64_png)
            .map_err(|e| CdpSessionError::Protocol {
                method: "Page.captureScreenshot".to_owned(),
                message: format!("invalid base64 screenshot payload: {e}"),
            })?;

        Ok(ScreenshotResult {
            target_id,
            png_bytes,
            base64_png,
        })
    }

    /// Polls every 150ms until `selector` exists and/or `text` appears in `document.body.innerText`.
    pub async fn wait_for(
        &mut self,
        selector: Option<&str>,
        text: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Value, CdpSessionError> {
        let sel_clean = selector.map(str::trim).filter(|s| !s.is_empty());
        let txt_clean = text.map(str::trim).filter(|s| !s.is_empty());
        if sel_clean.is_none() && txt_clean.is_none() {
            return Err(CdpSessionError::InvalidArgument(
                "at least one of 'selector' or 'text' must be provided".to_owned(),
            ));
        }

        let capped_ms = timeout_ms.clamp(100, 120_000);
        let deadline = Instant::now() + Duration::from_millis(capped_ms);
        let started = Instant::now();
        let (target_id, session_id) = self.ensure_active_session().await?;

        let sel_json = serde_json::to_string(&sel_clean)?;
        let txt_json = serde_json::to_string(&txt_clean)?;
        let check_js = format!(
            r#"(() => {{
                const sel = {sel_json};
                const txt = {txt_json};
                if (sel !== null && !document.querySelector(sel)) return false;
                if (txt !== null) {{
                    const bodyText = document.body ? (document.body.innerText || document.body.textContent || '') : '';
                    if (!bodyText.includes(txt)) return false;
                }}
                return true;
            }})()"#
        );

        loop {
            let check_timeout = deadline
                .saturating_duration_since(Instant::now())
                .min(WAIT_CHECK_MAX_TIMEOUT)
                .max(Duration::from_millis(1));
            if let Ok(Value::Bool(true)) = self
                .eval_value_in_session_within(&session_id, &check_js, check_timeout)
                .await
            {
                return Ok(json!({
                    "matched": true,
                    "target_id": target_id,
                    "selector": sel_clean,
                    "text": txt_clean,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }));
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(CdpSessionError::Timeout(format!(
                    "wait_for timed out after {capped_ms}ms (selector={sel_clean:?}, text={txt_clean:?})"
                )));
            }
            tokio::time::sleep(Duration::from_millis(150).min(rem)).await;
        }
    }

    /// Returns console messages and uncaught exceptions stored by the page.
    ///
    /// `Runtime.enable` makes V8 replay every stored message before it answers, so the Runtime
    /// domain is switched on only for this call and switched off again right after.
    pub async fn console_messages(
        &mut self,
        clear: bool,
    ) -> Result<Vec<ConsoleEntry>, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        self.console_logs.remove(&target_id);

        let collected = self
            .send_command("Runtime.enable", json!({}), Some(&session_id), ATTACH_TIMEOUT)
            .await;
        if collected.is_ok() && clear {
            let _ = self
                .send_command(
                    "Runtime.discardConsoleEntries",
                    json!({}),
                    Some(&session_id),
                    ATTACH_TIMEOUT,
                )
                .await;
        }
        let _ = self
            .send_command("Runtime.disable", json!({}), Some(&session_id), ATTACH_TIMEOUT)
            .await;
        collected?;

        Ok(self
            .console_logs
            .remove(&target_id)
            .map(|d| d.into_iter().collect())
            .unwrap_or_default())
    }

    /// Cleanly closes the WebSocket connection (does NOT close Chromium).
    pub async fn disconnect(&mut self) {
        let _ = self.ws.close(None).await;
    }

    // ========================================================================
    // Internal CDP Session & Input Helpers
    // ========================================================================

    async fn ensure_active_session(&mut self) -> Result<(String, String), CdpSessionError> {
        let target_id = if let Some(tid) = self.active_target_id.clone() {
            tid
        } else {
            let tabs = self.list_tabs().await?;
            if let Some(first) = tabs.into_iter().next() {
                self.active_target_id = Some(first.target_id.clone());
                first.target_id
            } else {
                let tab = self.new_tab(Some("about:blank")).await?;
                tab.target_id
            }
        };

        if let Some(session_id) = self.attached_sessions.get(&target_id).cloned() {
            return Ok((target_id, session_id));
        }

        let session_id = self.attach_target(&target_id).await?;
        Ok((target_id, session_id))
    }

    async fn attach_target(&mut self, target_id: &str) -> Result<String, CdpSessionError> {
        let attached = self
            .send_command(
                "Target.attachToTarget",
                json!({
                    "targetId": target_id,
                    "flatten": true,
                }),
                None,
                ATTACH_TIMEOUT,
            )
            .await?;

        let session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "Target.attachToTarget".to_owned(),
                message: "missing sessionId".to_owned(),
            })?
            .to_owned();

        self.attached_sessions
            .insert(target_id.to_owned(), session_id.clone());
        self.session_to_target
            .insert(session_id.clone(), target_id.to_owned());

        // Per-target timeouts prevent one wedged tab from hanging the whole MCP session.
        // Notice: NEVER call Emulation.setFocusEmulationEnabled(true) here!
        // Runtime is NOT enabled here (CDP hygiene): see `console_messages()`.
        self.send_command("Page.enable", json!({}), Some(&session_id), ATTACH_TIMEOUT)
            .await?;

        Ok(session_id)
    }

    async fn acquire_scoped_focus(&mut self, session_id: &str) -> Result<(), CdpSessionError> {
        if self.focus_tracker.acquire(session_id) {
            if let Err(err) = self
                .send_command(
                    "Emulation.setFocusEmulationEnabled",
                    json!({ "enabled": true }),
                    Some(session_id),
                    Duration::from_secs(3),
                )
                .await
            {
                self.focus_tracker.release(session_id);
                return Err(err);
            }
        }
        Ok(())
    }

    async fn release_scoped_focus(&mut self, session_id: &str) {
        if self.focus_tracker.release(session_id) {
            let _ = self
                .send_command(
                    "Emulation.setFocusEmulationEnabled",
                    json!({ "enabled": false }),
                    Some(session_id),
                    Duration::from_secs(3),
                )
                .await;
        }
    }

    async fn locate_and_scroll_element(
        &mut self,
        session_id: &str,
        selector: &str,
    ) -> Result<(f64, f64, String), CdpSessionError> {
        let sel_json = serde_json::to_string(selector)?;
        let script = format!(
            r#"(() => {{
                const el = document.querySelector({sel_json});
                if (!el) return {{ found: false }};
                try {{
                    el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
                }} catch (_) {{
                    try {{ el.scrollIntoView(); }} catch (_) {{}}
                }}
                const rect = el.getBoundingClientRect();
                if (!rect || (rect.width === 0 && rect.height === 0)) {{
                    return {{ found: true, visible: false, tag: el.tagName.toLowerCase() }};
                }}
                return {{
                    found: true,
                    visible: true,
                    x: rect.left + rect.width / 2,
                    y: rect.top + rect.height / 2,
                    tag: el.tagName.toLowerCase(),
                }};
            }})()"#
        );

        let val = self.eval_value_in_session(session_id, &script).await?;
        if !val.get("found").and_then(Value::as_bool).unwrap_or(false) {
            return Err(CdpSessionError::ElementNotFound(selector.to_owned()));
        }
        if !val.get("visible").and_then(Value::as_bool).unwrap_or(false) {
            return Err(CdpSessionError::ElementNotFound(format!(
                "{selector} (element has zero bounding box / is hidden)"
            )));
        }
        let x = val.get("x").and_then(Value::as_f64).unwrap_or(0.0);
        let y = val.get("y").and_then(Value::as_f64).unwrap_or(0.0);
        let tag = val
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("element")
            .to_owned();
        Ok((x, y, tag))
    }

    async fn focus_element_js(
        &mut self,
        session_id: &str,
        selector: &str,
        clear: bool,
    ) -> Result<(), CdpSessionError> {
        let sel_json = serde_json::to_string(selector)?;
        let clear_flag = if clear { "true" } else { "false" };
        let script = format!(
            r#"(() => {{
                const el = document.querySelector({sel_json});
                if (!el) return false;
                if (typeof el.focus === 'function') el.focus();
                if ({clear_flag}) {{
                    if (typeof el.select === 'function') {{
                        el.select();
                    }}
                    if ('value' in el) {{
                        const proto = el instanceof HTMLTextAreaElement
                            ? HTMLTextAreaElement.prototype
                            : HTMLInputElement.prototype;
                        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                        if (setter) setter.call(el, '');
                        else el.value = '';
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                        el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                    }} else if (el.isContentEditable) {{
                        el.textContent = '';
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                    }}
                }}
                return true;
            }})()"#
        );
        let _ = self.eval_value_in_session(session_id, &script).await?;
        Ok(())
    }

    async fn dispatch_mouse_click(
        &mut self,
        session_id: &str,
        x: f64,
        y: f64,
    ) -> Result<(), CdpSessionError> {
        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseMoved",
                "x": x,
                "y": y,
                "button": "none",
            }),
            Some(session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": "left",
                "buttons": 1,
                "clickCount": 1,
            }),
            Some(session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": x,
                "y": y,
                "button": "left",
                "buttons": 0,
                "clickCount": 1,
            }),
            Some(session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        Ok(())
    }

    async fn dispatch_named_key(
        &mut self,
        session_id: &str,
        key_spec: &str,
    ) -> Result<(), CdpSessionError> {
        let (modifiers, base_key) = parse_key_modifiers(key_spec);
        let desc = resolve_key_descriptor(base_key);

        let mut down_params = json!({
            "type": if desc.text.is_some() { "keyDown" } else { "rawKeyDown" },
            "key": desc.key,
            "code": desc.code,
            "windowsVirtualKeyCode": desc.key_code,
            "nativeVirtualKeyCode": desc.key_code,
            "modifiers": modifiers,
        });
        if let Some(ref txt) = desc.text {
            down_params["text"] = Value::String(txt.clone());
            down_params["unmodifiedText"] = Value::String(txt.clone());
        }

        self.send_command(
            "Input.dispatchKeyEvent",
            down_params,
            Some(session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        if desc.key == "Enter" && modifiers == 0 {
            let _ = self
                .send_command(
                    "Input.dispatchKeyEvent",
                    json!({
                        "type": "char",
                        "text": "\r",
                        "unmodifiedText": "\r",
                        "key": "Enter",
                        "code": "Enter",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                    }),
                    Some(session_id),
                    DEFAULT_CMD_TIMEOUT,
                )
                .await;
        }

        self.send_command(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": desc.key,
                "code": desc.code,
                "windowsVirtualKeyCode": desc.key_code,
                "nativeVirtualKeyCode": desc.key_code,
                "modifiers": modifiers,
            }),
            Some(session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        Ok(())
    }

    async fn eval_value_in_session(
        &mut self,
        session_id: &str,
        expression: &str,
    ) -> Result<Value, CdpSessionError> {
        self.eval_value_in_session_within(session_id, expression, DEFAULT_CMD_TIMEOUT)
            .await
    }

    async fn eval_value_in_session_within(
        &mut self,
        session_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, CdpSessionError> {
        let res = self
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(session_id),
                timeout,
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            let msg = format_exception_details(exc);
            return Err(CdpSessionError::JsException(msg));
        }

        if let Some(val) = res.pointer("/result/value") {
            return Ok(val.clone());
        }
        Ok(Value::Null)
    }

    async fn read_url_and_title(
        &mut self,
        session_id: &str,
    ) -> Result<(String, String), CdpSessionError> {
        let val = self
            .eval_value_in_session(
                session_id,
                "({ url: window.location.href || '', title: document.title || '' })",
            )
            .await?;
        let url = val
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let title = val
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Ok((url, title))
    }

    async fn wait_for_navigation_settle(
        &mut self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<(), CdpSessionError> {
        let deadline = Instant::now() + timeout;
        // First wait briefly for Page.loadEventFired / Page.domContentEventFired if it arrives quickly.
        let event_deadline = Instant::now() + timeout.min(Duration::from_secs(5));
        while Instant::now() < event_deadline {
            if let Some(ev) = self.buffered_events.pop_front() {
                if is_load_event_for_session(&ev, session_id) {
                    return Ok(());
                }
                self.record_event(&ev);
                continue;
            }
            let slice = event_deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(120));
            if slice.is_zero() {
                break;
            }
            match tokio::time::timeout(slice, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(txt.as_ref()) {
                        if is_load_event_for_session(&v, session_id) {
                            return Ok(());
                        }
                        self.record_event(&v);
                    }
                }
                Ok(Some(Ok(Message::Ping(p)))) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Ok(Some(Err(e))) => return Err(CdpSessionError::WebSocket(e.to_string())),
                Ok(None) => {
                    return Err(CdpSessionError::WebSocket(
                        "CDP WebSocket closed during navigation".to_owned(),
                    ))
                }
                _ => {
                    // Check document.readyState in case load already happened synchronously.
                    if self.is_document_ready(session_id).await {
                        return Ok(());
                    }
                }
            }
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
            self.wait_document_ready(session_id, rem).await?;
        }
        Ok(())
    }

    async fn wait_document_ready(
        &mut self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<(), CdpSessionError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_document_ready(session_id).await {
                return Ok(());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(Duration::from_millis(120).min(rem)).await;
        }
        Ok(())
    }

    async fn is_document_ready(&mut self, session_id: &str) -> bool {
        matches!(
            self.eval_value_in_session(session_id, "document.readyState")
                .await
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .as_deref(),
            Some("complete" | "interactive")
        )
    }

    /// Drops load events left over from an earlier navigation of `session_id` (buffered or still
    /// queued on the socket) so they cannot complete the next navigation wait early.
    async fn discard_stale_load_events(&mut self, session_id: &str) {
        self.drain_incoming_events(STALE_EVENT_DRAIN).await;
        self.buffered_events
            .retain(|ev| !is_load_event_for_session(ev, session_id));
    }

    /// Records everything already received; load events stay buffered for navigation waits.
    async fn drain_incoming_events(&mut self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(txt.as_ref()) {
                        self.handle_incoming_event(v);
                    }
                }
                Ok(Some(Ok(Message::Ping(p)))) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                _ => break,
            }
        }
    }

    async fn send_command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CdpSessionError> {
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
            .map_err(|e| CdpSessionError::WebSocket(e.to_string()))?;

        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(CdpSessionError::Timeout(format!(
                    "CDP command '{method}' timed out"
                )));
            }
            let frame = tokio::time::timeout(rem, self.ws.next())
                .await
                .map_err(|_| CdpSessionError::Timeout(format!("CDP command '{method}' timed out")))?;

            match frame {
                Some(Ok(Message::Text(text))) => {
                    let msg: Value = serde_json::from_str(text.as_ref())?;
                    if msg.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = msg.get("error") {
                            let err_str = err.to_string();
                            if err_str.contains("Session with given id not found") {
                                if let Some(sid) = session_id {
                                    if let Some(tid) = self.session_to_target.remove(sid) {
                                        self.attached_sessions.remove(&tid);
                                    }
                                }
                            }
                            return Err(CdpSessionError::Protocol {
                                method: method.to_owned(),
                                message: err_str,
                            });
                        }
                        return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                    }
                    if msg.get("method").is_some() {
                        self.handle_incoming_event(msg);
                    }
                }
                Some(Ok(Message::Binary(bin))) => {
                    if let Ok(msg) = serde_json::from_slice::<Value>(&bin) {
                        if msg.get("id").and_then(Value::as_u64) == Some(id) {
                            if let Some(err) = msg.get("error") {
                                return Err(CdpSessionError::Protocol {
                                    method: method.to_owned(),
                                    message: err.to_string(),
                                });
                            }
                            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                        }
                        if msg.get("method").is_some() {
                            self.handle_incoming_event(msg);
                        }
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    return Err(CdpSessionError::WebSocket(
                        "CDP WebSocket connection closed".to_owned(),
                    ));
                }
                Some(Ok(Message::Frame(_))) => {}
                Some(Err(err)) => {
                    return Err(CdpSessionError::WebSocket(err.to_string()));
                }
            }
        }
    }

    /// Routes one CDP event exactly once: load events are buffered for navigation waits,
    /// everything else updates session/console state immediately.
    fn handle_incoming_event(&mut self, msg: Value) {
        if is_load_event(&msg) {
            if self.buffered_events.len() >= MAX_BUFFERED_LOAD_EVENTS {
                self.buffered_events.pop_front();
            }
            self.buffered_events.push_back(msg);
        } else {
            self.record_event(&msg);
        }
    }

    fn record_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return;
        };

        match method {
            "Target.detachedFromTarget" => {
                if let Some(sid) = msg.pointer("/params/sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.remove(sid) {
                        self.attached_sessions.remove(&tid);
                    }
                    self.focus_tracker.clear_target(sid);
                }
            }
            "Target.targetDestroyed" => {
                if let Some(tid) = msg.pointer("/params/targetId").and_then(Value::as_str) {
                    self.cleanup_target_state(tid);
                    if self.active_target_id.as_deref() == Some(tid) {
                        self.active_target_id = None;
                    }
                }
            }
            "Runtime.consoleAPICalled" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        let level = msg
                            .pointer("/params/type")
                            .and_then(Value::as_str)
                            .unwrap_or("log")
                            .to_owned();
                        let ts = msg
                            .pointer("/params/timestamp")
                            .and_then(Value::as_f64)
                            .map(|f| f as i64);
                        let text = format_console_args(msg.pointer("/params/args"));
                        self.push_console_entry(
                            tid,
                            ConsoleEntry {
                                level,
                                text,
                                timestamp_ms: ts,
                            },
                        );
                    }
                }
            }
            "Runtime.exceptionThrown" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        let ts = msg
                            .pointer("/params/timestamp")
                            .and_then(Value::as_f64)
                            .map(|f| f as i64);
                        let text = msg
                            .pointer("/params/exceptionDetails")
                            .map(format_exception_details)
                            .unwrap_or_else(|| "Uncaught exception".to_owned());
                        self.push_console_entry(
                            tid,
                            ConsoleEntry {
                                level: "exception".to_owned(),
                                text,
                                timestamp_ms: ts,
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn push_console_entry(&mut self, target_id: String, entry: ConsoleEntry) {
        let log = self.console_logs.entry(target_id).or_default();
        if log.len() >= MAX_CONSOLE_ENTRIES_PER_TARGET {
            log.pop_front();
        }
        log.push_back(entry);
    }

    fn cleanup_target_state(&mut self, target_id: &str) {
        if let Some(sid) = self.attached_sessions.remove(target_id) {
            self.session_to_target.remove(&sid);
            self.focus_tracker.clear_target(&sid);
        }
        self.console_logs.remove(target_id);
    }
}

// ============================================================================
// Helpers: Selectors, Key Mapping, Console Formatting, Snapshot Script
// ============================================================================

fn resolve_tab_choice(
    tabs: &[TabInfo],
    index: Option<usize>,
    target_id: Option<&str>,
) -> Result<TabInfo, CdpSessionError> {
    if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
        return tabs
            .iter()
            .find(|t| t.target_id == tid)
            .cloned()
            .ok_or_else(|| CdpSessionError::TabNotFound(format!("target_id={tid}")));
    }
    if let Some(idx) = index {
        return tabs
            .get(idx)
            .cloned()
            .ok_or_else(|| CdpSessionError::TabNotFound(format!("index={idx}")));
    }
    Err(CdpSessionError::InvalidArgument(
        "either 'index' or 'target_id' must be specified".to_owned(),
    ))
}

fn build_element_selector(
    ref_id: Option<&str>,
    selector: Option<&str>,
) -> Result<String, CdpSessionError> {
    if let Some(raw_ref) = ref_id.map(str::trim).filter(|s| !s.is_empty()) {
        let cleaned = raw_ref
            .trim_start_matches("[ref=")
            .trim_end_matches(']')
            .trim_start_matches("ref=")
            .trim();
        if cleaned.is_empty()
            || !cleaned
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(CdpSessionError::InvalidArgument(format!(
                "invalid element ref '{raw_ref}'"
            )));
        }
        return Ok(format!(r#"[data-adb-ref="{cleaned}"]"#));
    }
    if let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(sel.to_owned());
    }
    Err(CdpSessionError::InvalidArgument(
        "either 'ref' or 'selector' must be provided".to_owned(),
    ))
}

fn is_load_event(ev: &Value) -> bool {
    matches!(
        ev.get("method").and_then(Value::as_str),
        Some("Page.loadEventFired" | "Page.domContentEventFired")
    )
}

fn is_load_event_for_session(ev: &Value, session_id: &str) -> bool {
    ev.get("sessionId").and_then(Value::as_str) == Some(session_id) && is_load_event(ev)
}

fn format_console_args(args: Option<&Value>) -> String {
    let Some(arr) = args.and_then(Value::as_array) else {
        return String::new();
    };
    let parts: Vec<String> = arr
        .iter()
        .map(|arg| {
            if let Some(v) = arg.get("value") {
                match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }
            } else if let Some(desc) = arg.get("description").and_then(Value::as_str) {
                desc.to_owned()
            } else if let Some(t) = arg.get("type").and_then(Value::as_str) {
                format!("[{t}]")
            } else {
                arg.to_string()
            }
        })
        .collect();
    parts.join(" ")
}

fn format_exception_details(exc: &Value) -> String {
    if let Some(desc) = exc.pointer("/exception/description").and_then(Value::as_str) {
        return desc.to_owned();
    }
    if let Some(text) = exc.get("text").and_then(Value::as_str) {
        return text.to_owned();
    }
    exc.to_string()
}

struct KeyDescriptor {
    key: String,
    code: String,
    key_code: i32,
    text: Option<String>,
}

fn parse_key_modifiers(spec: &str) -> (i32, &str) {
    if !spec.contains('+') || spec == "+" {
        return (0, spec);
    }
    let mut modifiers = 0i32;
    let parts: Vec<&str> = spec.split('+').collect();
    let base = parts.last().copied().unwrap_or(spec);
    for part in &parts[..parts.len().saturating_sub(1)] {
        match part.trim().to_ascii_lowercase().as_str() {
            "alt" | "option" => modifiers |= 1,
            "ctrl" | "control" => modifiers |= 2,
            "meta" | "cmd" | "command" | "super" => modifiers |= 4,
            "shift" => modifiers |= 8,
            _ => {}
        }
    }
    (modifiers, base)
}

fn resolve_key_descriptor(key: &str) -> KeyDescriptor {
    match key {
        "Enter" | "Return" => KeyDescriptor {
            key: "Enter".to_owned(),
            code: "Enter".to_owned(),
            key_code: 13,
            text: Some("\r".to_owned()),
        },
        "Tab" => KeyDescriptor {
            key: "Tab".to_owned(),
            code: "Tab".to_owned(),
            key_code: 9,
            text: None,
        },
        "Escape" | "Esc" => KeyDescriptor {
            key: "Escape".to_owned(),
            code: "Escape".to_owned(),
            key_code: 27,
            text: None,
        },
        "Backspace" => KeyDescriptor {
            key: "Backspace".to_owned(),
            code: "Backspace".to_owned(),
            key_code: 8,
            text: None,
        },
        "Delete" => KeyDescriptor {
            key: "Delete".to_owned(),
            code: "Delete".to_owned(),
            key_code: 46,
            text: None,
        },
        "ArrowDown" => KeyDescriptor {
            key: "ArrowDown".to_owned(),
            code: "ArrowDown".to_owned(),
            key_code: 40,
            text: None,
        },
        "ArrowUp" => KeyDescriptor {
            key: "ArrowUp".to_owned(),
            code: "ArrowUp".to_owned(),
            key_code: 38,
            text: None,
        },
        "ArrowLeft" => KeyDescriptor {
            key: "ArrowLeft".to_owned(),
            code: "ArrowLeft".to_owned(),
            key_code: 37,
            text: None,
        },
        "ArrowRight" => KeyDescriptor {
            key: "ArrowRight".to_owned(),
            code: "ArrowRight".to_owned(),
            key_code: 39,
            text: None,
        },
        "Home" => KeyDescriptor {
            key: "Home".to_owned(),
            code: "Home".to_owned(),
            key_code: 36,
            text: None,
        },
        "End" => KeyDescriptor {
            key: "End".to_owned(),
            code: "End".to_owned(),
            key_code: 35,
            text: None,
        },
        "PageUp" => KeyDescriptor {
            key: "PageUp".to_owned(),
            code: "PageUp".to_owned(),
            key_code: 33,
            text: None,
        },
        "PageDown" => KeyDescriptor {
            key: "PageDown".to_owned(),
            code: "PageDown".to_owned(),
            key_code: 34,
            text: None,
        },
        "Space" | " " => KeyDescriptor {
            key: " ".to_owned(),
            code: "Space".to_owned(),
            key_code: 32,
            text: Some(" ".to_owned()),
        },
        other => {
            if let Some(ch) = other.chars().next() {
                if other.chars().count() == 1 {
                    let upper = ch.to_ascii_uppercase();
                    let code = if upper.is_ascii_alphabetic() {
                        format!("Key{upper}")
                    } else if ch.is_ascii_digit() {
                        format!("Digit{ch}")
                    } else {
                        String::new()
                    };
                    return KeyDescriptor {
                        key: other.to_owned(),
                        code,
                        key_code: upper as i32,
                        text: Some(other.to_owned()),
                    };
                }
            }
            KeyDescriptor {
                key: other.to_owned(),
                code: other.to_owned(),
                key_code: 0,
                text: None,
            }
        }
    }
}

/// Compact DOM/accessibility tree builder executed inside the page via `Runtime.evaluate`.
/// Stamps every visible interactive element with `data-adb-ref="eN"` and emits clean text.
const SNAPSHOT_JS: &str = r#"(() => {
    const MAX_LINES = 220;
    const MAX_TEXT_LEN = 180;

    // Clear stale refs so every snapshot has fresh deterministic e1..eN handles.
    for (const old of document.querySelectorAll('[data-adb-ref]')) {
        old.removeAttribute('data-adb-ref');
    }

    const cleanText = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const truncate = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

    const isVisible = (el) => {
        if (!el || el.nodeType !== 1) return false;
        if (el.getAttribute('aria-hidden') === 'true') return false;
        const style = window.getComputedStyle(el);
        if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) {
            return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
    };

    const getLabel = (el) => {
        const aria = cleanText(el.getAttribute('aria-label'));
        if (aria) return aria;
        const labelledBy = el.getAttribute('aria-labelledby');
        if (labelledBy) {
            const parts = labelledBy.split(/\s+/).map(id => {
                const target = document.getElementById(id);
                return target ? cleanText(target.innerText || target.textContent) : '';
            }).filter(Boolean);
            if (parts.length) return parts.join(' ');
        }
        if (el.id) {
            try {
                const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
                if (lbl) {
                    const t = cleanText(lbl.innerText || lbl.textContent);
                    if (t) return t;
                }
            } catch (_) {}
        }
        const parentLabel = el.closest('label');
        if (parentLabel) {
            const t = cleanText(parentLabel.innerText || parentLabel.textContent);
            if (t) return t;
        }
        const ph = cleanText(el.getAttribute('placeholder'));
        if (ph) return ph;
        const title = cleanText(el.getAttribute('title'));
        if (title) return title;
        const alt = cleanText(el.getAttribute('alt'));
        if (alt) return alt;
        const inner = cleanText(el.innerText || el.textContent);
        if (inner) return inner;
        return cleanText(el.getAttribute('name'));
    };

    const interactiveRole = (el) => {
        const tag = el.tagName.toLowerCase();
        const role = (el.getAttribute('role') || '').toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'select') return 'combobox';
        if (tag === 'input') {
            const t = (el.getAttribute('type') || 'text').toLowerCase();
            if (t === 'hidden') return null;
            if (t === 'checkbox') return 'checkbox';
            if (t === 'radio') return 'radio';
            if (t === 'submit' || t === 'button' || t === 'reset') return 'button';
            return 'textbox';
        }
        if (el.isContentEditable) return 'textbox';
        if (['button', 'link', 'textbox', 'checkbox', 'radio', 'tab', 'menuitem', 'switch', 'combobox', 'option'].includes(role)) {
            return role;
        }
        return null;
    };

    const lines = [];
    const title = cleanText(document.title);
    const url = window.location.href || '';
    lines.push(`Page: ${title || '(untitled)'}`);
    lines.push(`URL: ${url}`);
    lines.push('---');

    let refCounter = 0;
    const seenTexts = new Set();

    const walk = (root) => {
        if (!root || lines.length >= MAX_LINES + 3) return;
        const children = root.children || [];
        for (const el of children) {
            if (lines.length >= MAX_LINES + 3) break;
            const tag = el.tagName.toLowerCase();
            if (['script', 'style', 'noscript', 'template', 'svg'].includes(tag)) continue;
            if (!isVisible(el)) continue;

            const role = interactiveRole(el);
            if (role) {
                refCounter += 1;
                const ref = `e${refCounter}`;
                el.setAttribute('data-adb-ref', ref);
                const label = truncate(getLabel(el), MAX_TEXT_LEN);
                const extras = [];
                if (tag === 'input' || tag === 'textarea') {
                    const t = (el.getAttribute('type') || 'text').toLowerCase();
                    if (t === 'checkbox' || t === 'radio') {
                        extras.push(el.checked ? 'checked' : 'unchecked');
                    } else if (t === 'password') {
                        extras.push(`value=${el.value ? '"***"' : '""'}`);
                    } else if (typeof el.value === 'string' && el.value.length > 0) {
                        extras.push(`value=${JSON.stringify(truncate(el.value, 80))}`);
                    }
                } else if (tag === 'select') {
                    const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
                    if (opt) extras.push(`selected=${JSON.stringify(cleanText(opt.text))}`);
                } else if (tag === 'a') {
                    const href = cleanText(el.getAttribute('href'));
                    if (href) extras.push(`href=${JSON.stringify(truncate(href, 100))}`);
                }
                if (el.disabled) extras.push('disabled');

                const extraStr = extras.length ? ` (${extras.join(', ')})` : '';
                const labelStr = label ? ` ${JSON.stringify(label)}` : '';
                lines.push(`- ${role}${labelStr} [ref=${ref}]${extraStr}`);
                continue;
            }

            if (/^h[1-6]$/.test(tag)) {
                const headingText = truncate(cleanText(el.innerText || el.textContent), MAX_TEXT_LEN);
                if (headingText) {
                    lines.push(`- heading ${JSON.stringify(headingText)} [level=${tag[1]}]`);
                    seenTexts.add(headingText);
                }
                continue;
            }

            // Emit leaf readable text blocks (paragraphs, status divs, list items without interactive children)
            const hasInteractiveChild = el.querySelector('a[href],button,input,textarea,select,[role="button"],[role="link"],[role="textbox"]');
            if (!hasInteractiveChild && ['p', 'li', 'span', 'div', 'label', 'td', 'th', 'strong', 'em', 'pre', 'code', 'article', 'section'].includes(tag)) {
                const directText = truncate(cleanText(el.innerText || el.textContent), MAX_TEXT_LEN);
                if (directText && !seenTexts.has(directText)) {
                    lines.push(`- text ${JSON.stringify(directText)}`);
                    seenTexts.add(directText);
                    continue;
                }
            }

            walk(el);
        }
    };

    if (document.body) {
        walk(document.body);
    }

    return {
        url,
        title,
        refsCount: refCounter,
        snapshot: lines.join('\n'),
    };
})()"#;

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn scoped_focus_guard_nested_and_error_paths_balance_exactly() {
        let mut tracker = FocusDepthTracker::new();
        let events: RefCell<Vec<bool>> = RefCell::new(Vec::new());

        // Nested enter -> enable only once, disable only on outermost exit
        {
            let _outer = ScopedFocusGuard::enter(&mut tracker, "session-1", |enabled| {
                events.borrow_mut().push(enabled);
            });
            assert_eq!(*events.borrow(), vec![true]);
        }
        assert_eq!(*events.borrow(), vec![true, false]);
        assert_eq!(tracker.depth("session-1"), 0);

        // Explicitly test nested acquire/release transitions on FocusDepthTracker
        assert!(tracker.acquire("session-1"), "0 -> 1 must enable");
        assert!(!tracker.acquire("session-1"), "1 -> 2 must NOT re-enable");
        assert_eq!(tracker.depth("session-1"), 2);
        assert!(!tracker.release("session-1"), "2 -> 1 must NOT disable");
        assert_eq!(tracker.depth("session-1"), 1);
        assert!(tracker.release("session-1"), "1 -> 0 must disable");
        assert_eq!(tracker.depth("session-1"), 0);

        // Two distinct targets stay independent
        assert!(tracker.acquire("s1"));
        assert!(tracker.acquire("s2"));
        assert!(tracker.release("s1"));
        assert_eq!(tracker.depth("s1"), 0);
        assert_eq!(tracker.depth("s2"), 1);
        assert!(tracker.release("s2"));
        assert_eq!(tracker.depth("s2"), 0);
    }

    #[tokio::test]
    async fn run_with_scoped_focus_guarantees_disable_on_nested_and_error() {
        let tracker = std::sync::Mutex::new(FocusDepthTracker::new());
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));

        // Nested success path: outer + inner acquire -> exactly [true, false]
        let events_outer = events.clone();
        let events_inner = events.clone();
        let res: Result<&'static str, &'static str> = run_with_scoped_focus(
            &tracker,
            "s-nest",
            |enabled| {
                let ev = events_outer.clone();
                async move {
                    ev.lock().unwrap().push(enabled);
                    Ok(())
                }
            },
            async {
                assert_eq!(tracker.lock().unwrap().depth("s-nest"), 1);
                run_with_scoped_focus(
                    &tracker,
                    "s-nest",
                    |enabled| {
                        let ev = events_inner.clone();
                        async move {
                            ev.lock().unwrap().push(enabled);
                            Ok(())
                        }
                    },
                    async {
                        assert_eq!(tracker.lock().unwrap().depth("s-nest"), 2);
                        Ok("nested_ok")
                    },
                )
                .await
            },
        )
        .await;
        assert_eq!(res, Ok("nested_ok"));
        assert_eq!(*events.lock().unwrap(), vec![true, false]);
        assert_eq!(tracker.lock().unwrap().depth("s-nest"), 0);

        // Error path: inner body returns Err -> STILL calls disable exactly once!
        events.lock().unwrap().clear();
        let events_err = events.clone();
        let err_res: Result<(), &'static str> = run_with_scoped_focus(
            &tracker,
            "s-err",
            |enabled| {
                let ev = events_err.clone();
                async move {
                    ev.lock().unwrap().push(enabled);
                    Ok(())
                }
            },
            async { Err("boom") },
        )
        .await;
        assert_eq!(err_res, Err("boom"));
        assert_eq!(*events.lock().unwrap(), vec![true, false]);
        assert_eq!(tracker.lock().unwrap().depth("s-err"), 0);
    }

    #[test]
    fn cdp_session_never_contains_focus_stealing_cdp_methods() {
        // Guard against accidental regressions that would steal macOS focus or activate tabs.
        let src = include_str!("cdp_session.rs");
        // Check only code outside comments/tests by looking for quoted CDP method literals.
        let forbidden_bring = concat!("\"Page.", "bringToFront\"");
        let forbidden_activate = concat!("\"Target.", "activateTarget\"");
        assert!(
            !src.contains(forbidden_bring),
            "cdp_session.rs must NEVER invoke Page.bringToFront"
        );
        assert!(
            !src.contains(forbidden_activate),
            "cdp_session.rs must NEVER invoke Target.activateTarget"
        );
    }

    #[test]
    fn build_element_selector_normalizes_refs() {
        assert_eq!(
            build_element_selector(Some("e5"), None).unwrap(),
            r#"[data-adb-ref="e5"]"#
        );
        assert_eq!(
            build_element_selector(Some("[ref=e12]"), None).unwrap(),
            r#"[data-adb-ref="e12"]"#
        );
        assert_eq!(
            build_element_selector(None, Some("#submit-btn")).unwrap(),
            "#submit-btn"
        );
        assert!(build_element_selector(None, None).is_err());
        assert!(build_element_selector(Some("e1\"; alert(1)"), None).is_err());
    }
}
