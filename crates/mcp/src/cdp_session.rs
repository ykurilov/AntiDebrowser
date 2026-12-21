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

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::time::{Duration, Instant};

use antidebrowser_core::cdp::fetch_cdp_version;
use antidebrowser_core::models::{PacingConfig, PacingMode};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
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
const MAX_NETWORK_ENTRIES_PER_TARGET: usize = 200;
const MAX_BUFFERED_LOAD_EVENTS: usize = 128;
const DEFAULT_SCROLL_AMOUNT: i32 = 600;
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
    pub selected: bool,
    pub owned: bool,
}

/// Captured console or runtime exception message from a page target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: String,
    pub text: String,
    pub timestamp_ms: Option<i64>,
}

/// Active JavaScript dialog (`alert` / `confirm` / `prompt` / `beforeunload`) reported by CDP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogInfo {
    #[serde(rename = "type")]
    pub dialog_type: String,
    pub message: String,
    pub default_prompt: String,
    pub url: String,
    pub has_browser_handler: bool,
}

/// Lightweight network request summary captured in a per-tab ring buffer.
///
/// Security invariant: NEVER stores `Authorization`, `Cookie`, request/response headers,
/// or request/response bodies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkRequestEntry {
    pub request_id: String,
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub resource_type: Option<String>,
    pub mime_type: Option<String>,
    pub failed: bool,
    pub error_text: Option<String>,
    pub timestamp: Option<f64>,
}

/// Input descriptor for a single field in `browser_fill_form`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormFieldInput {
    #[serde(default, rename = "ref")]
    pub ref_id: Option<String>,
    #[serde(default)]
    pub selector: Option<String>,
    pub value: String,
    #[serde(default)]
    pub kind: Option<String>,
}

/// Compact DOM/accessibility snapshot returned by `snapshot()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageSnapshot {
    pub target_id: String,
    pub url: String,
    pub title: String,
    pub refs_count: usize,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_dialog: Option<DialogInfo>,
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
    /// Tabs (`targetId`) created by THIS MCP session via `Target.createTarget`.
    /// On disconnect of a profile that stays open (`keep_open` or externally opened),
    /// ONLY these tabs are closed.
    owned_tab_ids: HashSet<String>,
    /// `target_id` -> `session_id` (flatten mode).
    attached_sessions: HashMap<String, String>,
    /// `session_id` -> `target_id`.
    session_to_target: HashMap<String, String>,
    /// Per-target console / exception ring buffers.
    console_logs: HashMap<String, VecDeque<ConsoleEntry>>,
    /// Per-target pending JS dialog reported by `Page.javascriptDialogOpening`.
    pending_dialogs: HashMap<String, DialogInfo>,
    /// Per-target lightweight network request ring buffers (max 200 entries, zero headers/bodies).
    network_logs: HashMap<String, VecDeque<NetworkRequestEntry>>,
    /// Targets where `Network.enable` is currently active.
    network_enabled: HashSet<String>,
    /// Per-session scoped focus emulation depth tracker.
    focus_tracker: FocusDepthTracker,
    /// Page load events (`Page.loadEventFired` / `Page.domContentEventFired`) received while
    /// awaiting other command responses; consumed by navigation waits.
    buffered_events: VecDeque<Value>,
    /// Cached last known URL per target_id (refreshed on tab list / navigation / snapshot).
    target_urls: HashMap<String, String>,
    /// Global + per-domain pacing config synced from LocalApi.
    pacing_config: PacingConfig,
    /// Optional session-scoped pacing override set via `antidebrowser_set_pacing`.
    session_pacing_override: Option<PacingMode>,
    /// Completion timestamp of the previous active action for inter-action pacing.
    last_action_at: Option<Instant>,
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
            owned_tab_ids: HashSet::new(),
            attached_sessions: HashMap::new(),
            session_to_target: HashMap::new(),
            console_logs: HashMap::new(),
            pending_dialogs: HashMap::new(),
            network_logs: HashMap::new(),
            network_enabled: HashSet::new(),
            focus_tracker: FocusDepthTracker::new(),
            buffered_events: VecDeque::new(),
            target_urls: HashMap::new(),
            pacing_config: PacingConfig::default(),
            session_pacing_override: None,
            last_action_at: None,
        })
    }

    pub fn set_pacing_config(&mut self, config: PacingConfig) {
        self.pacing_config = config;
    }

    pub fn pacing_config(&self) -> &PacingConfig {
        &self.pacing_config
    }

    pub fn set_session_pacing_override(&mut self, mode: Option<PacingMode>) {
        self.session_pacing_override = mode;
    }

    pub fn session_pacing_override(&self) -> Option<PacingMode> {
        self.session_pacing_override
    }

    pub fn mark_action_completed(&mut self) {
        self.last_action_at = Some(Instant::now());
    }

    /// Returns the live URL of the active tab (refreshing from `Target.getTargets` when possible).
    pub async fn current_active_url(&mut self) -> Option<String> {
        let tid = self.active_target_id.clone()?;
        if let Ok(tabs) = self.list_tabs().await {
            if let Some(tab) = tabs.into_iter().find(|t| t.target_id == tid) {
                if !tab.url.is_empty() {
                    return Some(tab.url);
                }
            }
        }
        self.target_urls
            .get(&tid)
            .filter(|u| !u.is_empty())
            .cloned()
    }

    /// Computes effective pacing mode for the active tab (and an optional extra destination URL)
    /// and sleeps the remaining inter-action jitter delay since `last_action_at`.
    pub async fn pace_before_action(&mut self, extra_url: Option<&str>) -> PacingMode {
        let current_url = if self.active_target_id.is_some() {
            self.current_active_url().await
        } else {
            None
        };
        self.pace_before_urls(current_url.as_deref(), extra_url)
            .await
    }

    async fn pace_before_urls(
        &mut self,
        current_url: Option<&str>,
        extra_url: Option<&str>,
    ) -> PacingMode {
        let current_mode = self
            .pacing_config
            .effective_mode_for_url(current_url, self.session_pacing_override);
        let effective = match extra_url {
            Some(next_url) => {
                let next_mode = self
                    .pacing_config
                    .effective_mode_for_url(Some(next_url), self.session_pacing_override);
                current_mode.max(next_mode)
            }
            None => current_mode,
        };

        if let Some(prev) = self.last_action_at {
            let target_delay = inter_action_delay(effective);
            if !target_delay.is_zero() {
                let elapsed = prev.elapsed();
                if elapsed < target_delay {
                    tokio::time::sleep(target_delay - elapsed).await;
                }
            }
        }
        effective
    }

    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn active_target_id(&self) -> Option<&str> {
        self.active_target_id.as_deref()
    }

    pub fn owned_tab_ids(&self) -> &HashSet<String> {
        &self.owned_tab_ids
    }

    pub fn active_pending_dialog(&self) -> Option<&DialogInfo> {
        let tid = self.active_target_id.as_deref()?;
        self.pending_dialogs.get(tid)
    }

    pub fn set_active_target_id_raw(&mut self, target_id: Option<String>) {
        self.active_target_id = target_id;
    }

    /// Verifies that `target_id` currently exists among open page targets.
    pub async fn validate_target_exists(&mut self, target_id: &str) -> Result<(), CdpSessionError> {
        let tabs = self.list_tabs().await?;
        if tabs.iter().any(|t| t.target_id == target_id) {
            Ok(())
        } else {
            Err(CdpSessionError::TabNotFound(format!("target_id={target_id}")))
        }
    }

    /// Closes ONLY the tabs created by this MCP session (`owned_tab_ids`) via `Target.closeTarget`,
    /// leaving user tabs and other agents' tabs completely untouched.
    pub async fn close_owned_tabs(&mut self) -> Vec<String> {
        let mut owned: Vec<String> = self.owned_tab_ids.iter().cloned().collect();
        owned.sort();
        let mut closed = Vec::new();
        for tid in owned {
            let res = self
                .send_command(
                    "Target.closeTarget",
                    json!({ "targetId": tid }),
                    None,
                    Duration::from_secs(3),
                )
                .await;
            self.cleanup_target_state(&tid);
            if self.active_target_id.as_deref() == Some(tid.as_str()) {
                self.active_target_id = None;
            }
            if res.is_ok() {
                closed.push(tid);
            }
        }
        closed
    }

    /// Lists all open page tabs, preserving MCP's isolated `active_target_id` without silently
    /// claiming user tabs.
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

        // Drop owned_tab_ids and active_target_id if those tabs were closed externally.
        self.owned_tab_ids
            .retain(|tid| pages.iter().any(|(id, _, _)| id == tid));
        self.target_urls
            .retain(|tid, _| pages.iter().any(|(id, _, _)| id == tid));
        for (tid, _, url) in &pages {
            self.target_urls.insert(tid.clone(), url.clone());
        }
        if let Some(ref cur) = self.active_target_id {
            if !pages.iter().any(|(tid, _, _)| tid == cur) {
                self.active_target_id = None;
            }
        }

        let active = self.active_target_id.as_deref();
        Ok(pages
            .into_iter()
            .enumerate()
            .map(|(index, (target_id, title, url))| {
                let is_selected = active == Some(target_id.as_str());
                let owned = self.owned_tab_ids.contains(&target_id);
                TabInfo {
                    index,
                    active: is_selected,
                    selected: is_selected,
                    owned,
                    target_id,
                    title,
                    url,
                }
            })
            .collect())
    }

    /// Opens a new background tab strictly via `Target.createTarget { background: true }`,
    /// records it in `owned_tab_ids`, selects it internally for subsequent MCP commands,
    /// and never raises OS windows.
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

        self.owned_tab_ids.insert(target_id.clone());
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

    /// Selects a tab internally inside the MCP session (never calls OS focus-raising CDP methods).
    pub async fn select_tab(
        &mut self,
        index: Option<usize>,
        target_id: Option<&str>,
    ) -> Result<TabInfo, CdpSessionError> {
        let tabs = self.list_tabs().await?;
        let chosen = resolve_tab_choice(&tabs, index, target_id)?;
        let chosen_id = chosen.target_id.clone();
        self.active_target_id = Some(chosen_id);

        Ok(TabInfo {
            active: true,
            selected: true,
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
    ///
    /// If no active tab is selected yet (or the previously active tab was closed), automatically
    /// opens a fresh isolated background tab (`owned_tab_ids`) so user tabs are never overwritten.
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

        // Refresh live tab list so a closed active tab is detected before navigation.
        let _ = self.list_tabs().await?;
        let current_url = self
            .active_target_id
            .as_deref()
            .and_then(|tid| self.target_urls.get(tid))
            .cloned();
        let _effective = self
            .pace_before_urls(current_url.as_deref(), Some(target_url))
            .await;

        if self.active_target_id.is_none() {
            let _ = self.new_tab(Some("about:blank")).await?;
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
            self.mark_action_completed();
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
        if !final_url.is_empty() {
            self.target_urls
                .insert(target_id.clone(), final_url.clone());
        }
        self.mark_action_completed();
        Ok(NavigateResult {
            target_id,
            url: final_url,
            title,
        })
    }

    /// Navigates the active tab back one step in history.
    pub async fn navigate_back(&mut self) -> Result<NavigateResult, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        let _effective = self.pace_before_action(None).await;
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
        if !final_url.is_empty() {
            self.target_urls
                .insert(target_id.clone(), final_url.clone());
        }
        self.mark_action_completed();
        Ok(NavigateResult {
            target_id,
            url: final_url,
            title,
        })
    }

    /// Captures a compact DOM/accessibility snapshot and stamps visible interactive elements
    /// with `data-adb-ref="e1"`, `"e2"`, ... for subsequent `click`/`type` calls.
    ///
    /// If a JS dialog (`alert`/`confirm`/`prompt`) is currently blocking the tab, reports the
    /// pending dialog immediately instead of hanging in `Runtime.evaluate`.
    pub async fn snapshot(&mut self) -> Result<PageSnapshot, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        self.drain_incoming_events(STALE_EVENT_DRAIN).await;

        if let Some(dialog) = self.pending_dialogs.get(&target_id).cloned() {
            let banner = format_pending_dialog_banner(&dialog);
            return Ok(PageSnapshot {
                target_id,
                url: dialog.url.clone(),
                title: String::new(),
                refs_count: 0,
                text: banner,
                pending_dialog: Some(dialog),
            });
        }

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
        let mut text = val
            .get("snapshot")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        let pending_dialog = self.pending_dialogs.get(&target_id).cloned();
        if let Some(ref dialog) = pending_dialog {
            text.push_str("\n\n");
            text.push_str(&format_pending_dialog_banner(dialog));
        }

        if !url.is_empty() {
            self.target_urls.insert(target_id.clone(), url.clone());
        }

        Ok(PageSnapshot {
            target_id,
            url,
            title,
            refs_count,
            text,
            pending_dialog,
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
        let effective = self.pace_before_action(None).await;

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            let (x, y, tag) = self
                .locate_and_scroll_element(&session_id, &resolved_selector)
                .await?;
            self.dispatch_mouse_click(&session_id, x, y, effective)
                .await?;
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
        self.mark_action_completed();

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
        let effective = self.pace_before_action(None).await;

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            if let Some(ref sel) = resolved_selector {
                let (x, y, _) = self.locate_and_scroll_element(&session_id, sel).await?;
                self.dispatch_mouse_click(&session_id, x, y, effective)
                    .await?;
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
        self.mark_action_completed();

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
        let _effective = self.pace_before_action(None).await;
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
        self.mark_action_completed();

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
                {QUERY_SELECTOR_DEEP_JS}
                const sel = {sel_json};
                const txt = {txt_json};
                if (sel !== null && !querySelectorDeep(sel)) return false;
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

    /// Validates local file paths and uploads them into a matching `<input type="file">` element
    /// via `DOM.getDocument` / `DOM.querySelector(All)` / `DOM.describeNode` / `DOM.setFileInputFiles`.
    pub async fn file_upload(
        &mut self,
        paths: &[String],
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Value, CdpSessionError> {
        let canonical_paths = validate_upload_paths(paths)?;
        let resolved_selector = if ref_id.is_some() || selector.is_some() {
            Some(build_element_selector(ref_id, selector)?)
        } else {
            None
        };

        let (target_id, session_id) = self.ensure_active_session().await?;
        let _effective = self.pace_before_action(None).await;

        let doc = self
            .send_command(
                "DOM.getDocument",
                json!({ "depth": 0 }),
                Some(&session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;
        let root_node_id = doc
            .pointer("/root/nodeId")
            .and_then(Value::as_i64)
            .ok_or_else(|| CdpSessionError::Protocol {
                method: "DOM.getDocument".to_owned(),
                message: "missing root.nodeId".to_owned(),
            })?;

        let (node_id, used_selector) = if let Some(sel) = resolved_selector {
            let found = self
                .send_command(
                    "DOM.querySelector",
                    json!({ "nodeId": root_node_id, "selector": sel }),
                    Some(&session_id),
                    DEFAULT_CMD_TIMEOUT,
                )
                .await?;
            let mut nid = found.get("nodeId").and_then(Value::as_i64).unwrap_or(0);
            if nid == 0 {
                nid = self.resolve_node_id_deep(&session_id, &sel).await?.unwrap_or(0);
            }
            if nid == 0 {
                return Err(CdpSessionError::ElementNotFound(sel));
            }
            (nid, sel)
        } else {
            let default_sel = r#"input[type="file"]"#.to_owned();
            let found = self
                .send_command(
                    "DOM.querySelectorAll",
                    json!({ "nodeId": root_node_id, "selector": default_sel }),
                    Some(&session_id),
                    DEFAULT_CMD_TIMEOUT,
                )
                .await?;
            let node_ids: Vec<i64> = found
                .get("nodeIds")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_i64).filter(|&id| id != 0).collect())
                .unwrap_or_default();
            match node_ids.as_slice() {
                [] => {
                    return Err(CdpSessionError::ElementNotFound(
                        "no <input type=\"file\"> element found on page".to_owned(),
                    ));
                }
                [only] => (*only, default_sel),
                many => {
                    return Err(CdpSessionError::InvalidArgument(format!(
                        "found {} <input type=\"file\"> elements on page; specify 'ref' or 'selector'",
                        many.len()
                    )));
                }
            }
        };

        let described = self
            .send_command(
                "DOM.describeNode",
                json!({ "nodeId": node_id }),
                Some(&session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;
        if !is_file_input_node(&described) {
            return Err(CdpSessionError::InvalidArgument(format!(
                "element '{used_selector}' is not an <input type=\"file\">"
            )));
        }

        self.send_command(
            "DOM.setFileInputFiles",
            json!({
                "nodeId": node_id,
                "files": canonical_paths,
            }),
            Some(&session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;
        self.mark_action_completed();

        Ok(json!({
            "uploaded": true,
            "target_id": target_id,
            "selector": used_selector,
            "files": canonical_paths,
        }))
    }

    /// Moves the pointer over the center of the target element under scoped focus emulation
    /// (without stealing OS focus).
    pub async fn hover(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Value, CdpSessionError> {
        let resolved_selector = build_element_selector(ref_id, selector)?;
        let (target_id, session_id) = self.ensure_active_session().await?;
        let _effective = self.pace_before_action(None).await;

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            let (x, y, tag) = self
                .locate_and_scroll_element(&session_id, &resolved_selector)
                .await?;
            self.send_command(
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseMoved",
                    "x": x,
                    "y": y,
                    "button": "none",
                }),
                Some(&session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;
            Ok(json!({
                "hovered": true,
                "target_id": target_id,
                "selector": resolved_selector,
                "tag": tag,
                "x": x,
                "y": y,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;
        self.mark_action_completed();

        op_res
    }

    /// Selects one or more `<option>` entries inside a `<select>` element by `value` or visible
    /// label text and dispatches `input` + `change` events.
    pub async fn select_option(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        values: &[String],
    ) -> Result<Value, CdpSessionError> {
        if values.is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "values must not be empty".to_owned(),
            ));
        }
        let resolved_selector = build_element_selector(ref_id, selector)?;
        let (target_id, session_id) = self.ensure_active_session().await?;
        let _effective = self.pace_before_action(None).await;

        let sel_json = serde_json::to_string(&resolved_selector)?;
        let vals_json = serde_json::to_string(values)?;
        let script = format!(
            r#"(() => {{
                {QUERY_SELECTOR_DEEP_JS}
                const el = querySelectorDeep({sel_json});
                if (!el) return {{ found: false }};
                if (el.tagName.toLowerCase() !== 'select') {{
                    return {{ found: true, isSelect: false, tag: el.tagName.toLowerCase() }};
                }}
                try {{ el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }}); }} catch (_) {{}}
                const wanted = {vals_json};
                const options = Array.from(el.options || []);
                const norm = (s) => (s || '').replace(/\s+/g, ' ').trim();
                const matchedIndices = [];
                for (const w of wanted) {{
                    const idx = options.findIndex((opt) =>
                        opt.value === w || norm(opt.text) === norm(w) || norm(opt.label) === norm(w)
                    );
                    if (idx >= 0 && !matchedIndices.includes(idx)) {{
                        matchedIndices.push(idx);
                        if (!el.multiple) break;
                    }}
                }}
                if (matchedIndices.length === 0) {{
                    return {{
                        found: true,
                        isSelect: true,
                        matchedValues: [],
                        matchedLabels: [],
                        available: options.slice(0, 30).map((o) => ({{ value: o.value, label: norm(o.text) }})),
                    }};
                }}
                for (let i = 0; i < options.length; i++) {{
                    options[i].selected = matchedIndices.includes(i);
                }}
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                return {{
                    found: true,
                    isSelect: true,
                    matchedValues: matchedIndices.map((i) => options[i].value),
                    matchedLabels: matchedIndices.map((i) => norm(options[i].text)),
                }};
            }})()"#
        );

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            let val = self.eval_value_in_session(&session_id, &script).await?;
            if !val.get("found").and_then(Value::as_bool).unwrap_or(false) {
                return Err(CdpSessionError::ElementNotFound(resolved_selector.clone()));
            }
            if !val.get("isSelect").and_then(Value::as_bool).unwrap_or(false) {
                let tag = val.get("tag").and_then(Value::as_str).unwrap_or("element");
                return Err(CdpSessionError::InvalidArgument(format!(
                    "element '{resolved_selector}' is <{tag}>, expected <select>"
                )));
            }
            let matched_values = val
                .get("matchedValues")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if matched_values.is_empty() {
                let available = val.get("available").cloned().unwrap_or_else(|| json!([]));
                return Err(CdpSessionError::InvalidArgument(format!(
                    "no matching <option> found in '{resolved_selector}' for {values:?}; available={available}"
                )));
            }
            let matched_labels = val
                .get("matchedLabels")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(json!({
                "selected": true,
                "target_id": target_id,
                "selector": resolved_selector,
                "values": matched_values,
                "labels": matched_labels,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;
        self.mark_action_completed();

        op_res
    }

    /// Scrolls an element into view (when `ref`/`selector` is passed without `direction`)
    /// or scrolls the page / target container by `amount` pixels (default 600).
    pub async fn scroll(
        &mut self,
        direction: Option<&str>,
        amount: Option<i32>,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Value, CdpSessionError> {
        let dir_clean = match direction.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d @ ("up" | "down" | "left" | "right")) => Some(d),
            Some(other) => {
                return Err(CdpSessionError::InvalidArgument(format!(
                    "invalid scroll direction '{other}'; expected up|down|left|right"
                )));
            }
            None => None,
        };
        if let Some(a) = amount {
            if a <= 0 {
                return Err(CdpSessionError::InvalidArgument(
                    "amount must be a positive integer".to_owned(),
                ));
            }
        }
        let resolved_selector = if ref_id.is_some() || selector.is_some() {
            Some(build_element_selector(ref_id, selector)?)
        } else {
            None
        };

        let (target_id, session_id) = self.ensure_active_session().await?;
        let _effective = self.pace_before_action(None).await;
        let effective_amount = amount.unwrap_or(DEFAULT_SCROLL_AMOUNT);
        let effective_dir = if resolved_selector.is_some() {
            dir_clean
        } else {
            Some(dir_clean.unwrap_or("down"))
        };

        let (dx, dy) = match effective_dir {
            Some("up") => (0, -effective_amount),
            Some("down") => (0, effective_amount),
            Some("left") => (-effective_amount, 0),
            Some("right") => (effective_amount, 0),
            _ => (0, 0),
        };

        let sel_json = serde_json::to_string(&resolved_selector)?;
        let dir_json = serde_json::to_string(&effective_dir)?;
        let script = format!(
            r#"(() => {{
                {QUERY_SELECTOR_DEEP_JS}
                const sel = {sel_json};
                const dir = {dir_json};
                const dx = {dx};
                const dy = {dy};
                if (sel !== null) {{
                    const el = querySelectorDeep(sel);
                    if (!el) return {{ found: false }};
                    if (dir === null) {{
                        try {{
                            el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
                        }} catch (_) {{
                            try {{ el.scrollIntoView(); }} catch (_) {{}}
                        }}
                        return {{
                            found: true,
                            mode: 'into_view',
                            scroll_x: window.scrollX || 0,
                            scroll_y: window.scrollY || 0,
                        }};
                    }}
                    if (typeof el.scrollBy === 'function') {{
                        el.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
                    }} else {{
                        el.scrollLeft += dx;
                        el.scrollTop += dy;
                    }}
                    return {{
                        found: true,
                        mode: 'container',
                        scroll_x: el.scrollLeft || 0,
                        scroll_y: el.scrollTop || 0,
                    }};
                }}
                window.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
                return {{
                    found: true,
                    mode: 'window',
                    scroll_x: window.scrollX || 0,
                    scroll_y: window.scrollY || 0,
                }};
            }})()"#
        );

        let val = self.eval_value_in_session(&session_id, &script).await?;
        self.mark_action_completed();
        if !val.get("found").and_then(Value::as_bool).unwrap_or(false) {
            return Err(CdpSessionError::ElementNotFound(
                resolved_selector.unwrap_or_default(),
            ));
        }

        Ok(json!({
            "scrolled": true,
            "target_id": target_id,
            "mode": val.get("mode").and_then(Value::as_str).unwrap_or("window"),
            "direction": effective_dir,
            "amount": effective_dir.map(|_| effective_amount),
            "selector": resolved_selector,
            "scroll_x": val.get("scroll_x").cloned().unwrap_or_else(|| json!(0)),
            "scroll_y": val.get("scroll_y").cloned().unwrap_or_else(|| json!(0)),
        }))
    }

    /// Accepts or dismisses the active JavaScript dialog (`alert`/`confirm`/`prompt`/`beforeunload`)
    /// via `Page.handleJavaScriptDialog` and clears the pending dialog flag.
    pub async fn handle_dialog(
        &mut self,
        accept: bool,
        prompt_text: Option<&str>,
    ) -> Result<Value, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;
        self.drain_incoming_events(STALE_EVENT_DRAIN).await;

        let previous_dialog = self.pending_dialogs.get(&target_id).cloned();
        let mut params = json!({ "accept": accept });
        if let Some(pt) = prompt_text {
            params["promptText"] = Value::String(pt.to_owned());
        }

        self.send_command(
            "Page.handleJavaScriptDialog",
            params,
            Some(&session_id),
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

        self.pending_dialogs.remove(&target_id);

        Ok(json!({
            "handled": true,
            "target_id": target_id,
            "accept": accept,
            "prompt_text": prompt_text,
            "dialog": previous_dialog,
        }))
    }

    /// Fills multiple form fields (`text`, `checkbox`, `radio`, `select`) in a single CDP round-trip
    /// using framework-compatible native value/checked setters and `input`+`change` events.
    pub async fn fill_form(&mut self, fields: &[FormFieldInput]) -> Result<Value, CdpSessionError> {
        if fields.is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "fields must not be empty".to_owned(),
            ));
        }

        let mut prepared = Vec::with_capacity(fields.len());
        for (idx, field) in fields.iter().enumerate() {
            let sel = build_element_selector(field.ref_id.as_deref(), field.selector.as_deref())
                .map_err(|e| CdpSessionError::InvalidArgument(format!("field[{idx}]: {e}")))?;
            let kind = match field.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(k @ ("text" | "checkbox" | "radio" | "select")) => Some(k),
                Some(other) => {
                    return Err(CdpSessionError::InvalidArgument(format!(
                        "field[{idx}]: invalid kind '{other}'; expected text|checkbox|radio|select"
                    )));
                }
                None => None,
            };
            prepared.push(json!({
                "index": idx,
                "selector": sel,
                "value": field.value,
                "kind": kind,
            }));
        }

        let (target_id, session_id) = self.ensure_active_session().await?;
        let effective = self.pace_before_action(None).await;

        let build_fill_script = |batch: &[Value]| -> Result<String, CdpSessionError> {
            let fields_json = serde_json::to_string(batch)?;
            Ok(format!(
                r#"(() => {{
                {QUERY_SELECTOR_DEEP_JS}
                const specs = {fields_json};
                const norm = (s) => (s || '').replace(/\s+/g, ' ').trim();
                const parseBool = (v) => {{
                    const low = String(v || '').trim().toLowerCase();
                    if (['true', '1', 'yes', 'on', 'checked'].includes(low)) return true;
                    if (['false', '0', 'no', 'off', 'unchecked', ''].includes(low)) return false;
                    return null;
                }};
                const setNativeValue = (el, val) => {{
                    if (el instanceof HTMLTextAreaElement) {{
                        const s = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
                        if (s) s.call(el, val); else el.value = val;
                    }} else if (el instanceof HTMLInputElement) {{
                        const s = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
                        if (s) s.call(el, val); else el.value = val;
                    }} else if (el.isContentEditable) {{
                        el.textContent = val;
                    }} else if ('value' in el) {{
                        el.value = val;
                    }}
                }};
                const setNativeChecked = (el, checked) => {{
                    const s = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked')?.set;
                    if (s) s.call(el, checked); else el.checked = checked;
                }};
                const results = [];
                for (const spec of specs) {{
                    const el = querySelectorDeep(spec.selector);
                    if (!el) {{
                        results.push({{ index: spec.index, selector: spec.selector, kind: spec.kind || 'unknown', ok: false, error: 'element not found' }});
                        continue;
                    }}
                    const tag = el.tagName.toLowerCase();
                    const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
                    const kind = spec.kind || (tag === 'select' ? 'select' : (inputType === 'checkbox' ? 'checkbox' : (inputType === 'radio' ? 'radio' : 'text')));
                    try {{
                        try {{ el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }}); }} catch (_) {{}}
                        if (typeof el.focus === 'function') el.focus();
                        if (kind === 'checkbox' || kind === 'radio') {{
                            const parsed = parseBool(spec.value);
                            const desired = parsed !== null ? parsed : (el.value === spec.value);
                            setNativeChecked(el, desired);
                            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                            results.push({{ index: spec.index, selector: spec.selector, kind, ok: true, checked: Boolean(el.checked) }});
                        }} else if (kind === 'select') {{
                            if (tag !== 'select') {{
                                results.push({{ index: spec.index, selector: spec.selector, kind, ok: false, error: `expected <select>, got <${{tag}}>` }});
                                continue;
                            }}
                            const options = Array.from(el.options || []);
                            const idx = options.findIndex((o) =>
                                o.value === spec.value || norm(o.text) === norm(spec.value) || norm(o.label) === norm(spec.value)
                            );
                            if (idx < 0) {{
                                results.push({{ index: spec.index, selector: spec.selector, kind, ok: false, error: `option '${{spec.value}}' not found` }});
                                continue;
                            }}
                            for (let i = 0; i < options.length; i++) options[i].selected = (i === idx);
                            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                            results.push({{ index: spec.index, selector: spec.selector, kind, ok: true, value: options[idx].value }});
                        }} else {{
                            setNativeValue(el, spec.value);
                            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                            results.push({{ index: spec.index, selector: spec.selector, kind, ok: true }});
                        }}
                    }} catch (err) {{
                        results.push({{ index: spec.index, selector: spec.selector, kind, ok: false, error: String(err) }});
                    }}
                }}
                return results;
            }})()"#
            ))
        };

        self.acquire_scoped_focus(&session_id).await?;
        let op_res = async {
            let results = if effective == PacingMode::Fast || prepared.len() <= 1 {
                let script = build_fill_script(&prepared)?;
                let val = self.eval_value_in_session(&session_id, &script).await?;
                val.as_array().cloned().unwrap_or_default()
            } else {
                let mut collected = Vec::with_capacity(prepared.len());
                for (i, item) in prepared.iter().enumerate() {
                    if i > 0 {
                        let pause = fill_form_field_delay(effective);
                        if !pause.is_zero() {
                            tokio::time::sleep(pause).await;
                        }
                    }
                    let script = build_fill_script(std::slice::from_ref(item))?;
                    let val = self.eval_value_in_session(&session_id, &script).await?;
                    if let Some(arr) = val.as_array() {
                        collected.extend(arr.iter().cloned());
                    }
                }
                collected
            };
            let filled_count = results
                .iter()
                .filter(|r| r.get("ok").and_then(Value::as_bool).unwrap_or(false))
                .count();
            let failed_count = results.len().saturating_sub(filled_count);
            Ok(json!({
                "target_id": target_id,
                "all_succeeded": failed_count == 0 && filled_count == fields.len(),
                "filled_count": filled_count,
                "failed_count": failed_count,
                "results": results,
            }))
        }
        .await;
        self.release_scoped_focus(&session_id).await;
        self.mark_action_completed();

        op_res
    }

    /// Controls and inspects the lightweight per-tab network request ring buffer (up to 200 entries).
    ///
    /// Security invariant: NEVER records `Authorization`, `Cookie`, headers, or request/response bodies.
    pub async fn network_requests(
        &mut self,
        action: &str,
        filter: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value, CdpSessionError> {
        let (target_id, session_id) = self.ensure_active_session().await?;

        match action {
            "start" => {
                self.enable_network_for_target(&target_id, &session_id)
                    .await?;
                let total = self.network_logs.get(&target_id).map(VecDeque::len).unwrap_or(0);
                Ok(json!({
                    "target_id": target_id,
                    "monitoring": true,
                    "total": total,
                }))
            }
            "stop" => {
                let _ = self
                    .send_command(
                        "Network.disable",
                        json!({}),
                        Some(&session_id),
                        ATTACH_TIMEOUT,
                    )
                    .await;
                self.network_enabled.remove(&target_id);
                let total = self.network_logs.get(&target_id).map(VecDeque::len).unwrap_or(0);
                Ok(json!({
                    "target_id": target_id,
                    "monitoring": false,
                    "total": total,
                }))
            }
            "clear" => {
                self.network_logs.remove(&target_id);
                let monitoring = self.network_enabled.contains(&target_id);
                Ok(json!({
                    "target_id": target_id,
                    "cleared": true,
                    "monitoring": monitoring,
                }))
            }
            "list" => {
                if !self.network_enabled.contains(&target_id) {
                    self.enable_network_for_target(&target_id, &session_id)
                        .await?;
                }
                self.drain_incoming_events_until_idle(
                    Duration::from_millis(20),
                    Duration::from_millis(250),
                )
                .await;

                let filter_needle = filter
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);

                let entries = self.network_logs.get(&target_id);
                let total = entries.map(VecDeque::len).unwrap_or(0);
                let mut matched: Vec<NetworkRequestEntry> = entries
                    .into_iter()
                    .flat_map(|buf| buf.iter())
                    .filter(|entry| match filter_needle {
                        None => true,
                        Some(ref needle) => {
                            entry.url.to_ascii_lowercase().contains(needle)
                                || entry.method.to_ascii_lowercase().contains(needle)
                                || entry
                                    .resource_type
                                    .as_deref()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                                || entry
                                    .mime_type
                                    .as_deref()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                                || entry
                                    .error_text
                                    .as_deref()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                        }
                    })
                    .cloned()
                    .collect();

                if let Some(lim) = limit {
                    if matched.len() > lim {
                        let start = matched.len() - lim;
                        matched = matched.split_off(start);
                    }
                }

                Ok(json!({
                    "target_id": target_id,
                    "monitoring": true,
                    "total": total,
                    "requests": matched,
                }))
            }
            other => Err(CdpSessionError::InvalidArgument(format!(
                "invalid browser_network_requests action '{other}'; expected list|clear|start|stop"
            ))),
        }
    }

    async fn enable_network_for_target(
        &mut self,
        target_id: &str,
        session_id: &str,
    ) -> Result<(), CdpSessionError> {
        self.send_command(
            "Network.enable",
            json!({
                "maxTotalBufferSize": 1_048_576,
                "maxResourceBufferSize": 262_144,
                "maxPostDataSize": 0,
            }),
            Some(session_id),
            ATTACH_TIMEOUT,
        )
        .await?;
        self.network_enabled.insert(target_id.to_owned());
        Ok(())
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
                {QUERY_SELECTOR_DEEP_JS}
                const el = querySelectorDeep({sel_json});
                if (!el) return {{ found: false }};
                try {{
                    el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
                }} catch (_) {{
                    try {{ el.scrollIntoView(); }} catch (_) {{}}
                }}
                let rect = el.getBoundingClientRect();
                if (!rect || (rect.width === 0 && rect.height === 0)) {{
                    const rects = el.getClientRects ? el.getClientRects() : [];
                    for (const r of rects) {{
                        if (r.width > 0 && r.height > 0) {{
                            rect = r;
                            break;
                        }}
                    }}
                }}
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

    async fn resolve_node_id_deep(
        &mut self,
        session_id: &str,
        selector: &str,
    ) -> Result<Option<i64>, CdpSessionError> {
        let sel_json = serde_json::to_string(selector)?;
        let expr = format!(
            r#"(() => {{
                {QUERY_SELECTOR_DEEP_JS}
                return querySelectorDeep({sel_json});
            }})()"#
        );
        let eval_res = self
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "awaitPromise": false,
                    "returnByValue": false,
                }),
                Some(session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await?;
        let Some(object_id) = eval_res.pointer("/result/objectId").and_then(Value::as_str) else {
            return Ok(None);
        };
        let req_res = self
            .send_command(
                "DOM.requestNode",
                json!({ "objectId": object_id }),
                Some(session_id),
                DEFAULT_CMD_TIMEOUT,
            )
            .await;
        let _ = self
            .send_command(
                "Runtime.releaseObject",
                json!({ "objectId": object_id }),
                Some(session_id),
                Duration::from_secs(2),
            )
            .await;
        let node_id = req_res?
            .get("nodeId")
            .and_then(Value::as_i64)
            .filter(|&id| id != 0);
        Ok(node_id)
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
                {QUERY_SELECTOR_DEEP_JS}
                const el = querySelectorDeep({sel_json});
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
        mode: PacingMode,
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

        let pre_press = click_pre_press_delay(mode);
        if !pre_press.is_zero() {
            tokio::time::sleep(pre_press).await;
        }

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

        let hold = click_hold_delay(mode);
        if !hold.is_zero() {
            tokio::time::sleep(hold).await;
        }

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

    /// Drains queued WebSocket events until the socket stays quiet for `idle_wait`
    /// or `max_total` elapses.
    async fn drain_incoming_events_until_idle(&mut self, idle_wait: Duration, max_total: Duration) {
        let total_deadline = Instant::now() + max_total;
        while Instant::now() < total_deadline {
            let step = idle_wait.min(total_deadline.saturating_duration_since(Instant::now()));
            if step.is_zero() {
                break;
            }
            match tokio::time::timeout(step, self.ws.next()).await {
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
            "Page.javascriptDialogOpening" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        let dialog = parse_dialog_opening_event(msg);
                        self.pending_dialogs.insert(tid, dialog);
                    }
                }
            }
            "Page.javascriptDialogClosed" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        self.pending_dialogs.remove(&tid);
                    }
                }
            }
            "Network.requestWillBeSent" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        if let Some(entry) = parse_network_request_event(msg) {
                            let buf = self.network_logs.entry(tid).or_default();
                            record_network_request(buf, entry);
                        }
                    }
                }
            }
            "Network.responseReceived" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        let buf = self.network_logs.entry(tid).or_default();
                        apply_network_response_event(buf, msg);
                    }
                }
            }
            "Network.loadingFailed" => {
                if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                    if let Some(tid) = self.session_to_target.get(sid).cloned() {
                        let buf = self.network_logs.entry(tid).or_default();
                        apply_network_failed_event(buf, msg);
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
        self.owned_tab_ids.remove(target_id);
        self.target_urls.remove(target_id);
        self.console_logs.remove(target_id);
        self.pending_dialogs.remove(target_id);
        self.network_logs.remove(target_id);
        self.network_enabled.remove(target_id);
    }
}

/// Samples a human-like inter-action delay for `mode` (`0` for `Fast`).
pub(crate) fn inter_action_delay(mode: PacingMode) -> Duration {
    match mode {
        PacingMode::Fast => Duration::ZERO,
        PacingMode::Normal => Duration::from_millis(rand::thread_rng().gen_range(400..=900)),
        PacingMode::Careful => Duration::from_millis(rand::thread_rng().gen_range(2000..=3200)),
    }
}

/// Delay between `mouseMoved` and `mousePressed` during a click.
fn click_pre_press_delay(mode: PacingMode) -> Duration {
    match mode {
        PacingMode::Fast => Duration::ZERO,
        PacingMode::Normal => Duration::from_millis(rand::thread_rng().gen_range(25..=60)),
        PacingMode::Careful => Duration::from_millis(rand::thread_rng().gen_range(45..=95)),
    }
}

/// Delay between `mousePressed` and `mouseReleased` during a click.
fn click_hold_delay(mode: PacingMode) -> Duration {
    match mode {
        PacingMode::Fast => Duration::ZERO,
        PacingMode::Normal => Duration::from_millis(rand::thread_rng().gen_range(35..=85)),
        PacingMode::Careful => Duration::from_millis(rand::thread_rng().gen_range(55..=125)),
    }
}

/// Delay between consecutive fields in `browser_fill_form`.
fn fill_form_field_delay(mode: PacingMode) -> Duration {
    match mode {
        PacingMode::Fast => Duration::ZERO,
        PacingMode::Normal => Duration::from_millis(rand::thread_rng().gen_range(180..=420)),
        PacingMode::Careful => Duration::from_millis(rand::thread_rng().gen_range(450..=900)),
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

/// Validates and canonicalizes local file paths for `browser_file_upload`.
pub(crate) fn validate_upload_paths(paths: &[String]) -> Result<Vec<String>, CdpSessionError> {
    if paths.is_empty() {
        return Err(CdpSessionError::InvalidArgument(
            "paths must not be empty".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CdpSessionError::InvalidArgument(
                "file path must not be empty".to_owned(),
            ));
        }
        let path = Path::new(trimmed);
        if !path.exists() {
            return Err(CdpSessionError::InvalidArgument(format!(
                "file does not exist: {trimmed}"
            )));
        }
        if !path.is_file() {
            return Err(CdpSessionError::InvalidArgument(format!(
                "path is not a regular file: {trimmed}"
            )));
        }
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            CdpSessionError::InvalidArgument(format!("failed to resolve file '{trimmed}': {e}"))
        })?;
        out.push(canonical.to_string_lossy().into_owned());
    }
    Ok(out)
}

fn is_file_input_node(described: &Value) -> bool {
    let Some(node) = described.get("node") else {
        return false;
    };
    let name = node
        .get("nodeName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !name.eq_ignore_ascii_case("INPUT") {
        return false;
    }
    let Some(attrs) = node.get("attributes").and_then(Value::as_array) else {
        return false;
    };
    for pair in attrs.chunks_exact(2) {
        let k = pair[0].as_str().unwrap_or("");
        let v = pair[1].as_str().unwrap_or("");
        if k.eq_ignore_ascii_case("type") && v.eq_ignore_ascii_case("file") {
            return true;
        }
    }
    false
}

fn format_pending_dialog_banner(dialog: &DialogInfo) -> String {
    let mut lines = vec![
        "[PENDING JAVASCRIPT DIALOG]".to_owned(),
        format!("Type: {}", dialog.dialog_type),
        format!("Message: {}", dialog.message),
    ];
    if !dialog.default_prompt.is_empty() {
        lines.push(format!("Default prompt: {}", dialog.default_prompt));
    }
    if !dialog.url.is_empty() {
        lines.push(format!("URL: {}", dialog.url));
    }
    lines.push(
        "Call browser_handle_dialog(accept=true|false, prompt_text=...) to dismiss this dialog."
            .to_owned(),
    );
    lines.join("\n")
}

pub(crate) fn parse_dialog_opening_event(msg: &Value) -> DialogInfo {
    DialogInfo {
        dialog_type: msg
            .pointer("/params/type")
            .and_then(Value::as_str)
            .unwrap_or("alert")
            .to_owned(),
        message: msg
            .pointer("/params/message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        default_prompt: msg
            .pointer("/params/defaultPrompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        url: msg
            .pointer("/params/url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        has_browser_handler: msg
            .pointer("/params/hasBrowserHandler")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

/// Extracts ONLY safe metadata from `Network.requestWillBeSent` (strictly ignoring headers & postData).
pub(crate) fn parse_network_request_event(msg: &Value) -> Option<NetworkRequestEntry> {
    let request_id = msg.pointer("/params/requestId").and_then(Value::as_str)?;
    let url = msg
        .pointer("/params/request/url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let method = msg
        .pointer("/params/request/method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_owned();
    let resource_type = msg
        .pointer("/params/type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let timestamp = msg
        .pointer("/params/wallTime")
        .and_then(Value::as_f64)
        .or_else(|| msg.pointer("/params/timestamp").and_then(Value::as_f64));

    Some(NetworkRequestEntry {
        request_id: request_id.to_owned(),
        url,
        method,
        status: None,
        resource_type,
        mime_type: None,
        failed: false,
        error_text: None,
        timestamp,
    })
}

pub(crate) fn record_network_request(
    buf: &mut VecDeque<NetworkRequestEntry>,
    entry: NetworkRequestEntry,
) {
    if let Some(existing) = buf.iter_mut().find(|e| e.request_id == entry.request_id) {
        existing.url = entry.url;
        existing.method = entry.method;
        if entry.resource_type.is_some() {
            existing.resource_type = entry.resource_type;
        }
        if entry.timestamp.is_some() {
            existing.timestamp = entry.timestamp;
        }
        return;
    }
    if buf.len() >= MAX_NETWORK_ENTRIES_PER_TARGET {
        buf.pop_front();
    }
    buf.push_back(entry);
}

pub(crate) fn apply_network_response_event(buf: &mut VecDeque<NetworkRequestEntry>, msg: &Value) {
    let Some(request_id) = msg.pointer("/params/requestId").and_then(Value::as_str) else {
        return;
    };
    let status = msg
        .pointer("/params/response/status")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    let mime_type = msg
        .pointer("/params/response/mimeType")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let resource_type = msg
        .pointer("/params/type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let url = msg
        .pointer("/params/response/url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let timestamp = msg.pointer("/params/timestamp").and_then(Value::as_f64);

    if let Some(existing) = buf.iter_mut().find(|e| e.request_id == request_id) {
        existing.status = status;
        if mime_type.is_some() {
            existing.mime_type = mime_type;
        }
        if resource_type.is_some() {
            existing.resource_type = resource_type;
        }
        return;
    }
    if buf.len() >= MAX_NETWORK_ENTRIES_PER_TARGET {
        buf.pop_front();
    }
    buf.push_back(NetworkRequestEntry {
        request_id: request_id.to_owned(),
        url,
        method: "GET".to_owned(),
        status,
        resource_type,
        mime_type,
        failed: false,
        error_text: None,
        timestamp,
    });
}

pub(crate) fn apply_network_failed_event(buf: &mut VecDeque<NetworkRequestEntry>, msg: &Value) {
    let Some(request_id) = msg.pointer("/params/requestId").and_then(Value::as_str) else {
        return;
    };
    let error_text = msg
        .pointer("/params/errorText")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| Some("request failed".to_owned()));
    if let Some(existing) = buf.iter_mut().find(|e| e.request_id == request_id) {
        existing.failed = true;
        existing.error_text = error_text;
    }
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

/// Compact JS helper `querySelectorDeep(sel)` that checks `document.querySelector(sel)` first
/// (fast path) and recursively traverses open `shadowRoot` subtrees on miss.
const QUERY_SELECTOR_DEEP_JS: &str = r#"const querySelectorDeep = (sel, root = document) => {
    if (!root || !sel) return null;
    try {
        const direct = root.querySelector(sel);
        if (direct) return direct;
    } catch (_) {
        return null;
    }
    const all = root.querySelectorAll('*');
    for (const node of all) {
        if (node.shadowRoot) {
            const found = querySelectorDeep(sel, node.shadowRoot);
            if (found) return found;
        }
    }
    return null;
};"#;

/// Compact DOM/accessibility tree builder executed inside the page via `Runtime.evaluate`.
/// Stamps every visible interactive element with `data-adb-ref="eN"` and emits clean text.
const SNAPSHOT_JS: &str = r#"(() => {
    const MAX_LINES = 220;
    const MAX_TEXT_LEN = 180;

    // Clear stale refs across light DOM and open Shadow DOM, while marking ancestors of
    // shadow hosts so container leaf-text shortcuts never skip an open shadowRoot.
    const shadowAncestors = new WeakSet();
    const markShadowAncestors = (host) => {
        let cur = host;
        while (cur) {
            shadowAncestors.add(cur);
            if (cur.parentElement) {
                cur = cur.parentElement;
            } else {
                const rn = cur.getRootNode ? cur.getRootNode() : null;
                cur = (rn && rn.host) ? rn.host : null;
            }
        }
    };
    const clearRefsDeep = (root) => {
        if (!root) return;
        for (const old of root.querySelectorAll('[data-adb-ref]')) {
            old.removeAttribute('data-adb-ref');
        }
        const all = root.querySelectorAll('*');
        for (const node of all) {
            if (node.shadowRoot) {
                markShadowAncestors(node);
                clearRefsDeep(node.shadowRoot);
            }
        }
    };
    clearRefsDeep(document);

    const cleanText = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const truncate = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

    // Subtree pruning: only skip descending into children when the entire subtree is genuinely
    // hidden/inert. Do NOT prune 0x0 wrappers, display:contents, or visibility:hidden parents
    // (fixed/absolute modals often live inside 0x0/contents wrappers, and visibility:visible
    // descendants can override visibility:hidden ancestors).
    const prunesSubtree = (el) => {
        if (!el || el.nodeType !== 1) return true;
        if (el.getAttribute('aria-hidden') === 'true') return true;
        if (el.inert === true) return true;
        const style = window.getComputedStyle(el);
        if (!style) return true;
        if (style.display === 'none') return true;
        if (parseFloat(style.opacity) === 0) return true;
        return false;
    };

    // Element-level visibility: controls whether the element itself is emitted into the snapshot.
    const isSelfVisible = (el) => {
        if (!el || el.nodeType !== 1) return false;
        const style = window.getComputedStyle(el);
        if (!style || style.visibility === 'hidden' || style.visibility === 'collapse') {
            return false;
        }
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) return true;
        if (style.display === 'contents') {
            return el.getClientRects().length > 0;
        }
        return false;
    };

    const getLabel = (el) => {
        const aria = cleanText(el.getAttribute('aria-label'));
        if (aria) return aria;
        const rootNode = el.getRootNode ? el.getRootNode() : document;
        const labelledBy = el.getAttribute('aria-labelledby');
        if (labelledBy) {
            const parts = labelledBy.split(/\s+/).map(id => {
                const target = (rootNode && rootNode.getElementById ? rootNode.getElementById(id) : null)
                    || document.getElementById(id);
                return target ? cleanText(target.innerText || target.textContent) : '';
            }).filter(Boolean);
            if (parts.length) return parts.join(' ');
        }
        if (el.id) {
            try {
                const sel = `label[for="${CSS.escape(el.id)}"]`;
                const lbl = (rootNode && rootNode.querySelector ? rootNode.querySelector(sel) : null)
                    || document.querySelector(sel);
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
            if (prunesSubtree(el)) continue;

            const selfVisible = isSelfVisible(el);
            const role = interactiveRole(el);
            if (role && selfVisible) {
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

            if (/^h[1-6]$/.test(tag) && selfVisible) {
                const headingText = truncate(cleanText(el.innerText || el.textContent), MAX_TEXT_LEN);
                if (headingText) {
                    lines.push(`- heading ${JSON.stringify(headingText)} [level=${tag[1]}]`);
                    seenTexts.add(headingText);
                }
                continue;
            }

            // Emit leaf readable text blocks (paragraphs, status divs, list items without interactive
            // children or shadow subtrees)
            if (selfVisible) {
                const hasShadowInSubtree = Boolean(el.shadowRoot) || shadowAncestors.has(el);
                const hasInteractiveChild = el.querySelector('a[href],button,input,textarea,select,[role="button"],[role="link"],[role="textbox"]');
                if (!hasShadowInSubtree && !hasInteractiveChild && ['p', 'li', 'span', 'div', 'label', 'td', 'th', 'strong', 'em', 'pre', 'code', 'article', 'section'].includes(tag)) {
                    const directText = truncate(cleanText(el.innerText || el.textContent), MAX_TEXT_LEN);
                    if (directText && !seenTexts.has(directText)) {
                        lines.push(`- text ${JSON.stringify(directText)}`);
                        seenTexts.add(directText);
                        continue;
                    }
                }
            }

            if (el.shadowRoot) {
                walk(el.shadowRoot);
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

    #[test]
    fn validate_upload_paths_rejects_empty_missing_and_directories() {
        assert!(validate_upload_paths(&[]).is_err());
        assert!(validate_upload_paths(&["".to_owned()]).is_err());
        let missing = std::env::temp_dir().join(format!("adb-missing-{}", uuid::Uuid::new_v4()));
        let err = validate_upload_paths(&[missing.to_string_lossy().into_owned()])
            .expect_err("non-existent file must be rejected");
        assert!(err.to_string().contains("does not exist"), "err={err}");

        let dir_err = validate_upload_paths(&[std::env::temp_dir().to_string_lossy().into_owned()])
            .expect_err("directory must be rejected");
        assert!(
            dir_err.to_string().contains("not a regular file"),
            "err={dir_err}"
        );

        let tmp_file = std::env::temp_dir().join(format!("adb-upload-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp_file, b"hello").unwrap();
        let ok = validate_upload_paths(&[tmp_file.to_string_lossy().into_owned()])
            .expect("existing file must pass");
        assert_eq!(ok.len(), 1);
        let _ = std::fs::remove_file(&tmp_file);
    }

    #[test]
    fn network_ring_buffer_caps_at_200_and_never_stores_secret_headers_or_bodies() {
        let mut buf = VecDeque::new();
        for i in 0..250 {
            let ev = json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "S1",
                "params": {
                    "requestId": format!("req-{i}"),
                    "type": "XHR",
                    "wallTime": i as f64,
                    "request": {
                        "url": format!("https://api.example.com/item/{i}"),
                        "method": "POST",
                        "headers": {
                            "Authorization": "Bearer SUPER_SECRET_TOKEN_XYZ",
                            "Cookie": "sessionid=TOP_SECRET_COOKIE_999"
                        },
                        "postData": "{\"password\":\"TOP_SECRET_BODY_PASSWORD\"}"
                    }
                }
            });
            let entry = parse_network_request_event(&ev).expect("parsed request");
            record_network_request(&mut buf, entry);

            let resp = json!({
                "method": "Network.responseReceived",
                "sessionId": "S1",
                "params": {
                    "requestId": format!("req-{i}"),
                    "type": "XHR",
                    "response": {
                        "url": format!("https://api.example.com/item/{i}"),
                        "status": 200,
                        "mimeType": "application/json",
                        "headers": {
                            "Set-Cookie": "auth=RESPONSE_SECRET_COOKIE"
                        }
                    }
                }
            });
            apply_network_response_event(&mut buf, &resp);
        }

        assert_eq!(buf.len(), 200, "ring buffer must cap strictly at 200 entries");
        assert_eq!(buf.front().unwrap().request_id, "req-50");
        assert_eq!(buf.back().unwrap().request_id, "req-249");
        assert_eq!(buf.back().unwrap().status, Some(200));

        let serialized = serde_json::to_string(&buf).expect("serialize ring buffer");
        assert!(!serialized.contains("SUPER_SECRET_TOKEN_XYZ"));
        assert!(!serialized.contains("TOP_SECRET_COOKIE_999"));
        assert!(!serialized.contains("TOP_SECRET_BODY_PASSWORD"));
        assert!(!serialized.contains("RESPONSE_SECRET_COOKIE"));
        assert!(!serialized.contains("Authorization"));
        assert!(!serialized.contains("Cookie"));
    }

    #[test]
    fn snapshot_js_and_deep_query_helpers_cover_zero_box_contents_and_shadow_dom() {
        assert!(SNAPSHOT_JS.contains("prunesSubtree"));
        assert!(SNAPSHOT_JS.contains("isSelfVisible"));
        assert!(SNAPSHOT_JS.contains("el.inert === true"));
        assert!(SNAPSHOT_JS.contains("style.display === 'contents'"));
        assert!(SNAPSHOT_JS.contains("el.shadowRoot"));
        assert!(SNAPSHOT_JS.contains("clearRefsDeep"));
        assert!(QUERY_SELECTOR_DEEP_JS.contains("querySelectorDeep"));
        assert!(QUERY_SELECTOR_DEEP_JS.contains("node.shadowRoot"));
    }
}
