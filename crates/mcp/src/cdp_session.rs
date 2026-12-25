//! Raw Chrome DevTools Protocol (CDP) driver for `antidebrowser-mcp`.
//!
//! Invariants:
//! - Never steals OS focus or activates tabs; creates tabs with `background: true`.
//! - Never enables persistent focus emulation on idle tabs; uses nestable `FocusDepthTracker`.
//! - Never keeps `Runtime.enable` on user tabs; enables transiently inside `console_messages()`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antidebrowser_core::cdp::fetch_cdp_version;
use antidebrowser_core::local_api::default_data_dir;
use antidebrowser_core::models::{GeolocationConfig, PacingConfig, PacingMode};
use antidebrowser_core::process_macos::strip_windows_verbatim_prefix;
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
const MAX_CONSOLE_ENTRIES: usize = 500;
const MAX_REPLAY_CAPTURE: usize = 10_000;
const MAX_NETWORK_ENTRIES: usize = 200;
const MAX_BUFFERED_LOAD_EVENTS: usize = 128;
const DEFAULT_SCROLL_AMOUNT: i32 = 600;
const WAIT_CHECK_MAX_TIMEOUT: Duration = Duration::from_secs(5);
const STALE_EVENT_DRAIN: Duration = Duration::from_millis(10);
const DCL_READY_POLL_INTERVAL: Duration = Duration::from_millis(250);
const ISOLATED_WORLD_NAME: &str = "antidebrowser_internal";
const HUMAN_CHAR_TYPING_LIMIT: usize = 120;

/// Process-wide monotonic snapshot ref counter so reconnecting `CdpBrowserSession`
/// or switching profiles never resets refs back to `e1` and never collides with
/// handles already held in an agent's context.
static GLOBAL_NEXT_REF_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! with_scoped_focus {
    ($self:expr, $sid:expr, $body:block) => {{
        $self.acquire_scoped_focus($sid).await?;
        let res = async { $body }.await;
        $self.release_scoped_focus($sid).await;
        $self.mark_action_completed();
        res
    }};
}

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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: String,
    pub text: String,
    pub timestamp_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogInfo {
    #[serde(rename = "type")]
    pub dialog_type: String,
    pub message: String,
    pub default_prompt: String,
    pub url: String,
    pub has_browser_handler: bool,
}

/// Lightweight network request summary (NEVER stores headers, cookies, or bodies).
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigateResult {
    pub target_id: String,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_dialog: Option<DialogInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavSettleOutcome {
    Settled,
    PendingDialog,
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct ScreenshotResult {
    pub target_id: String,
    pub png_bytes: Vec<u8>,
    pub base64_png: String,
}

// ============================================================================
// Scoped Focus Emulation Tracker & Guard (Nestable, Zero Idle GPU Overhead)
// ============================================================================

#[derive(Debug, Default)]
pub struct FocusDepthTracker {
    depths: HashMap<String, usize>,
}

impl FocusDepthTracker {
    pub fn new() -> Self { Self::default() }

    pub fn acquire(&mut self, key: &str) -> bool {
        let entry = self.depths.entry(key.to_owned()).or_insert(0);
        *entry += 1;
        *entry == 1
    }

    pub fn release(&mut self, key: &str) -> bool {
        if let Some(d) = self.depths.get_mut(key) {
            if *d > 1 {
                *d -= 1;
                return false;
            }
            self.depths.remove(key);
            return true;
        }
        false
    }

    pub fn depth(&self, key: &str) -> usize { self.depths.get(key).copied().unwrap_or(0) }
    pub fn clear_target(&mut self, key: &str) { self.depths.remove(key); }
}

pub struct ScopedFocusGuard<'a, F: FnMut(bool)> {
    tracker: &'a mut FocusDepthTracker,
    target_key: String,
    on_toggle: F,
    released: bool,
}

impl<'a, F: FnMut(bool)> ScopedFocusGuard<'a, F> {
    pub fn enter(tracker: &'a mut FocusDepthTracker, key: impl Into<String>, mut on_toggle: F) -> Self {
        let target_key = key.into();
        if tracker.acquire(&target_key) { on_toggle(true); }
        Self { tracker, target_key, on_toggle, released: false }
    }

    pub fn exit(mut self) { self.release_inner(); }

    fn release_inner(&mut self) {
        if !self.released {
            self.released = true;
            if self.tracker.release(&self.target_key) { (self.on_toggle)(false); }
        }
    }
}

impl<F: FnMut(bool)> Drop for ScopedFocusGuard<'_, F> {
    fn drop(&mut self) { self.release_inner(); }
}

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
    if tracker.lock().expect("focus tracker").acquire(target_key) {
        if let Err(err) = toggle(true).await {
            tracker.lock().expect("focus tracker").release(target_key);
            return Err(err);
        }
    }
    let result = body.await;
    if tracker.lock().expect("focus tracker").release(target_key) {
        let _ = toggle(false).await;
    }
    result
}

// ============================================================================
// Raw CDP Browser Session
// ============================================================================

#[derive(Default)]
struct SessionState {
    active_target_id: Option<String>,
    owned_tab_ids: HashSet<String>,
    attached_sessions: HashMap<String, String>,
    session_to_target: HashMap<String, String>,
    isolated_worlds: HashMap<String, i64>,
    last_mouse_pos: Option<(f64, f64)>,
    geolocation_override: Option<GeolocationConfig>,
    console_logs: HashMap<String, VecDeque<ConsoleEntry>>,
    console_replay_capture: Option<(String, Vec<ConsoleEntry>)>,
    pending_dialogs: HashMap<String, DialogInfo>,
    network_logs: HashMap<String, VecDeque<NetworkRequestEntry>>,
    network_enabled: HashSet<String>,
    focus_tracker: FocusDepthTracker,
    buffered_events: VecDeque<Value>,
    target_urls: HashMap<String, String>,
    pacing_config: PacingConfig,
    session_pacing_override: Option<PacingMode>,
    session_domain_overrides: HashMap<String, PacingMode>,
    last_action_at: Option<Instant>,
    blocked_data_dir: Option<PathBuf>,
    isolate_user_tabs: bool,
    next_ref_id: u64,
}

pub struct CdpBrowserSession {
    ws_url: String,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    st: SessionState,
}

impl CdpBrowserSession {
    pub async fn connect(ws_url: &str, debug_port: Option<u16>) -> Result<Self, CdpSessionError> {
        let resolved_ws = if !ws_url.trim().is_empty() {
            ws_url.trim().to_owned()
        } else if let Some(port) = debug_port {
            fetch_cdp_version(port, CONNECT_TIMEOUT)
                .await
                .map_err(|e| CdpSessionError::Connection(e.to_string()))?
                .web_socket_debugger_url
        } else {
            return Err(CdpSessionError::Connection("neither ws_url nor debug_port was provided".into()));
        };
        let resolved_ws = validate_cdp_ws_url(&resolved_ws, debug_port)?;

        let (ws, _) = tokio::time::timeout(CONNECT_TIMEOUT, connect_async(&resolved_ws))
            .await
            .map_err(|_| CdpSessionError::Timeout(format!("WS connect to {resolved_ws}")))?
            .map_err(|e| CdpSessionError::WebSocket(e.to_string()))?;

        let mut st = SessionState::default();
        st.next_ref_id = GLOBAL_NEXT_REF_ID.load(Ordering::Relaxed).max(1);
        Ok(Self { ws_url: resolved_ws, ws, next_id: 1, st })
    }

    pub fn set_pacing_config(&mut self, config: PacingConfig) { self.st.pacing_config = config; }
    pub fn pacing_config(&self) -> &PacingConfig { &self.st.pacing_config }
    pub fn set_session_pacing_override(&mut self, mode: Option<PacingMode>) { self.st.session_pacing_override = mode; }
    pub fn session_pacing_override(&self) -> Option<PacingMode> { self.st.session_pacing_override }
    pub fn set_session_domain_overrides(&mut self, overrides: HashMap<String, PacingMode>) {
        self.st.session_domain_overrides = overrides;
    }
    pub fn set_blocked_data_dir(&mut self, dir: PathBuf) { self.st.blocked_data_dir = Some(dir); }
    pub fn set_isolate_user_tabs(&mut self, isolate: bool) { self.st.isolate_user_tabs = isolate; }
    pub fn set_geolocation_override(&mut self, geo: Option<GeolocationConfig>) { self.st.geolocation_override = geo; }
    pub fn last_mouse_pos(&self) -> Option<(f64, f64)> { self.st.last_mouse_pos }
    pub fn mark_action_completed(&mut self) { self.st.last_action_at = Some(Instant::now()); }
    pub fn last_action_at(&self) -> Option<Instant> { self.st.last_action_at }
    pub fn set_last_action_at(&mut self, ts: Option<Instant>) {
        self.st.last_action_at = match (self.st.last_action_at, ts) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    pub fn ws_url(&self) -> &str { &self.ws_url }
    pub fn active_target_id(&self) -> Option<&str> { self.st.active_target_id.as_deref() }
    pub fn owned_tab_ids(&self) -> &HashSet<String> { &self.st.owned_tab_ids }
    pub fn set_owned_tab_ids_raw(&mut self, owned: HashSet<String>) { self.st.owned_tab_ids = owned; }
    pub fn set_active_target_id_raw(&mut self, target_id: Option<String>) { self.st.active_target_id = target_id; }
    pub fn active_pending_dialog(&self) -> Option<&DialogInfo> { self.st.pending_dialogs.get(self.st.active_target_id.as_deref()?) }

    pub async fn restore_and_verify_tab_state(
        &mut self,
        prev_active: Option<String>,
        prev_owned: HashSet<String>,
    ) -> Result<(), CdpSessionError> {
        self.st.owned_tab_ids = prev_owned;
        self.st.active_target_id = prev_active.clone();
        let tabs = self.list_tabs().await?;
        if let Some(tid) = prev_active {
            if !tabs.iter().any(|t| t.target_id == tid) {
                self.st.active_target_id = None;
                return Err(CdpSessionError::TabNotFound(tid));
            }
        }
        Ok(())
    }

    pub async fn url_for_target(&mut self, target_id: &str) -> Option<String> {
        if let Ok(tabs) = self.list_tabs().await {
            if let Some(tab) = tabs.into_iter().find(|t| t.target_id == target_id && !t.url.is_empty()) {
                return Some(tab.url);
            }
        }
        self.st.target_urls.get(target_id).filter(|u| !u.is_empty()).cloned()
    }

    pub async fn current_active_url(&mut self) -> Option<String> {
        let tid = self.st.active_target_id.clone()?;
        self.url_for_target(&tid).await
    }

    pub async fn pace_before_action(&mut self, extra_url: Option<&str>) -> PacingMode {
        let cur = if self.st.active_target_id.is_some() { self.current_active_url().await } else { None };
        self.pace_before_urls(cur.as_deref(), extra_url).await
    }

    pub async fn pace_before_target(&mut self, target_id: &str) -> PacingMode {
        let url = self.url_for_target(target_id).await;
        self.pace_before_urls(url.as_deref(), None).await
    }

    async fn pace_before_urls(&mut self, current_url: Option<&str>, extra_url: Option<&str>) -> PacingMode {
        let cur_mode = effective_pacing_mode(
            &self.st.pacing_config,
            current_url,
            self.st.session_pacing_override,
            &self.st.session_domain_overrides,
        );
        let effective = match extra_url {
            Some(next) => cur_mode.max(effective_pacing_mode(
                &self.st.pacing_config,
                Some(next),
                self.st.session_pacing_override,
                &self.st.session_domain_overrides,
            )),
            None => cur_mode,
        };
        if let Some(prev) = self.st.last_action_at {
            if let Some(rem) = inter_action_delay(effective).checked_sub(prev.elapsed()).filter(|d| !d.is_zero()) {
                tokio::time::sleep(rem).await;
            }
        }
        effective
    }

    pub async fn validate_target_exists(&mut self, target_id: &str) -> Result<(), CdpSessionError> {
        self.list_tabs().await?.iter().any(|t| t.target_id == target_id)
            .then_some(())
            .ok_or_else(|| CdpSessionError::TabNotFound(format!("target_id={target_id}")))
    }

    /// Closes all session-owned tabs and returns any target IDs that could not be closed.
    pub async fn close_owned_tabs(&mut self) -> Vec<String> {
        let mut owned: Vec<String> = self.st.owned_tab_ids.iter().cloned().collect();
        owned.sort();
        let mut remaining = Vec::new();
        for tid in owned {
            let res = self.send_command("Target.closeTarget", json!({ "targetId": tid }), None, Duration::from_secs(3)).await;
            let gone = match &res {
                Ok(v) => v.get("success").and_then(Value::as_bool) != Some(false),
                Err(CdpSessionError::Protocol { message, .. }) => is_target_gone_error(message),
                Err(_) => false,
            };
            self.cleanup_target_state(&tid);
            if self.st.active_target_id.as_deref() == Some(tid.as_str()) {
                self.st.active_target_id = None;
            }
            if !gone { remaining.push(tid); }
        }
        remaining
    }

    pub async fn list_tabs(&mut self) -> Result<Vec<TabInfo>, CdpSessionError> {
        let res = self.browser_cmd("Target.getTargets", json!({})).await?;
        let mut pages = Vec::new();
        for info in res.get("targetInfos").and_then(Value::as_array).into_iter().flatten() {
            let url = str_field(info, "url");
            if str_field(info, "type") != "page" || url.starts_with("devtools://") { continue; }
            if let Some(tid) = info.get("targetId").and_then(Value::as_str) {
                pages.push((tid.to_owned(), str_field(info, "title").to_owned(), url.to_owned()));
            }
        }

        self.st.owned_tab_ids.retain(|tid| pages.iter().any(|(id, _, _)| id == tid));
        self.st.target_urls.retain(|tid, _| pages.iter().any(|(id, _, _)| id == tid));
        for (tid, _, url) in &pages {
            self.st.target_urls.insert(tid.clone(), url.clone());
        }
        if self.st.active_target_id.as_ref().is_some_and(|c| !pages.iter().any(|(id, _, _)| id == c)) {
            self.st.active_target_id = None;
        }

        let active = self.st.active_target_id.as_deref();
        Ok(pages.into_iter().enumerate().map(|(index, (target_id, title, url))| {
            let selected = active == Some(target_id.as_str());
            let owned = self.st.owned_tab_ids.contains(&target_id);
            TabInfo { index, active: selected, selected, owned, target_id, title, url }
        }).collect())
    }

    pub async fn new_tab(&mut self, url: Option<&str>, new_window: bool) -> Result<TabInfo, CdpSessionError> {
        let target_url = match url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => validate_navigation_url(u, true)?,
            None => "about:blank".to_owned(),
        };
        let is_real_url = target_url != "about:blank" && !target_url.eq_ignore_ascii_case("chrome://newtab");
        if is_real_url {
            let cur = self.st.active_target_id.as_deref().and_then(|t| self.st.target_urls.get(t)).cloned();
            self.pace_before_urls(cur.as_deref(), Some(&target_url)).await;
        }
        let mut params = json!({ "url": target_url, "background": true });
        if new_window {
            params["newWindow"] = Value::Bool(true);
        }
        let created = self.browser_cmd("Target.createTarget", params).await?;
        let target_id = created.get("targetId").and_then(Value::as_str)
            .ok_or_else(|| proto_err("Target.createTarget", "missing targetId"))?.to_owned();

        self.st.owned_tab_ids.insert(target_id.clone());
        self.st.active_target_id = Some(target_id.clone());
        let sid = self.attach_target(&target_id).await?;
        if is_real_url {
            let _ = self.wait_document_ready(&sid, Duration::from_secs(10)).await;
            self.mark_action_completed();
        }
        self.list_tabs().await?.into_iter().find(|t| t.target_id == target_id)
            .ok_or(CdpSessionError::TabNotFound(target_id))
    }

    pub async fn select_tab(&mut self, index: Option<usize>, target_id: Option<&str>) -> Result<TabInfo, CdpSessionError> {
        let chosen = resolve_tab_choice(&self.list_tabs().await?, index, target_id)?;
        self.st.active_target_id = Some(chosen.target_id.clone());
        Ok(TabInfo { active: true, selected: true, ..chosen })
    }

    pub async fn close_tab(&mut self, index: Option<usize>, target_id: Option<&str>) -> Result<String, CdpSessionError> {
        let prev_active = self.st.active_target_id.clone();
        let tabs = self.list_tabs().await?;
        let chosen_id = if index.is_none() && target_id.is_none() {
            let Some(tid) = prev_active else {
                return Err(CdpSessionError::TabNotFound(
                    "no active tab selected; pass 'index' or 'tab_id' to close a specific tab".into(),
                ));
            };
            if !tabs.iter().any(|t| t.target_id == tid) {
                return Err(CdpSessionError::TabNotFound(format!("active tab '{tid}' no longer exists")));
            }
            tid
        } else {
            resolve_tab_choice(&tabs, index, target_id)?.target_id
        };
        self.browser_cmd("Target.closeTarget", json!({ "targetId": chosen_id })).await?;
        self.cleanup_target_state(&chosen_id);
        if self.st.active_target_id.as_deref() == Some(chosen_id.as_str()) {
            self.st.active_target_id = None;
            let _ = self.list_tabs().await;
        }
        Ok(chosen_id)
    }

    pub async fn navigate(&mut self, url: &str, timeout: Option<Duration>) -> Result<NavigateResult, CdpSessionError> {
        let target_url = validate_navigation_url(url, false)?;
        let _ = self.list_tabs().await?;
        let cur = self.st.active_target_id.as_deref().and_then(|t| self.st.target_urls.get(t)).cloned();
        self.pace_before_urls(cur.as_deref(), Some(&target_url)).await;
        if self.st.active_target_id.is_none() {
            let _ = self.new_tab(Some("about:blank"), false).await?;
        }
        let (target_id, sid) = self.ensure_active_session().await?;
        let nav_timeout = timeout.unwrap_or(DEFAULT_NAV_TIMEOUT);
        let deadline = tokio::time::Instant::now() + nav_timeout;
        self.discard_stale_load_events(&sid).await;

        let send_rem = deadline.saturating_duration_since(tokio::time::Instant::now()).max(Duration::from_millis(1));
        self.st.isolated_worlds.remove(&sid);
        let nav = self.send_command("Page.navigate", json!({ "url": target_url }), Some(&sid), send_rem).await?;
        if let Some(err) = nav.get("errorText").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            self.mark_action_completed();
            return Err(proto_err("Page.navigate", err));
        }
        let loader_id = nav.get("loaderId").and_then(Value::as_str).filter(|s| !s.is_empty());
        let frame_id = nav.get("frameId").and_then(Value::as_str).filter(|s| !s.is_empty());
        let outcome = if loader_id.is_some() {
            self.wait_for_navigation_settle(&sid, frame_id, loader_id, false, deadline).await?
        } else if self.has_pending_dialog_for_session(&sid) {
            NavSettleOutcome::PendingDialog
        } else {
            NavSettleOutcome::Settled
        };
        self.finish_navigation(target_id, &sid, outcome, Some(&target_url), deadline).await
    }

    pub async fn navigate_back(&mut self) -> Result<NavigateResult, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        let history = self.page_cmd(&sid, "Page.getNavigationHistory", json!({})).await?;
        let idx = history.get("currentIndex").and_then(Value::as_i64).unwrap_or(0);
        if idx <= 0 {
            return Err(CdpSessionError::InvalidArgument("no previous page in navigation history".into()));
        }
        let entries = history.get("entries").and_then(Value::as_array);
        let cur_url = entries.and_then(|a| a.get(idx as usize)).and_then(|e| e.get("url")).and_then(Value::as_str).unwrap_or("").to_owned();
        let prev_entry = entries.and_then(|a| a.get((idx - 1) as usize));
        let prev_url = prev_entry.and_then(|e| e.get("url")).and_then(Value::as_str).unwrap_or("").to_owned();
        let prev_id = prev_entry.and_then(|e| e.get("id")).and_then(Value::as_i64)
            .ok_or_else(|| proto_err("Page.getNavigationHistory", "missing previous entry id"))?;

        let cur_for_pace = (!cur_url.is_empty()).then_some(cur_url.clone())
            .or_else(|| self.st.target_urls.get(&target_id).cloned());
        let prev_for_pace = (!prev_url.is_empty()).then_some(prev_url.as_str());
        self.pace_before_urls(cur_for_pace.as_deref(), prev_for_pace).await;

        let deadline = tokio::time::Instant::now() + DEFAULT_NAV_TIMEOUT;
        let main_frame_id = self.send_command("Page.getFrameTree", json!({}), Some(&sid), Duration::from_secs(2))
            .await.ok()
            .and_then(|v| ptr_str(&v, "/frameTree/frame/id").map(str::to_owned));
        let is_hash_only = !cur_url.is_empty() && cur_url != prev_url
            && cur_url.split('#').next() == prev_url.split('#').next();
        self.discard_stale_load_events(&sid).await;
        let send_rem = deadline.saturating_duration_since(tokio::time::Instant::now()).max(Duration::from_millis(1));
        self.st.isolated_worlds.remove(&sid);
        self.send_command("Page.navigateToHistoryEntry", json!({ "entryId": prev_id }), Some(&sid), send_rem).await?;
        let outcome = if is_hash_only {
            if self.has_pending_dialog_for_session(&sid) { NavSettleOutcome::PendingDialog } else { NavSettleOutcome::Settled }
        } else {
            self.wait_for_navigation_settle(&sid, main_frame_id.as_deref(), None, true, deadline).await?
        };
        self.finish_navigation(target_id, &sid, outcome, (!prev_url.is_empty()).then_some(prev_url.as_str()), deadline).await
    }

    async fn finish_navigation(
        &mut self,
        target_id: String,
        sid: &str,
        outcome: NavSettleOutcome,
        fallback_url: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> Result<NavigateResult, CdpSessionError> {
        if let Some(dialog) = self.st.pending_dialogs.get(&target_id).cloned() {
            let url = if !dialog.url.is_empty() {
                dialog.url.clone()
            } else {
                self.st.target_urls.get(&target_id).cloned()
                    .or_else(|| fallback_url.map(str::to_owned))
                    .unwrap_or_default()
            };
            if !url.is_empty() {
                self.st.target_urls.insert(target_id.clone(), url.clone());
            }
            self.mark_action_completed();
            return Ok(NavigateResult { target_id, url, title: String::new(), timed_out: false, pending_dialog: Some(dialog) });
        }
        let timed_out = matches!(outcome, NavSettleOutcome::TimedOut);
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (url, title) = if rem.is_zero() {
            let url = self.st.target_urls.get(&target_id).cloned()
                .or_else(|| fallback_url.map(str::to_owned))
                .unwrap_or_default();
            (url, String::new())
        } else {
            match self.eval_js(sid, "({ url: window.location.href || '', title: document.title || '' })", rem.min(DEFAULT_CMD_TIMEOUT)).await {
                Ok(val) => (str_field(&val, "url").to_owned(), str_field(&val, "title").to_owned()),
                Err(CdpSessionError::Timeout(_)) => {
                    if let Some(dialog) = self.st.pending_dialogs.get(&target_id).cloned() {
                        let url = if !dialog.url.is_empty() {
                            dialog.url.clone()
                        } else {
                            self.st.target_urls.get(&target_id).cloned()
                                .or_else(|| fallback_url.map(str::to_owned))
                                .unwrap_or_default()
                        };
                        self.mark_action_completed();
                        return Ok(NavigateResult { target_id, url, title: String::new(), timed_out: false, pending_dialog: Some(dialog) });
                    }
                    let url = self.st.target_urls.get(&target_id).cloned()
                        .or_else(|| fallback_url.map(str::to_owned))
                        .unwrap_or_default();
                    self.mark_action_completed();
                    return Ok(NavigateResult { target_id, url, title: String::new(), timed_out: true, pending_dialog: None });
                }
                Err(e) => return Err(e),
            }
        };
        if !url.is_empty() {
            self.st.target_urls.insert(target_id.clone(), url.clone());
        }
        self.mark_action_completed();
        Ok(NavigateResult { target_id, url, title, timed_out, pending_dialog: None })
    }

    pub async fn snapshot(&mut self) -> Result<PageSnapshot, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        self.drain_events(STALE_EVENT_DRAIN, STALE_EVENT_DRAIN).await;
        if let Some(dialog) = self.st.pending_dialogs.get(&target_id).cloned() {
            return Ok(PageSnapshot {
                target_id, url: dialog.url.clone(), title: String::new(),
                refs_count: 0, text: format_pending_dialog_banner(&dialog), pending_dialog: Some(dialog),
            });
        }

        let start_ref_id = GLOBAL_NEXT_REF_ID
            .load(Ordering::Relaxed)
            .max(self.st.next_ref_id)
            .max(1);
        let expr = format!("({SNAPSHOT_JS})({start_ref_id})");
        let val = self.eval_isolated_js(&sid, &expr, DEFAULT_CMD_TIMEOUT).await?;
        let (url, title) = (str_field(&val, "url").to_owned(), str_field(&val, "title").to_owned());
        let refs_count = val.get("refsCount").and_then(Value::as_u64).unwrap_or(0) as usize;
        let returned_next = val
            .get("nextRefId")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| start_ref_id.saturating_add(refs_count as u64));
        let next_ref_id = returned_next.max(start_ref_id);
        self.st.next_ref_id = self.st.next_ref_id.max(next_ref_id);
        GLOBAL_NEXT_REF_ID.fetch_max(next_ref_id, Ordering::Relaxed);
        let mut text = str_field(&val, "snapshot").to_owned();
        let pending_dialog = self.st.pending_dialogs.get(&target_id).cloned();
        if let Some(ref dialog) = pending_dialog {
            text.push_str("\n\n");
            text.push_str(&format_pending_dialog_banner(dialog));
        }
        if !url.is_empty() {
            self.st.target_urls.insert(target_id.clone(), url.clone());
        }
        Ok(PageSnapshot { target_id, url, title, refs_count, text, pending_dialog })
    }

    pub async fn click(&mut self, ref_id: Option<&str>, selector: Option<&str>) -> Result<Value, CdpSessionError> {
        let target = resolve_element_target(ref_id, selector)?;
        let label = target.display_label();
        let (target_id, sid) = self.ensure_active_session().await?;
        let mode = self.pace_before_action(None).await;
        self.acquire_scoped_focus(&sid).await?;
        let click_outcome = async {
            let el_box = self.locate_and_scroll_element(&sid, &target).await?;
            let (x, y) = pick_human_click_point(el_box.left, el_box.top, el_box.width, el_box.height);
            if let Some(url) = self.detect_target_blank_link(&sid, &target, x, y).await {
                return Ok::<_, CdpSessionError>((x, y, el_box.tag, Some(url)));
            }
            self.dispatch_mouse_click(&sid, x, y, mode).await?;
            Ok((x, y, el_box.tag, None))
        }
        .await;
        self.release_scoped_focus(&sid).await;
        let (x, y, tag, blank_url) = click_outcome?;
        if let Some(url) = blank_url {
            let tab = self.new_tab(Some(&url), false).await?;
            return Ok(json!({
                "clicked": true,
                "opened_background_tab": true,
                "tab_id": tab.target_id,
                "target_id": tab.target_id,
                "source_target_id": target_id,
                "url": url,
                "selector": label,
                "tag": tag,
                "x": x,
                "y": y
            }));
        }
        self.mark_action_completed();
        Ok(json!({ "clicked": true, "target_id": target_id, "selector": label, "tag": tag, "x": x, "y": y }))
    }

    pub async fn type_text(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Value, CdpSessionError> {
        let target = opt_element_target(ref_id, selector)?;
        let label = target.as_ref().map(ElementTarget::display_label);
        let (target_id, sid) = self.ensure_active_session().await?;
        let mode = self.pace_before_action(None).await;
        with_scoped_focus!(self, &sid, {
            if let Some(ref t) = target {
                let el_box = self.locate_and_scroll_element(&sid, t).await?;
                let (x, y) = pick_human_click_point(el_box.left, el_box.top, el_box.width, el_box.height);
                self.dispatch_mouse_click(&sid, x, y, mode).await?;
                self.focus_and_select_element(&sid, Some(t), clear).await?;
                if clear {
                    let _ = self.dispatch_named_key(&sid, "Backspace").await;
                    let _ = self.clear_remaining_if_needed(&sid, Some(t)).await;
                }
            } else if clear {
                self.focus_and_select_element(&sid, None, true).await?;
                let _ = self.dispatch_named_key(&sid, "Backspace").await;
                let _ = self.clear_remaining_if_needed(&sid, None).await;
            }
            if !text.is_empty() {
                self.dispatch_human_text(&sid, text, mode).await?;
            }
            if submit {
                self.dispatch_named_key(&sid, "Enter").await?;
            }
            Ok(json!({ "typed": true, "target_id": target_id, "selector": label, "chars": text.chars().count(), "submitted": submit }))
        })
    }

    pub async fn press_key(&mut self, key: &str) -> Result<Value, CdpSessionError> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(CdpSessionError::InvalidArgument("key must not be empty".into()));
        }
        let (target_id, sid) = self.ensure_active_session().await?;
        self.pace_before_action(None).await;
        with_scoped_focus!(self, &sid, {
            self.dispatch_named_key(&sid, trimmed).await?;
            Ok(json!({ "pressed": true, "target_id": target_id, "key": trimmed }))
        })
    }

    pub async fn evaluate(&mut self, expression: &str) -> Result<Value, CdpSessionError> {
        if expression.trim().is_empty() {
            return Err(CdpSessionError::InvalidArgument("expression must not be empty".into()));
        }
        let (_, sid) = self.ensure_active_session().await?;
        self.eval_js(&sid, expression, DEFAULT_CMD_TIMEOUT).await
    }

    pub async fn take_screenshot(&mut self, full_page: bool) -> Result<ScreenshotResult, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        let res = self.page_cmd(&sid, "Page.captureScreenshot", json!({ "format": "png", "captureBeyondViewport": full_page })).await?;
        let base64_png = res.get("data").and_then(Value::as_str)
            .ok_or_else(|| proto_err("Page.captureScreenshot", "missing base64 PNG data"))?.to_owned();
        let png_bytes = BASE64_STANDARD.decode(&base64_png)
            .map_err(|e| proto_err("Page.captureScreenshot", format!("invalid base64 screenshot payload: {e}")))?;
        Ok(ScreenshotResult { target_id, png_bytes, base64_png })
    }

    pub async fn wait_for(&mut self, selector: Option<&str>, text: Option<&str>, timeout_ms: u64) -> Result<Value, CdpSessionError> {
        let (sel_clean, txt_clean) = (
            selector.map(str::trim).filter(|s| !s.is_empty()),
            text.map(str::trim).filter(|s| !s.is_empty()),
        );
        if sel_clean.is_none() && txt_clean.is_none() {
            return Err(CdpSessionError::InvalidArgument("at least one of 'selector' or 'text' must be provided".into()));
        }
        let capped_ms = timeout_ms.clamp(100, 120_000);
        let started = Instant::now();
        let deadline = started + Duration::from_millis(capped_ms);
        let (target_id, sid) = self.ensure_active_session().await?;
        self.drain_events(STALE_EVENT_DRAIN, STALE_EVENT_DRAIN).await;
        let body = format!(
            "const sel = {}, txt = {};\
             if (sel !== null && !querySelectorDeep(sel)) return false;\
             if (txt !== null && !hasTextDeep(txt)) return false;\
             return true;",
            serde_json::to_string(&sel_clean)?, serde_json::to_string(&txt_clean)?,
        );
        loop {
            if let Some(dialog) = self.st.pending_dialogs.get(&target_id).cloned() {
                return Ok(json!({
                    "matched": false, "target_id": target_id, "selector": sel_clean, "text": txt_clean,
                    "elapsed_ms": started.elapsed().as_millis() as u64, "pending_dialog": dialog,
                    "message": "waiting blocked by an open JavaScript dialog; call browser_handle_dialog first",
                }));
            }
            let check_timeout = deadline.saturating_duration_since(Instant::now()).min(WAIT_CHECK_MAX_TIMEOUT).max(Duration::from_millis(1));
            match self.eval_isolated_dom_js(&sid, &body, check_timeout).await {
                Ok(Value::Bool(true)) => {
                    return Ok(json!({ "matched": true, "target_id": target_id, "selector": sel_clean, "text": txt_clean, "elapsed_ms": started.elapsed().as_millis() as u64 }));
                }
                Ok(_) => {}
                Err(err @ (CdpSessionError::WebSocket(_) | CdpSessionError::Connection(_))) => return Err(err),
                Err(CdpSessionError::Protocol { method, message }) if is_target_gone_error(&message) => {
                    return Err(CdpSessionError::Protocol { method, message });
                }
                Err(CdpSessionError::JsException(msg)) if is_selector_syntax_error(&msg) => {
                    return Err(CdpSessionError::InvalidArgument(format!("invalid CSS selector: {msg}")));
                }
                Err(_) => {
                    if let Some(dialog) = self.st.pending_dialogs.get(&target_id).cloned() {
                        return Ok(json!({
                            "matched": false, "target_id": target_id, "selector": sel_clean, "text": txt_clean,
                            "elapsed_ms": started.elapsed().as_millis() as u64, "pending_dialog": dialog,
                            "message": "waiting blocked by an open JavaScript dialog; call browser_handle_dialog first",
                        }));
                    }
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(CdpSessionError::Timeout(format!("wait_for timed out after {capped_ms}ms (selector={sel_clean:?}, text={txt_clean:?})")));
            }
            tokio::time::sleep(Duration::from_millis(150).min(rem)).await;
        }
    }

    pub async fn console_messages(&mut self, clear: bool) -> Result<Vec<ConsoleEntry>, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        let mut existing = self.st.console_logs.remove(&target_id).unwrap_or_default();
        self.st.console_replay_capture = Some((target_id.clone(), Vec::new()));
        let collected = self.send_command("Runtime.enable", json!({}), Some(&sid), ATTACH_TIMEOUT).await;
        let discard_res = if collected.is_ok() && clear {
            Some(self.send_command("Runtime.discardConsoleEntries", json!({}), Some(&sid), ATTACH_TIMEOUT).await)
        } else {
            None
        };
        let _ = self.send_command("Runtime.disable", json!({}), Some(&sid), ATTACH_TIMEOUT).await;
        let replayed = self.st.console_replay_capture.take().map(|(_, v)| v).unwrap_or_default();

        merge_console_replay(&mut existing, replayed, MAX_CONSOLE_ENTRIES);

        if let Err(err) = collected {
            if !existing.is_empty() {
                self.st.console_logs.insert(target_id, existing);
            }
            return Err(err);
        }
        if let Some(Err(err)) = discard_res {
            if !existing.is_empty() {
                self.st.console_logs.insert(target_id, existing);
            }
            return Err(err);
        }
        if clear {
            Ok(existing.into_iter().collect())
        } else {
            let out: Vec<ConsoleEntry> = existing.iter().cloned().collect();
            if !existing.is_empty() {
                self.st.console_logs.insert(target_id, existing);
            }
            Ok(out)
        }
    }

    pub async fn file_upload(&mut self, paths: &[String], ref_id: Option<&str>, selector: Option<&str>) -> Result<Value, CdpSessionError> {
        let canonical = validate_upload_paths_for_data_dir(paths, self.st.blocked_data_dir.as_deref())?;
        let resolved_target = opt_element_target(ref_id, selector)?;
        let (target_id, sid) = self.ensure_active_session().await?;
        self.pace_before_action(None).await;

        let (object_id, used_selector) = if let Some(target) = resolved_target {
            let label = target.display_label();
            let expr = format!(
                "(() => {{ {QUERY_SELECTOR_DEEP_JS} {RESOLVE_TARGET_JS} return resolveTarget({}); }})()",
                target.to_js_spec(),
            );
            let Some(oid) = self.eval_isolated_object(&sid, &expr, DEFAULT_CMD_TIMEOUT).await? else {
                return Err(CdpSessionError::ElementNotFound(label));
            };
            (oid, label)
        } else {
            let default_sel = r#"input[type="file"]"#.to_owned();
            let deep_count = self.count_elements_deep(&sid, &default_sel).await.ok().flatten();
            match deep_count {
                Some(0) => return Err(CdpSessionError::ElementNotFound("no <input type=\"file\"> element found on page".into())),
                Some(many) if many > 1 => {
                    return Err(CdpSessionError::InvalidArgument(format!(
                        "found {many} <input type=\"file\"> elements on page; specify 'ref' or 'selector'"
                    )));
                }
                _ => {}
            }
            let expr = format!(
                "(() => {{ {QUERY_SELECTOR_DEEP_JS} return querySelectorDeep({}); }})()",
                serde_json::to_string(&default_sel)?,
            );
            let Some(oid) = self.eval_isolated_object(&sid, &expr, DEFAULT_CMD_TIMEOUT).await? else {
                return Err(CdpSessionError::ElementNotFound("no <input type=\"file\"> element found on page".into()));
            };
            (oid, default_sel)
        };

        let described_res = self.page_cmd(&sid, "DOM.describeNode", json!({ "objectId": object_id })).await;
        let _ = self.send_command("Runtime.releaseObject", json!({ "objectId": object_id }), Some(&sid), Duration::from_secs(2)).await;
        let described = described_res?;
        if !is_file_input_node(&described) {
            return Err(CdpSessionError::InvalidArgument(format!("element '{used_selector}' is not an <input type=\"file\">")));
        }
        let backend_node_id = described
            .pointer("/node/backendNodeId")
            .and_then(Value::as_i64)
            .ok_or_else(|| proto_err("DOM.describeNode", "missing node.backendNodeId"))?;
        self.page_cmd(&sid, "DOM.setFileInputFiles", json!({ "backendNodeId": backend_node_id, "files": canonical })).await?;
        self.mark_action_completed();
        Ok(json!({ "uploaded": true, "target_id": target_id, "selector": used_selector, "files": canonical }))
    }

    pub async fn hover(&mut self, ref_id: Option<&str>, selector: Option<&str>) -> Result<Value, CdpSessionError> {
        let target = resolve_element_target(ref_id, selector)?;
        let label = target.display_label();
        let (target_id, sid) = self.ensure_active_session().await?;
        let mode = self.pace_before_action(None).await;
        with_scoped_focus!(self, &sid, {
            let el_box = self.locate_and_scroll_element(&sid, &target).await?;
            let (x, y) = pick_human_click_point(el_box.left, el_box.top, el_box.width, el_box.height);
            self.dispatch_mouse_move(&sid, x, y, mode).await?;
            Ok(json!({ "hovered": true, "target_id": target_id, "selector": label, "tag": el_box.tag, "x": x, "y": y }))
        })
    }

    pub async fn select_option(&mut self, ref_id: Option<&str>, selector: Option<&str>, values: &[String]) -> Result<Value, CdpSessionError> {
        if values.is_empty() {
            return Err(CdpSessionError::InvalidArgument("values must not be empty".into()));
        }
        let target = resolve_element_target(ref_id, selector)?;
        let label = target.display_label();
        let (target_id, sid) = self.ensure_active_session().await?;
        self.pace_before_action(None).await;

        let body = format!(
            r#"const el = resolveTarget({spec});
            if (!el) return {{ found: false }};
            if (el.tagName.toLowerCase() !== 'select') return {{ found: true, isSelect: false, tag: el.tagName.toLowerCase() }};
            scrollCenter(el);
            const opts = Array.from(el.options || []), matched = [], missing = [];
            for (const w of {vals}) {{
                const i = findOpt(opts, w);
                if (i >= 0) {{
                    if (!matched.includes(i)) matched.push(i);
                    if (!el.multiple) break;
                }} else {{
                    missing.push(w);
                }}
            }}
            if (el.multiple && missing.length > 0) {{
                return {{ found: true, isSelect: true, missing, matchedValues: [], available: opts.slice(0, 30).map((o) => ({{ value: o.value, label: normText(o.text) }})) }};
            }}
            if (!matched.length) return {{ found: true, isSelect: true, missing, matchedValues: [], available: opts.slice(0, 30).map((o) => ({{ value: o.value, label: normText(o.text) }})) }};
            opts.forEach((o, i) => {{ o.selected = matched.includes(i); }});
            fireEv(el);
            return {{ found: true, isSelect: true, matchedValues: matched.map((i) => opts[i].value), matchedLabels: matched.map((i) => normText(opts[i].text)) }};"#,
            spec = target.to_js_spec(), vals = serde_json::to_string(values)?,
        );
        with_scoped_focus!(self, &sid, {
            let val = self.eval_isolated_dom_js(&sid, &body, DEFAULT_CMD_TIMEOUT).await?;
            if !bool_field(&val, "found") { return Err(CdpSessionError::ElementNotFound(label.clone())); }
            if !bool_field(&val, "isSelect") {
                return Err(CdpSessionError::InvalidArgument(format!("element '{label}' is <{}>, expected <select>", str_field(&val, "tag"))));
            }
            let matched = val.get("matchedValues").and_then(Value::as_array).cloned().unwrap_or_default();
            if matched.is_empty() {
                let missing = val.get("missing").and_then(Value::as_array).cloned().unwrap_or_default();
                let avail = val.get("available").cloned().unwrap_or_else(|| json!([]));
                if !missing.is_empty() {
                    return Err(CdpSessionError::InvalidArgument(format!(
                        "requested <option> values not found in '{label}': missing={missing:?}; available={avail}"
                    )));
                }
                return Err(CdpSessionError::InvalidArgument(format!(
                    "no matching <option> found in '{label}' for {values:?}; available={avail}"
                )));
            }
            Ok(json!({ "selected": true, "target_id": target_id, "selector": label, "values": matched, "labels": val.get("matchedLabels").cloned().unwrap_or_else(|| json!([])) }))
        })
    }

    pub async fn scroll(&mut self, direction: Option<&str>, amount: Option<i32>, ref_id: Option<&str>, selector: Option<&str>) -> Result<Value, CdpSessionError> {
        let dir_clean = match direction.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d @ ("up" | "down" | "left" | "right")) => Some(d),
            Some(other) => return Err(CdpSessionError::InvalidArgument(format!("invalid scroll direction '{other}'; expected up|down|left|right"))),
            None => None,
        };
        if amount.is_some_and(|a| a <= 0) {
            return Err(CdpSessionError::InvalidArgument("amount must be a positive integer".into()));
        }
        let resolved_target = opt_element_target(ref_id, selector)?;
        let resolved_label = resolved_target.as_ref().map(ElementTarget::display_label);
        let (target_id, sid) = self.ensure_active_session().await?;
        self.pace_before_action(None).await;

        let amt = amount.unwrap_or(DEFAULT_SCROLL_AMOUNT);
        let dir = if resolved_target.is_some() { dir_clean } else { Some(dir_clean.unwrap_or("down")) };
        let (dx, dy) = match dir { Some("up") => (0, -amt), Some("down") => (0, amt), Some("left") => (-amt, 0), Some("right") => (amt, 0), _ => (0, 0) };
        let spec_json = resolved_target.as_ref().map_or(Value::Null, ElementTarget::to_js_spec);
        let body = format!(
            r#"const spec = {spec}, dir = {dir}, dx = {dx}, dy = {dy};
            const isScrollable = (node, sx, sy, allowProgrammatic) => {{
                if (!node || node.nodeType !== 1) return false;
                const doc = node.ownerDocument || document;
                if (node === doc.body || node === doc.documentElement) return false;
                const win = doc.defaultView || window;
                const cs = win.getComputedStyle ? win.getComputedStyle(node) : null;
                if (!cs) return false;
                const ovY = cs.overflowY || '';
                const ovX = cs.overflowX || '';
                const re = allowProgrammatic ? /(auto|scroll|overlay|hidden)/ : /(auto|scroll|overlay)/;
                const canY = sy !== 0 && (node.scrollHeight > node.clientHeight + 1) && ovY !== 'clip' && re.test(ovY);
                const canX = sx !== 0 && (node.scrollWidth > node.clientWidth + 1) && ovX !== 'clip' && re.test(ovX);
                return canY || canX;
            }};
            const findScrollContainer = (startEl, sx, sy) => {{
                let cur = startEl;
                let isExplicitTarget = true;
                while (cur) {{
                    if (isScrollable(cur, sx, sy, isExplicitTarget)) return cur;
                    isExplicitTarget = false;
                    if (cur.parentElement) {{
                        cur = cur.parentElement;
                    }} else {{
                        const root = cur.getRootNode ? cur.getRootNode() : null;
                        cur = (root && root.host) ? root.host : null;
                    }}
                }}
                return null;
            }};
            if (spec !== null) {{
                const el = resolveTarget(spec);
                if (!el) return {{ found: false }};
                const elDoc = el.ownerDocument || document;
                const elWin = elDoc.defaultView || window;
                if (dir === null) {{
                    scrollCenter(el);
                    return {{ found: true, mode: 'into_view', scroll_x: elWin.scrollX || 0, scroll_y: elWin.scrollY || 0 }};
                }}
                if (el.tagName && el.tagName.toLowerCase() === 'iframe') {{
                    try {{
                        const fwin = el.contentWindow;
                        const fdoc = el.contentDocument;
                        if (fwin && fdoc) {{
                            fwin.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
                            return {{ found: true, mode: 'frame_window', scroll_x: fwin.scrollX || 0, scroll_y: fwin.scrollY || 0 }};
                        }}
                    }} catch (_) {{}}
                }}
                const sc = findScrollContainer(el, dx, dy);
                if (sc) {{
                    if (typeof sc.scrollBy === 'function') sc.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
                    else {{ sc.scrollLeft += dx; sc.scrollTop += dy; }}
                    return {{ found: true, mode: 'container', scroll_x: sc.scrollLeft || 0, scroll_y: sc.scrollTop || 0 }};
                }}
                elWin.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
                return {{ found: true, mode: elDoc !== document ? 'frame_window' : 'window', scroll_x: elWin.scrollX || 0, scroll_y: elWin.scrollY || 0 }};
            }}
            window.scrollBy({{ left: dx, top: dy, behavior: 'instant' }});
            return {{ found: true, mode: 'window', scroll_x: window.scrollX || 0, scroll_y: window.scrollY || 0 }};"#,
            spec = spec_json, dir = serde_json::to_string(&dir)?,
        );
        let val = self.eval_isolated_dom_js(&sid, &body, DEFAULT_CMD_TIMEOUT).await?;
        self.mark_action_completed();
        if !bool_field(&val, "found") {
            return Err(CdpSessionError::ElementNotFound(resolved_label.unwrap_or_default()));
        }
        Ok(json!({
            "scrolled": true, "target_id": target_id, "mode": val.get("mode").and_then(Value::as_str).unwrap_or("window"),
            "direction": dir, "amount": dir.map(|_| amt), "selector": resolved_label,
            "scroll_x": val.get("scroll_x").cloned().unwrap_or_else(|| json!(0)),
            "scroll_y": val.get("scroll_y").cloned().unwrap_or_else(|| json!(0)),
        }))
    }

    pub async fn handle_dialog(&mut self, accept: bool, prompt_text: Option<&str>) -> Result<Value, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        self.drain_events(STALE_EVENT_DRAIN, STALE_EVENT_DRAIN).await;
        let previous = self.st.pending_dialogs.get(&target_id).cloned();
        let mut params = json!({ "accept": accept });
        if let Some(pt) = prompt_text { params["promptText"] = Value::String(pt.to_owned()); }
        self.page_cmd(&sid, "Page.handleJavaScriptDialog", params).await?;
        self.st.pending_dialogs.remove(&target_id);
        Ok(json!({ "handled": true, "target_id": target_id, "accept": accept, "prompt_text": prompt_text, "dialog": previous }))
    }

    pub async fn fill_form(&mut self, fields: &[FormFieldInput]) -> Result<Value, CdpSessionError> {
        if fields.is_empty() {
            return Err(CdpSessionError::InvalidArgument("fields must not be empty".into()));
        }
        let mut prepared = Vec::with_capacity(fields.len());
        for (idx, f) in fields.iter().enumerate() {
            let target = resolve_element_target(f.ref_id.as_deref(), f.selector.as_deref())
                .map_err(|e| CdpSessionError::InvalidArgument(format!("field[{idx}]: {e}")))?;
            let kind = match f.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(k @ ("text" | "checkbox" | "radio" | "select")) => Some(k.to_owned()),
                Some(other) => return Err(CdpSessionError::InvalidArgument(format!("field[{idx}]: invalid kind '{other}'; expected text|checkbox|radio|select"))),
                None => None,
            };
            prepared.push((idx, target, f.value.clone(), kind));
        }

        let (target_id, sid) = self.ensure_active_session().await?;
        let mode = self.pace_before_action(None).await;

        with_scoped_focus!(self, &sid, {
            let mut results = Vec::with_capacity(prepared.len());
            for (pos, (idx, target, value, explicit_kind)) in prepared.iter().enumerate() {
                if pos > 0 && mode != PacingMode::Fast {
                    sleep_if_nonzero(fill_form_field_delay(mode)).await;
                }
                let label = target.display_label();
                let res = Box::pin(self.fill_single_form_field(&sid, *idx, target, &label, value, explicit_kind.as_deref(), mode)).await?;
                results.push(res);
            }
            let filled = results.iter().filter(|r| bool_field(r, "ok")).count();
            let failed = results.len().saturating_sub(filled);
            Ok(json!({ "target_id": target_id, "all_succeeded": failed == 0 && filled == fields.len(), "filled_count": filled, "failed_count": failed, "results": results }))
        })
    }

    async fn fill_single_form_field(
        &mut self,
        sid: &str,
        idx: usize,
        target: &ElementTarget,
        label: &str,
        value: &str,
        explicit_kind: Option<&str>,
        mode: PacingMode,
    ) -> Result<Value, CdpSessionError> {
        let spec = json!({ "target": target.to_js_spec(), "value": value, "kind": explicit_kind });
        let inspect_body = format!(
            r#"// __adbFieldInspect
            const spec = {spec};
            const parseBool = (v) => {{ const l = String(v || '').trim().toLowerCase(); return ['true','1','yes','on','checked'].includes(l) ? true : ['false','0','no','off','unchecked',''].includes(l) ? false : null; }};
            const getFieldLabel = (node) => {{
                const aria = normText(node.getAttribute('aria-label')); if (aria) return aria;
                const doc = node.ownerDocument || document;
                const rn = node.getRootNode ? node.getRootNode() : doc;
                if (node.id) {{ try {{ const s = `label[for="${{CSS.escape(node.id)}}"]`, l = (rn?.querySelector?.(s)) || doc.querySelector(s); if (l) {{ const t = normText(l.innerText || l.textContent); if (t) return t; }} }} catch (_) {{}} }}
                const pl = node.closest ? node.closest('label') : null; if (pl) {{ const t = normText(pl.innerText || pl.textContent); if (t) return t; }}
                return '';
            }};
            const matchesLabel = (node, want) => {{ const l = getFieldLabel(node), w = normText(want); return Boolean(l && w && l.toLowerCase() === w.toLowerCase()); }};
            const visibleRect = (node) => getViewportRect(node);
            const el = resolveTarget(spec.target);
            if (!el) return {{ found: false, kind: spec.kind || 'unknown' }};
            const tag = el.tagName.toLowerCase(), it = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
            const kind = spec.kind || (tag === 'select' ? 'select' : it === 'checkbox' ? 'checkbox' : it === 'radio' ? 'radio' : 'text');
            const valLen = Array.from(String(spec.value ?? '')).length;
            scrollCenter(el);
            if (kind === 'select') {{
                if (tag !== 'select') return {{ found: true, kind, done: true, ok: false, error: `expected <select>, got <${{tag}}>` }};
                const opts = Array.from(el.options || []), i = findOpt(opts, spec.value);
                if (i < 0) return {{ found: true, kind, done: true, ok: false, value_len: valLen, error: `select option not found (value_len=${{valLen}})` }};
                opts.forEach((o, k) => {{ o.selected = (k === i); }}); fireEv(el);
                return opts[i].selected
                    ? {{ found: true, kind, done: true, ok: true, value: opts[i].value }}
                    : {{ found: true, kind, done: true, ok: false, value_len: valLen, error: `select option did not remain selected (value_len=${{valLen}})` }};
            }}
            if (kind === 'radio' || it === 'radio') {{
                let tgt = el;
                let matched = (spec.value === el.value || spec.value === '' || matchesLabel(el, spec.value) || parseBool(spec.value) === true);
                if (!matched && el.name) {{
                    const scope = el.form || (el.getRootNode ? el.getRootNode() : document);
                    const group = Array.from(scope.querySelectorAll('input[type="radio"]')).filter((r) => r.name === el.name);
                    const found = group.find((r) => r.value === spec.value) || group.find((r) => matchesLabel(r, spec.value));
                    if (found) {{ tgt = found; matched = true; }}
                }}
                if (!matched) {{
                    return {{ found: true, kind, matched: false, alreadyChecked: Boolean(el.checked), value_len: valLen, error: `radio option did not match element or group (value_len=${{valLen}})` }};
                }}
                scrollCenter(tgt);
                globalThis.__adbActiveFillTarget = tgt;
                const rect = visibleRect(tgt);
                if (!tgt.checked && !rect) {{ tgt.click(); }}
                return {{ found: true, kind, matched: true, alreadyChecked: Boolean(tgt.checked), rect, radioValue: tgt.value }};
            }}
            if (kind === 'checkbox') {{
                const p = parseBool(spec.value);
                const desired = p !== null ? p : ((spec.value === el.value || matchesLabel(el, spec.value)) ? true : null);
                if (desired === null) {{
                    return {{ found: true, kind, desired: null, alreadyChecked: Boolean(el.checked), value_len: valLen, error: `unrecognized checkbox value (value_len=${{valLen}})` }};
                }}
                globalThis.__adbActiveFillTarget = el;
                const rect = visibleRect(el);
                const cur = Boolean(el.checked);
                if (cur !== desired && !rect) {{ el.click(); }}
                return {{ found: true, kind, desired, alreadyChecked: cur, rect }};
            }}
            globalThis.__adbActiveFillTarget = el;
            const rect = visibleRect(el);
            const curVal = (tag === 'input' || tag === 'textarea' || 'value' in el)
                ? String(el.value ?? '')
                : (el.isContentEditable ? String(el.textContent ?? '') : '');
            if (!rect) {{
                if (typeof el.focus === 'function') el.focus();
                setVal(el, spec.value); fireEv(el);
            }}
            return {{ found: true, kind, currentValue: curVal, rect }};"#,
            spec = spec,
        );

        let info = self.eval_isolated_dom_js(sid, &inspect_body, DEFAULT_CMD_TIMEOUT).await?;
        let kind = info.get("kind").and_then(Value::as_str).or(explicit_kind).unwrap_or("unknown").to_owned();
        if !bool_field(&info, "found") {
            return Ok(json!({ "index": idx, "selector": label, "kind": kind, "ok": false, "error": "element not found" }));
        }
        if bool_field(&info, "done") {
            let mut out = json!({ "index": idx, "selector": label, "kind": kind, "ok": bool_field(&info, "ok") });
            if let Some(v) = info.get("value") { out["value"] = v.clone(); }
            if let Some(vl) = info.get("value_len") { out["value_len"] = vl.clone(); }
            if let Some(e) = info.get("error") { out["error"] = e.clone(); }
            return Ok(out);
        }

        let rect = info.get("rect").and_then(parse_rect_value);
        match kind.as_str() {
            "radio" => {
                if !bool_field(&info, "matched") {
                    let mut out = json!({
                        "index": idx, "selector": label, "kind": kind, "ok": false,
                        "checked": bool_field(&info, "alreadyChecked"),
                        "error": str_field(&info, "error")
                    });
                    if let Some(vl) = info.get("value_len") { out["value_len"] = vl.clone(); }
                    return Ok(out);
                }
                if !bool_field(&info, "alreadyChecked") {
                    if let Some((l, t, w, h)) = rect {
                        let (x, y) = pick_human_click_point(l, t, w, h);
                        self.dispatch_mouse_click(sid, x, y, mode).await?;
                    }
                }
                let verify = self.eval_isolated_dom_js(
                    sid,
                    "// __adbFieldVerify\nconst el = globalThis.__adbActiveFillTarget; delete globalThis.__adbActiveFillTarget; if (!el) return { ok: false, checked: false, error: 'radio element lost' }; const c = Boolean(el.checked); return c ? { ok: true, checked: true, value: el.value } : { ok: false, checked: false, error: 'radio input is not checked' };",
                    DEFAULT_CMD_TIMEOUT,
                ).await?;
                let mut out = json!({ "index": idx, "selector": label, "kind": kind, "ok": bool_field(&verify, "ok"), "checked": bool_field(&verify, "checked") });
                if let Some(v) = verify.get("value") { out["value"] = v.clone(); }
                if let Some(e) = verify.get("error") { out["error"] = e.clone(); }
                Ok(out)
            }
            "checkbox" => {
                let Some(desired) = info.get("desired").and_then(Value::as_bool) else {
                    let mut out = json!({
                        "index": idx, "selector": label, "kind": kind, "ok": false,
                        "checked": bool_field(&info, "alreadyChecked"),
                        "error": str_field(&info, "error")
                    });
                    if let Some(vl) = info.get("value_len") { out["value_len"] = vl.clone(); }
                    return Ok(out);
                };
                if bool_field(&info, "alreadyChecked") != desired {
                    if let Some((l, t, w, h)) = rect {
                        let (x, y) = pick_human_click_point(l, t, w, h);
                        self.dispatch_mouse_click(sid, x, y, mode).await?;
                    }
                }
                let verify = self.eval_isolated_dom_js(
                    sid,
                    &format!(
                        "// __adbFieldVerify\nconst desired = {desired}; const el = globalThis.__adbActiveFillTarget; delete globalThis.__adbActiveFillTarget; if (!el) return {{ ok: false, checked: false, error: 'checkbox element lost' }}; const c = Boolean(el.checked); return c === desired ? {{ ok: true, checked: c }} : {{ ok: false, checked: c, error: `checkbox state mismatch: expected ${{desired}}, got ${{c}}` }};"
                    ),
                    DEFAULT_CMD_TIMEOUT,
                ).await?;
                let mut out = json!({ "index": idx, "selector": label, "kind": kind, "ok": bool_field(&verify, "ok"), "checked": bool_field(&verify, "checked") });
                if let Some(e) = verify.get("error") { out["error"] = e.clone(); }
                Ok(out)
            }
            _ => {
                if let Some((l, t, w, h)) = rect {
                    let (x, y) = pick_human_click_point(l, t, w, h);
                    self.dispatch_mouse_click(sid, x, y, mode).await?;
                    let has_existing = !str_field(&info, "currentValue").is_empty();
                    self.focus_and_select_active_fill_target(sid, has_existing).await?;
                    if has_existing {
                        let _ = self.dispatch_named_key(sid, "Backspace").await;
                        let _ = self.clear_remaining_if_needed(sid, Some(target)).await;
                    }
                    if !value.is_empty() {
                        self.dispatch_human_text(sid, value, mode).await?;
                    }
                }
                let verify_body = format!(
                    r#"// __adbFieldVerify
                    const expected = {expected};
                    const el = globalThis.__adbActiveFillTarget || resolveTarget({target_spec});
                    delete globalThis.__adbActiveFillTarget;
                    if (!el) return {{ ok: false, error: 'element lost' }};
                    const tag = el.tagName ? el.tagName.toLowerCase() : '';
                    const actual = (tag === 'input' || tag === 'textarea' || 'value' in el)
                        ? String(el.value ?? '')
                        : (el.isContentEditable ? String(el.textContent ?? '') : expected);
                    if (actual !== expected) {{
                        const expectedLen = Array.from(expected).length;
                        const actualLen = Array.from(actual).length;
                        return {{ ok: false, mismatch: true, expected_len: expectedLen, actual_len: actualLen, error: `field value mismatch (expected_len=${{expectedLen}}, actual_len=${{actualLen}})` }};
                    }}
                    return {{ ok: true }};"#,
                    expected = serde_json::to_string(value)?,
                    target_spec = target.to_js_spec(),
                );
                let verify = self.eval_isolated_dom_js(sid, &verify_body, DEFAULT_CMD_TIMEOUT).await?;
                let mut out = json!({ "index": idx, "selector": label, "kind": kind, "ok": bool_field(&verify, "ok") });
                if bool_field(&verify, "mismatch") {
                    out["mismatch"] = Value::Bool(true);
                    if let Some(el) = verify.get("expected_len") { out["expected_len"] = el.clone(); }
                    if let Some(al) = verify.get("actual_len") { out["actual_len"] = al.clone(); }
                }
                if let Some(e) = verify.get("error") { out["error"] = e.clone(); }
                Ok(out)
            }
        }
    }

    pub async fn network_requests(&mut self, action: &str, filter: Option<&str>, limit: Option<usize>) -> Result<Value, CdpSessionError> {
        let (target_id, sid) = self.ensure_active_session().await?;
        match action {
            "start" => {
                self.enable_network_for_target(&target_id, &sid).await?;
                Ok(json!({ "target_id": target_id, "monitoring": true, "total": self.st.network_logs.get(&target_id).map_or(0, VecDeque::len) }))
            }
            "stop" => {
                let _ = self.send_command("Network.disable", json!({}), Some(&sid), ATTACH_TIMEOUT).await;
                self.st.network_enabled.remove(&target_id);
                Ok(json!({ "target_id": target_id, "monitoring": false, "total": self.st.network_logs.get(&target_id).map_or(0, VecDeque::len) }))
            }
            "clear" => {
                self.st.network_logs.remove(&target_id);
                Ok(json!({ "target_id": target_id, "cleared": true, "monitoring": self.st.network_enabled.contains(&target_id) }))
            }
            "list" => {
                if !self.st.network_enabled.contains(&target_id) {
                    self.enable_network_for_target(&target_id, &sid).await?;
                }
                self.drain_events(Duration::from_millis(20), Duration::from_millis(250)).await;
                let needle = filter.map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
                let entries = self.st.network_logs.get(&target_id);
                let total = entries.map_or(0, VecDeque::len);
                let mut matched: Vec<NetworkRequestEntry> = entries.into_iter().flat_map(|b| b.iter())
                    .filter(|e| needle.as_ref().is_none_or(|n| [Some(e.url.as_str()), Some(e.method.as_str()), e.resource_type.as_deref(), e.mime_type.as_deref(), e.error_text.as_deref()]
                        .into_iter().flatten().any(|s| s.to_ascii_lowercase().contains(n))))
                    .cloned().collect();
                if let Some(lim) = limit.filter(|&l| matched.len() > l) {
                    matched = matched.split_off(matched.len() - lim);
                }
                Ok(json!({ "target_id": target_id, "monitoring": true, "total": total, "requests": matched }))
            }
            other => Err(CdpSessionError::InvalidArgument(format!("invalid browser_network_requests action '{other}'; expected list|clear|start|stop"))),
        }
    }

    async fn enable_network_for_target(&mut self, target_id: &str, sid: &str) -> Result<(), CdpSessionError> {
        self.send_command("Network.enable", json!({ "maxTotalBufferSize": 1_048_576, "maxResourceBufferSize": 262_144, "maxPostDataSize": 0 }), Some(sid), ATTACH_TIMEOUT).await?;
        self.st.network_enabled.insert(target_id.to_owned());
        Ok(())
    }

    pub async fn disconnect(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(1), self.ws.close(None)).await;
    }

    // ========================================================================
    // Internal CDP Session & Input Helpers
    // ========================================================================

    async fn browser_cmd(&mut self, method: &str, params: Value) -> Result<Value, CdpSessionError> {
        self.send_command(method, params, None, DEFAULT_CMD_TIMEOUT).await
    }

    async fn page_cmd(&mut self, sid: &str, method: &str, params: Value) -> Result<Value, CdpSessionError> {
        self.send_command(method, params, Some(sid), DEFAULT_CMD_TIMEOUT).await
    }

    async fn ensure_active_session(&mut self) -> Result<(String, String), CdpSessionError> {
        let target_id = if let Some(tid) = self.st.active_target_id.clone() {
            tid
        } else {
            let tabs = self.list_tabs().await?;
            if let Some(owned) = tabs.iter().find(|t| self.st.owned_tab_ids.contains(&t.target_id)) {
                self.st.active_target_id = Some(owned.target_id.clone());
                owned.target_id.clone()
            } else if self.st.isolate_user_tabs {
                return Err(CdpSessionError::TabNotFound(
                    "no agent tab is active in this shared/keep_open profile; call browser_tabs(action='select') to work in an already-open tab, or browser_tabs(action='new') / browser_navigate to open a new background tab".into(),
                ));
            } else if tabs.is_empty() {
                self.new_tab(Some("about:blank"), false).await?.target_id
            } else if !tabs.is_empty() && tabs.iter().all(|t| is_blank_placeholder_url(&t.url)) {
                let tid = tabs[0].target_id.clone();
                self.st.active_target_id = Some(tid.clone());
                tid
            } else {
                return Err(CdpSessionError::TabNotFound(
                    "no agent tab is active and this profile contains existing non-blank tabs; call browser_tabs(action='select') to work in an already-open tab, or browser_tabs(action='new') / browser_navigate to open a new background tab".into(),
                ));
            }
        };
        let sid = match self.st.attached_sessions.get(&target_id).cloned() {
            Some(s) => s,
            None => self.attach_target(&target_id).await?,
        };
        Ok((target_id, sid))
    }

    async fn attach_target(&mut self, target_id: &str) -> Result<String, CdpSessionError> {
        let attached = self.send_command("Target.attachToTarget", json!({ "targetId": target_id, "flatten": true }), None, ATTACH_TIMEOUT).await?;
        let sid = attached.get("sessionId").and_then(Value::as_str)
            .ok_or_else(|| proto_err("Target.attachToTarget", "missing sessionId"))?.to_owned();
        self.st.attached_sessions.insert(target_id.to_owned(), sid.clone());
        self.st.session_to_target.insert(sid.clone(), target_id.to_owned());
        self.st.isolated_worlds.remove(&sid);
        // Never enable Emulation.setFocusEmulationEnabled or Runtime.enable here.
        self.send_command("Page.enable", json!({}), Some(&sid), ATTACH_TIMEOUT).await?;
        let _ = self.send_command("Page.setLifecycleEventsEnabled", json!({ "enabled": true }), Some(&sid), ATTACH_TIMEOUT).await;
        if let Some(geo) = self.st.geolocation_override.clone() {
            let _ = self.send_command(
                "Emulation.setGeolocationOverride",
                json!({ "latitude": geo.latitude, "longitude": geo.longitude, "accuracy": geo.accuracy }),
                Some(&sid),
                ATTACH_TIMEOUT,
            ).await;
        }
        Ok(sid)
    }

    async fn acquire_scoped_focus(&mut self, sid: &str) -> Result<(), CdpSessionError> {
        if self.st.focus_tracker.acquire(sid) {
            if let Err(err) = self.send_command("Emulation.setFocusEmulationEnabled", json!({ "enabled": true }), Some(sid), Duration::from_secs(3)).await {
                self.st.focus_tracker.release(sid);
                return Err(err);
            }
        }
        Ok(())
    }

    async fn release_scoped_focus(&mut self, sid: &str) {
        if self.st.focus_tracker.release(sid) {
            let _ = self.send_command("Emulation.setFocusEmulationEnabled", json!({ "enabled": false }), Some(sid), Duration::from_secs(3)).await;
        }
    }

    async fn locate_and_scroll_element(&mut self, sid: &str, target: &ElementTarget) -> Result<ElementBox, CdpSessionError> {
        let label = target.display_label();
        let body = format!(
            r#"const el = resolveTarget({spec});
            if (!el) return {{ found: false }};
            scrollCenter(el);
            const rect = getViewportRect(el);
            if (!rect) return {{ found: true, visible: false, tag: el.tagName.toLowerCase() }};
            return {{ found: true, visible: true, left: rect.left, top: rect.top, width: rect.width, height: rect.height, x: rect.left + rect.width / 2, y: rect.top + rect.height / 2, tag: el.tagName.toLowerCase() }};"#,
            spec = target.to_js_spec(),
        );
        let val = self.eval_isolated_dom_js(sid, &body, DEFAULT_CMD_TIMEOUT).await?;
        if !bool_field(&val, "found") { return Err(CdpSessionError::ElementNotFound(label)); }
        if !bool_field(&val, "visible") {
            return Err(CdpSessionError::ElementNotFound(format!("{label} (element has zero bounding box / is hidden)")));
        }
        let (left, top, width, height) = if let Some((l, t, w, h)) = parse_rect_value(&val) {
            (l, t, w, h)
        } else {
            let cx = val.get("x").and_then(Value::as_f64).unwrap_or(0.0);
            let cy = val.get("y").and_then(Value::as_f64).unwrap_or(0.0);
            ((cx - 10.0).max(0.0), (cy - 10.0).max(0.0), 20.0, 20.0)
        };
        Ok(ElementBox {
            left,
            top,
            width,
            height,
            tag: val.get("tag").and_then(Value::as_str).unwrap_or("element").to_owned(),
        })
    }

    async fn count_elements_deep(&mut self, sid: &str, selector: &str) -> Result<Option<usize>, CdpSessionError> {
        let expr = format!("(() => {{ {QUERY_SELECTOR_ALL_DEEP_JS} return querySelectorAllDeep({}).length; }})()", serde_json::to_string(selector)?);
        let val = self.eval_isolated_js(sid, &expr, DEFAULT_CMD_TIMEOUT).await?;
        Ok(val.as_u64().map(|n| n as usize))
    }

    async fn focus_and_select_element(&mut self, sid: &str, target: Option<&ElementTarget>, select_all: bool) -> Result<(), CdpSessionError> {
        let spec_json = target.map_or(Value::Null, ElementTarget::to_js_spec);
        let body = format!(
            r#"const spec = {spec_json};
            const el = spec !== null ? resolveTarget(spec) : getDeepActiveElement();
            if (!el) return false;
            if (typeof el.focus === 'function') el.focus();
            if ({select_all}) {{
                if (typeof el.select === 'function') {{ try {{ el.select(); }} catch (_) {{}} }}
                else if (el.isContentEditable) {{
                    try {{
                        const doc = el.ownerDocument || document;
                        const win = doc.defaultView || window;
                        const r = doc.createRange();
                        r.selectNodeContents(el);
                        const s = win.getSelection();
                        if (s) {{ s.removeAllRanges(); s.addRange(r); }}
                    }} catch (_) {{}}
                }}
            }}
            return true;"#
        );
        let _ = self.eval_isolated_dom_js(sid, &body, DEFAULT_CMD_TIMEOUT).await?;
        Ok(())
    }

    async fn focus_and_select_active_fill_target(&mut self, sid: &str, select_all: bool) -> Result<(), CdpSessionError> {
        let body = format!(
            r#"const el = globalThis.__adbActiveFillTarget || getDeepActiveElement();
            if (!el) return false;
            if (typeof el.focus === 'function') el.focus();
            if ({select_all}) {{
                if (typeof el.select === 'function') {{ try {{ el.select(); }} catch (_) {{}} }}
                else if (el.isContentEditable) {{
                    try {{
                        const doc = el.ownerDocument || document;
                        const win = doc.defaultView || window;
                        const r = doc.createRange();
                        r.selectNodeContents(el);
                        const s = win.getSelection();
                        if (s) {{ s.removeAllRanges(); s.addRange(r); }}
                    }} catch (_) {{}}
                }}
            }}
            return true;"#
        );
        let _ = self.eval_isolated_dom_js(sid, &body, DEFAULT_CMD_TIMEOUT).await?;
        Ok(())
    }

    async fn clear_remaining_if_needed(&mut self, sid: &str, target: Option<&ElementTarget>) -> Result<(), CdpSessionError> {
        let spec_json = target.map_or(Value::Null, ElementTarget::to_js_spec);
        let body = format!(
            r#"const spec = {spec_json};
            const el = spec !== null ? resolveTarget(spec) : (globalThis.__adbActiveFillTarget || getDeepActiveElement());
            if (!el) return false;
            const tag = el.tagName ? el.tagName.toLowerCase() : '';
            const cur = (tag === 'input' || tag === 'textarea' || 'value' in el)
                ? String(el.value ?? '')
                : (el.isContentEditable ? String(el.textContent ?? '') : '');
            if (cur.length > 0) {{ setVal(el, ''); fireEv(el); }}
            return true;"#
        );
        let _ = self.eval_isolated_dom_js(sid, &body, DEFAULT_CMD_TIMEOUT).await?;
        Ok(())
    }

    async fn detect_target_blank_link(&mut self, sid: &str, target: &ElementTarget, x: f64, y: f64) -> Option<String> {
        let spec_json = target.to_js_spec();
        let expr = format!(
            r#"(() => {{
                {QUERY_SELECTOR_DEEP_JS}
                {RESOLVE_TARGET_JS}
                const findAnchor = (node) => {{
                    let cur = node;
                    while (cur) {{
                        if (cur.nodeType === 1 && cur.tagName && cur.tagName.toLowerCase() === 'a' && cur.hasAttribute('href')) {{
                            return cur;
                        }}
                        if (cur.parentElement) {{
                            cur = cur.parentElement;
                        }} else {{
                            const root = cur.getRootNode ? cur.getRootNode() : null;
                            cur = (root && root.host) ? root.host : null;
                        }}
                    }}
                    return null;
                }};
                const el = resolveTarget({spec_json}) || (typeof document.elementFromPoint === 'function' ? document.elementFromPoint({x}, {y}) : null);
                if (!el) return {{ intercept: false }};
                const a = (el.closest ? el.closest('a[href]') : null) || findAnchor(el);
                if (!a) return {{ intercept: false }};
                const target = (a.getAttribute('target') || a.target || '').trim().toLowerCase();
                if (target !== '_blank') return {{ intercept: false }};
                if (a.hasAttribute('download') || a.hasAttribute('onclick')) return {{ intercept: false }};
                const rawHref = (a.getAttribute('href') || '').trim();
                if (!rawHref || rawHref.startsWith('#')) return {{ intercept: false }};
                const resolved = String(a.href || '').trim();
                if (!/^https?:\/\//i.test(resolved)) return {{ intercept: false }};
                return {{ intercept: true, url: resolved }};
            }})()"#
        );
        let val = self.eval_isolated_js(sid, &expr, Duration::from_secs(3)).await.ok()?;
        if !bool_field(&val, "intercept") {
            return None;
        }
        let raw_url = val.get("url").and_then(Value::as_str)?;
        validate_blank_link_url(raw_url)
    }

    async fn dispatch_mouse_move(&mut self, sid: &str, x: f64, y: f64, mode: PacingMode) -> Result<(), CdpSessionError> {
        let (start, steps) = {
            let mut rng = rand::thread_rng();
            let start = self.st.last_mouse_pos.unwrap_or_else(|| {
                let dx = rng.gen_range(-110.0..=110.0);
                let dy = rng.gen_range(-90.0..=90.0);
                ((x + dx).max(1.0), (y + dy).max(1.0))
            });
            (start, rng.gen_range(3..=5))
        };
        let points = build_mouse_trajectory(start, (x, y), steps);
        for (idx, (px, py)) in points.into_iter().enumerate() {
            if idx > 0 {
                sleep_if_nonzero(mouse_move_step_delay(mode)).await;
            }
            self.page_cmd(sid, "Input.dispatchMouseEvent", json!({ "type": "mouseMoved", "x": px, "y": py, "button": "none" })).await?;
        }
        self.st.last_mouse_pos = Some((x, y));
        Ok(())
    }

    async fn dispatch_mouse_click(&mut self, sid: &str, x: f64, y: f64, mode: PacingMode) -> Result<(), CdpSessionError> {
        let res = Box::pin(self.dispatch_mouse_move(sid, x, y, mode)).await;
        res?;
        sleep_if_nonzero(click_pre_press_delay(mode)).await;
        self.page_cmd(sid, "Input.dispatchMouseEvent", json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1 })).await?;
        sleep_if_nonzero(click_hold_delay(mode)).await;
        self.page_cmd(sid, "Input.dispatchMouseEvent", json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1 })).await?;
        Ok(())
    }

    async fn dispatch_human_text(&mut self, sid: &str, text: &str, mode: PacingMode) -> Result<(), CdpSessionError> {
        if text.is_empty() {
            return Ok(());
        }
        let char_count = text.chars().count();
        if char_count <= HUMAN_CHAR_TYPING_LIMIT {
            for (idx, ch) in text.chars().enumerate() {
                if idx > 0 {
                    sleep_if_nonzero(typing_char_delay(mode)).await;
                }
                if ch == '\n' {
                    self.dispatch_named_key(sid, "Enter").await?;
                } else if ch == '\t' {
                    self.dispatch_named_key(sid, "Tab").await?;
                } else if let Some((d, modifiers)) = resolve_char_key_event(ch) {
                    let s = ch.to_string();
                    self.page_cmd(sid, "Input.dispatchKeyEvent", json!({
                        "type": "rawKeyDown",
                        "key": d.key,
                        "code": d.code,
                        "windowsVirtualKeyCode": d.key_code,
                        "nativeVirtualKeyCode": d.key_code,
                        "modifiers": modifiers,
                    })).await?;
                    self.page_cmd(sid, "Input.insertText", json!({ "text": s })).await?;
                    self.page_cmd(sid, "Input.dispatchKeyEvent", json!({
                        "type": "keyUp",
                        "key": d.key,
                        "code": d.code,
                        "windowsVirtualKeyCode": d.key_code,
                        "nativeVirtualKeyCode": d.key_code,
                        "modifiers": modifiers,
                    })).await?;
                } else {
                    let s = ch.to_string();
                    self.page_cmd(sid, "Input.insertText", json!({ "text": s })).await?;
                }
            }
        } else {
            let chunks = split_typing_chunks(text);
            for (idx, chunk) in chunks.into_iter().enumerate() {
                if idx > 0 {
                    sleep_if_nonzero(typing_chunk_delay(mode)).await;
                }
                self.page_cmd(sid, "Input.insertText", json!({ "text": chunk })).await?;
            }
        }
        Ok(())
    }

    async fn dispatch_named_key(&mut self, sid: &str, key_spec: &str) -> Result<(), CdpSessionError> {
        let (modifiers, base) = parse_key_modifiers(key_spec);
        let d = resolve_key_descriptor(base);
        let send_enter_char = d.key == "Enter" && modifiers == 0;
        let send_down_text = !send_enter_char && d.text.is_some();
        let mut down = json!({
            "type": if send_down_text { "keyDown" } else { "rawKeyDown" },
            "key": d.key, "code": d.code, "windowsVirtualKeyCode": d.key_code, "nativeVirtualKeyCode": d.key_code, "modifiers": modifiers,
        });
        if send_down_text {
            if let Some(ref t) = d.text {
                down["text"] = Value::String(t.clone());
                down["unmodifiedText"] = Value::String(t.clone());
            }
        }
        self.page_cmd(sid, "Input.dispatchKeyEvent", down).await?;
        if send_enter_char {
            self.page_cmd(sid, "Input.dispatchKeyEvent", json!({
                "type": "char", "text": "\r", "unmodifiedText": "\r", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13,
            })).await?;
        }
        self.page_cmd(sid, "Input.dispatchKeyEvent", json!({
            "type": "keyUp", "key": d.key, "code": d.code, "windowsVirtualKeyCode": d.key_code, "nativeVirtualKeyCode": d.key_code, "modifiers": modifiers,
        })).await?;
        Ok(())
    }

    async fn ensure_isolated_world(&mut self, sid: &str) -> Result<i64, CdpSessionError> {
        if let Some(&ctx_id) = self.st.isolated_worlds.get(sid) {
            return Ok(ctx_id);
        }
        let frame_tree = self.send_command("Page.getFrameTree", json!({}), Some(sid), ATTACH_TIMEOUT).await?;
        let frame_id = ptr_str(&frame_tree, "/frameTree/frame/id")
            .ok_or_else(|| proto_err("Page.getFrameTree", "missing frameTree.frame.id"))?
            .to_owned();
        let world = self
            .send_command(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": ISOLATED_WORLD_NAME }),
                Some(sid),
                ATTACH_TIMEOUT,
            )
            .await?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| proto_err("Page.createIsolatedWorld", "missing executionContextId"))?;
        self.st.isolated_worlds.insert(sid.to_owned(), ctx_id);
        Ok(ctx_id)
    }

    async fn eval_isolated_js(&mut self, sid: &str, expression: &str, timeout: Duration) -> Result<Value, CdpSessionError> {
        for attempt in 0..2 {
            let ctx_id = self.ensure_isolated_world(sid).await?;
            match self
                .send_command(
                    "Runtime.evaluate",
                    json!({ "expression": expression, "contextId": ctx_id, "awaitPromise": true, "returnByValue": true }),
                    Some(sid),
                    timeout,
                )
                .await
            {
                Ok(res) => {
                    if let Some(exc) = res.get("exceptionDetails") {
                        return Err(CdpSessionError::JsException(format_exception_details(exc)));
                    }
                    return Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null));
                }
                Err(CdpSessionError::Protocol { ref message, .. }) if attempt == 0 && is_stale_context_error(message) => {
                    self.st.isolated_worlds.remove(sid);
                }
                Err(e) => return Err(e),
            }
        }
        Err(proto_err("Runtime.evaluate", "isolated execution context invalidated"))
    }

    async fn eval_isolated_object(&mut self, sid: &str, expression: &str, timeout: Duration) -> Result<Option<String>, CdpSessionError> {
        for attempt in 0..2 {
            let ctx_id = self.ensure_isolated_world(sid).await?;
            match self
                .send_command(
                    "Runtime.evaluate",
                    json!({ "expression": expression, "contextId": ctx_id, "awaitPromise": false, "returnByValue": false }),
                    Some(sid),
                    timeout,
                )
                .await
            {
                Ok(res) => {
                    if let Some(exc) = res.get("exceptionDetails") {
                        return Err(CdpSessionError::JsException(format_exception_details(exc)));
                    }
                    return Ok(res.pointer("/result/objectId").and_then(Value::as_str).map(str::to_owned));
                }
                Err(CdpSessionError::Protocol { ref message, .. }) if attempt == 0 && is_stale_context_error(message) => {
                    self.st.isolated_worlds.remove(sid);
                }
                Err(e) => return Err(e),
            }
        }
        Err(proto_err("Runtime.evaluate", "isolated execution context invalidated"))
    }

    async fn eval_isolated_dom_js(&mut self, sid: &str, body: &str, timeout: Duration) -> Result<Value, CdpSessionError> {
        let expr = format!("(() => {{\n{QUERY_SELECTOR_DEEP_JS}\n{RESOLVE_TARGET_JS}\n{JS_DOM_HELPERS}\n{body}\n}})()");
        self.eval_isolated_js(sid, &expr, timeout).await
    }

    async fn eval_js(&mut self, sid: &str, expression: &str, timeout: Duration) -> Result<Value, CdpSessionError> {
        let res = self.send_command("Runtime.evaluate", json!({ "expression": expression, "awaitPromise": true, "returnByValue": true }), Some(sid), timeout).await?;
        if let Some(exc) = res.get("exceptionDetails") {
            return Err(CdpSessionError::JsException(format_exception_details(exc)));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    fn has_pending_dialog_for_session(&self, sid: &str) -> bool {
        self.st.session_to_target.get(sid).is_some_and(|tid| self.st.pending_dialogs.contains_key(tid))
    }

    async fn wait_for_navigation_settle(
        &mut self,
        sid: &str,
        expected_frame: Option<&str>,
        expected_loader: Option<&str>,
        accept_within_document: bool,
        deadline: tokio::time::Instant,
    ) -> Result<NavSettleOutcome, CdpSessionError> {
        if self.has_pending_dialog_for_session(sid) {
            return Ok(NavSettleOutcome::PendingDialog);
        }
        let mut saw_expected_loader = expected_loader.is_none();
        let mut seen_dcl = false;
        while tokio::time::Instant::now() < deadline {
            if let Some(ev) = self.st.buffered_events.pop_front() {
                if let Some(outcome) = classify_nav_event(
                    &ev, sid, expected_frame, expected_loader, accept_within_document,
                    &mut saw_expected_loader, &mut seen_dcl,
                ) {
                    if matches!(outcome, NavSettleOutcome::PendingDialog) {
                        self.record_event(&ev);
                    }
                    return Ok(outcome);
                }
                self.record_event(&ev);
                continue;
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() { break; }
            let step = if seen_dcl { rem.min(DCL_READY_POLL_INTERVAL) } else { rem };
            match tokio::time::timeout(step, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => if let Ok(v) = serde_json::from_str::<Value>(txt.as_ref()) {
                    if let Some(outcome) = classify_nav_event(
                        &v, sid, expected_frame, expected_loader, accept_within_document,
                        &mut saw_expected_loader, &mut seen_dcl,
                    ) {
                        if matches!(outcome, NavSettleOutcome::PendingDialog) {
                            self.record_event(&v);
                        }
                        return Ok(outcome);
                    }
                    self.record_event(&v);
                },
                Ok(Some(Ok(Message::Ping(p)))) => {
                    let _ = tokio::time::timeout_at(deadline, self.ws.send(Message::Pong(p))).await;
                }
                Ok(Some(Err(e))) => return Err(CdpSessionError::WebSocket(e.to_string())),
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return Err(CdpSessionError::WebSocket("CDP WebSocket closed during navigation".into())),
                Ok(Some(Ok(_))) => {}
                Err(_) if seen_dcl => {
                    let poll_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if poll_rem.is_zero() { break; }
                    match self.eval_js(sid, "document.readyState", poll_rem.min(Duration::from_secs(1))).await {
                        Ok(Value::String(state)) if state == "complete" => return Ok(NavSettleOutcome::Settled),
                        Ok(_) => {}
                        Err(err @ (CdpSessionError::WebSocket(_) | CdpSessionError::Connection(_))) => return Err(err),
                        Err(_) => {}
                    }
                    if self.has_pending_dialog_for_session(sid) {
                        return Ok(NavSettleOutcome::PendingDialog);
                    }
                }
                Err(_) => break,
            }
        }
        if self.has_pending_dialog_for_session(sid) {
            return Ok(NavSettleOutcome::PendingDialog);
        }
        Ok(NavSettleOutcome::TimedOut)
    }

    async fn wait_document_ready(&mut self, sid: &str, timeout: Duration) -> Result<(), CdpSessionError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_document_ready(sid).await { return Ok(()); }
            tokio::time::sleep(Duration::from_millis(120).min(deadline.saturating_duration_since(Instant::now()))).await;
        }
        Ok(())
    }

    async fn is_document_ready(&mut self, sid: &str) -> bool {
        matches!(self.eval_js(sid, "document.readyState", DEFAULT_CMD_TIMEOUT).await.ok().and_then(|v| v.as_str().map(str::to_owned)).as_deref(), Some("complete" | "interactive"))
    }

    async fn discard_stale_load_events(&mut self, sid: &str) {
        self.drain_events(STALE_EVENT_DRAIN, STALE_EVENT_DRAIN).await;
        self.st.buffered_events.retain(|ev| !(ev.get("sessionId").and_then(Value::as_str) == Some(sid) && is_load_event(ev)));
    }

    async fn drain_events(&mut self, idle_wait: Duration, max_total: Duration) {
        let deadline = tokio::time::Instant::now() + max_total;
        while tokio::time::Instant::now() < deadline {
            let step = idle_wait.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if step.is_zero() { break; }
            match tokio::time::timeout(step, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => if let Ok(v) = serde_json::from_str::<Value>(txt.as_ref()) { self.handle_incoming_event(v); },
                Ok(Some(Ok(Message::Ping(p)))) => {
                    if tokio::time::timeout_at(deadline, self.ws.send(Message::Pong(p))).await.is_err() { break; }
                }
                _ => break,
            }
        }
    }

    async fn send_command(&mut self, method: &str, params: Value, session_id: Option<&str>, timeout: Duration) -> Result<Value, CdpSessionError> {
        let target_id_param = params.get("targetId").and_then(Value::as_str).map(str::to_owned);
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut payload = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id { payload["sessionId"] = Value::String(sid.to_owned()); }

        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, self.ws.send(Message::Text(payload.to_string().into())))
            .await
            .map_err(|_| CdpSessionError::Timeout(format!("CDP command '{method}' send timed out")))?
            .map_err(|e| CdpSessionError::WebSocket(e.to_string()))?;

        loop {
            let frame = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| CdpSessionError::Timeout(format!("CDP command '{method}' timed out")))?;
            let msg: Value = match frame {
                Some(Ok(Message::Text(text))) => serde_json::from_str(text.as_ref())?,
                Some(Ok(Message::Binary(bin))) => match serde_json::from_slice(&bin) { Ok(v) => v, Err(_) => continue },
                Some(Ok(Message::Ping(p))) => {
                    tokio::time::timeout_at(deadline, self.ws.send(Message::Pong(p)))
                        .await
                        .map_err(|_| CdpSessionError::Timeout(format!("CDP Pong send timed out during '{method}'")))?
                        .map_err(|e| CdpSessionError::WebSocket(e.to_string()))?;
                    continue;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Err(CdpSessionError::WebSocket("CDP WebSocket connection closed".into())),
                Some(Err(e)) => return Err(CdpSessionError::WebSocket(e.to_string())),
            };
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = msg.get("error") {
                    let s = err.to_string();
                    if is_target_gone_error(&s) {
                        let dead_tid = session_id
                            .and_then(|sid| self.st.session_to_target.get(sid).cloned())
                            .or_else(|| target_id_param.clone());
                        if let Some(tid) = dead_tid {
                            self.cleanup_target_state(&tid);
                            if self.st.active_target_id.as_deref() == Some(tid.as_str()) {
                                self.st.active_target_id = None;
                            }
                        } else if let Some(sid) = session_id {
                            self.st.focus_tracker.clear_target(sid);
                        }
                    }
                    return Err(proto_err(method, s));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            if msg.get("method").is_some() { self.handle_incoming_event(msg); }
        }
    }

    fn handle_incoming_event(&mut self, msg: Value) {
        if msg.get("method").and_then(Value::as_str) == Some("Page.frameNavigated")
            && ptr_str(&msg, "/params/frame/parentId").is_none()
        {
            if let Some(sid) = msg.get("sessionId").and_then(Value::as_str) {
                self.st.isolated_worlds.remove(sid);
            }
        }
        if is_load_event(&msg) {
            push_ring(&mut self.st.buffered_events, MAX_BUFFERED_LOAD_EVENTS, msg);
        } else {
            self.record_event(&msg);
        }
    }

    fn record_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else { return };
        match method {
            "Target.detachedFromTarget" => if let Some(sid) = ptr_str(msg, "/params/sessionId") {
                if let Some(tid) = self.st.session_to_target.remove(sid) { self.st.attached_sessions.remove(&tid); }
                self.st.isolated_worlds.remove(sid);
                self.st.focus_tracker.clear_target(sid);
            },
            "Target.targetDestroyed" => if let Some(tid) = ptr_str(msg, "/params/targetId") {
                self.cleanup_target_state(tid);
                if self.st.active_target_id.as_deref() == Some(tid) { self.st.active_target_id = None; }
            },
            _ => {
                let Some(tid) = msg.get("sessionId").and_then(Value::as_str).and_then(|s| self.st.session_to_target.get(s)).cloned() else { return };
                match method {
                    "Runtime.consoleAPICalled" => {
                        let entry = ConsoleEntry {
                            level: ptr_str(msg, "/params/type").unwrap_or("log").into(),
                            text: format_console_args(msg.pointer("/params/args")),
                            timestamp_ms: msg.pointer("/params/timestamp").and_then(Value::as_f64).map(|f| f as i64),
                        };
                        self.push_console_entry(tid, entry);
                    }
                    "Runtime.exceptionThrown" => {
                        let entry = ConsoleEntry {
                            level: "exception".into(),
                            text: msg.pointer("/params/exceptionDetails").map(format_exception_details).unwrap_or_else(|| "Uncaught exception".into()),
                            timestamp_ms: msg.pointer("/params/timestamp").and_then(Value::as_f64).map(|f| f as i64),
                        };
                        self.push_console_entry(tid, entry);
                    }
                    "Page.javascriptDialogOpening" => { self.st.pending_dialogs.insert(tid, parse_dialog_opening_event(msg)); }
                    "Page.javascriptDialogClosed" => { self.st.pending_dialogs.remove(&tid); }
                    "Network.requestWillBeSent" => if let Some(e) = parse_network_request_event(msg) {
                        record_network_request(self.st.network_logs.entry(tid).or_default(), e);
                    },
                    "Network.responseReceived" => apply_network_response_event(self.st.network_logs.entry(tid).or_default(), msg),
                    "Network.loadingFailed" => apply_network_failed_event(self.st.network_logs.entry(tid).or_default(), msg),
                    _ => {}
                }
            }
        }
    }

    fn push_console_entry(&mut self, tid: String, entry: ConsoleEntry) {
        if let Some((ref cap_tid, ref mut cap_vec)) = self.st.console_replay_capture {
            if cap_tid == &tid {
                if cap_vec.len() >= MAX_REPLAY_CAPTURE {
                    cap_vec.remove(0);
                }
                cap_vec.push(entry);
                return;
            }
        }
        push_ring(self.st.console_logs.entry(tid).or_default(), MAX_CONSOLE_ENTRIES, entry);
    }

    fn cleanup_target_state(&mut self, target_id: &str) {
        if let Some(sid) = self.st.attached_sessions.remove(target_id) {
            self.st.session_to_target.remove(&sid);
            self.st.isolated_worlds.remove(&sid);
            self.st.focus_tracker.clear_target(&sid);
        }
        self.st.owned_tab_ids.remove(target_id);
        self.st.target_urls.remove(target_id);
        self.st.console_logs.remove(target_id);
        self.st.pending_dialogs.remove(target_id);
        self.st.network_logs.remove(target_id);
        self.st.network_enabled.remove(target_id);
    }
}

// ============================================================================
// Pacing, Selectors, Keys, Events & Snapshot Helpers
// ============================================================================

fn pacing_delay(mode: PacingMode, normal: RangeInclusive<u64>, careful: RangeInclusive<u64>) -> Duration {
    match mode {
        PacingMode::Fast => Duration::ZERO,
        PacingMode::Normal => Duration::from_millis(rand::thread_rng().gen_range(normal)),
        PacingMode::Careful => Duration::from_millis(rand::thread_rng().gen_range(careful)),
    }
}

async fn sleep_if_nonzero(d: Duration) { if !d.is_zero() { tokio::time::sleep(d).await; } }

pub(crate) fn effective_pacing_mode(
    config: &PacingConfig,
    page_url: Option<&str>,
    global_override: Option<PacingMode>,
    domain_overrides: &HashMap<String, PacingMode>,
) -> PacingMode {
    let domain_ov = page_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .and_then(|url| {
            domain_overrides
                .iter()
                .filter(|(dom, _)| antidebrowser_core::credentials::origin_matches_pattern(url, dom))
                .map(|(_, mode)| *mode)
                .max()
        });
    let session_ov = match (domain_ov, global_override) {
        (Some(d), Some(g)) => Some(d.max(g)),
        (Some(d), None) => Some(d),
        (None, Some(g)) => Some(g),
        (None, None) => None,
    };
    config.effective_mode_for_url(page_url, session_ov)
}

pub(crate) fn inter_action_delay(mode: PacingMode) -> Duration { pacing_delay(mode, 400..=900, 2000..=3200) }
fn click_pre_press_delay(mode: PacingMode) -> Duration { pacing_delay(mode, 25..=60, 45..=95) }
fn click_hold_delay(mode: PacingMode) -> Duration {
    let range = match mode {
        PacingMode::Fast => 25..=45,
        PacingMode::Normal => 35..=65,
        PacingMode::Careful => 45..=75,
    };
    Duration::from_millis(rand::thread_rng().gen_range(range))
}
fn mouse_move_step_delay(mode: PacingMode) -> Duration {
    let range = match mode {
        PacingMode::Fast => 2..=5,
        PacingMode::Normal | PacingMode::Careful => 6..=18,
    };
    Duration::from_millis(rand::thread_rng().gen_range(range))
}
fn typing_char_delay(mode: PacingMode) -> Duration {
    let range = match mode {
        PacingMode::Fast => 4..=12,
        PacingMode::Normal => 20..=60,
        PacingMode::Careful => 45..=105,
    };
    Duration::from_millis(rand::thread_rng().gen_range(range))
}
fn typing_chunk_delay(mode: PacingMode) -> Duration {
    let range = match mode {
        PacingMode::Fast => 8..=20,
        PacingMode::Normal => 25..=65,
        PacingMode::Careful => 60..=130,
    };
    Duration::from_millis(rand::thread_rng().gen_range(range))
}
fn fill_form_field_delay(mode: PacingMode) -> Duration { pacing_delay(mode, 180..=420, 450..=900) }

#[derive(Debug, Clone, PartialEq, Eq)]
enum ElementTarget {
    Ref(String),
    Selector(String),
}

impl ElementTarget {
    fn display_label(&self) -> String {
        match self {
            Self::Ref(r) => format!("ref={r}"),
            Self::Selector(s) => s.clone(),
        }
    }

    fn to_js_spec(&self) -> Value {
        match self {
            Self::Ref(r) => json!({ "ref": r }),
            Self::Selector(s) => json!({ "selector": s }),
        }
    }
}

#[derive(Debug, Clone)]
struct ElementBox {
    left: f64,
    top: f64,
    width: f64,
    height: f64,
    tag: String,
}

fn parse_rect_value(v: &Value) -> Option<(f64, f64, f64, f64)> {
    let left = v.get("left").and_then(Value::as_f64)?;
    let top = v.get("top").and_then(Value::as_f64)?;
    let width = v.get("width").and_then(Value::as_f64)?;
    let height = v.get("height").and_then(Value::as_f64)?;
    (width > 0.0 && height > 0.0).then_some((left, top, width, height))
}

pub(crate) fn pick_human_click_point(left: f64, top: f64, width: f64, height: f64) -> (f64, f64) {
    let mut rng = rand::thread_rng();
    let w = width.max(0.0);
    let h = height.max(0.0);
    let jitter_x = rng.gen_range(-0.15..=0.15) * w;
    let jitter_y = rng.gen_range(-0.15..=0.15) * h;
    let margin_x = 2.0_f64.min(w / 2.0);
    let margin_y = 2.0_f64.min(h / 2.0);
    let min_x = left + margin_x;
    let max_x = (left + w - margin_x).max(min_x);
    let min_y = top + margin_y;
    let max_y = (top + h - margin_y).max(min_y);
    let x = (left + w / 2.0 + jitter_x).clamp(min_x, max_x);
    let y = (top + h / 2.0 + jitter_y).clamp(min_y, max_y);
    (x, y)
}

pub(crate) fn build_mouse_trajectory(from: (f64, f64), to: (f64, f64), steps: usize) -> Vec<(f64, f64)> {
    let steps = steps.clamp(3, 5);
    let dx = to.0 - from.0;
    let dy = to.1 - from.1;
    let dist = (dx * dx + dy * dy).sqrt();
    let mut rng = rand::thread_rng();
    let curve = if dist > 1.0 {
        let sign = if rng.gen_bool(0.5) { 1.0 } else { -1.0 };
        sign * rng.gen_range(0.06..=0.16) * dist.min(260.0)
    } else {
        0.0
    };
    let (nx, ny) = if dist > 1.0 { (-dy / dist, dx / dist) } else { (0.0, 0.0) };
    let ctrl = (
        (from.0 + to.0) / 2.0 + nx * curve,
        (from.1 + to.1) / 2.0 + ny * curve,
    );

    let mut pts = Vec::with_capacity(steps + 1);
    for i in 1..=steps {
        let t = i as f64 / (steps + 1) as f64;
        let omt = 1.0 - t;
        let px = (omt * omt * from.0 + 2.0 * omt * t * ctrl.0 + t * t * to.0).max(0.0);
        let py = (omt * omt * from.1 + 2.0 * omt * t * ctrl.1 + t * t * to.1).max(0.0);
        pts.push((px, py));
    }
    pts.push(to);
    pts
}

pub(crate) fn split_typing_chunks(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut rng = rand::thread_rng();
    while i < chars.len() {
        let size = rng.gen_range(12..=24).min(chars.len() - i);
        out.push(chars[i..i + size].iter().collect());
        i += size;
    }
    out
}

fn is_stale_context_error(msg: &str) -> bool {
    msg.contains("Cannot find context with specified id")
        || msg.contains("Execution context was destroyed")
        || msg.contains("Unique context id not found")
}

fn push_ring<T>(buf: &mut VecDeque<T>, max: usize, item: T) {
    if buf.len() >= max { buf.pop_front(); }
    buf.push_back(item);
}

fn proto_err(method: &str, message: impl Into<String>) -> CdpSessionError {
    CdpSessionError::Protocol { method: method.to_owned(), message: message.into() }
}
fn str_field<'a>(v: &'a Value, key: &str) -> &'a str { v.get(key).and_then(Value::as_str).unwrap_or("") }
fn bool_field(v: &Value, key: &str) -> bool { v.get(key).and_then(Value::as_bool).unwrap_or(false) }
fn ptr_str<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> { v.pointer(ptr).and_then(Value::as_str) }

fn is_blank_placeholder_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("about:blank")
        || trimmed.eq_ignore_ascii_case("chrome://newtab")
        || trimmed.eq_ignore_ascii_case("chrome://newtab/")
        || trimmed.eq_ignore_ascii_case("chrome://new-tab-page")
        || trimmed.eq_ignore_ascii_case("chrome://new-tab-page/")
}

fn resolve_tab_choice(tabs: &[TabInfo], index: Option<usize>, target_id: Option<&str>) -> Result<TabInfo, CdpSessionError> {
    if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
        return tabs.iter().find(|t| t.target_id == tid).cloned().ok_or_else(|| CdpSessionError::TabNotFound(format!("target_id={tid}")));
    }
    if let Some(idx) = index {
        return tabs.get(idx).cloned().ok_or_else(|| CdpSessionError::TabNotFound(format!("index={idx}")));
    }
    Err(CdpSessionError::InvalidArgument("either 'index' or 'target_id' must be specified".into()))
}

fn opt_element_target(ref_id: Option<&str>, selector: Option<&str>) -> Result<Option<ElementTarget>, CdpSessionError> {
    (ref_id.is_some() || selector.is_some()).then(|| resolve_element_target(ref_id, selector)).transpose()
}

fn normalize_ref_id(raw: &str) -> Result<String, CdpSessionError> {
    let cleaned = raw.trim().trim_start_matches("[ref=").trim_end_matches(']').trim_start_matches("ref=").trim();
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(CdpSessionError::InvalidArgument(format!("invalid element ref '{raw}'")));
    }
    Ok(cleaned.to_owned())
}

fn resolve_element_target(ref_id: Option<&str>, selector: Option<&str>) -> Result<ElementTarget, CdpSessionError> {
    if let Some(raw) = ref_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ElementTarget::Ref(normalize_ref_id(raw)?));
    }
    selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ElementTarget::Selector(s.to_owned()))
        .ok_or_else(|| CdpSessionError::InvalidArgument("either 'ref' or 'selector' must be provided".into()))
}

fn is_target_gone_error(s: &str) -> bool {
    s.contains("No target with given id")
        || s.contains("Session with given id not found")
        || s.contains("Target closed")
        || s.contains("Target with given id not found")
}

fn is_selector_syntax_error(msg: &str) -> bool {
    msg.contains("SyntaxError") || msg.contains("not a valid selector")
}

fn merge_console_replay(existing: &mut VecDeque<ConsoleEntry>, replayed: Vec<ConsoleEntry>, max: usize) {
    if replayed.is_empty() {
        return;
    }
    if existing.is_empty() {
        let start = replayed.len().saturating_sub(max);
        existing.extend(replayed.into_iter().skip(start));
        return;
    }
    let ex: Vec<&ConsoleEntry> = existing.iter().collect();
    let ex_len = ex.len();

    // 1. If the entire existing buffer occurs contiguously inside replayed, only entries after it are new.
    if replayed.len() >= ex_len {
        let last_ex = ex[ex_len - 1];
        for i in (0..=replayed.len() - ex_len).rev() {
            if &replayed[i + ex_len - 1] == last_ex
                && &replayed[i] == ex[0]
                && (0..ex_len).all(|k| &replayed[i + k] == ex[k])
            {
                for entry in replayed.into_iter().skip(i + ex_len) {
                    push_ring(existing, max, entry);
                }
                return;
            }
        }
    }

    // 2. If a suffix of existing matches a prefix of replayed (e.g. browser rotated older entries), append the tail.
    let max_overlap = ex_len.min(replayed.len());
    for k in (1..=max_overlap).rev() {
        if (0..k).all(|j| ex[ex_len - k + j] == &replayed[j]) {
            for entry in replayed.into_iter().skip(k) {
                push_ring(existing, max, entry);
            }
            return;
        }
    }

    // 3. If the tail of replayed is already inside existing (no entries newer than existing), do nothing.
    if let Some(last_rep) = replayed.last() {
        for pos in (0..ex_len).rev() {
            if ex[pos] == last_rep {
                let check = (pos + 1).min(replayed.len());
                if (0..check).all(|j| ex[pos + 1 - check + j] == &replayed[replayed.len() - check + j]) {
                    return;
                }
            }
        }
    }

    // 4. Fallback: deduplicate full replay against existing before inserting, dropping older evicted entries when full.
    let min_existing_ts = if ex_len >= max {
        existing.iter().filter_map(|e| e.timestamp_ms).min()
    } else {
        None
    };
    let mut available: HashMap<ConsoleEntry, usize> = HashMap::new();
    for entry in existing.iter() {
        *available.entry(entry.clone()).or_insert(0) += 1;
    }
    let mut new_entries = Vec::new();
    for entry in replayed {
        if let Some(cnt) = available.get_mut(&entry).filter(|c| **c > 0) {
            *cnt -= 1;
        } else if min_existing_ts.is_some_and(|min_ts| entry.timestamp_ms.is_some_and(|ts| ts < min_ts)) {
            continue;
        } else {
            new_entries.push(entry);
        }
    }
    for entry in new_entries {
        push_ring(existing, max, entry);
    }
}

fn is_load_event(ev: &Value) -> bool {
    matches!(
        ev.get("method").and_then(Value::as_str),
        Some(
            "Page.loadEventFired"
                | "Page.domContentEventFired"
                | "Page.frameStoppedLoading"
                | "Page.navigatedWithinDocument"
                | "Page.frameNavigated"
                | "Page.lifecycleEvent"
        )
    )
}

fn classify_nav_event(
    ev: &Value,
    sid: &str,
    expected_frame: Option<&str>,
    expected_loader: Option<&str>,
    accept_within_document: bool,
    saw_expected_loader: &mut bool,
    seen_dcl: &mut bool,
) -> Option<NavSettleOutcome> {
    if ev.get("sessionId").and_then(Value::as_str) != Some(sid) {
        return None;
    }
    match ev.get("method").and_then(Value::as_str)? {
        "Page.javascriptDialogOpening" => Some(NavSettleOutcome::PendingDialog),
        "Page.frameNavigated" => {
            let frame_matches = match expected_frame {
                Some(fid) => ptr_str(ev, "/params/frame/id") == Some(fid),
                None => ptr_str(ev, "/params/frame/parentId").is_none(),
            };
            if frame_matches {
                if let Some(exp_l) = expected_loader {
                    if ptr_str(ev, "/params/frame/loaderId") == Some(exp_l) {
                        *saw_expected_loader = true;
                    }
                }
            }
            None
        }
        "Page.lifecycleEvent" => {
            let frame_matches = match expected_frame {
                Some(fid) => ptr_str(ev, "/params/frameId") == Some(fid),
                None => true,
            };
            if !frame_matches {
                return None;
            }
            if let Some(exp_l) = expected_loader {
                if ptr_str(ev, "/params/loaderId") != Some(exp_l) {
                    return None;
                }
            }
            match ptr_str(ev, "/params/name") {
                Some("commit") => {
                    *saw_expected_loader = true;
                    None
                }
                Some("DOMContentLoaded") => {
                    *saw_expected_loader = true;
                    *seen_dcl = true;
                    None
                }
                Some("load") => {
                    *saw_expected_loader = true;
                    Some(NavSettleOutcome::Settled)
                }
                _ => None,
            }
        }
        "Page.domContentEventFired" => {
            if *saw_expected_loader {
                *seen_dcl = true;
            }
            None
        }
        "Page.loadEventFired" => (*saw_expected_loader).then_some(NavSettleOutcome::Settled),
        "Page.frameStoppedLoading" => {
            let frame_matches = expected_frame.is_some_and(|fid| ptr_str(ev, "/params/frameId") == Some(fid));
            (*saw_expected_loader && frame_matches).then_some(NavSettleOutcome::Settled)
        }
        "Page.navigatedWithinDocument" if accept_within_document => {
            let frame_matches = match expected_frame {
                Some(fid) => ptr_str(ev, "/params/frameId").is_none_or(|f| f == fid),
                None => true,
            };
            frame_matches.then_some(NavSettleOutcome::Settled)
        }
        _ => None,
    }
}

pub(crate) fn validate_blank_link_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Some(trimmed.to_owned()),
        _ => None,
    }
}

pub(crate) fn validate_navigation_url(raw: &str, allow_newtab: bool) -> Result<String, CdpSessionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CdpSessionError::InvalidArgument("url must not be empty".into()));
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok("about:blank".to_owned());
    }
    if allow_newtab && (trimmed.eq_ignore_ascii_case("chrome://newtab") || trimmed.eq_ignore_ascii_case("chrome://newtab/")) {
        return Ok("chrome://newtab".to_owned());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| CdpSessionError::InvalidArgument(format!("invalid URL '{trimmed}': {e}")))?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Ok(trimmed.to_owned()),
        scheme => Err(CdpSessionError::InvalidArgument(format!(
            "URL scheme '{scheme}:' is not allowed; only http://, https://, and about:blank are permitted"
        ))),
    }
}

pub(crate) fn sanitize_network_url(raw: &str) -> String {
    if raw.is_empty() { return String::new(); }
    if let Ok(mut parsed) = url::Url::parse(raw) {
        if parsed.scheme().eq_ignore_ascii_case("data") {
            return "data:[redacted]".to_owned();
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        let had_query = parsed.query().is_some();
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut out = parsed.to_string();
        if had_query {
            out.push_str("?[redacted]");
        }
        return out;
    }
    let no_frag = raw.split('#').next().unwrap_or(raw);
    match no_frag.split_once('?') {
        Some((base, _)) => format!("{base}?[redacted]"),
        None => no_frag.to_owned(),
    }
}

#[cfg(test)]
pub(crate) fn validate_upload_paths(paths: &[String]) -> Result<Vec<String>, CdpSessionError> {
    validate_upload_paths_for_data_dir(paths, None)
}

pub(crate) fn validate_upload_paths_for_data_dir(
    paths: &[String],
    extra_data_dir: Option<&Path>,
) -> Result<Vec<String>, CdpSessionError> {
    let mut data_dirs = vec![default_data_dir()];
    if let Ok(env_dir) = std::env::var("ANTIDEBROWSER_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() { data_dirs.push(PathBuf::from(trimmed)); }
    }
    if let Some(d) = extra_data_dir { data_dirs.push(d.to_path_buf()); }
    let home = dirs::home_dir();
    validate_upload_paths_with_roots(paths, home.as_deref(), &data_dirs)
}

pub(crate) fn validate_upload_paths_with_roots(
    paths: &[String],
    home_dir: Option<&Path>,
    data_dirs: &[PathBuf],
) -> Result<Vec<String>, CdpSessionError> {
    if paths.is_empty() { return Err(CdpSessionError::InvalidArgument("paths must not be empty".into())); }
    paths.iter().map(|raw| {
        let t = raw.trim();
        if t.is_empty() { return Err(CdpSessionError::InvalidArgument("file path must not be empty".into())); }
        let p = Path::new(t);
        if !p.exists() { return Err(CdpSessionError::InvalidArgument(format!("file does not exist: {t}"))); }
        if !p.is_file() { return Err(CdpSessionError::InvalidArgument(format!("path is not a regular file: {t}"))); }
        let canon = strip_windows_verbatim_prefix(
            std::fs::canonicalize(p)
                .map_err(|e| CdpSessionError::InvalidArgument(format!("failed to resolve file '{t}': {e}")))?,
        );
        if let Some(reason) = is_forbidden_upload_path(&canon, home_dir, data_dirs) {
            return Err(CdpSessionError::InvalidArgument(format!(
                "refusing to upload protected file '{t}' ({reason})"
            )));
        }
        Ok(canon.to_string_lossy().into_owned())
    }).collect()
}

fn normalize_upload_path_slash(path: &Path) -> String {
    let stripped = strip_windows_verbatim_prefix(path.to_path_buf());
    let s = stripped.to_string_lossy().replace('\\', "/");
    if s.len() > 1 {
        s.trim_end_matches('/').to_owned()
    } else {
        s
    }
}

fn is_windows_style_path(norm_slash: &str) -> bool {
    let b = norm_slash.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || norm_slash.starts_with("//")
}

fn strip_slash_prefix<'a>(path: &'a str, prefix: &str, case_insensitive: bool) -> Option<&'a str> {
    if prefix.is_empty() {
        return None;
    }
    let matched = if case_insensitive {
        path.len() >= prefix.len()
            && path.is_char_boundary(prefix.len())
            && path[..prefix.len()].eq_ignore_ascii_case(prefix)
    } else {
        path.starts_with(prefix)
    };
    if !matched {
        return None;
    }
    let rest = &path[prefix.len()..];
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/')
    }
}

fn norm_has_prefix(path: &str, prefix: &str, case_insensitive: bool) -> bool {
    strip_slash_prefix(path, prefix, case_insensitive).is_some()
}

fn is_windows_system_config_path(norm_slash: &str) -> bool {
    let lower = norm_slash.to_ascii_lowercase();
    if let Some(after_drive) = lower.as_bytes().first().filter(|b| b.is_ascii_alphabetic()).and_then(|_| lower.get(1..)) {
        if let Some(rest) = after_drive.strip_prefix(":/") {
            if rest == "windows/system32/config" || rest.starts_with("windows/system32/config/") {
                return true;
            }
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(sys_root) = std::env::var_os("SystemRoot").filter(|v| !v.is_empty()) {
        let cfg = normalize_upload_path_slash(&PathBuf::from(sys_root).join("System32").join("config"));
        if norm_has_prefix(norm_slash, &cfg, true) {
            return true;
        }
    }
    false
}

fn validate_cdp_ws_url(raw: &str, debug_port: Option<u16>) -> Result<String, CdpSessionError> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| CdpSessionError::Connection(format!("invalid CDP WebSocket URL: {e}")))?;
    if parsed.scheme() != "ws" {
        return Err(CdpSessionError::Connection(format!(
            "refusing CDP WebSocket URL with non-ws scheme '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CdpSessionError::Connection(
            "refusing CDP WebSocket URL containing userinfo".into(),
        ));
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback {
        return Err(CdpSessionError::Connection(format!(
            "refusing CDP WebSocket URL with non-loopback host '{:?}'",
            parsed.host_str()
        )));
    }
    if let Some(expected_port) = debug_port {
        if parsed.port() != Some(expected_port) {
            return Err(CdpSessionError::Connection(format!(
                "CDP WebSocket URL port {:?} does not match expected debug_port {expected_port}",
                parsed.port()
            )));
        }
    }
    Ok(trimmed.to_owned())
}

fn is_sensitive_secret_filename(lower_name: &str) -> bool {
    if lower_name == ".env" || lower_name.starts_with(".env.") {
        return true;
    }
    if matches!(
        lower_name,
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "credentials.json"
    ) {
        return true;
    }
    if lower_name.starts_with("service-account") && lower_name.ends_with(".json") {
        return true;
    }
    matches!(
        lower_name.rsplit('.').next(),
        Some("pem" | "key" | "p12" | "pfx" | "kdbx" | "jks" | "keystore" | "ppk")
    ) && lower_name.contains('.')
}

pub(crate) fn is_forbidden_upload_path(
    canon: &Path,
    home_dir: Option<&Path>,
    data_dirs: &[PathBuf],
) -> Option<&'static str> {
    let norm = normalize_upload_path_slash(canon);
    let case_insensitive = cfg!(target_os = "windows") || is_windows_style_path(&norm);

    if let Some(name) = norm.rsplit('/').next().filter(|s| !s.is_empty()) {
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("antidebrowser.sqlite") {
            return Some("AntiDebrowser database");
        }
        if lower_name == "agent-runtime.json" {
            return Some("AntiDebrowser runtime descriptor");
        }
        if is_sensitive_secret_filename(&lower_name) {
            return Some("sensitive credential or secret file");
        }
    }
    for sys in ["/etc", "/private/etc", "/var/db", "/private/var/db"] {
        if norm_has_prefix(&norm, sys, false) {
            return Some("system configuration directory");
        }
    }
    if is_windows_system_config_path(&norm) {
        return Some("system configuration directory");
    }
    for dir in data_dirs {
        let norm_dir = normalize_upload_path_slash(dir);
        if norm_has_prefix(&norm, &norm_dir, case_insensitive) {
            return Some("AntiDebrowser data directory");
        }
        if let Ok(canon_dir) = std::fs::canonicalize(dir) {
            let norm_canon_dir = normalize_upload_path_slash(&canon_dir);
            if norm_has_prefix(&norm, &norm_canon_dir, case_insensitive) {
                return Some("AntiDebrowser data directory");
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::data_local_dir)
        {
            for sub in [
                "com.antidebrowser.desktop",
                "Google/Chrome",
                "Chromium",
                "Microsoft/Edge",
                "BraveSoftware",
                "Vivaldi",
                "Opera Software",
                "1Password",
            ] {
                let target = normalize_upload_path_slash(&local.join(sub));
                if norm_has_prefix(&norm, &target, true) {
                    return Some("sensitive Windows browser/app directory");
                }
            }
        }
        if let Some(roaming) = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::data_dir)
        {
            for sub in [
                "com.antidebrowser.desktop",
                "Opera Software",
                "Mozilla/Firefox",
                "Telegram Desktop",
                "Discord",
                "Slack",
                "1Password",
                "Bitwarden",
                "KeePassXC",
                "rclone",
            ] {
                let target = normalize_upload_path_slash(&roaming.join(sub));
                if norm_has_prefix(&norm, &target, true) {
                    return Some("sensitive Windows browser/app directory");
                }
            }
        }
    }

    if let Some(home) = home_dir {
        let mut homes = vec![normalize_upload_path_slash(home)];
        if let Ok(ch) = std::fs::canonicalize(home) {
            let nch = normalize_upload_path_slash(&ch);
            if nch != homes[0] {
                homes.push(nch);
            }
        }
        for h in homes {
            let Some(rel) = strip_slash_prefix(&norm, &h, case_insensitive) else { continue };
            if let Some(first) = rel.split('/').next().filter(|s| !s.is_empty()) {
                let first_lower = first.to_ascii_lowercase();
                if matches!(
                    first_lower.as_str(),
                    ".ssh" | ".aws" | ".gnupg" | ".kube" | ".codex" | ".gemini" | ".netrc" | ".env"
                        | ".git-credentials" | ".npmrc" | ".pypirc" | ".docker" | ".dsh" | ".password-store"
                        | ".zsh_history" | ".bash_history" | ".python_history" | ".node_repl_history" | ".lesshst"
                        | ".pgpass" | ".my.cnf" | ".vault-token" | ".s3cfg" | ".boto"
                ) || first_lower.starts_with(".claude")
                {
                    return Some("sensitive home credential path");
                }
            }
            for sub in [
                ".config/rclone",
                ".config/aws",
                ".config/sops",
                ".config/1Password",
                ".config/Bitwarden",
                ".config/Tabby",
                ".config/gh",
                ".config/gcloud",
                ".config/hub",
                ".config/op",
                ".local/share/keyrings",
                "Library/Group Containers",
                "Library/Messages",
                "Library/Mail",
                "Library/Keychains",
                "Library/Cookies",
                "Library/Accounts",
                "Library/Safari",
                "Library/Containers",
                "Library/Application Support/com.antidebrowser.desktop",
                "Library/Application Support/Google/Chrome",
                "Library/Application Support/Google/Chrome Beta",
                "Library/Application Support/Google/Chrome Canary",
                "Library/Application Support/Chromium",
                "Library/Application Support/BraveSoftware",
                "Library/Application Support/Microsoft Edge",
                "Library/Application Support/Vivaldi",
                "Library/Application Support/Arc",
                "Library/Application Support/Dia",
                "Library/Application Support/Zen",
                "Library/Application Support/zen",
                "Library/Application Support/Tor Browser",
                "Library/Application Support/TorBrowser-Data",
                "Library/Application Support/Opera",
                "Library/Application Support/Firefox",
                "Library/Application Support/Mozilla",
                "Library/Application Support/Safari",
                "Library/Application Support/com.operasoftware.Opera",
                "Library/Application Support/Telegram Desktop",
                "Library/Application Support/Slack",
                "Library/Application Support/Discord",
                "Library/Application Support/1Password",
                "Library/Application Support/Bitwarden",
                "Library/Application Support/KeePassXC",
                "Library/Application Support/Cursor",
                "Library/Application Support/Claude",
                "Library/Application Support/Code",
                "Library/Application Support/Antigravity",
                "AppData/Local/com.antidebrowser.desktop",
                "AppData/Roaming/com.antidebrowser.desktop",
                "AppData/Local/Google/Chrome",
                "AppData/Local/Chromium",
                "AppData/Local/Microsoft/Edge",
                "AppData/Local/BraveSoftware",
                "AppData/Local/Vivaldi",
                "AppData/Local/Opera Software",
                "AppData/Local/1Password",
                "AppData/Roaming/Opera Software",
                "AppData/Roaming/Mozilla/Firefox",
                "AppData/Roaming/Telegram Desktop",
                "AppData/Roaming/Discord",
                "AppData/Roaming/Slack",
                "AppData/Roaming/1Password",
                "AppData/Roaming/Bitwarden",
                "AppData/Roaming/KeePassXC",
                "AppData/Roaming/rclone",
            ] {
                if norm_has_prefix(rel, sub, true) {
                    return Some("sensitive home directory");
                }
            }
        }
    }
    None
}

fn is_file_input_node(described: &Value) -> bool {
    let Some(node) = described.get("node") else { return false };
    str_field(node, "nodeName").eq_ignore_ascii_case("INPUT")
        && node.get("attributes").and_then(Value::as_array).is_some_and(|a| {
            a.chunks_exact(2).any(|p| p[0].as_str().unwrap_or("").eq_ignore_ascii_case("type") && p[1].as_str().unwrap_or("").eq_ignore_ascii_case("file"))
        })
}

fn format_pending_dialog_banner(d: &DialogInfo) -> String {
    let mut lines = vec!["[PENDING JAVASCRIPT DIALOG]".into(), format!("Type: {}", d.dialog_type), format!("Message: {}", d.message)];
    if !d.default_prompt.is_empty() { lines.push(format!("Default prompt: {}", d.default_prompt)); }
    if !d.url.is_empty() { lines.push(format!("URL: {}", d.url)); }
    lines.push("Call browser_handle_dialog(accept=true|false, prompt_text=...) to dismiss this dialog.".into());
    lines.join("\n")
}

pub(crate) fn parse_dialog_opening_event(msg: &Value) -> DialogInfo {
    DialogInfo {
        dialog_type: ptr_str(msg, "/params/type").unwrap_or("alert").into(),
        message: ptr_str(msg, "/params/message").unwrap_or("").into(),
        default_prompt: ptr_str(msg, "/params/defaultPrompt").unwrap_or("").into(),
        url: ptr_str(msg, "/params/url").unwrap_or("").into(),
        has_browser_handler: msg.pointer("/params/hasBrowserHandler").and_then(Value::as_bool).unwrap_or(false),
    }
}

pub(crate) fn parse_network_request_event(msg: &Value) -> Option<NetworkRequestEntry> {
    Some(NetworkRequestEntry {
        request_id: ptr_str(msg, "/params/requestId")?.into(),
        url: sanitize_network_url(ptr_str(msg, "/params/request/url").unwrap_or("")),
        method: ptr_str(msg, "/params/request/method").unwrap_or("GET").into(),
        status: None,
        resource_type: ptr_str(msg, "/params/type").map(str::to_owned),
        mime_type: None,
        failed: false,
        error_text: None,
        timestamp: msg.pointer("/params/wallTime").and_then(Value::as_f64).or_else(|| msg.pointer("/params/timestamp").and_then(Value::as_f64)),
    })
}

pub(crate) fn record_network_request(buf: &mut VecDeque<NetworkRequestEntry>, entry: NetworkRequestEntry) {
    if let Some(ex) = buf.iter_mut().find(|e| e.request_id == entry.request_id) {
        ex.url = entry.url;
        ex.method = entry.method;
        if entry.resource_type.is_some() { ex.resource_type = entry.resource_type; }
        if entry.timestamp.is_some() { ex.timestamp = entry.timestamp; }
        return;
    }
    push_ring(buf, MAX_NETWORK_ENTRIES, entry);
}

pub(crate) fn apply_network_response_event(buf: &mut VecDeque<NetworkRequestEntry>, msg: &Value) {
    let Some(req_id) = ptr_str(msg, "/params/requestId") else { return };
    let status = msg.pointer("/params/response/status").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok());
    let mime_type = ptr_str(msg, "/params/response/mimeType").map(str::to_owned);
    let resource_type = ptr_str(msg, "/params/type").map(str::to_owned);
    if let Some(ex) = buf.iter_mut().find(|e| e.request_id == req_id) {
        ex.status = status;
        if mime_type.is_some() { ex.mime_type = mime_type; }
        if resource_type.is_some() { ex.resource_type = resource_type; }
        return;
    }
    push_ring(buf, MAX_NETWORK_ENTRIES, NetworkRequestEntry {
        request_id: req_id.into(), url: sanitize_network_url(ptr_str(msg, "/params/response/url").unwrap_or("")),
        method: "GET".into(), status, resource_type, mime_type, failed: false, error_text: None,
        timestamp: msg.pointer("/params/timestamp").and_then(Value::as_f64),
    });
}

pub(crate) fn apply_network_failed_event(buf: &mut VecDeque<NetworkRequestEntry>, msg: &Value) {
    let Some(req_id) = ptr_str(msg, "/params/requestId") else { return };
    if let Some(ex) = buf.iter_mut().find(|e| e.request_id == req_id) {
        ex.failed = true;
        ex.error_text = Some(ptr_str(msg, "/params/errorText").unwrap_or("request failed").into());
    }
}

fn format_console_args(args: Option<&Value>) -> String {
    args.and_then(Value::as_array).map(|arr| {
        arr.iter().map(|a| {
            if let Some(v) = a.get("value") { v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()) }
            else if let Some(d) = a.get("description").and_then(Value::as_str) { d.to_owned() }
            else if let Some(t) = a.get("type").and_then(Value::as_str) { format!("[{t}]") }
            else { a.to_string() }
        }).collect::<Vec<_>>().join(" ")
    }).unwrap_or_default()
}

fn format_exception_details(exc: &Value) -> String {
    ptr_str(exc, "/exception/description")
        .or_else(|| exc.get("text").and_then(Value::as_str))
        .map(str::to_owned)
        .unwrap_or_else(|| exc.to_string())
}

struct KeyDescriptor { key: String, code: String, key_code: i32, text: Option<String> }

fn parse_key_modifiers(spec: &str) -> (i32, &str) {
    if !spec.contains('+') || spec == "+" { return (0, spec); }
    let parts: Vec<&str> = spec.split('+').collect();
    let mods = parts[..parts.len().saturating_sub(1)].iter().fold(0, |acc, p| match p.trim().to_ascii_lowercase().as_str() {
        "alt" | "option" => acc | 1, "ctrl" | "control" => acc | 2,
        "meta" | "cmd" | "command" | "super" => acc | 4, "shift" => acc | 8, _ => acc,
    });
    (mods, parts.last().copied().unwrap_or(spec))
}

fn resolve_ascii_char_key(ch: char) -> Option<(String, i32, i32)> {
    match ch {
        'a'..='z' => {
            let up = ch.to_ascii_uppercase();
            Some((format!("Key{up}"), up as i32, 0))
        }
        'A'..='Z' => Some((format!("Key{ch}"), ch as i32, 8)),
        '0'..='9' => Some((format!("Digit{ch}"), ch as i32, 0)),
        ' ' => Some(("Space".into(), 32, 0)),
        '`' => Some(("Backquote".into(), 192, 0)),
        '-' => Some(("Minus".into(), 189, 0)),
        '=' => Some(("Equal".into(), 187, 0)),
        '[' => Some(("BracketLeft".into(), 219, 0)),
        ']' => Some(("BracketRight".into(), 221, 0)),
        '\\' => Some(("Backslash".into(), 220, 0)),
        ';' => Some(("Semicolon".into(), 186, 0)),
        '\'' => Some(("Quote".into(), 222, 0)),
        ',' => Some(("Comma".into(), 188, 0)),
        '.' => Some(("Period".into(), 190, 0)),
        '/' => Some(("Slash".into(), 191, 0)),
        '!' => Some(("Digit1".into(), b'1' as i32, 8)),
        '@' => Some(("Digit2".into(), b'2' as i32, 8)),
        '#' => Some(("Digit3".into(), b'3' as i32, 8)),
        '$' => Some(("Digit4".into(), b'4' as i32, 8)),
        '%' => Some(("Digit5".into(), b'5' as i32, 8)),
        '^' => Some(("Digit6".into(), b'6' as i32, 8)),
        '&' => Some(("Digit7".into(), b'7' as i32, 8)),
        '*' => Some(("Digit8".into(), b'8' as i32, 8)),
        '(' => Some(("Digit9".into(), b'9' as i32, 8)),
        ')' => Some(("Digit0".into(), b'0' as i32, 8)),
        '~' => Some(("Backquote".into(), 192, 8)),
        '_' => Some(("Minus".into(), 189, 8)),
        '+' => Some(("Equal".into(), 187, 8)),
        '{' => Some(("BracketLeft".into(), 219, 8)),
        '}' => Some(("BracketRight".into(), 221, 8)),
        '|' => Some(("Backslash".into(), 220, 8)),
        ':' => Some(("Semicolon".into(), 186, 8)),
        '"' => Some(("Quote".into(), 222, 8)),
        '<' => Some(("Comma".into(), 188, 8)),
        '>' => Some(("Period".into(), 190, 8)),
        '?' => Some(("Slash".into(), 191, 8)),
        _ => None,
    }
}

fn resolve_char_key_event(ch: char) -> Option<(KeyDescriptor, i32)> {
    let (code, key_code, modifiers) = resolve_ascii_char_key(ch)?;
    let s = ch.to_string();
    Some((KeyDescriptor { key: s.clone(), code, key_code, text: Some(s) }, modifiers))
}

fn resolve_key_descriptor(key: &str) -> KeyDescriptor {
    let table: &[(&[&str], &str, &str, i32, Option<&str>)] = &[
        (&["Enter", "Return"], "Enter", "Enter", 13, Some("\r")),
        (&["Tab"], "Tab", "Tab", 9, None), (&["Escape", "Esc"], "Escape", "Escape", 27, None),
        (&["Backspace"], "Backspace", "Backspace", 8, None), (&["Delete"], "Delete", "Delete", 46, None),
        (&["ArrowDown"], "ArrowDown", "ArrowDown", 40, None), (&["ArrowUp"], "ArrowUp", "ArrowUp", 38, None),
        (&["ArrowLeft"], "ArrowLeft", "ArrowLeft", 37, None), (&["ArrowRight"], "ArrowRight", "ArrowRight", 39, None),
        (&["Home"], "Home", "Home", 36, None), (&["End"], "End", "End", 35, None),
        (&["PageUp"], "PageUp", "PageUp", 33, None), (&["PageDown"], "PageDown", "PageDown", 34, None),
        (&["Space", " "], " ", "Space", 32, Some(" ")),
    ];
    if let Some(&(_, k, c, kc, t)) = table.iter().find(|(aliases, ..)| aliases.contains(&key)) {
        return KeyDescriptor { key: k.into(), code: c.into(), key_code: kc, text: t.map(str::to_owned) };
    }
    if let Some(ch) = key.chars().next().filter(|_| key.chars().count() == 1) {
        if let Some((code, key_code, _)) = resolve_ascii_char_key(ch) {
            return KeyDescriptor { key: key.into(), code, key_code, text: Some(key.into()) };
        }
        return KeyDescriptor { key: key.into(), code: String::new(), key_code: 0, text: Some(key.into()) };
    }
    KeyDescriptor { key: key.into(), code: key.into(), key_code: 0, text: None }
}

const QUERY_SELECTOR_DEEP_JS: &str = r#"const querySelectorDeep = (sel, root = document, visited = new Set()) => {
    if (!root || !sel || visited.has(root)) return null;
    visited.add(root);
    try { const d = root.querySelector(sel); if (d) return d; } catch (e) { if (e && e.name === 'SyntaxError') throw e; return null; }
    for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) { const f = querySelectorDeep(sel, node.shadowRoot, visited); if (f) return f; }
        if (node.tagName && node.tagName.toLowerCase() === 'iframe') {
            try { const fdoc = node.contentDocument; if (fdoc) { const f = querySelectorDeep(sel, fdoc, visited); if (f) return f; } } catch (_) {}
        }
    }
    return null;
};"#;

const QUERY_SELECTOR_ALL_DEEP_JS: &str = r#"const querySelectorAllDeep = (sel, root = document, out = [], visited = new Set()) => {
    if (!root || !sel || visited.has(root)) return out;
    visited.add(root);
    try { for (const d of root.querySelectorAll(sel)) out.push(d); } catch (e) { if (e && e.name === 'SyntaxError') throw e; return out; }
    for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) querySelectorAllDeep(sel, node.shadowRoot, out, visited);
        if (node.tagName && node.tagName.toLowerCase() === 'iframe') {
            try { const fdoc = node.contentDocument; if (fdoc) querySelectorAllDeep(sel, fdoc, out, visited); } catch (_) {}
        }
    }
    return out;
};"#;

const RESOLVE_TARGET_JS: &str = r#"const resolveTarget = (spec) => {
    if (!spec) return null;
    if (spec.ref) {
        const map = globalThis.__adbRefs;
        if (!(map instanceof Map)) return null;
        const el = map.get(spec.ref) || null;
        return (el && el.isConnected) ? el : null;
    }
    if (spec.selector) return querySelectorDeep(spec.selector);
    return null;
};"#;

const JS_DOM_HELPERS: &str = r#"const normText = (s) => (s || '').replace(/\s+/g, ' ').trim();
const getFrameChain = (el) => {
    const chain = [];
    let doc = el && el.ownerDocument;
    let guard = 0;
    while (doc && doc !== document && guard++ < 16) {
        let frameEl = null;
        try { frameEl = doc.defaultView && doc.defaultView.frameElement; } catch (_) { break; }
        if (!frameEl) break;
        chain.push(frameEl);
        doc = frameEl.ownerDocument;
    }
    return chain;
};
const getViewportRect = (el) => {
    let r = el && el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    if (!r || (r.width === 0 && r.height === 0)) {
        for (const cr of (el && el.getClientRects ? el.getClientRects() : [])) {
            if (cr.width > 0 && cr.height > 0) { r = cr; break; }
        }
    }
    if (!r || (r.width === 0 && r.height === 0)) return null;
    let left = r.left, top = r.top, width = r.width, height = r.height;
    for (const frameEl of getFrameChain(el)) {
        const fr = frameEl.getBoundingClientRect();
        const fwin = (frameEl.ownerDocument && frameEl.ownerDocument.defaultView) || window;
        const cs = fwin.getComputedStyle ? fwin.getComputedStyle(frameEl) : null;
        const borderL = (frameEl.clientLeft || 0) || (cs ? (parseFloat(cs.borderLeftWidth) || 0) : 0);
        const borderT = (frameEl.clientTop || 0) || (cs ? (parseFloat(cs.borderTopWidth) || 0) : 0);
        const padL = cs ? (parseFloat(cs.paddingLeft) || 0) : 0;
        const padT = cs ? (parseFloat(cs.paddingTop) || 0) : 0;
        const rawSx = frameEl.offsetWidth > 0 ? (fr.width / frameEl.offsetWidth) : 1;
        const rawSy = frameEl.offsetHeight > 0 ? (fr.height / frameEl.offsetHeight) : 1;
        const sx = (Number.isFinite(rawSx) && rawSx > 0) ? rawSx : 1;
        const sy = (Number.isFinite(rawSy) && rawSy > 0) ? rawSy : 1;
        left = fr.left + (borderL + padL + left) * sx;
        top = fr.top + (borderT + padT + top) * sy;
        width *= sx;
        height *= sy;
    }
    return { left, top, width, height };
};
const hasTextDeep = (needle, root = document, visited = new Set()) => {
    if (!root || !needle || visited.has(root)) return false;
    visited.add(root);
    const body = root.body || root;
    const txt = body ? (body.innerText || body.textContent || '') : '';
    if (txt.includes(needle)) return true;
    for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot && hasTextDeep(needle, node.shadowRoot, visited)) return true;
        if (node.tagName && node.tagName.toLowerCase() === 'iframe') {
            try {
                const fdoc = node.contentDocument;
                if (fdoc && hasTextDeep(needle, fdoc, visited)) return true;
            } catch (_) {}
        }
    }
    return false;
};
const getDeepActiveElement = () => {
    let cur = document.activeElement;
    let guard = 0;
    while (cur && guard++ < 16) {
        if (cur.shadowRoot && cur.shadowRoot.activeElement) { cur = cur.shadowRoot.activeElement; continue; }
        if (cur.tagName && cur.tagName.toLowerCase() === 'iframe') {
            try {
                const fdoc = cur.contentDocument;
                if (fdoc && fdoc.activeElement && fdoc.activeElement !== cur) { cur = fdoc.activeElement; continue; }
            } catch (_) {}
        }
        break;
    }
    return cur;
};
const scrollCenter = (el) => {
    for (const frameEl of getFrameChain(el).reverse()) {
        try { frameEl.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch (_) {}
    }
    try { el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch (_) { try { el.scrollIntoView(); } catch (_) {} }
};
const setVal = (el, v) => {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const tag = el.tagName ? el.tagName.toLowerCase() : '';
    if (tag === 'textarea' || tag === 'input') {
        const ctor = tag === 'textarea' ? win.HTMLTextAreaElement : win.HTMLInputElement;
        const s = ctor && ctor.prototype ? Object.getOwnPropertyDescriptor(ctor.prototype, 'value')?.set : null;
        if (s) s.call(el, v); else el.value = v;
    } else if (el.isContentEditable) el.textContent = v;
    else if ('value' in el) el.value = v;
};
const setChecked = (el, c) => {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const s = win.HTMLInputElement && win.HTMLInputElement.prototype ? Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, 'checked')?.set : null;
    if (s) s.call(el, c); else el.checked = c;
};
const fireEv = (el) => {
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
};
const findOpt = (opts, w) => opts.findIndex((o) => o.value === w || normText(o.text) === normText(w) || normText(o.label) === normText(w));"#;

const SNAPSHOT_JS: &str = r#"(startRefId) => {
    const MAX_LINES = 220, MAX_TEXT_LEN = 180;
    const refMap = new Map();
    globalThis.__adbRefs = refMap;
    const prevWorld = (typeof globalThis.__adbNextRefId === 'number' && Number.isFinite(globalThis.__adbNextRefId) && globalThis.__adbNextRefId >= 1)
        ? Math.floor(globalThis.__adbNextRefId)
        : 1;
    const fromHost = (typeof startRefId === 'number' && Number.isFinite(startRefId) && startRefId >= 1)
        ? Math.floor(startRefId)
        : 1;
    let nextRefId = Math.max(prevWorld, fromHost);
    let refsAdded = 0;
    const shadowAncestors = new WeakSet();
    const markShadowAncestors = (host) => { for (let c = host; c; c = c.parentElement || (c.getRootNode && c.getRootNode().host) || null) shadowAncestors.add(c); };
    const scannedDocs = new WeakSet();
    const scanShadowHosts = (root) => {
        if (!root || scannedDocs.has(root)) return;
        scannedDocs.add(root);
        for (const n of root.querySelectorAll('*')) {
            if (n.shadowRoot) { markShadowAncestors(n); scanShadowHosts(n.shadowRoot); }
            if (n.tagName && n.tagName.toLowerCase() === 'iframe') {
                try { const fdoc = n.contentDocument; if (fdoc) scanShadowHosts(fdoc); } catch (_) {}
            }
        }
    };
    scanShadowHosts(document);

    const getWin = (el) => (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
    const clean = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const trunc = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
    const prunesSubtree = (el) => {
        if (!el || el.nodeType !== 1 || el.getAttribute('aria-hidden') === 'true' || el.inert === true) return true;
        const style = getWin(el).getComputedStyle(el);
        return !style || style.display === 'none' || parseFloat(style.opacity) === 0;
    };
    const isSelfVisible = (el) => {
        if (!el || el.nodeType !== 1) return false;
        const style = getWin(el).getComputedStyle(el);
        if (!style || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
        const rect = el.getBoundingClientRect();
        return (rect.width > 0 && rect.height > 0) || (style.display === 'contents' && el.getClientRects().length > 0);
    };
    const isPasswordField = (el) => {
        const t = (el.getAttribute('type') || '').toLowerCase();
        if (t === 'password' || el.getAttribute('data-adb-secret-filled') === '1') return true;
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
        return ac.includes('current-password') || ac.includes('new-password') || ac.includes('cc-number') || ac.includes('cc-csc') || ac.includes('one-time-code');
    };
    const getLabel = (el) => {
        const aria = clean(el.getAttribute('aria-label')); if (aria) return aria;
        const doc = el.ownerDocument || document;
        const rn = el.getRootNode ? el.getRootNode() : doc;
        const lb = el.getAttribute('aria-labelledby');
        if (lb) {
            const p = lb.split(/\s+/).map(id => { const t = (rn?.getElementById?.(id)) || doc.getElementById(id); return t ? clean(t.innerText || t.textContent) : ''; }).filter(Boolean);
            if (p.length) return p.join(' ');
        }
        if (el.id) { try { const s = `label[for="${CSS.escape(el.id)}"]`, l = (rn?.querySelector?.(s)) || doc.querySelector(s); if (l) { const t = clean(l.innerText || l.textContent); if (t) return t; } } catch (_) {} }
        const pl = el.closest('label'); if (pl) { const t = clean(pl.innerText || pl.textContent); if (t) return t; }
        const isSecret = isPasswordField(el);
        return clean(el.getAttribute('placeholder')) || clean(el.getAttribute('title')) || clean(el.getAttribute('alt')) || (isSecret ? '' : clean(el.innerText || el.textContent)) || clean(el.getAttribute('name'));
    };
    const interactiveRole = (el) => {
        const tag = el.tagName.toLowerCase(), role = (el.getAttribute('role') || '').toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'select') return 'combobox';
        if (tag === 'input') {
            const t = (el.getAttribute('type') || 'text').toLowerCase();
            if (t === 'hidden') return null;
            return (t === 'checkbox' || t === 'radio') ? t : ['submit','button','reset'].includes(t) ? 'button' : 'textbox';
        }
        if (el.isContentEditable) return 'textbox';
        return ['button','link','textbox','checkbox','radio','tab','menuitem','switch','combobox','option'].includes(role) ? role : null;
    };

    const title = clean(document.title), url = window.location.href || '';
    const lines = [`Page: ${title || '(untitled)'}`, `URL: ${url}`, '---'];
    const seenTexts = new Set();
    const visitedDocs = new WeakSet();
    visitedDocs.add(document);
    const walk = (root, inHeading = false) => {
        if (!root || lines.length >= MAX_LINES + 3) return;
        for (const el of (root.children || [])) {
            if (lines.length >= MAX_LINES + 3) break;
            const tag = el.tagName.toLowerCase();
            if (['script','style','noscript','template','svg'].includes(tag) || prunesSubtree(el)) continue;
            const vis = isSelfVisible(el);
            if (tag === 'iframe') {
                if (vis) {
                    try {
                        const fdoc = el.contentDocument;
                        if (fdoc && fdoc.body && !visitedDocs.has(fdoc)) {
                            visitedDocs.add(fdoc);
                            walk(fdoc.body, false);
                        }
                    } catch (_) {}
                }
                continue;
            }
            const role = interactiveRole(el);
            if (role && vis) {
                const ref = `e${nextRefId++}`;
                refsAdded++;
                globalThis.__adbNextRefId = nextRefId;
                refMap.set(ref, el);
                const label = trunc(getLabel(el), MAX_TEXT_LEN), extras = [];
                if (tag === 'input' || tag === 'textarea') {
                    const t = (el.getAttribute('type') || 'text').toLowerCase();
                    const isSecret = isPasswordField(el);
                    if (t === 'checkbox' || t === 'radio') extras.push(el.checked ? 'checked' : 'unchecked');
                    else if (isSecret) extras.push(`value=${el.value ? '"••••"' : '""'}`);
                    else if (typeof el.value === 'string' && el.value.length > 0) extras.push(`value=${JSON.stringify(trunc(el.value, 80))}`);
                } else if (tag === 'select') {
                    const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
                    if (opt) extras.push(`selected=${JSON.stringify(clean(opt.text))}`);
                } else if (tag === 'a') { const href = clean(el.getAttribute('href')); if (href) extras.push(`href=${JSON.stringify(trunc(href, 100))}`); }
                if (el.disabled) extras.push('disabled');
                lines.push(`- ${role}${label ? ` ${JSON.stringify(label)}` : ''} [ref=${ref}]${extras.length ? ` (${extras.join(', ')})` : ''}`);
                continue;
            }
            if (/^h[1-6]$/.test(tag) && vis) {
                const h = trunc(clean(el.innerText || el.textContent), MAX_TEXT_LEN);
                if (h) { lines.push(`- heading ${JSON.stringify(h)} [level=${tag[1]}]`); seenTexts.add(h); }
                if (el.shadowRoot) walk(el.shadowRoot, true);
                walk(el, true);
                continue;
            }
            if (!inHeading && vis && !el.shadowRoot && !shadowAncestors.has(el) && ['p','li','span','div','label','td','th','strong','em','pre','code','article','section'].includes(tag)
                && !el.querySelector('iframe,a[href],button,input,textarea,select,[contenteditable],[role="button"],[role="link"],[role="textbox"],[role="tab"],[role="switch"],[role="combobox"],[role="menuitem"],[role="checkbox"],[role="radio"],[role="option"]')) {
                const dt = trunc(clean(el.innerText || el.textContent), MAX_TEXT_LEN);
                if (dt && !seenTexts.has(dt)) { lines.push(`- text ${JSON.stringify(dt)}`); seenTexts.add(dt); continue; }
            }
            if (el.shadowRoot) walk(el.shadowRoot, inHeading);
            walk(el, inHeading);
        }
    };
    if (document.body) walk(document.body);
    globalThis.__adbNextRefId = nextRefId;
    return { url, title, refsCount: refsAdded, nextRefId, snapshot: lines.join('\n') };
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    #[test]
    fn scoped_focus_guard_nested_and_independent_targets() {
        let mut tracker = FocusDepthTracker::new();
        let events = RefCell::new(Vec::new());
        {
            let _g = ScopedFocusGuard::enter(&mut tracker, "session-1", |e| events.borrow_mut().push(e));
            assert_eq!(*events.borrow(), vec![true]);
        }
        assert_eq!((events.borrow().clone(), tracker.depth("session-1")), (vec![true, false], 0));
        assert!(tracker.acquire("session-1") && !tracker.acquire("session-1") && tracker.depth("session-1") == 2);
        assert!(!tracker.release("session-1") && tracker.release("session-1") && tracker.depth("session-1") == 0);
        assert!(tracker.acquire("s1") && tracker.acquire("s2") && tracker.release("s1"));
        assert_eq!((tracker.depth("s1"), tracker.depth("s2")), (0, 1));
        assert!(tracker.release("s2") && tracker.depth("s2") == 0);
    }

    #[tokio::test]
    async fn run_with_scoped_focus_guarantees_disable_on_nested_and_error() {
        let tracker = Mutex::new(FocusDepthTracker::new());
        let events = Arc::new(Mutex::new(Vec::<bool>::new()));
        let push = |ev: Arc<Mutex<Vec<bool>>>| move |b: bool| {
            let ev = ev.clone();
            async move { ev.lock().unwrap().push(b); Ok(()) }
        };
        let res: Result<&str, &str> = run_with_scoped_focus(&tracker, "s-nest", push(events.clone()), async {
            assert_eq!(tracker.lock().unwrap().depth("s-nest"), 1);
            run_with_scoped_focus(&tracker, "s-nest", push(events.clone()), async {
                assert_eq!(tracker.lock().unwrap().depth("s-nest"), 2);
                Ok("nested_ok")
            }).await
        }).await;
        assert_eq!((res, events.lock().unwrap().clone(), tracker.lock().unwrap().depth("s-nest")), (Ok("nested_ok"), vec![true, false], 0));

        events.lock().unwrap().clear();
        let err: Result<(), &str> = run_with_scoped_focus(&tracker, "s-err", push(events.clone()), async { Err("boom") }).await;
        assert_eq!((err, events.lock().unwrap().clone(), tracker.lock().unwrap().depth("s-err")), (Err("boom"), vec![true, false], 0));
    }

    #[test]
    fn cdp_invariants_selectors_uploads_and_snapshot_helpers() {
        let src = include_str!("cdp_session.rs");
        assert!(!src.contains(concat!("\"Page.", "bringToFront\"")));
        assert!(!src.contains(concat!("\"Target.", "activateTarget\"")));
        assert!(!src.contains(concat!("data-adb", "-ref")), "cdp_session.rs must not reference DOM ref attributes");

        assert_eq!(resolve_element_target(Some("e5"), None).unwrap(), ElementTarget::Ref("e5".into()));
        assert_eq!(resolve_element_target(Some("[ref=e12]"), None).unwrap(), ElementTarget::Ref("e12".into()));
        assert_eq!(resolve_element_target(None, Some("#submit-btn")).unwrap(), ElementTarget::Selector("#submit-btn".into()));
        assert!(resolve_element_target(None, None).is_err() && resolve_element_target(Some("e1\"; alert(1)"), None).is_err());

        assert!(validate_upload_paths(&[]).is_err() && validate_upload_paths(&["".into()]).is_err());
        let missing = std::env::temp_dir().join(format!("adb-missing-{}", uuid::Uuid::new_v4()));
        assert!(validate_upload_paths(&[missing.to_string_lossy().into_owned()]).unwrap_err().to_string().contains("does not exist"));
        assert!(validate_upload_paths(&[std::env::temp_dir().to_string_lossy().into_owned()]).unwrap_err().to_string().contains("not a regular file"));
        let tmp = std::env::temp_dir().join(format!("adb-upload-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, b"hello").unwrap();
        assert_eq!(validate_upload_paths(&[tmp.to_string_lossy().into_owned()]).unwrap().len(), 1);
        let _ = std::fs::remove_file(&tmp);

        for needle in ["prunesSubtree", "isSelfVisible", "el.inert === true", "style.display === 'contents'", "el.shadowRoot", "globalThis.__adbRefs", "scanShadowHosts"] {
            assert!(SNAPSHOT_JS.contains(needle), "SNAPSHOT_JS missing {needle}");
        }
        assert!(!SNAPSHOT_JS.contains("setAttribute"), "SNAPSHOT_JS must never mutate DOM attributes");
        assert!(QUERY_SELECTOR_DEEP_JS.contains("querySelectorDeep") && QUERY_SELECTOR_DEEP_JS.contains("node.shadowRoot"));
    }

    #[test]
    fn network_ring_buffer_caps_at_200_and_never_stores_secret_headers_or_bodies() {
        let mut buf = VecDeque::new();
        for i in 0..250 {
            record_network_request(&mut buf, parse_network_request_event(&json!({
                "method": "Network.requestWillBeSent", "sessionId": "S1",
                "params": { "requestId": format!("req-{i}"), "type": "XHR", "wallTime": i as f64,
                    "request": { "url": format!("https://api.example.com/item/{i}"), "method": "POST",
                        "headers": { "Authorization": "Bearer SUPER_SECRET_TOKEN_XYZ", "Cookie": "sessionid=TOP_SECRET_COOKIE_999" },
                        "postData": "{\"password\":\"TOP_SECRET_BODY_PASSWORD\"}" } }
            })).unwrap());
            apply_network_response_event(&mut buf, &json!({
                "method": "Network.responseReceived", "sessionId": "S1",
                "params": { "requestId": format!("req-{i}"), "type": "XHR",
                    "response": { "url": format!("https://api.example.com/item/{i}"), "status": 200, "mimeType": "application/json", "headers": { "Set-Cookie": "auth=RESPONSE_SECRET_COOKIE" } } }
            }));
        }
        assert_eq!((buf.len(), buf.front().unwrap().request_id.as_str(), buf.back().unwrap().request_id.as_str(), buf.back().unwrap().status), (200, "req-50", "req-249", Some(200)));
        let s = serde_json::to_string(&buf).unwrap();
        for secret in ["SUPER_SECRET_TOKEN_XYZ", "TOP_SECRET_COOKIE_999", "TOP_SECRET_BODY_PASSWORD", "RESPONSE_SECRET_COOKIE", "Authorization", "Cookie"] {
            assert!(!s.contains(secret));
        }
    }

    #[tokio::test]
    async fn navigate_waits_for_load_event_when_old_page_is_complete_and_exits_fast_on_hash() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};
        let cdp = FakeCdp::start(FakeCdpOptions {
            navigation_delay_ms: 350,
            stay_complete_during_nav: true,
            ..Default::default()
        }).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let res = session.navigate("https://fake.test/new-page", Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(res.title, "New", "must wait for Page.loadEventFired instead of exiting at 120ms on old complete readyState");

        let t0 = Instant::now();
        let hash_res = session.navigate("https://fake.test/new-page#section2", Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(hash_res.url, "https://fake.test/new-page#section2");
        assert!(t0.elapsed() < Duration::from_millis(250), "hash-only navigation without loaderId should settle quickly");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn navigate_and_new_tab_enforce_allowed_url_schemes() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();

        for bad in ["file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "chrome://settings", "view-source:https://example.com"] {
            assert!(session.navigate(bad, Some(Duration::from_secs(2))).await.is_err(), "navigate must reject {bad}");
            assert!(session.new_tab(Some(bad), false).await.is_err(), "new_tab must reject {bad}");
        }
        assert!(session.navigate("https://example.com", Some(Duration::from_secs(2))).await.is_ok());
        assert!(session.navigate("about:blank", Some(Duration::from_secs(2))).await.is_ok());
        assert!(session.new_tab(Some("about:blank"), false).await.is_ok());
        assert!(session.new_tab(Some("chrome://newtab"), false).await.is_ok());
        session.disconnect().await;
    }

    #[test]
    fn network_requests_strip_query_values_and_fragments() {
        let mut buf = VecDeque::new();
        let entry = parse_network_request_event(&json!({
            "method": "Network.requestWillBeSent", "sessionId": "S1",
            "params": {
                "requestId": "req-oauth", "type": "Document", "wallTime": 1.0,
                "request": { "url": "https://app.example.com/callback?access_token=secret123&state=xyz#id_token=abc", "method": "GET" }
            }
        })).unwrap();
        record_network_request(&mut buf, entry);
        apply_network_response_event(&mut buf, &json!({
            "method": "Network.responseReceived", "sessionId": "S1",
            "params": {
                "requestId": "req-resp-only", "type": "XHR",
                "response": { "url": "https://api.example.com/reset?token=resp_secret#frag_secret", "status": 200, "mimeType": "application/json" }
            }
        }));
        let serialized = serde_json::to_string(&buf).unwrap();
        for leaked in ["secret123", "id_token", "abc", "resp_secret", "frag_secret"] {
            assert!(!serialized.contains(leaked), "network log leaked '{leaked}' in {serialized}");
        }
        assert!(buf[0].url.starts_with("https://app.example.com/callback"));
        assert!(buf[1].url.starts_with("https://api.example.com/reset"));
    }

    #[test]
    fn snapshot_js_masks_secret_filled_walks_headings_and_all_interactive_roles() {
        assert!(SNAPSHOT_JS.contains("data-adb-secret-filled"), "SNAPSHOT_JS must mask data-adb-secret-filled");
        assert!(SNAPSHOT_JS.contains("••••"), "SNAPSHOT_JS must mask secret values with ••••");
        for role_sel in [
            "[contenteditable]",
            "[role=\"tab\"]",
            "[role=\"switch\"]",
            "[role=\"combobox\"]",
            "[role=\"menuitem\"]",
            "[role=\"checkbox\"]",
            "[role=\"radio\"]",
            "[role=\"option\"]",
        ] {
            assert!(SNAPSHOT_JS.contains(role_sel), "SNAPSHOT_JS leaf-text exclusion missing {role_sel}");
        }
        // Heading block must not blindly skip children with an unconditional continue before descending.
        let heading_idx = SNAPSHOT_JS.find("/^h[1-6]$/").expect("heading branch");
        let heading_slice = &SNAPSHOT_JS[heading_idx..heading_idx + 340];
        assert!(heading_slice.contains("walk(el, true)"), "heading branch must descend into interactive descendants: {heading_slice}");
    }

    #[test]
    fn validate_upload_paths_blocks_db_and_runtime_files_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("adb-upload-sec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("antidebrowser.sqlite");
        let wal = dir.join("antidebrowser.sqlite-wal");
        let runtime = dir.join("agent-runtime.json");
        let normal = dir.join("report.pdf");
        for f in [&db, &wal, &runtime, &normal] { std::fs::write(f, b"x").unwrap(); }

        for forbidden in [&db, &wal, &runtime] {
            assert!(
                validate_upload_paths(&[forbidden.to_string_lossy().into_owned()]).is_err(),
                "must block {}", forbidden.display()
            );
        }
        assert!(validate_upload_paths(&[normal.to_string_lossy().into_owned()]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn closed_active_tab_clears_state_and_allows_recovery() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        let t2 = session.new_tab(Some("about:blank"), false).await.unwrap().target_id;
        assert_eq!(session.active_target_id(), Some(t2.as_str()));
        assert!(session.owned_tab_ids().contains(&t2));

        // External close without Target.targetDestroyed event.
        cdp.kill_target_with_error(&t2, "Session with given id not found");
        assert!(session.evaluate("1+1").await.is_err());
        assert_eq!(session.active_target_id(), None, "dead active_target_id must be cleared");
        assert!(!session.owned_tab_ids().contains(&t2), "dead tab must be removed from owned_tab_ids");

        // Subsequent commands recover cleanly without getting stuck on dead T2.
        let tabs = session.list_tabs().await.unwrap();
        assert_eq!(tabs.len(), 1);
        let t3 = session.new_tab(Some("about:blank"), false).await.unwrap().target_id;
        assert_ne!(t3, t2);
        assert!(session.evaluate("1+1").await.is_ok());
        session.disconnect().await;
    }

    #[tokio::test]
    async fn file_upload_auto_finds_shadow_root_file_input() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};
        let cdp = FakeCdp::start(FakeCdpOptions { shadow_only_file_input: true, ..Default::default() }).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        let tmp = std::env::temp_dir().join(format!("adb-shadow-up-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, b"hi").unwrap();
        let res = session.file_upload(&[tmp.to_string_lossy().into_owned()], None, None).await.unwrap();
        assert_eq!(res["uploaded"], true);
        let set_cmd = cdp.commands().into_iter().find(|c| c["method"] == "DOM.setFileInputFiles").unwrap();
        assert_eq!(set_cmd["params"]["backendNodeId"], 99);
        assert!(set_cmd["params"].get("nodeId").is_none());
        let _ = std::fs::remove_file(&tmp);
        session.disconnect().await;
    }

    #[test]
    fn upload_path_guard_blocks_all_sensitive_roots_and_symlinks_but_allows_user_files() {
        let root = std::env::temp_dir().join(format!("adb-upload-roots-{}", uuid::Uuid::new_v4()));
        let fake_home = root.join("home");
        let fake_data = root.join("app-data");
        let downloads = fake_home.join("Downloads");
        let desktop = fake_home.join("Desktop");
        let documents = fake_home.join("Documents");

        let sensitive_files = [
            fake_home.join(".ssh/id_ed25519"),
            fake_home.join(".aws/credentials"),
            fake_home.join(".gnupg/secring.gpg"),
            fake_home.join(".kube/config"),
            fake_home.join(".codex/secrets/token.txt"),
            fake_home.join(".claude/settings.json"),
            fake_home.join(".claude.json"),
            fake_home.join(".claude-second/auth.json"),
            fake_home.join(".claude-closerouter/auth.json"),
            fake_home.join(".claude-edu/auth.json"),
            fake_home.join(".claudeam/auth.json"),
            fake_home.join(".gemini/oauth.json"),
            fake_home.join(".config/rclone/rclone.conf"),
            fake_home.join(".config/gh/hosts.yml"),
            fake_home.join(".netrc"),
            fake_home.join(".env"),
            fake_home.join("Library/Keychains/login.keychain-db"),
            fake_home.join("Library/Cookies/Cookies.binarycookies"),
            fake_home.join("Library/Application Support/com.antidebrowser.desktop/prefs.json"),
            fake_data.join("any-profile-file.txt"),
        ];
        for f in &sensitive_files {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"secret").unwrap();
            let res = validate_upload_paths_with_roots(
                &[f.to_string_lossy().into_owned()],
                Some(&fake_home),
                std::slice::from_ref(&fake_data),
            );
            assert!(res.is_err(), "must reject sensitive file {}", f.display());
        }

        // Symlink inside Downloads pointing to ~/.ssh/id_ed25519 must be blocked after canonicalize.
        std::fs::create_dir_all(&downloads).unwrap();
        #[cfg(unix)]
        {
            let link = downloads.join("innocent.txt");
            std::os::unix::fs::symlink(&sensitive_files[0], &link).unwrap();
            assert!(
                validate_upload_paths_with_roots(
                    &[link.to_string_lossy().into_owned()],
                    Some(&fake_home),
                    std::slice::from_ref(&fake_data),
                ).is_err(),
                "must reject symlink escaping into .ssh"
            );
        }

        // Pure path checks for system directories (no real host files touched).
        for sys in ["/etc/passwd", "/private/etc/hosts", "/var/db/dslocal/nodes/Default/users/root.plist", "/private/var/db/x"] {
            assert!(is_forbidden_upload_path(Path::new(sys), Some(&fake_home), std::slice::from_ref(&fake_data)).is_some(), "must reject {sys}");
        }

        // Normal user directories must be allowed.
        for ok_file in [downloads.join("photo.png"), desktop.join("doc.pdf"), documents.join("notes.txt")] {
            std::fs::create_dir_all(ok_file.parent().unwrap()).unwrap();
            std::fs::write(&ok_file, b"ok").unwrap();
            assert!(
                validate_upload_paths_with_roots(
                    &[ok_file.to_string_lossy().into_owned()],
                    Some(&fake_home),
                    std::slice::from_ref(&fake_data),
                ).is_ok(),
                "must allow normal file {}", ok_file.display()
            );
        }
        assert!(is_forbidden_upload_path(Path::new("/Volumes/Work/file.png"), Some(&fake_home), std::slice::from_ref(&fake_data)).is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn send_command_and_pong_respect_deadline_timeout() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await {
                    let _ = ws.send(Message::Ping(vec![1, 2, 3].into())).await;
                    // Never reply to the command; keep socket open until client times out.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        });

        let mut session = CdpBrowserSession::connect(&format!("ws://127.0.0.1:{port}/devtools/browser/hang"), None).await.unwrap();
        let t0 = Instant::now();
        let err = session.send_command("Target.getTargets", json!({}), None, Duration::from_millis(120)).await;
        assert!(matches!(err, Err(CdpSessionError::Timeout(_))), "expected timeout, got {err:?}");
        assert!(t0.elapsed() < Duration::from_secs(1));
        session.disconnect().await;
        server.abort();
    }

    #[test]
    fn upload_path_guard_blocks_other_browsers_and_extra_secrets() {
        let root = std::env::temp_dir().join(format!("adb-upload-r2-{}", uuid::Uuid::new_v4()));
        let fake_home = root.join("home");
        let fake_data = root.join("app-data");
        let extra_sensitive = [
            fake_home.join("Library/Application Support/Google/Chrome/Default/Login Data"),
            fake_home.join("Library/Application Support/Google/Chrome Beta/Default/Cookies"),
            fake_home.join("Library/Application Support/Google/Chrome Canary/Default/Login Data"),
            fake_home.join("Library/Application Support/Chromium/Default/Cookies"),
            fake_home.join("Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data"),
            fake_home.join("Library/Application Support/Microsoft Edge/Default/Cookies"),
            fake_home.join("Library/Application Support/Vivaldi/Default/Cookies"),
            fake_home.join("Library/Application Support/Arc/User Data/Default/Cookies"),
            fake_home.join("Library/Application Support/Opera/Cookies"),
            fake_home.join("Library/Application Support/com.operasoftware.Opera/Cookies"),
            fake_home.join("Library/Application Support/Firefox/Profiles/p1/logins.json"),
            fake_home.join("Library/Application Support/Mozilla/Firefox/profiles.ini"),
            fake_home.join("Library/Application Support/Safari/LocalStorage"),
            fake_home.join("Library/Safari/Bookmarks.plist"),
            fake_home.join(".git-credentials"),
            fake_home.join(".npmrc"),
            fake_home.join(".pypirc"),
            fake_home.join(".docker/config.json"),
            fake_home.join(".dsh/config"),
            fake_home.join(".config/gcloud/credentials.db"),
            fake_home.join(".config/hub"),
            fake_home.join(".config/op/config"),
            fake_home.join(".password-store/bank.gpg"),
            fake_home.join(".local/share/keyrings/login.keyring"),
        ];
        for f in &extra_sensitive {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"secret").unwrap();
            let res = validate_upload_paths_with_roots(
                &[f.to_string_lossy().into_owned()],
                Some(&fake_home),
                std::slice::from_ref(&fake_data),
            );
            assert!(res.is_err(), "must reject sensitive file {}", f.display());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn navigate_handles_js_dialog_timeout_dom_content_and_spa_back_pacing() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};
        use antidebrowser_core::models::DomainPacingRule;

        // 1. JS dialog during navigate exits immediately without hanging on Runtime.evaluate.
        let cdp_dlg = FakeCdp::start(FakeCdpOptions { dialog_on_navigate: true, ..Default::default() }).await;
        let mut s_dlg = CdpBrowserSession::connect(&cdp_dlg.ws_url, None).await.unwrap();
        s_dlg.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let t0 = Instant::now();
        let nav_dlg = s_dlg.navigate("https://fake.test/dialog", Some(Duration::from_secs(5))).await.unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "dialog during navigate must not hang");
        let nav_dlg_json = serde_json::to_value(&nav_dlg).unwrap();
        assert_eq!(nav_dlg_json["url"], "https://fake.test/dialog");
        assert_eq!(nav_dlg_json["pending_dialog"]["message"], "Alert on load!");
        s_dlg.disconnect().await;

        // 2. Navigation timeout sets timed_out=true and honors a single overall deadline.
        let cdp_to = FakeCdp::start(FakeCdpOptions { never_fire_load_event: true, ..Default::default() }).await;
        let mut s_to = CdpBrowserSession::connect(&cdp_to.ws_url, None).await.unwrap();
        s_to.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let t1 = Instant::now();
        let nav_to = s_to.navigate("https://fake.test/slow", Some(Duration::from_millis(250))).await.unwrap();
        assert!(t1.elapsed() < Duration::from_secs(2), "navigation must respect single deadline");
        assert_eq!(serde_json::to_value(&nav_to).unwrap()["timed_out"], true);
        s_to.disconnect().await;

        // 3. DOMContentLoaded alone does not cut off loadEventFired arriving shortly after.
        let cdp_dcl = FakeCdp::start(FakeCdpOptions { dom_content_only: true, navigation_delay_ms: 220, ..Default::default() }).await;
        let mut s_dcl = CdpBrowserSession::connect(&cdp_dcl.ws_url, None).await.unwrap();
        s_dcl.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let nav_dcl = s_dcl.navigate("https://fake.test/dcl", Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(nav_dcl.title, "New");
        assert_eq!(serde_json::to_value(&nav_dcl).unwrap()["timed_out"], false);
        s_dcl.disconnect().await;

        // 4. SPA pushState back navigation settles quickly on Page.navigatedWithinDocument.
        let cdp_spa = FakeCdp::start(FakeCdpOptions { spa_history_back: true, ..Default::default() }).await;
        cdp_spa.set_history(vec![(1, "https://fake.test/board".into()), (2, "https://fake.test/board/42".into())], 1);
        let mut s_spa = CdpBrowserSession::connect(&cdp_spa.ws_url, None).await.unwrap();
        s_spa.select_tab(None, Some("T1")).await.unwrap();
        s_spa.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let t2 = Instant::now();
        let back_spa = s_spa.navigate_back().await.unwrap();
        assert!(t2.elapsed() < Duration::from_secs(2), "SPA back must settle on navigatedWithinDocument");
        assert_eq!((back_spa.url.as_str(), back_spa.title.as_str()), ("https://fake.test/board", "SPA Back"));
        s_spa.disconnect().await;

        // 5. navigate_back paces target domain (suno.com) and ignores iframe frameStoppedLoading.
        let cdp_back = FakeCdp::start(FakeCdpOptions { iframe_stopped_loading_first: true, navigation_delay_ms: 220, ..Default::default() }).await;
        cdp_back.set_history(vec![(1, "https://suno.com/create".into()), (2, "https://example.com/page".into())], 1);
        let mut s_back = CdpBrowserSession::connect(&cdp_back.ws_url, None).await.unwrap();
        s_back.select_tab(None, Some("T1")).await.unwrap();
        s_back.set_pacing_config(PacingConfig {
            default_mode: PacingMode::Fast,
            domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }],
        });
        s_back.mark_action_completed();
        let t3 = Instant::now();
        let back_res = s_back.navigate_back().await.unwrap();
        assert!(t3.elapsed() >= Duration::from_millis(1900), "navigate_back must apply careful pacing of prev_url (suno.com)");
        assert_eq!(back_res.title, "Back", "must wait for main frame F1, not iframe IFRAME_99");
        s_back.disconnect().await;
    }

    #[tokio::test]
    async fn wait_for_propagates_websocket_drop_and_target_gone_immediately() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = Arc::new(FakeCdp::start(FakeCdpOptions { wait_returns_false: true, ..Default::default() }).await);
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        let cdp_bg = cdp.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cdp_bg.drop_connections();
        });
        let t0 = Instant::now();
        let err = session.wait_for(Some("#never"), None, 30_000).await.unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(2), "wait_for must abort immediately on WS drop, took {:?}", t0.elapsed());
        assert!(matches!(err, CdpSessionError::WebSocket(_) | CdpSessionError::Connection(_)), "expected transport error, got {err:?}");

        let cdp2 = Arc::new(FakeCdp::start(FakeCdpOptions { wait_returns_false: true, ..Default::default() }).await);
        let mut session2 = CdpBrowserSession::connect(&cdp2.ws_url, None).await.unwrap();
        session2.select_tab(None, Some("T1")).await.unwrap();
        let cdp2_bg = cdp2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cdp2_bg.kill_target_with_error("T1", "Target closed");
        });
        let t1 = Instant::now();
        let err2 = session2.wait_for(Some("#never"), None, 30_000).await.unwrap_err();
        assert!(t1.elapsed() < Duration::from_secs(2), "wait_for must abort immediately on closed target, took {:?}", t1.elapsed());
        assert!(matches!(err2, CdpSessionError::Protocol { .. }), "expected protocol target-gone error, got {err2:?}");
        session2.disconnect().await;
    }

    #[tokio::test]
    async fn close_tab_without_args_never_closes_unselected_or_disappeared_tab() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        // No active tab selected yet: close_tab(None, None) must fail and NOT close T1.
        let err = session.close_tab(None, None).await.unwrap_err();
        assert!(matches!(err, CdpSessionError::TabNotFound(_)), "expected TabNotFound, got {err:?}");
        assert!(cdp.closed_targets().is_empty(), "must not close user's T1");

        // Open T2 (now active), then T2 disappears externally while T1 remains.
        let t2 = session.new_tab(Some("about:blank"), false).await.unwrap().target_id;
        assert_eq!(t2, "T2");
        cdp.kill_target_with_error("T2", "Target closed");
        let err2 = session.close_tab(None, None).await.unwrap_err();
        assert!(matches!(err2, CdpSessionError::TabNotFound(_)), "expected TabNotFound when active tab vanished, got {err2:?}");
        assert!(cdp.closed_targets().is_empty(), "must never fall back to closing T1");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn console_messages_preserves_entries_when_clear_false_and_clears_on_true() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions { one_shot_console_replay: true, ..Default::default() }).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();

        let first = session.console_messages(false).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].text, "REPLAYED");

        let second = session.console_messages(false).await.unwrap();
        assert_eq!(second, first, "clear=false must preserve accumulated console messages");

        let cleared = session.console_messages(true).await.unwrap();
        assert_eq!(cleared, first);
        assert!(cdp.methods().contains(&"Runtime.discardConsoleEntries".into()));

        let after_clear = session.console_messages(false).await.unwrap();
        assert!(after_clear.is_empty(), "buffer must be empty after clear=true");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn snapshot_password_autocomplete_fire_ev_composed_and_radio_zero_fill() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        assert!(SNAPSHOT_JS.contains("current-password") && SNAPSHOT_JS.contains("new-password") && SNAPSHOT_JS.contains("autocomplete"));
        assert!(JS_DOM_HELPERS.contains("new Event('input', { bubbles: true, composed: true })"));
        assert!(JS_DOM_HELPERS.contains("new Event('change', { bubbles: true, composed: true })"));

        let cdp = FakeCdp::start(FakeCdpOptions { radio_fill_returns_unchecked: true, ..Default::default() }).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let res = session.fill_form(&[FormFieldInput {
            ref_id: None,
            selector: Some(r#"input[name="tier"][value="0"]"#.into()),
            value: "0".into(),
            kind: Some("radio".into()),
        }]).await.unwrap();
        assert_eq!(res["all_succeeded"], false, "radio with checked=false must fail");
        assert_eq!(res["failed_count"], 1);
        let eval_expr = cdp.commands().into_iter()
            .find_map(|c| (c["method"] == "Runtime.evaluate").then(|| c["params"]["expression"].as_str().map(str::to_owned)).flatten())
            .unwrap();
        let val_cmp_pos = eval_expr.find("spec.value === el.value").expect("radio must check spec.value === el.value");
        let radio_branch_pos = eval_expr.find("kind === 'radio'").expect("dedicated radio branch");
        assert!(val_cmp_pos > radio_branch_pos, "radio branch must compare spec.value === el.value before parseBool");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn navigate_correlates_loader_id_and_polls_ready_state_after_dcl() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        // 1. Stale events from L_OLD (frameNavigated, lifecycleEvent, frameStoppedLoading, loadEventFired) must be ignored until L_NEW commits.
        let cdp_stale = FakeCdp::start(FakeCdpOptions {
            stale_old_loader_events_during_nav: true,
            navigation_delay_ms: 250,
            ..Default::default()
        }).await;
        let mut s_stale = CdpBrowserSession::connect(&cdp_stale.ws_url, None).await.unwrap();
        s_stale.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let res = s_stale.navigate("https://fake.test/new-loader", Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(res.title, "New", "must ignore stale L_OLD load/stop events and wait for L_NEW");
        assert!(!res.timed_out);
        s_stale.disconnect().await;

        // 2. After DOMContentLoaded, if loadEventFired never fires, polling readyState === complete settles cleanly.
        let cdp_dcl = FakeCdp::start(FakeCdpOptions {
            dcl_then_complete_without_load_event: true,
            navigation_delay_ms: 120,
            ..Default::default()
        }).await;
        let mut s_dcl = CdpBrowserSession::connect(&cdp_dcl.ws_url, None).await.unwrap();
        s_dcl.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let t0 = Instant::now();
        let res_dcl = s_dcl.navigate("https://fake.test/dcl-ready", Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(res_dcl.title, "DCL Complete");
        assert!(!res_dcl.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(2), "must settle via readyState === complete without waiting full 5s");
        s_dcl.disconnect().await;

        // 3. DCL must NOT truncate user's navigation deadline down to DCL + 5s.
        let src = include_str!("cdp_session.rs");
        assert!(!src.contains(concat!("DOM_CONTENT_", "LOAD_GRACE")), "DCL must not truncate user's navigation deadline");
    }

    #[tokio::test]
    async fn wait_for_rejects_invalid_css_selector_and_returns_immediately_on_pending_dialog() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        assert!(QUERY_SELECTOR_DEEP_JS.contains("SyntaxError"), "querySelectorDeep must rethrow SyntaxError");

        // 1. Invalid CSS selector fails immediately as InvalidArgument.
        let cdp_syn = FakeCdp::start(FakeCdpOptions { invalid_selector_syntax_error: true, ..Default::default() }).await;
        let mut s_syn = CdpBrowserSession::connect(&cdp_syn.ws_url, None).await.unwrap();
        s_syn.select_tab(None, Some("T1")).await.unwrap();
        let t0 = Instant::now();
        let err = s_syn.wait_for(Some("[unclosed"), None, 30_000).await.unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(2), "invalid CSS selector must fail immediately, took {:?}", t0.elapsed());
        assert!(matches!(err, CdpSessionError::InvalidArgument(_)), "expected InvalidArgument, got {err:?}");
        s_syn.disconnect().await;

        // 2. Open JS dialog returns immediately with pending_dialog info instead of waiting 120s.
        let cdp_dlg = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut s_dlg = CdpBrowserSession::connect(&cdp_dlg.ws_url, None).await.unwrap();
        s_dlg.select_tab(None, Some("T1")).await.unwrap();
        let _ = s_dlg.evaluate("1").await.unwrap();
        cdp_dlg.set_dialog_open(true);
        cdp_dlg.emit_event(json!({
            "method": "Page.javascriptDialogOpening", "sessionId": "S1",
            "params": { "url": "https://fake.test/", "message": "Blocking alert!", "type": "alert", "defaultPrompt": "", "hasBrowserHandler": true }
        }));
        tokio::time::sleep(Duration::from_millis(30)).await;
        let t1 = Instant::now();
        let res = s_dlg.wait_for(Some("#never"), None, 120_000).await.unwrap();
        assert!(t1.elapsed() < Duration::from_secs(2), "wait_for with open dialog must return immediately, took {:?}", t1.elapsed());
        assert_eq!(res["matched"], false);
        assert_eq!(res["pending_dialog"]["message"], "Blocking alert!");
        s_dlg.disconnect().await;
    }

    #[tokio::test]
    async fn fill_form_select_option_console_messages_and_security_guards_round3() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        // 1. fill_form: text/number mismatch must fail; radio/checkbox use .click() and radio group search.
        let cdp_f = FakeCdp::start(FakeCdpOptions { text_fill_mismatch: true, ..Default::default() }).await;
        let mut s_f = CdpBrowserSession::connect(&cdp_f.ws_url, None).await.unwrap();
        s_f.select_tab(None, Some("T1")).await.unwrap();
        s_f.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let fill_res = s_f.fill_form(&[FormFieldInput {
            ref_id: None, selector: Some("#amount".into()), value: "12,5".into(), kind: Some("text".into()),
        }]).await.unwrap();
        assert_eq!(fill_res["all_succeeded"], false, "rejected numeric value must mark field failed");
        let fill_js = cdp_f.commands().into_iter()
            .find_map(|c| (c["method"] == "Runtime.evaluate").then(|| c["params"]["expression"].as_str().map(str::to_owned)).flatten())
            .unwrap();
        assert!(fill_js.contains("input[type=\"radio\"]"), "fill_form must search radio group by name");
        assert!(cdp_f.methods().contains(&"Input.dispatchMouseEvent".into()), "visible fill_form text field must use real CDP mouse click");
        assert!(cdp_f.methods().contains(&"Input.insertText".into()), "visible fill_form text field must type via real CDP Input");
        s_f.disconnect().await;

        // 2. select_option multiple: missing value must fail without mutating DOM.
        let cdp_sel = FakeCdp::start(FakeCdpOptions { select_multiple_missing_option: true, ..Default::default() }).await;
        let mut s_sel = CdpBrowserSession::connect(&cdp_sel.ws_url, None).await.unwrap();
        s_sel.select_tab(None, Some("T1")).await.unwrap();
        s_sel.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        let sel_err = s_sel.select_option(None, Some("#multi"), &["B".into(), "C".into()]).await.unwrap_err();
        assert!(matches!(sel_err, CdpSessionError::InvalidArgument(ref m) if m.contains("C")), "must report missing option C, got {sel_err:?}");
        s_sel.disconnect().await;

        // 3. console_messages(clear=true) checks Runtime.discardConsoleEntries error and preserves buffer.
        let cdp_ce = FakeCdp::start(FakeCdpOptions { fail_console_discard: true, ..Default::default() }).await;
        let mut s_ce = CdpBrowserSession::connect(&cdp_ce.ws_url, None).await.unwrap();
        s_ce.select_tab(None, Some("T1")).await.unwrap();
        let initial = s_ce.console_messages(false).await.unwrap();
        assert_eq!(initial.len(), 1);
        assert!(s_ce.console_messages(true).await.is_err(), "clear=true must fail if Runtime.discardConsoleEntries errors");
        assert_eq!(s_ce.st.console_logs.get("T1").map(VecDeque::len), Some(1), "local console buffer must be preserved on discard error");
        s_ce.disconnect().await;

        // 4. console_messages(clear=false) with >500 replayed messages preserves exact newest 500 without corruption.
        let cdp_big = FakeCdp::start(FakeCdpOptions { console_replay_count: 600, ..Default::default() }).await;
        let mut s_big = CdpBrowserSession::connect(&cdp_big.ws_url, None).await.unwrap();
        s_big.select_tab(None, Some("T1")).await.unwrap();
        let first = s_big.console_messages(false).await.unwrap();
        assert_eq!(first.len(), 500);
        assert_eq!((first.first().unwrap().text.as_str(), first.last().unwrap().text.as_str()), ("msg-100", "msg-599"));
        // Second call replays all 600 again (same history) -> must stay msg-100..msg-599!
        let second = s_big.console_messages(false).await.unwrap();
        assert_eq!(second, first, "repeated >500 replay must not corrupt or displace newest entries");
        // Third call replays 605 (5 new messages) -> must become msg-105..msg-604!
        cdp_big.set_console_replay_count(605);
        let third = s_big.console_messages(false).await.unwrap();
        assert_eq!(third.len(), 500);
        assert_eq!((third.first().unwrap().text.as_str(), third.last().unwrap().text.as_str()), ("msg-105", "msg-604"));
        s_big.disconnect().await;

        // 5. SNAPSHOT_JS masks cc-number, cc-csc, one-time-code.
        for ac in ["cc-number", "cc-csc", "one-time-code"] {
            assert!(SNAPSHOT_JS.contains(ac), "SNAPSHOT_JS must mask autocomplete={ac}");
        }

        // 6. validate_upload_paths blocks Dia, Zen, Tor Browser, Library/Containers.
        let root = std::env::temp_dir().join(format!("adb-upload-r3-{}", uuid::Uuid::new_v4()));
        let fake_home = root.join("home");
        let fake_data = root.join("app-data");
        for f in [
            fake_home.join("Library/Application Support/Dia/User Data/Default/Cookies"),
            fake_home.join("Library/Application Support/Zen/Profiles/p1/cookies.sqlite"),
            fake_home.join("Library/Application Support/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/cookies.sqlite"),
            fake_home.join("Library/Application Support/TorBrowser-Data/Browser/profile.default/cookies.sqlite"),
            fake_home.join("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
        ] {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, b"secret").unwrap();
            assert!(
                validate_upload_paths_with_roots(&[f.to_string_lossy().into_owned()], Some(&fake_home), std::slice::from_ref(&fake_data)).is_err(),
                "must reject {}", f.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);

        // 7. effective_pacing_mode combines domain and global session overrides via max.
        let cfg = PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] };
        let mut dom_ov = HashMap::new();
        dom_ov.insert("example.com".into(), PacingMode::Normal);
        assert_eq!(
            effective_pacing_mode(&cfg, Some("https://example.com/"), Some(PacingMode::Careful), &dom_ov),
            PacingMode::Careful,
            "global Careful override must not be weakened by domain Normal session override"
        );
    }

    #[test]
    fn upload_path_guard_blocks_windows_verbatim_browsers_secrets_and_system_config() {
        let win_home = Path::new(r"C:\Users\Alice");
        let win_data = vec![PathBuf::from(r"C:\Users\Alice\AppData\Roaming\com.antidebrowser.desktop")];

        for blocked in [
            r"\\?\C:\Users\Alice\AppData\Local\com.antidebrowser.desktop\antidebrowser.sqlite",
            r"\\?\C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cookies",
            r"c:\users\alice\appdata\local\chromium\User Data\Default\Login Data",
            r"\\?\C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
            r"C:\Users\Alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cookies",
            r"C:\Users\Alice\AppData\Local\Vivaldi\User Data\Default\Cookies",
            r"C:\Users\Alice\AppData\Local\Opera Software\Opera Stable\Cookies",
            r"C:\Users\Alice\AppData\Roaming\Opera Software\Opera Stable\Login Data",
            r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\p1\logins.json",
            r"\\?\C:\Windows\System32\config\SAM",
            r"c:\windows\system32\config\SYSTEM",
            r"\\?\C:\Users\Alice\.SSH\id_ed25519",
            r"C:\Users\Alice\.aws\credentials",
            r"C:\Users\Alice\.gnupg\secring.gpg",
            r"C:\Users\Alice\.kube\config",
            r"C:\Users\Alice\.codex\secrets\token.txt",
            r"C:\Users\Alice\.Claude-second\auth.json",
            r"C:\Users\Alice\.gemini\oauth.json",
            r"C:\Users\Alice\.git-credentials",
            r"C:\Users\Alice\.npmrc",
            r"C:\Users\Alice\.docker\config.json",
            r"C:\Users\Alice\.dsh\config",
        ] {
            assert!(
                is_forbidden_upload_path(Path::new(blocked), Some(win_home), &win_data).is_some(),
                "must block Windows sensitive path {blocked}"
            );
        }

        for allowed in [
            r"\\?\C:\Users\Alice\Downloads\photo.png",
            r"C:\Users\Alice\Documents\report.pdf",
            r"C:\Work\project\data.csv",
        ] {
            assert!(
                is_forbidden_upload_path(Path::new(allowed), Some(win_home), &win_data).is_none(),
                "must allow normal Windows path {allowed}"
            );
        }
    }

    #[tokio::test]
    async fn new_tab_with_new_window_sends_background_new_window_and_tracks_ownership() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });

        let tab_regular = session.new_tab(Some("about:blank"), false).await.unwrap();
        let tab_window = session.new_tab(Some("https://example.com/upload"), true).await.unwrap();
        assert_eq!(session.active_target_id(), Some(tab_window.target_id.as_str()));
        assert!(session.owned_tab_ids().contains(&tab_regular.target_id));
        assert!(session.owned_tab_ids().contains(&tab_window.target_id));
        assert!(tab_window.owned && tab_window.selected);

        let create_cmds: Vec<Value> = cdp
            .commands()
            .into_iter()
            .filter(|c| c["method"] == "Target.createTarget")
            .collect();
        assert_eq!(create_cmds.len(), 2);
        assert_eq!(create_cmds[0]["params"]["background"], json!(true));
        assert!(create_cmds[0]["params"].get("newWindow").is_none());
        assert_eq!(create_cmds[1]["params"]["url"], json!("https://example.com/upload"));
        assert_eq!(create_cmds[1]["params"]["background"], json!(true));
        assert_eq!(create_cmds[1]["params"]["newWindow"], json!(true));

        let remaining = session.close_owned_tabs().await;
        assert!(remaining.is_empty());
        let closed = cdp.closed_targets();
        assert!(closed.contains(&tab_regular.target_id) && closed.contains(&tab_window.target_id));
        session.disconnect().await;
    }

    #[tokio::test]
    async fn ensure_active_session_refuses_restored_user_tab_but_allows_single_blank_tab() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        // 1. Owned non-keep_open profile (isolate_user_tabs=false) with restored user URL:
        //    must NOT silently attach & evaluate on the user's restored tab without explicit select.
        let cdp_user = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_user.set_target_url("T1", "https://bank.example/accounts");
        let mut s_user = CdpBrowserSession::connect(&cdp_user.ws_url, None).await.unwrap();
        s_user.set_isolate_user_tabs(false);
        let err = s_user.evaluate("1+1").await.unwrap_err();
        assert!(
            matches!(err, CdpSessionError::TabNotFound(ref msg) if msg.contains("browser_tabs")),
            "expected explicit tab selection error, got {err:?}"
        );
        assert!(!cdp_user.methods().contains(&"Runtime.evaluate".into()), "must not touch restored user tab");
        // Explicit select allows operating on T1.
        s_user.select_tab(None, Some("T1")).await.unwrap();
        assert!(s_user.evaluate("1+1").await.is_ok());
        s_user.disconnect().await;

        // 2. Single blank placeholder tab (about:blank or chrome://newtab) on owned profile:
        //    auto-selection is allowed and marks the blank tab active.
        for blank_url in ["about:blank", "chrome://newtab", "chrome://newtab/", ""] {
            let cdp_blank = FakeCdp::start(FakeCdpOptions::default()).await;
            cdp_blank.set_target_url("T1", blank_url);
            let mut s_blank = CdpBrowserSession::connect(&cdp_blank.ws_url, None).await.unwrap();
            s_blank.set_isolate_user_tabs(false);
            assert!(s_blank.evaluate("1+1").await.is_ok(), "single blank tab '{blank_url}' must auto-select");
            assert_eq!(s_blank.active_target_id(), Some("T1"));
            s_blank.disconnect().await;
        }

        // 3. Multiple tabs (even if first is about:blank and second is a restored user page):
        //    must refuse auto-selection.
        let cdp_multi = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_multi.set_target_url("T1", "about:blank");
        cdp_multi.add_target("T_USER", "Bank", "https://bank.example/");
        let mut s_multi = CdpBrowserSession::connect(&cdp_multi.ws_url, None).await.unwrap();
        s_multi.set_isolate_user_tabs(false);
        assert!(matches!(s_multi.evaluate("1+1").await, Err(CdpSessionError::TabNotFound(_))));
        assert!(!cdp_multi.methods().contains(&"Runtime.evaluate".into()));
        s_multi.disconnect().await;

        // 4. Multiple tabs where ALL tabs are blank placeholders (e.g. about:blank + chrome://newtab):
        //    auto-selection of the first blank tab is allowed on owned profile.
        let cdp_all_blank = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_all_blank.set_target_url("T1", "about:blank");
        cdp_all_blank.add_target("T2", "New Tab", "chrome://newtab/");
        cdp_all_blank.add_target("T3", "", "");
        let mut s_all_blank = CdpBrowserSession::connect(&cdp_all_blank.ws_url, None).await.unwrap();
        s_all_blank.set_isolate_user_tabs(false);
        assert!(s_all_blank.evaluate("1+1").await.is_ok(), "all-blank placeholder tabs must auto-select first tab");
        assert_eq!(s_all_blank.active_target_id(), Some("T1"));
        s_all_blank.disconnect().await;
    }

    #[tokio::test]
    async fn cdp_connect_enforces_strict_loopback_ws_url_and_port() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let invalid_cases = [
            ("ws://attacker.example:9333/devtools/browser/1", None),
            ("ws://192.168.1.5:9333/devtools/browser/1", None),
            ("ws://127.0.0.2:9333/devtools/browser/1", None),
            ("ws://localhost.evil.com:9333/devtools/browser/1", None),
            ("wss://127.0.0.1:9333/devtools/browser/1", None),
            ("http://127.0.0.1:9333/devtools/browser/1", None),
            ("ws://127.0.0.1:9333/devtools/browser/1", Some(9444)),
            ("ws://127.0.0.1/devtools/browser/1", Some(80)),
            ("ws://user:pass@127.0.0.1:9333/devtools/browser/1", None),
            ("not a url", None),
        ];

        for (bad_url, port) in invalid_cases {
            let t0 = Instant::now();
            let err = CdpBrowserSession::connect(bad_url, port).await.err()
                .unwrap_or_else(|| panic!("must reject invalid CDP ws_url '{bad_url}' (port={port:?})"));
            assert!(
                matches!(err, CdpSessionError::Connection(_)),
                "expected Connection error before network dial for '{bad_url}' (port={port:?}), got {err:?}"
            );
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "rejection of '{bad_url}' should happen immediately without dialing"
            );
        }

        // Valid loopback forms (127.0.0.1, ::1, localhost) pass validation with matching or None port.
        for (ok_url, port) in [
            ("ws://127.0.0.1:9222/devtools/browser/1", None),
            ("ws://127.0.0.1:9222/devtools/browser/1", Some(9222)),
            ("ws://[::1]:9222/devtools/browser/1", Some(9222)),
            ("ws://localhost:9222/devtools/browser/1", Some(9222)),
        ] {
            assert!(
                validate_cdp_ws_url(ok_url, port).is_ok(),
                "must accept valid loopback CDP ws_url '{ok_url}' (port={port:?})"
            );
        }

        // Valid loopback ws_url with matching debug_port connects normally.
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let port = url::Url::parse(&cdp.ws_url).unwrap().port().unwrap();
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, Some(port)).await.unwrap();
        assert_eq!(session.ws_url(), cdp.ws_url);
        session.disconnect().await;
    }

    #[test]
    fn upload_path_guard_blocks_messengers_password_managers_histories_and_secret_filenames() {
        let root = std::env::temp_dir().join(format!("adb-upload-sec-{}", uuid::Uuid::new_v4()));
        let fake_home = root.join("home");
        let fake_data = root.join("app-data");
        let downloads = fake_home.join("Downloads");
        let documents = fake_home.join("Documents");
        let tmp_dir = root.join("tmp-work");

        let blocked_home_paths = [
            // macOS Library databases & containers
            "Library/Group Containers/2BUA8C4S2C.com.1password/t/sqlite.db",
            "Library/Messages/chat.db",
            "Library/Mail/V10/Envelope Index",
            "Library/Keychains/login.keychain-db",
            "Library/Cookies/Cookies.binarycookies",
            "Library/Accounts/Accounts4.sqlite",
            // macOS Library/Application Support messengers, password managers, IDEs
            "Library/Application Support/Telegram Desktop/tdata/key_datas",
            "Library/Application Support/Slack/Cookies",
            "Library/Application Support/Discord/Local Storage/leveldb/000003.log",
            "Library/Application Support/1Password/data.sqlite",
            "Library/Application Support/Bitwarden/data.json",
            "Library/Application Support/KeePassXC/keepassxc.ini",
            "Library/Application Support/Cursor/User/globalStorage/state.vscdb",
            "Library/Application Support/Claude/config.json",
            "Library/Application Support/Code/User/globalStorage/state.vscdb",
            "Library/Application Support/Antigravity/session.json",
            // Shell histories & dotfiles in $HOME
            ".zsh_history",
            ".bash_history",
            ".python_history",
            ".node_repl_history",
            ".lesshst",
            ".pgpass",
            ".my.cnf",
            ".netrc",
            ".vault-token",
            ".s3cfg",
            ".boto",
            // Sensitive .config subdirs
            ".config/rclone/rclone.conf",
            ".config/aws/credentials",
            ".config/sops/age/keys.txt",
            ".config/1Password/settings/settings.json",
            ".config/Bitwarden/data.json",
            ".config/Tabby/config.yaml",
            // AI agent configs in $HOME
            ".codex/auth.json",
            ".claude/settings.json",
            ".claude.json",
            ".gemini/oauth_creds.json",
        ];

        for rel in blocked_home_paths {
            let f = fake_home.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, b"secret").unwrap();
            let res = validate_upload_paths_with_roots(
                &[f.to_string_lossy().into_owned()],
                Some(&fake_home),
                std::slice::from_ref(&fake_data),
            );
            assert!(res.is_err(), "must reject sensitive home file {}", f.display());
        }

        // Cross-platform Windows AppData messenger & password manager paths.
        let win_home = Path::new(r"C:\Users\Alice");
        for win_path in [
            r"C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata\key_datas",
            r"C:\Users\Alice\AppData\Roaming\Discord\Local Storage\leveldb\000003.log",
            r"C:\Users\Alice\AppData\Roaming\Slack\Cookies",
            r"C:\Users\Alice\AppData\Roaming\1Password\data.sqlite",
            r"C:\Users\Alice\AppData\Roaming\Bitwarden\data.json",
            r"C:\Users\Alice\AppData\Roaming\KeePassXC\keepassxc.ini",
            r"C:\Users\Alice\AppData\Roaming\rclone\rclone.conf",
            r"C:\Users\Alice\AppData\Local\1Password\data.sqlite",
        ] {
            assert!(
                is_forbidden_upload_path(Path::new(win_path), Some(win_home), std::slice::from_ref(&fake_data)).is_some(),
                "must reject Windows sensitive path {win_path}"
            );
        }

        // Secret filenames and extensions must be blocked in ANY folder (Documents, Downloads, /tmp, Volumes).
        let secret_filenames = [
            ".env",
            ".env.local",
            ".env.production",
            ".env.example",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "cert.pem",
            "server.key",
            "bundle.p12",
            "cert.pfx",
            "wallet.kdbx",
            "trust.jks",
            "app.keystore",
            "deploy.ppk",
            "credentials.json",
            "service-account.json",
            "service-account-prod.json",
        ];
        for dir in [&tmp_dir, &documents, &downloads] {
            std::fs::create_dir_all(dir).unwrap();
            for fname in secret_filenames {
                let f = dir.join(fname);
                std::fs::write(&f, b"secret").unwrap();
                let res = validate_upload_paths_with_roots(
                    &[f.to_string_lossy().into_owned()],
                    Some(&fake_home),
                    std::slice::from_ref(&fake_data),
                );
                assert!(res.is_err(), "must reject secret filename {}", f.display());
            }
        }
        assert!(
            is_forbidden_upload_path(Path::new("/Volumes/Work/project/.env"), Some(&fake_home), std::slice::from_ref(&fake_data)).is_some(),
            "must reject .env on mounted volume"
        );

        // Normal media files in /tmp, Downloads, Documents, and Volumes remain allowed.
        for ok_file in [
            tmp_dir.join("photo.png"),
            downloads.join("photo.png"),
            downloads.join("video.mp4"),
            documents.join("report.pdf"),
        ] {
            std::fs::create_dir_all(ok_file.parent().unwrap()).unwrap();
            std::fs::write(&ok_file, b"ok").unwrap();
            let res = validate_upload_paths_with_roots(
                &[ok_file.to_string_lossy().into_owned()],
                Some(&fake_home),
                std::slice::from_ref(&fake_data),
            );
            assert!(res.is_ok(), "must allow normal file {}", ok_file.display());
        }
        assert!(is_forbidden_upload_path(Path::new("/Volumes/Work/file.png"), Some(&fake_home), std::slice::from_ref(&fake_data)).is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ensure_active_session_error_puts_select_first_alongside_new() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_isolate_user_tabs(true);
        let err = session.evaluate("1").await.unwrap_err();
        let msg = err.to_string();
        let select_pos = msg.find("browser_tabs(action='select')").expect("must mention browser_tabs(action='select')");
        let new_pos = msg.find("browser_tabs(action='new')").expect("must mention browser_tabs(action='new')");
        let nav_pos = msg.find("browser_navigate").expect("must mention browser_navigate");
        assert!(select_pos < new_pos, "select must come before new in: {msg}");
        assert!(select_pos < nav_pos, "select must come before browser_navigate in: {msg}");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn click_intercepts_target_blank_in_isolated_world_and_opens_background_tab() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp.set_blank_link_probe_result(Some(json!({
            "intercept": true,
            "url": "https://docs.example/new-page"
        })));
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session.select_tab(None, Some("T1")).await.unwrap();

        let res = session.click(Some("e1"), None).await.unwrap();
        assert_eq!(res["clicked"], json!(true));
        assert_eq!(res["opened_background_tab"], json!(true));
        assert_eq!(res["tab_id"], json!("T2"));
        assert_eq!(res["url"], json!("https://docs.example/new-page"));
        assert_eq!(session.active_target_id(), Some("T2"));
        assert!(session.owned_tab_ids().contains("T2"));

        let methods = cdp.methods();
        assert!(methods.contains(&"Page.createIsolatedWorld".into()), "must inspect link in isolated world");
        assert!(!methods.contains(&"Input.dispatchMouseEvent".into()), "must NOT dispatch native mouse click for _blank link");
        let create_cmd = cdp.commands().into_iter().find(|c| c["method"] == "Target.createTarget").expect("Target.createTarget");
        assert_eq!(create_cmd["params"]["url"], json!("https://docs.example/new-page"));
        assert_eq!(create_cmd["params"]["background"], json!(true));
        assert!(create_cmd["params"].get("newWindow").is_none());

        // Non-intercepted link / button falls back to normal native mouse click without creating a tab.
        cdp.set_blank_link_probe_result(Some(json!({ "intercept": false })));
        session.select_tab(None, Some("T1")).await.unwrap();
        let before_creates = cdp.commands().into_iter().filter(|c| c["method"] == "Target.createTarget").count();
        let res_normal = session.click(None, Some("#normal-btn")).await.unwrap();
        assert_eq!(res_normal["clicked"], json!(true));
        assert!(res_normal.get("opened_background_tab").is_none());
        assert!(cdp.methods().contains(&"Input.dispatchMouseEvent".into()), "normal element must dispatch mouse click");
        let after_creates = cdp.commands().into_iter().filter(|c| c["method"] == "Target.createTarget").count();
        assert_eq!(after_creates, before_creates);

        // Invalid schemes returned from probe are never intercepted as new_tab.
        for bad_url in ["javascript:alert(1)", "mailto:a@b.com", "blob:https://example.com/1", "data:text/html,hi", "#section", ""] {
            assert!(validate_blank_link_url(bad_url).is_none(), "must reject blank link URL '{bad_url}'");
        }
        assert_eq!(validate_blank_link_url("https://example.com/path?a=1#frag").as_deref(), Some("https://example.com/path?a=1#frag"));
        assert_eq!(validate_blank_link_url("http://127.0.0.1:8080/page").as_deref(), Some("http://127.0.0.1:8080/page"));

        session.disconnect().await;
    }

    #[test]
    fn human_click_point_trajectory_and_typing_chunks_invariants() {
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for _ in 0..40 {
            let (x, y) = pick_human_click_point(100.0, 200.0, 80.0, 40.0);
            assert!((102.0..=178.0).contains(&x), "x={x} out of safe bounds");
            assert!((202.0..=238.0).contains(&y), "y={y} out of safe bounds");
            xs.push(x);
            ys.push(y);
        }
        assert!(xs.iter().any(|&v| (v - 140.0).abs() > 0.01), "x must not always hit exact center");
        assert!(ys.iter().any(|&v| (v - 220.0).abs() > 0.01), "y must not always hit exact center");

        // Tiny element (< 4px) clamps safely without panicking.
        let (tx, ty) = pick_human_click_point(10.0, 20.0, 2.0, 2.0);
        assert!((10.0..=12.0).contains(&tx) && (20.0..=22.0).contains(&ty));

        // Trajectory produces steps intermediate points + final endpoint.
        let path = build_mouse_trajectory((10.0, 20.0), (300.0, 400.0), 4);
        assert_eq!(path.len(), 5);
        assert_eq!(*path.last().unwrap(), (300.0, 400.0));

        // Chunk splitting preserves full UTF-8/Cyrillic string in 12..=24 char chunks.
        let long_text = "Привет, мир! ".repeat(20);
        let chunks = split_typing_chunks(&long_text);
        assert!(chunks.len() > 1);
        for c in &chunks[..chunks.len() - 1] {
            let len = c.chars().count();
            assert!((12..=24).contains(&len), "chunk len={len} out of 12..=24");
        }
        assert_eq!(chunks.concat(), long_text);
    }

    #[tokio::test]
    async fn stealth_mcp_actions_never_call_runtime_enable_and_use_isolated_world_and_human_input() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session.set_geolocation_override(Some(GeolocationConfig {
            latitude: 52.52,
            longitude: 13.405,
            accuracy: 42.0,
            manual: false,
        }));
        session.select_tab(None, Some("T1")).await.unwrap();

        let snap = session.snapshot().await.unwrap();
        assert_eq!(snap.refs_count, 1);

        let click_res = session.click(Some("e1"), None).await.unwrap();
        assert_eq!(click_res["clicked"], true);
        assert!(session.last_mouse_pos().is_some(), "click must remember last_mouse_pos");

        let hover_res = session.hover(Some("e1"), None).await.unwrap();
        assert_eq!(hover_res["hovered"], true);

        let type_short = session.type_text(Some("e1"), None, "Hi!", false, false).await.unwrap();
        assert_eq!(type_short["typed"], true);

        let long_str = "a".repeat(145);
        let type_long = session.type_text(None, None, &long_str, false, false).await.unwrap();
        assert_eq!(type_long["typed"], true);

        let fill_res = session.fill_form(&[FormFieldInput {
            ref_id: Some("e1".into()),
            selector: None,
            value: "FormVal".into(),
            kind: Some("text".into()),
        }]).await.unwrap();
        assert_eq!(fill_res["all_succeeded"], true);

        let sel_res = session.select_option(Some("e1"), None, &["A".into()]).await.unwrap();
        assert_eq!(sel_res["selected"], true);

        let scroll_res = session.scroll(Some("down"), Some(200), Some("e1"), None).await.unwrap();
        assert_eq!(scroll_res["scrolled"], true);

        let tmp = std::env::temp_dir().join(format!("adb-ref-up-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, b"ref-upload").unwrap();
        let up_res = session.file_upload(&[tmp.to_string_lossy().into_owned()], Some("e1"), None).await.unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(up_res["uploaded"], true);

        let _shot = session.take_screenshot(false).await.unwrap();

        let methods = cdp.methods();
        assert!(!methods.contains(&"Runtime.enable".into()), "normal MCP actions must NEVER call Runtime.enable");
        assert!(methods.contains(&"Page.createIsolatedWorld".into()), "internal scripts must run in isolated world");
        assert!(methods.contains(&"Emulation.setGeolocationOverride".into()), "attach_target must apply geolocation override");

        // All Runtime.evaluate calls in this flow must target the isolated world (contextId = 77).
        let eval_cmds: Vec<Value> = cdp.commands().into_iter().filter(|c| c["method"] == "Runtime.evaluate").collect();
        assert!(!eval_cmds.is_empty());
        assert!(eval_cmds.iter().all(|c| c.pointer("/params/contextId").and_then(Value::as_i64) == Some(77)),
            "all internal MCP Runtime.evaluate calls must run in isolated world");

        // file_upload by ref must pass backendNodeId = 77 (from OBJ_REF_FILE) without DOM.querySelector.
        let set_files = cdp.commands().into_iter().find(|c| c["method"] == "DOM.setFileInputFiles").unwrap();
        assert_eq!(set_files["params"]["backendNodeId"], 77);
        assert!(!methods.contains(&"DOM.querySelector".into()));

        // Mouse trajectory: multiple mouseMoved events before mousePressed.
        let moved_count = cdp.commands().into_iter()
            .filter(|c| c["method"] == "Input.dispatchMouseEvent" && c.pointer("/params/type").and_then(Value::as_str) == Some("mouseMoved"))
            .count();
        assert!(moved_count >= 12, "expected multi-step mouseMoved trajectories, got {moved_count}");

        // Short text "Hi!" typed per character (3 single-char insertText calls), long text chunked (>1 chunk, <=13 chunks).
        let insert_texts: Vec<String> = cdp.commands().into_iter()
            .filter(|c| c["method"] == "Input.insertText")
            .filter_map(|c| c.pointer("/params/text").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert!(insert_texts.iter().take(3).eq(["H", "i", "!"].iter()), "short text must be typed per char: {insert_texts:?}");
        assert!(insert_texts.iter().any(|s| s.len() >= 12 && s.len() <= 24), "long text must be sent in 12..=24 char chunks");

        session.disconnect().await;
    }

    #[test]
    fn snapshot_js_uses_monotonic_ref_counter_and_same_origin_iframe_traversal() {
        // #31: monotonic ref counter stored in isolated world, map still recreated fresh.
        assert!(SNAPSHOT_JS.contains("globalThis.__adbNextRefId"), "SNAPSHOT_JS must persist monotonic counter in globalThis.__adbNextRefId");
        assert!(SNAPSHOT_JS.contains("globalThis.__adbRefs = refMap"), "SNAPSHOT_JS must recreate refMap each snapshot");
        assert!(!SNAPSHOT_JS.contains("let refCounter = 0"), "SNAPSHOT_JS must not reset ref counter to 0");

        // #33: same-origin iframe traversal & viewport offset accumulation without DOM mutation.
        assert!(SNAPSHOT_JS.contains("contentDocument"), "SNAPSHOT_JS must traverse same-origin iframe contentDocument");
        assert!(!SNAPSHOT_JS.contains("setAttribute"), "SNAPSHOT_JS must never mutate DOM attributes");
        assert!(JS_DOM_HELPERS.contains("frameElement"), "JS_DOM_HELPERS must accumulate parent iframe offsets via frameElement");
        assert!(JS_DOM_HELPERS.contains("getViewportRect"), "JS_DOM_HELPERS must expose getViewportRect");
        assert!(QUERY_SELECTOR_DEEP_JS.contains("contentDocument"), "querySelectorDeep must traverse same-origin iframes");
        assert!(QUERY_SELECTOR_ALL_DEEP_JS.contains("contentDocument"), "querySelectorAllDeep must traverse same-origin iframes");
    }

    #[tokio::test]
    async fn fill_form_mismatch_redacts_secret_expected_and_actual_values() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions { text_fill_mismatch: true, ..Default::default() }).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });

        let secret = "S3cr3tOTP!99";
        let res = session.fill_form(&[FormFieldInput {
            ref_id: None,
            selector: Some("#otp".into()),
            value: secret.into(),
            kind: Some("text".into()),
        }]).await.unwrap();
        assert_eq!(res["all_succeeded"], false);
        let item = &res["results"][0];
        assert_eq!(item["ok"], false);
        assert_eq!(item["mismatch"], true, "mismatch flag must be set: {item}");
        assert!(item.get("expected_len").and_then(Value::as_u64).is_some(), "expected_len must be present: {item}");
        assert!(item.get("actual_len").and_then(Value::as_u64).is_some(), "actual_len must be present: {item}");
        assert!(item.get("expected").is_none(), "must NOT expose plaintext expected: {item}");
        assert!(item.get("actual").is_none(), "must NOT expose plaintext actual: {item}");
        let serialized = res.to_string();
        assert!(!serialized.contains(secret), "secret value must not appear in fill_form response: {serialized}");
        assert!(!serialized.contains("12,5"), "mock value must not leak in fill_form response: {serialized}");
        session.disconnect().await;
    }

    #[tokio::test]
    async fn dispatch_human_text_sets_shift_modifier_for_ascii_and_uses_insert_text_for_non_ascii() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });

        session.type_text(None, None, "Ab!@#Привет🚀", false, false).await.unwrap();

        let cmds = cdp.commands();
        let key_downs: Vec<Value> = cmds.iter()
            .filter(|c| c["method"] == "Input.dispatchKeyEvent" && c.pointer("/params/type").and_then(Value::as_str) == Some("rawKeyDown"))
            .cloned()
            .collect();
        let key_ups: Vec<Value> = cmds.iter()
            .filter(|c| c["method"] == "Input.dispatchKeyEvent" && c.pointer("/params/type").and_then(Value::as_str) == Some("keyUp"))
            .cloned()
            .collect();
        let inserted: Vec<String> = cmds.iter()
            .filter(|c| c["method"] == "Input.insertText")
            .filter_map(|c| c.pointer("/params/text").and_then(Value::as_str).map(str::to_owned))
            .collect();

        // All 12 characters must be inserted via Input.insertText.
        assert_eq!(inserted, vec!["A", "b", "!", "@", "#", "П", "р", "и", "в", "е", "т", "🚀"]);

        // Only the 5 ASCII characters get rawKeyDown/keyUp; non-ASCII must NOT emit fake key events.
        assert_eq!(key_downs.len(), 5, "non-ASCII chars must not emit rawKeyDown: {key_downs:?}");
        assert_eq!(key_ups.len(), 5, "non-ASCII chars must not emit keyUp: {key_ups:?}");

        let expected = [
            ("A", "KeyA", 65, 8),
            ("b", "KeyB", 66, 0),
            ("!", "Digit1", 49, 8),
            ("@", "Digit2", 50, 8),
            ("#", "Digit3", 51, 8),
        ];
        for (idx, (key, code, vk, mods)) in expected.iter().enumerate() {
            for ev in [&key_downs[idx], &key_ups[idx]] {
                assert_eq!(ev["params"]["key"], json!(key), "key mismatch at {idx}: {ev}");
                assert_eq!(ev["params"]["code"], json!(code), "code mismatch at {idx}: {ev}");
                assert_eq!(ev["params"]["windowsVirtualKeyCode"], json!(vk), "vk mismatch at {idx}: {ev}");
                assert_eq!(ev["params"]["modifiers"], json!(mods), "modifiers mismatch at {idx}: {ev}");
            }
        }
        session.disconnect().await;
    }

    #[tokio::test]
    async fn dispatch_named_key_enter_does_not_double_emit_text_events() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.select_tab(None, Some("T1")).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });

        session.press_key("Enter").await.unwrap();

        let key_events: Vec<Value> = cdp.commands().into_iter()
            .filter(|c| c["method"] == "Input.dispatchKeyEvent")
            .map(|c| c["params"].clone())
            .collect();
        assert_eq!(key_events.len(), 3, "Enter must emit rawKeyDown + char + keyUp: {key_events:?}");
        assert_eq!(key_events[0]["type"], json!("rawKeyDown"), "first Enter event must be rawKeyDown without text: {key_events:?}");
        assert!(key_events[0].get("text").is_none(), "rawKeyDown for Enter must not carry text: {key_events:?}");
        assert!(key_events[0].get("unmodifiedText").is_none(), "rawKeyDown for Enter must not carry unmodifiedText: {key_events:?}");
        assert_eq!(key_events[1]["type"], json!("char"), "second Enter event must be char: {key_events:?}");
        assert_eq!(key_events[1]["text"], json!("\r"));
        assert_eq!(key_events[2]["type"], json!("keyUp"));
        session.disconnect().await;
    }

    fn extract_single_ref_num(snapshot_text: &str) -> u64 {
        let marker = "[ref=e";
        let start = snapshot_text
            .find(marker)
            .unwrap_or_else(|| panic!("expected {marker} in snapshot: {snapshot_text}"))
            + marker.len();
        let digits: String = snapshot_text[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("failed to parse ref id from {snapshot_text}: {e}"))
    }

    #[tokio::test]
    async fn snapshot_ref_counter_is_monotonic_across_tabs_and_navigations() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session.select_tab(None, Some("T1")).await.unwrap();

        let s1 = session.snapshot().await.unwrap();
        let id1 = extract_single_ref_num(&s1.text);
        assert!(id1 >= 1, "first snapshot should have positive ref id: {}", s1.text);

        // Navigate (simulates new document / new isolated world)
        session.navigate("https://fake.test/page2", Some(Duration::from_secs(5))).await.unwrap();
        let s2 = session.snapshot().await.unwrap();
        let id2 = extract_single_ref_num(&s2.text);
        assert!(id2 > id1, "snapshot after navigation must advance past e{id1}, got e{id2}: {}", s2.text);

        // Open and switch to a new tab (completely separate isolated world)
        session.new_tab(Some("about:blank"), false).await.unwrap();
        let s3 = session.snapshot().await.unwrap();
        let id3 = extract_single_ref_num(&s3.text);
        assert!(id3 > id2, "snapshot on new tab must advance past e{id2}, got e{id3}: {}", s3.text);

        session.disconnect().await;
    }

    #[tokio::test]
    async fn snapshot_ref_counter_is_monotonic_across_reconnects() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;

        let mut session1 = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session1.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session1.select_tab(None, Some("T1")).await.unwrap();
        let s1 = session1.snapshot().await.unwrap();
        let id1 = extract_single_ref_num(&s1.text);
        session1.disconnect().await;

        // Reconnect creates a brand-new SessionState; ref counter must not reset back to e1.
        let mut session2 = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session2.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session2.select_tab(None, Some("T1")).await.unwrap();
        let s2 = session2.snapshot().await.unwrap();
        let id2 = extract_single_ref_num(&s2.text);
        session2.disconnect().await;

        assert!(
            id2 > id1,
            "reconnected CdpBrowserSession must continue ref counter past e{id1}, got e{id2}: s1={} s2={}",
            s1.text,
            s2.text
        );
    }

    #[tokio::test]
    async fn scroll_js_allows_overflow_hidden_only_on_explicit_target_and_blocks_clip() {
        use crate::test_support::{FakeCdp, FakeCdpOptions};

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let mut session = CdpBrowserSession::connect(&cdp.ws_url, None).await.unwrap();
        session.set_pacing_config(PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] });
        session.select_tab(None, Some("T1")).await.unwrap();

        session.scroll(Some("down"), Some(120), None, Some("#carousel")).await.unwrap();
        let scroll_expr = cdp
            .commands()
            .into_iter()
            .filter(|c| c["method"] == "Runtime.evaluate")
            .filter_map(|c| c.pointer("/params/expression").and_then(Value::as_str).map(str::to_owned))
            .find(|e| e.contains("findScrollContainer"))
            .expect("scroll must send Runtime.evaluate with findScrollContainer");

        assert!(
            scroll_expr.contains("'clip'"),
            "scroll JS must explicitly exclude overflow: clip on target"
        );
        assert!(
            scroll_expr.contains("hidden"),
            "scroll JS must allow programmatic scrolling on explicit overflow: hidden target"
        );
        assert!(
            scroll_expr.contains("/(auto|scroll|overlay)/"),
            "scroll JS must keep strict auto|scroll|overlay check when walking ancestors"
        );
        session.disconnect().await;
    }

    #[test]
    fn js_helpers_cover_scaled_iframe_wait_for_iframe_scroll_iframe_and_redacted_fill_errors() {
        // #23: getViewportRect accounts for CSS transform scale via offsetWidth/offsetHeight with zero guard.
        assert!(JS_DOM_HELPERS.contains("frameEl.offsetWidth"), "getViewportRect must compute scaleX via frameEl.offsetWidth");
        assert!(JS_DOM_HELPERS.contains("frameEl.offsetHeight"), "getViewportRect must compute scaleY via frameEl.offsetHeight");

        // #29: wait_for uses recursive same-origin iframe text traversal helper.
        assert!(JS_DOM_HELPERS.contains("hasTextDeep"), "JS_DOM_HELPERS must provide hasTextDeep for same-origin iframes");

        // #33: scroll targets ownerDocument.defaultView or nearest scrollable container.
        let src = include_str!("cdp_session.rs");
        assert!(src.contains("findScrollContainer"), "scroll must find nearest scrollable container within ownerDocument");
        assert!(src.contains("frame_window"), "scroll must support scrolling iframe's contentWindow / ownerDocument.defaultView");

        // #35: fill_form errors must never interpolate plaintext spec.value.
        let fill_start = src.find("async fn fill_single_form_field").expect("fill_single_form_field");
        let fill_end = src[fill_start..].find("pub async fn network_requests").expect("end of fill_single_form_field") + fill_start;
        let fill_slice = &src[fill_start..fill_end];
        assert!(!fill_slice.contains("'${{spec.value}}'"), "fill_single_form_field must not interpolate spec.value into error messages");
        assert!(!fill_slice.contains("option '${{spec.value}}'"), "select error must not interpolate spec.value");
        assert!(!fill_slice.contains("radio option '${{spec.value}}'"), "radio error must not interpolate spec.value");
        assert!(!fill_slice.contains("checkbox value '${{spec.value}}'"), "checkbox error must not interpolate spec.value");
    }
}
