//! MCP JSON-RPC 2.0 protocol router and 29-tool implementation for `antidebrowser-mcp`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antidebrowser_core::credentials::normalize_domain_pattern;
use antidebrowser_core::models::{CredentialFillMode, PacingConfig, PacingMode};
use futures_util::future::join_all;
use serde_json::{json, Map, Value};

use crate::bridge::{BridgeError, LocalApiBridge, OpenProfileResponse};
use crate::cdp_session::{
    effective_pacing_mode, inter_action_delay, validate_navigation_url,
    validate_upload_paths_for_data_dir, CdpBrowserSession, CdpSessionError, FormFieldInput,
};

pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const PACING_CACHE_TTL: Duration = Duration::from_secs(5);
const SCREENSHOTS_DIR: &str = "screenshots";

pub const ALL_TOOL_NAMES: &[&str] = &[
    "antidebrowser_profiles_list",
    "antidebrowser_profile_create",
    "antidebrowser_profile_update",
    "antidebrowser_profile_delete",
    "antidebrowser_browser_open",
    "antidebrowser_browser_select",
    "antidebrowser_browser_status",
    "antidebrowser_browser_close",
    "antidebrowser_credentials_list",
    "antidebrowser_set_pacing",
    "browser_tabs",
    "browser_navigate",
    "browser_navigate_back",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_press_key",
    "browser_evaluate",
    "browser_take_screenshot",
    "browser_wait_for",
    "browser_console_messages",
    "browser_file_upload",
    "browser_hover",
    "browser_select_option",
    "browser_scroll",
    "browser_handle_dialog",
    "browser_fill_form",
    "browser_network_requests",
    "browser_fill_credential",
];

#[derive(Debug, Clone)]
struct OpenedProfileMeta {
    debug_port: Option<u16>,
    ws_url: String,
    keep_open: bool,
    started_at: Option<i64>,
}

#[derive(Debug, Clone)]
struct SavedTabState {
    started_at: Option<i64>,
    active_target_id: Option<String>,
    owned_tab_ids: HashSet<String>,
}

#[derive(Debug, Clone)]
struct InFlightOpen {
    target: String,
    request_id: String,
    pre_status_known: bool,
    pre_running: bool,
    pre_keep_open: bool,
}

static OPEN_REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_open_request_id() -> String {
    let counter = OPEN_REQUEST_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    format!("mcp-{}-{}-{}", std::process::id(), now_epoch_ms(), counter)
}

enum BrowserToolError {
    Message(String),
    Cdp(CdpSessionError),
}
impl From<String> for BrowserToolError { fn from(m: String) -> Self { Self::Message(m) } }
impl From<CdpSessionError> for BrowserToolError { fn from(e: CdpSessionError) -> Self { Self::Cdp(e) } }
impl BrowserToolError {
    fn is_connection_lost(&self) -> bool { matches!(self, Self::Cdp(CdpSessionError::WebSocket(_) | CdpSessionError::Connection(_))) }
    fn into_message(self) -> String { match self { Self::Message(m) => m, Self::Cdp(e) => e.to_string() } }
}

pub struct McpServer {
    bridge: LocalApiBridge,
    selected_profile_id: Option<String>,
    owned_profiles: HashMap<String, i64>,
    revoked_owned_started_at: HashMap<String, i64>,
    profile_meta: HashMap<String, OpenedProfileMeta>,
    saved_tab_states: HashMap<String, SavedTabState>,
    profile_aliases: HashMap<String, String>,
    sessions: HashMap<String, CdpBrowserSession>,
    pacing_config: PacingConfig,
    pacing_fetched_at: Option<Instant>,
    session_pacing_override: Option<PacingMode>,
    session_domain_overrides: HashMap<String, PacingMode>,
    credential_origins: HashMap<(String, String), String>,
    profile_last_action_at: HashMap<String, Instant>,
    in_flight_open: Option<InFlightOpen>,
    pending_cancelled_requests: Vec<(String, String)>,
}

impl McpServer {
    pub fn new(bridge: LocalApiBridge) -> Self {
        Self {
            bridge,
            selected_profile_id: None,
            owned_profiles: HashMap::new(),
            revoked_owned_started_at: HashMap::new(),
            profile_meta: HashMap::new(),
            saved_tab_states: HashMap::new(),
            profile_aliases: HashMap::new(),
            sessions: HashMap::new(),
            pacing_config: PacingConfig::default(),
            pacing_fetched_at: None,
            session_pacing_override: None,
            session_domain_overrides: HashMap::new(),
            credential_origins: HashMap::new(),
            profile_last_action_at: HashMap::new(),
            in_flight_open: None,
            pending_cancelled_requests: Vec::new(),
        }
    }

    pub fn from_env() -> Self { Self::new(LocalApiBridge::from_env()) }

    pub async fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() { return None; }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => return Some(jsonrpc_error(Value::Null, -32700, format!("Parse error: {err}")).to_string()),
        };
        match msg {
            Value::Array(batch) => self.handle_batch(batch).await.map(|v| v.to_string()),
            single => self.handle_message(single).await.map(|v| v.to_string()),
        }
    }

    async fn handle_batch(&mut self, batch: Vec<Value>) -> Option<Value> {
        if batch.is_empty() {
            return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: empty batch"));
        }
        let mut responses = Vec::with_capacity(batch.len());
        for msg in batch {
            if let Some(resp) = self.handle_message(msg).await { responses.push(resp); }
        }
        (!responses.is_empty()).then_some(Value::Array(responses))
    }

    pub async fn handle_message(&mut self, msg: Value) -> Option<Value> {
        if !msg.is_object() {
            return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: expected a JSON object"));
        }
        let raw_id = msg.get("id");
        let err_id = raw_id.and_then(valid_jsonrpc_id).unwrap_or(Value::Null);
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(jsonrpc_error(err_id, -32600, "Invalid Request: 'jsonrpc' must be \"2.0\""));
        }
        let Some(method) = msg.get("method").and_then(Value::as_str).filter(|m| !m.trim().is_empty()) else {
            return Some(jsonrpc_error(err_id, -32600, "Invalid Request: missing or empty 'method'"));
        };
        let req_id = match raw_id {
            None => return None,
            Some(v) => match valid_jsonrpc_id(v) {
                Some(id) => id,
                None => return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: 'id' must be string, number, or null")),
            },
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        Some(match method {
            "initialize" => jsonrpc_ok(req_id, json!({
                "protocolVersion": opt_str(&params, "protocolVersion").unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION),
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "antidebrowser-mcp", "version": env!("CARGO_PKG_VERSION") }
            })),
            "ping" => jsonrpc_ok(req_id, json!({})),
            "tools/list" => jsonrpc_ok(req_id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(req_id, params).await,
            other => jsonrpc_error(req_id, -32601, format!("Method not found: {other}")),
        })
    }

    pub async fn shutdown(&mut self) {
        let owned_profiles: HashMap<String, i64> = self.owned_profiles.drain().collect();
        let mut sessions: HashMap<String, CdpBrowserSession> = self.sessions.drain().collect();
        let mut saved_states: HashMap<String, SavedTabState> = self.saved_tab_states.drain().collect();
        let in_flight_open = self.in_flight_open.take();
        let pending_cancelled_requests = std::mem::take(&mut self.pending_cancelled_requests);
        let profile_meta: HashMap<String, OpenedProfileMeta> = self.profile_meta.drain().collect();
        let profile_aliases: HashMap<String, String> = self.profile_aliases.drain().collect();
        let base_bridge = self.bridge.clone_no_autostart();

        let profiles_to_close: HashMap<String, i64> = owned_profiles
            .into_iter()
            .filter(|(pid, _)| !profile_meta.get(pid).is_some_and(|m| m.keep_open))
            .collect();

        // Phase 1: Close all agent-owned tabs in keep_open / non-owned sessions & saved states in parallel first.
        let mut keep_pids: HashSet<String> = HashSet::new();
        for pid in sessions.keys() {
            if !profiles_to_close.contains_key(pid) { keep_pids.insert(pid.clone()); }
        }
        for pid in saved_states.keys() {
            if !profiles_to_close.contains_key(pid) { keep_pids.insert(pid.clone()); }
        }
        let mut keep_futs = Vec::with_capacity(keep_pids.len());
        for pid in keep_pids {
            let session = sessions.remove(&pid);
            let saved = saved_states.remove(&pid);
            let fallback_sa = profile_meta.get(&pid).and_then(|m| m.started_at);
            let mut bridge = base_bridge.clone();
            keep_futs.push(async move {
                let _ = close_profile_owned_tabs(&mut bridge, &pid, session, saved, fallback_sa).await;
            });
        }
        join_all(keep_futs).await;

        // Phase 2: Close all owned profiles (closing agent-owned tabs first so Chromium
        // does not save them into session restore) and any cancelled in-flight open in parallel.
        let closing_ids: HashSet<String> = profiles_to_close.keys().cloned().collect();
        let mut close_futs = Vec::with_capacity(profiles_to_close.len());
        for (pid, started_at) in profiles_to_close {
            let session = sessions.remove(&pid);
            let saved = saved_states.remove(&pid);
            let mut bridge = base_bridge.clone();
            close_futs.push(async move {
                let (remaining_session, tabs_handled, instance_already_changed, _remaining_tabs) =
                    close_owned_tabs_for_closing_profile(&mut bridge, &pid, started_at, session, saved.as_ref()).await;
                if instance_already_changed {
                    return;
                }
                let close_res = bridge.close_profile_if_instance(&pid, started_at).await;
                let closed_ok = matches!(&close_res, Ok(resp) if resp.closed && !resp.kept_open);
                let instance_changed = matches!(&close_res, Ok(resp) if resp.instance_changed);
                if closed_ok || instance_changed {
                    if let Some(mut s) = remaining_session { s.disconnect().await; }
                } else if !tabs_handled {
                    let _ = close_profile_owned_tabs(&mut bridge, &pid, remaining_session, saved, Some(started_at)).await;
                } else if let Some(mut s) = remaining_session {
                    s.disconnect().await;
                }
            });
        }

        let inflight_bridge = base_bridge.clone();
        let inflight_fut = async move {
            let Some(inflight) = in_flight_open else { return };
            if inflight.pre_keep_open || inflight.pre_running {
                return;
            }
            let canonical_guess = profile_aliases
                .get(inflight.target.trim())
                .map(String::as_str)
                .unwrap_or(inflight.target.trim());
            if closing_ids.contains(canonical_guess) {
                return;
            }
            tracing::debug!(
                target = %inflight.target,
                request_id = %inflight.request_id,
                pre_status_known = inflight.pre_status_known,
                "cancelling in-flight browser_open via expected_request_id"
            );
            let mut bridge = inflight_bridge;
            let _ = bridge.close_profile_if_request(&inflight.target, &inflight.request_id).await;
        };

        let mut pending_cancel_futs = Vec::with_capacity(pending_cancelled_requests.len());
        for (target, request_id) in pending_cancelled_requests {
            let mut bridge = base_bridge.clone();
            pending_cancel_futs.push(async move {
                tracing::debug!(
                    target = %target,
                    request_id = %request_id,
                    "retrying previously failed open cancellation via expected_request_id"
                );
                let _ = bridge.close_profile_if_request(&target, &request_id).await;
            });
        }

        tokio::join!(join_all(close_futs), inflight_fut, join_all(pending_cancel_futs));

        self.revoked_owned_started_at.clear();
        self.credential_origins.clear();
        self.profile_last_action_at.clear();
        self.selected_profile_id = None;
    }

    pub async fn cancel_in_flight_open(&mut self) {
        let Some(inflight) = self.in_flight_open.take() else { return };
        self.try_cancel_open_request(inflight).await;
    }

    async fn try_cancel_open_request(&mut self, inflight: InFlightOpen) {
        if inflight.pre_keep_open || inflight.pre_running {
            return;
        }
        tracing::debug!(
            target = %inflight.target,
            request_id = %inflight.request_id,
            pre_status_known = inflight.pre_status_known,
            "cancelling ambiguous/aborted browser_open via expected_request_id"
        );
        let mut cancel_bridge = self.bridge.clone_no_autostart();
        let cancel_ok = matches!(
            tokio::time::timeout(
                Duration::from_secs(5),
                cancel_bridge.close_profile_if_request(&inflight.target, &inflight.request_id),
            )
            .await,
            Ok(Ok(_))
        );
        if !cancel_ok {
            self.pending_cancelled_requests.push((inflight.target, inflight.request_id));
        }
    }

    async fn handle_tools_call(&mut self, req_id: Value, params: Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'");
        };
        if !ALL_TOOL_NAMES.contains(&name) {
            return jsonrpc_error(req_id, -32602, format!("Unknown tool: {name}"));
        }
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let outcome = if name != "browser_fill_credential" && name.starts_with("browser_") {
            self.call_browser_tool(name, &args).await
        } else {
            self.dispatch_tool(name, args).await
        };
        jsonrpc_ok(req_id, outcome.unwrap_or_else(tool_error_result))
    }

    async fn map_bridge<T>(&mut self, target: &str, res: Result<T, BridgeError>) -> Result<T, String> {
        match res {
            Ok(v) => Ok(v),
            Err(err) => {
                if err.is_agent_access_blocked() { self.revoke_blocked_profile(target).await; }
                Err(err.to_string())
            }
        }
    }

    fn record_alias(&mut self, alias: &str, canonical_id: &str) {
        let k = alias.trim();
        if !k.is_empty() && k != canonical_id {
            self.profile_aliases.insert(k.to_owned(), canonical_id.to_owned());
        }
    }

    fn record_profile_meta(&mut self, id: &str, debug_port: Option<u16>, ws_url: String, keep_open: bool, started_at: Option<i64>) {
        self.selected_profile_id = Some(id.to_owned());
        self.profile_meta.insert(id.to_owned(), OpenedProfileMeta { debug_port, ws_url, keep_open, started_at });
    }

    async fn dispatch_tool(&mut self, name: &str, args: Value) -> Result<Value, String> {
        match name {
            "antidebrowser_profiles_list" => {
                let group = opt_str(&args, "group").or_else(|| opt_str(&args, "group_name"));
                let res = self.bridge.list_profiles(opt_str(&args, "query"), group, opt_bool(&args, "keep_open")).await.map_err(|e| e.to_string())?;
                for p in &res.profiles { self.record_alias(&p.name, &p.id); }
                if let Some(ref def) = res.default_agent_profile_id { self.record_alias("default", def); }
                Ok(tool_json_result(&strip_cdp_transport_fields(json!({ "profiles": res.profiles, "default_agent_profile_id": res.default_agent_profile_id }))))
            }
            "antidebrowser_profile_create" => {
                let mut payload = json!({ "name": req_str(&args, "name")? });
                copy_opt_fields(&args, &mut payload, &["proxy_raw", "group_name", "tags", "notes", "keep_open", "webrtc_policy", "id", "custom_no"]);
                Ok(tool_json_result(&strip_cdp_transport_fields(json!({ "profile": self.bridge.create_profile(payload).await.map_err(|e| e.to_string())? }))))
            }
            "antidebrowser_profile_update" => {
                let id = req_str(&args, "profile_id")?;
                let mut payload = json!({});
                copy_opt_fields(&args, &mut payload, &["name", "proxy_raw", "clear_proxy", "group_name", "tags", "notes", "keep_open", "webrtc_policy"]);
                let res = self.bridge.update_profile(id, payload).await;
                let profile = self.map_bridge(id, res).await?;
                self.record_alias(id, &profile.id);
                self.record_alias(&profile.name, &profile.id);
                if let Some(meta) = self.profile_meta.get_mut(&profile.id) {
                    meta.keep_open = profile.keep_open;
                }
                if profile.keep_open {
                    self.owned_profiles.remove(&profile.id);
                    if let Some(s) = self.sessions.get_mut(&profile.id) {
                        s.set_isolate_user_tabs(true);
                    }
                }
                Ok(tool_json_result(&strip_cdp_transport_fields(json!({ "profile": profile }))))
            }
            "antidebrowser_profile_delete" => {
                let id = req_str(&args, "profile_id")?;
                let res = self.bridge.delete_profile(id).await;
                let val = self.map_bridge(id, res).await?;
                let canonical = val.get("profile_id").and_then(Value::as_str).unwrap_or(id).to_owned();
                self.forget_session(&canonical).await;
                if id != canonical {
                    self.forget_session(id).await;
                }
                self.owned_profiles.remove(&canonical);
                self.revoked_owned_started_at.remove(&canonical);
                self.profile_meta.remove(&canonical);
                self.saved_tab_states.remove(&canonical);
                self.profile_last_action_at.remove(&canonical);
                self.credential_origins.retain(|(p, _), _| p != &canonical);
                self.profile_aliases.retain(|_, v| v != &canonical);
                if self.selected_profile_id.as_deref() == Some(canonical.as_str()) { self.selected_profile_id = None; }
                Ok(tool_json_result(&val))
            }
            "antidebrowser_browser_open" => {
                let target = profile_target(&args, None);
                let pre_status = self.bridge.profile_status(&target).await.ok();
                let request_id = next_open_request_id();
                self.in_flight_open = Some(InFlightOpen {
                    target: pre_status.as_ref().map(|s| s.profile_id.clone()).unwrap_or_else(|| target.clone()),
                    request_id: request_id.clone(),
                    pre_status_known: pre_status.is_some(),
                    pre_running: pre_status.as_ref().is_some_and(|s| matches!(s.state.as_str(), "running" | "starting")),
                    pre_keep_open: pre_status.as_ref().is_some_and(|s| s.keep_open),
                });
                let res = self.bridge.open_profile_with_request_id(
                    &target,
                    opt_bool(&args, "headless").unwrap_or(false),
                    opt_bool(&args, "sync_geoip").unwrap_or(false),
                    Some(&request_id),
                ).await;
                let in_flight = self.in_flight_open.take();
                if let Err(ref err) = res {
                    if err.is_ambiguous_after_send() {
                        if let Some(inf) = in_flight {
                            self.try_cancel_open_request(inf).await;
                        }
                    }
                }
                let opened = self.map_bridge(&target, res).await?;
                self.record_alias(&target, &opened.profile_id);
                self.record_alias(&opened.name, &opened.profile_id);
                let prev_owned_sa = self.owned_profiles.get(&opened.profile_id).copied();
                self.update_ownership_after_open(&opened);
                let ws_changed = self.sessions.get(&opened.profile_id).is_some_and(|s| s.ws_url() != opened.ws_url)
                    || self.profile_meta.get(&opened.profile_id).is_some_and(|m| m.ws_url != opened.ws_url);
                let started_changed = self.profile_meta.get(&opened.profile_id).and_then(|m| m.started_at)
                    .or_else(|| self.saved_tab_states.get(&opened.profile_id).and_then(|s| s.started_at))
                    .or(prev_owned_sa)
                    .is_some_and(|prev_sa| opened.started_at != Some(prev_sa));
                if !opened.already_open || started_changed {
                    self.forget_session(&opened.profile_id).await;
                    self.saved_tab_states.remove(&opened.profile_id);
                } else if ws_changed {
                    self.preserve_session_tab_state(&opened.profile_id, opened.started_at);
                    self.forget_session(&opened.profile_id).await;
                }
                if let Some(s) = self.sessions.get_mut(&opened.profile_id) {
                    let isolate = opened.keep_open || !self.owned_profiles.contains_key(&opened.profile_id);
                    s.set_isolate_user_tabs(isolate);
                }
                self.record_profile_meta(&opened.profile_id, opened.debug_port, opened.ws_url.clone(), opened.keep_open, opened.started_at);
                if opened.started_at.is_some() {
                    self.revoked_owned_started_at.remove(&opened.profile_id);
                }
                let mut out = json!(opened);
                if opened.already_open {
                    if let Some(open_tabs) = self.fetch_open_tabs_best_effort(&opened.profile_id).await {
                        out["open_tabs"] = json!(open_tabs);
                    }
                }
                Ok(tool_json_result(&strip_cdp_transport_fields(out)))
            }
            "antidebrowser_browser_select" => {
                let target = profile_target(&args, None);
                let res = self.bridge.profile_status(&target).await;
                let status = self.map_bridge(&target, res).await?;
                self.record_alias(&target, &status.profile_id);
                self.record_alias(&status.name, &status.profile_id);
                let ws_url = status.ws_url.clone().unwrap_or_default();
                let ws_changed = self.sessions.get(&status.profile_id).is_some_and(|s| ws_url.is_empty() || s.ws_url() != ws_url)
                    || self.profile_meta.get(&status.profile_id).is_some_and(|m| !ws_url.is_empty() && m.ws_url != ws_url);
                let instance_changed = self.reconcile_profile_ownership(&status.profile_id, status.started_at, status.keep_open).await;
                if status.state != "running" {
                    return Err(format!("profile '{}' is not running (state={}); call antidebrowser_browser_open first", status.profile_id, status.state));
                }
                if !instance_changed && ws_changed {
                    self.preserve_session_tab_state(&status.profile_id, status.started_at);
                    self.forget_session(&status.profile_id).await;
                }
                self.record_profile_meta(&status.profile_id, status.debug_port, ws_url, status.keep_open, status.started_at);
                if status.started_at.is_some() {
                    self.revoked_owned_started_at.remove(&status.profile_id);
                }
                let mut out = json!({ "selected_profile_id": status.profile_id, "status": status });
                if let Some(open_tabs) = self.fetch_open_tabs_best_effort(&status.profile_id).await {
                    out["open_tabs"] = json!(open_tabs);
                }
                Ok(tool_json_result(&strip_cdp_transport_fields(out)))
            }
            "antidebrowser_browser_status" => {
                let default_id = self.bridge.health().await.ok().and_then(|h| h.default_agent_profile_id);
                if let Some(ref def) = default_id { self.record_alias("default", def); }
                if let Some(target) = opt_str(&args, "profile_id").or_else(|| opt_str(&args, "profile_name")) {
                    let res = self.bridge.profile_status(target).await;
                    let status = self.map_bridge(target, res).await?;
                    self.record_alias(target, &status.profile_id);
                    self.record_alias(&status.name, &status.profile_id);
                    self.reconcile_profile_ownership(&status.profile_id, status.started_at, status.keep_open).await;
                    if let Some(meta) = self.profile_meta.get_mut(&status.profile_id) {
                        meta.keep_open = status.keep_open;
                        if status.started_at.is_some() { meta.started_at = status.started_at; }
                    }
                    let (tab, owned_tabs, dialog) = self.session_status_snapshot(&status.profile_id);
                    return Ok(tool_json_result(&strip_cdp_transport_fields(json!({
                        "selected_profile_id": self.selected_profile_id, "default_agent_profile_id": default_id,
                        "status": status, "active_tab_id": tab, "owned_tabs": owned_tabs, "pending_dialog": dialog,
                    }))));
                }
                let active_status = if let Some(pid) = self.selected_profile_id.clone() {
                    let res = self.bridge.profile_status(&pid).await;
                    self.map_bridge(&pid, res).await.ok()
                } else if default_id.is_some() {
                    self.bridge.profile_status("default").await.ok()
                } else { None };
                if let Some(ref st) = active_status {
                    self.reconcile_profile_ownership(&st.profile_id, st.started_at, st.keep_open).await;
                    if let Some(meta) = self.profile_meta.get_mut(&st.profile_id) {
                        meta.keep_open = st.keep_open;
                        if st.started_at.is_some() { meta.started_at = st.started_at; }
                    }
                }
                let mut owned: Vec<String> = self.owned_profiles.keys().cloned().collect();
                owned.sort();
                let (tab, owned_tabs, dialog) = self.selected_profile_id.as_deref()
                    .map(|p| self.session_status_snapshot(p)).unwrap_or_else(|| (None, Vec::new(), None));
                Ok(tool_json_result(&strip_cdp_transport_fields(json!({
                    "selected_profile_id": self.selected_profile_id, "default_agent_profile_id": default_id,
                    "owned_profiles": owned, "active_status": active_status,
                    "active_tab_id": tab, "owned_tabs": owned_tabs, "pending_dialog": dialog,
                }))))
            }
            "antidebrowser_browser_close" => {
                let target = profile_target(&args, self.selected_profile_id.as_deref());
                let expected_sa = self.lookup_started_at(&target);
                let canonical_guess = {
                    let trimmed = target.trim();
                    self.profile_aliases.get(trimmed).cloned().unwrap_or_else(|| trimmed.to_owned())
                };
                let known_keep_open = self.profile_meta.get(&canonical_guess).is_some_and(|m| m.keep_open);
                let mut pre_remaining_owned_tabs: Vec<String> = Vec::new();
                let mut pre_tabs_handled = false;
                if !known_keep_open {
                    if let Some(sa) = expected_sa {
                        let has_owned = self.sessions.get(&canonical_guess).is_some_and(|s| !s.owned_tab_ids().is_empty())
                            || self.saved_tab_states.get(&canonical_guess).is_some_and(|sv| !sv.owned_tab_ids.is_empty());
                        if has_owned {
                            let live_session = self.sessions.remove(&canonical_guess);
                            if let Some(ref s) = live_session {
                                if let Some(ts) = s.last_action_at() { self.record_profile_action_at(&canonical_guess, ts); }
                            }
                            let saved_snapshot = self.saved_tab_states.get(&canonical_guess).cloned();
                            let mut pre_bridge = self.bridge.clone_no_autostart();
                            let (remaining_session, tabs_handled, instance_already_changed, remaining_tabs) =
                                close_owned_tabs_for_closing_profile(&mut pre_bridge, &canonical_guess, sa, live_session, saved_snapshot.as_ref()).await;
                            if let Some(s) = remaining_session {
                                self.sessions.insert(canonical_guess.clone(), s);
                            }
                            pre_tabs_handled = tabs_handled;
                            if tabs_handled && !instance_already_changed {
                                if remaining_tabs.is_empty() {
                                    self.saved_tab_states.remove(&canonical_guess);
                                } else {
                                    pre_remaining_owned_tabs = remaining_tabs;
                                    self.saved_tab_states.insert(canonical_guess.clone(), SavedTabState {
                                        started_at: Some(sa),
                                        active_target_id: None,
                                        owned_tab_ids: pre_remaining_owned_tabs.iter().cloned().collect(),
                                    });
                                }
                            }
                        }
                    }
                }
                let res = match expected_sa {
                    Some(sa) => self.bridge.close_profile_if_instance(&target, sa).await,
                    None => self.bridge.close_profile(&target).await,
                };
                let closed = match res {
                    Ok(closed) => closed,
                    Err(err) => {
                        let mut check_bridge = self.bridge.clone_no_autostart();
                        if let Ok(Ok(status)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            check_bridge.profile_status(&target),
                        ).await {
                            if status.state != "running" && status.state != "starting" {
                                let canonical = status.profile_id;
                                self.forget_session(&canonical).await;
                                if target != canonical {
                                    self.forget_session(&target).await;
                                }
                                if canonical_guess != canonical && canonical_guess != target {
                                    self.forget_session(&canonical_guess).await;
                                }
                                self.owned_profiles.remove(&canonical);
                                self.profile_meta.remove(&canonical);
                                self.saved_tab_states.remove(&canonical);
                                self.revoked_owned_started_at.remove(&canonical);
                                if self.selected_profile_id.as_deref() == Some(canonical.as_str()) {
                                    self.selected_profile_id = None;
                                }
                            }
                        }
                        return Err(self.map_bridge::<crate::bridge::CloseProfileResponse>(&target, Err(err)).await.unwrap_err());
                    }
                };
                let canonical = closed.profile_id.clone();
                let mut remaining_owned_tabs: Vec<String> = Vec::new();
                if !closed.closed && !closed.instance_changed {
                    if pre_tabs_handled && canonical == canonical_guess && !self.sessions.contains_key(&canonical) && self.saved_tab_states.get(&canonical).is_none_or(|sv| sv.owned_tab_ids.is_empty()) {
                        remaining_owned_tabs = pre_remaining_owned_tabs;
                    } else {
                        let live_session = self.sessions.remove(&canonical);
                        if let Some(ref s) = live_session {
                            if let Some(ts) = s.last_action_at() { self.record_profile_action_at(&canonical, ts); }
                        }
                        let saved_state = self.saved_tab_states.remove(&canonical);
                        let fallback_sa = self.profile_meta.get(&canonical).and_then(|m| m.started_at)
                            .or_else(|| saved_state.as_ref().and_then(|s| s.started_at))
                            .or_else(|| self.owned_profiles.get(&canonical).copied());
                        if let Some(mut s) = live_session {
                            if let Some(saved) = saved_state {
                                let mut merged = s.owned_tab_ids().clone();
                                merged.extend(saved.owned_tab_ids);
                                s.set_owned_tab_ids_raw(merged);
                            }
                            remaining_owned_tabs = s.close_owned_tabs().await;
                            s.disconnect().await;
                        } else if let Some(saved) = saved_state {
                            if !saved.owned_tab_ids.is_empty() {
                                let mut bridge = self.bridge.clone_no_autostart();
                                remaining_owned_tabs = close_saved_tabs_guarded(&mut bridge, &canonical, saved.started_at.or(fallback_sa), saved.owned_tab_ids).await;
                            }
                        }
                        remaining_owned_tabs.sort();
                        remaining_owned_tabs.dedup();
                        if !remaining_owned_tabs.is_empty() {
                            self.saved_tab_states.insert(canonical.clone(), SavedTabState {
                                started_at: fallback_sa,
                                active_target_id: None,
                                owned_tab_ids: remaining_owned_tabs.iter().cloned().collect(),
                            });
                        }
                    }
                } else if let Some(mut s) = self.sessions.remove(&canonical) {
                    if let Some(ts) = s.last_action_at() { self.record_profile_action_at(&canonical, ts); }
                    s.disconnect().await;
                }
                if target != canonical { self.forget_session(&target).await; }
                self.owned_profiles.remove(&canonical);
                if closed.closed || closed.instance_changed {
                    self.profile_meta.remove(&canonical);
                    self.saved_tab_states.remove(&canonical);
                    if closed.closed {
                        self.revoked_owned_started_at.remove(&canonical);
                    } else if closed.instance_changed {
                        if let Some(sa) = expected_sa {
                            self.revoked_owned_started_at.insert(canonical.clone(), sa);
                        }
                    }
                    if self.selected_profile_id.as_deref() == Some(canonical.as_str()) { self.selected_profile_id = None; }
                }
                let mut out = json!(closed);
                if !remaining_owned_tabs.is_empty() {
                    out["remaining_owned_tabs"] = json!(remaining_owned_tabs);
                }
                Ok(tool_json_result(&out))
            }
            "antidebrowser_credentials_list" => {
                let target = profile_target(&args, self.selected_profile_id.as_deref());
                let res = self.bridge.list_credentials(&target).await;
                let creds = self.map_bridge(&target, res).await?;
                self.record_alias(&target, &creds.profile_id);
                self.cache_credential_origins(&creds.profile_id, &creds.credentials);
                Ok(tool_json_result(&json!(creds)))
            }
            "antidebrowser_set_pacing" => self.handle_set_pacing(&args).await,
            "browser_fill_credential" => self.handle_fill_credential(&args).await,
            other => Err(format!("Unknown tool: {other}")),
        }
    }

    async fn handle_set_pacing(&mut self, args: &Value) -> Result<Value, String> {
        let mode = parse_pacing_mode(req_str(args, "mode")?)?;
        let persist = opt_bool(args, "persist").unwrap_or(false);
        let explicit_domain = match opt_str(args, "domain") {
            Some(raw) => Some(normalize_domain_pattern(raw)?),
            None => None,
        };
        let needs_active_tab_domain = persist && explicit_domain.is_none();
        let current_url = if let Some(pid) = self.selected_profile_id.clone() {
            let status_res = self.bridge.profile_status(&pid).await;
            match status_res {
                Ok(status) => {
                    if status.state == "running" {
                        match self.sessions.get_mut(&pid) {
                            Some(s) => s.current_active_url().await,
                            None => None,
                        }
                    } else {
                        None
                    }
                }
                Err(err) => {
                    let is_gone = err.is_agent_access_blocked()
                        || matches!(&err, BridgeError::Api { status, code, .. } if *status == 404 || matches!(code.as_str(), "not_found" | "profile_trashed"));
                    if is_gone {
                        self.revoke_blocked_profile(&pid).await;
                    }
                    if needs_active_tab_domain {
                        return Err(err.to_string());
                    }
                    None
                }
            }
        } else {
            None
        };
        let resolved_domain = explicit_domain.clone().or_else(|| {
            current_url.as_deref().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        });

        if persist {
            let dom = resolved_domain.as_deref()
                .ok_or_else(|| "persist=true requires 'domain' or an active tab with an http/https URL".to_owned())?;
            self.pacing_config = self.bridge.set_domain_pacing(dom, mode).await.map_err(|e| e.to_string())?;
            self.pacing_fetched_at = Some(Instant::now());
            self.session_domain_overrides.remove(dom);
        } else {
            self.sync_pacing_config(true).await;
            if let Some(ref dom) = explicit_domain {
                self.session_domain_overrides.insert(dom.clone(), mode);
            } else {
                self.session_pacing_override = Some(mode);
            }
        }
        self.apply_pacing_to_sessions();

        let probe_url = explicit_domain
            .as_deref()
            .map(|d| format!("https://{d}/"))
            .or(current_url)
            .or_else(|| resolved_domain.as_deref().map(|d| format!("https://{d}/")));
        let effective = effective_pacing_mode(
            &self.pacing_config,
            probe_url.as_deref(),
            self.session_pacing_override,
            &self.session_domain_overrides,
        );
        Ok(tool_json_result(&json!({
            "session_mode": mode, "effective_mode": effective, "persisted": persist, "domain": resolved_domain, "pacing": self.pacing_config,
        })))
    }

    async fn handle_fill_credential(&mut self, args: &Value) -> Result<Value, String> {
        let cred_id = req_str(args, "credential_id")?;
        let mode = match args.get("mode") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(CredentialFillMode::parse(raw)?),
            Some(_) => {
                return Err(
                    "invalid credential fill mode: expected string (auto, username_only, password_only, or both)".to_owned(),
                );
            }
        };
        let raw_target = profile_target(args, self.selected_profile_id.as_deref());
        let status_res = self.bridge.profile_status(&raw_target).await;
        let status = self.map_bridge(&raw_target, status_res).await?;
        let canonical_id = status.profile_id.clone();
        self.record_alias(&raw_target, &canonical_id);
        self.record_alias(&status.name, &canonical_id);
        self.reconcile_profile_ownership(&canonical_id, status.started_at, status.keep_open).await;
        if status.state != "running" {
            return Err(format!("profile '{canonical_id}' is not running (state={})", status.state));
        }
        self.sync_pacing_config(false).await;

        let explicit_tab = opt_str(args, "tab_id").or_else(|| opt_str(args, "target_id")).map(str::to_owned);
        let target_id = match explicit_tab {
            Some(tid) => tid,
            None => self.sessions.get(&canonical_id)
                .and_then(|s| s.active_target_id().map(str::to_owned))
                .ok_or_else(|| format!(
                    "no active tab selected for profile '{canonical_id}'; open or select a tab with browser_tabs (or pass tab_id) before calling browser_fill_credential"
                ))?,
        };

        if let Some(s) = self.sessions.get_mut(&canonical_id) {
            let _ = s.pace_before_target(&target_id).await;
        } else if let Some(prev) = self.profile_last_action_at.get(&canonical_id).copied() {
            let probe_url = self.resolve_credential_probe_url(&canonical_id, cred_id, status.debug_port, &target_id).await;
            let delay = inter_action_delay(effective_pacing_mode(
                &self.pacing_config,
                probe_url.as_deref(),
                self.session_pacing_override,
                &self.session_domain_overrides,
            ));
            if let Some(rem) = delay.checked_sub(prev.elapsed()).filter(|d| !d.is_zero()) {
                tokio::time::sleep(rem).await;
            }
        }

        let res = self.bridge.fill_credential(
            &canonical_id, cred_id, Some(&target_id),
            opt_str(args, "username_selector"), opt_str(args, "password_selector"),
            opt_bool(args, "submit").unwrap_or(false),
            mode,
        ).await;
        let fill_res = self.map_bridge(&canonical_id, res).await?;
        if !fill_res.origin.is_empty() {
            self.credential_origins.insert((canonical_id.clone(), cred_id.to_owned()), fill_res.origin.clone());
        }
        let now = Instant::now();
        self.record_profile_action_at(&canonical_id, now);
        if let Some(s) = self.sessions.get_mut(&canonical_id) { s.set_last_action_at(Some(now)); }
        Ok(tool_json_result(&json!(fill_res)))
    }

    async fn call_browser_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let err = match self.run_browser_tool(name, args).await {
            Ok(v) => return Ok(v),
            Err(e) if e.is_connection_lost() => e,
            Err(e) => return Err(e.into_message()),
        };
        let Some(pid) = self.selected_profile_id.clone() else { return Err(err.into_message()) };
        tracing::info!(%pid, error = %err.into_message(), "CDP connection lost; reconnecting");
        if let Some(prev_session) = self.sessions.get(&pid) {
            let active_target_id = prev_session.active_target_id().map(str::to_owned);
            let owned_tab_ids = prev_session.owned_tab_ids().clone();
            if active_target_id.is_some() || !owned_tab_ids.is_empty() {
                let started_at = self.profile_meta.get(&pid).and_then(|m| m.started_at)
                    .or_else(|| self.owned_profiles.get(&pid).copied());
                self.saved_tab_states.insert(pid.clone(), SavedTabState { started_at, active_target_id, owned_tab_ids });
            }
        }
        self.forget_session(&pid).await;
        self.profile_meta.remove(&pid);
        if is_safe_to_repeat(name, args) {
            return self.run_browser_tool(name, args).await.map_err(BrowserToolError::into_message);
        }
        self.active_cdp_session().await?;
        Err(format!("CDP connection to profile '{pid}' was lost (browser restarted?); the session was reconnected but '{name}' was not repeated automatically: check the page state and retry"))
    }

    async fn run_browser_tool(&mut self, name: &str, args: &Value) -> Result<Value, BrowserToolError> {
        if name == "browser_tabs" {
            let action = req_str(args, "action")?;
            if !matches!(action, "list" | "new" | "select" | "close") {
                return Err(format!("invalid browser_tabs action '{action}'; expected list|new|select|close").into());
            }
            let url = opt_str(args, "url").map(str::to_owned);
            let new_window = opt_bool(args, "new_window").unwrap_or(false);
            if action == "new" {
                if let Some(ref u) = url { validate_navigation_url(u, true)?; }
            }
            let (index, tid) = if matches!(action, "select" | "close") {
                let idx = opt_strict_usize(args, "index")?;
                let tab_id = opt_strict_non_empty_str(args, "tab_id")?.map(str::to_owned);
                let target_id = opt_strict_non_empty_str(args, "target_id")?.map(str::to_owned);
                let resolved_tid = tab_id.or(target_id);
                if action == "select" && idx.is_none() && resolved_tid.is_none() {
                    return Err("either 'index' or 'tab_id' must be specified for browser_tabs select".to_owned().into());
                }
                (idx, resolved_tid)
            } else {
                (None, None)
            };
            let pid = self.selected_profile_id.clone();
            let session = self.active_cdp_session().await?;
            let out = match action {
                "list" => json!({ "tabs": session.list_tabs().await? }),
                "new" => json!({ "tab": session.new_tab(url.as_deref(), new_window).await?, "new_window": new_window }),
                "select" => json!({ "tab": session.select_tab(index, tid.as_deref()).await? }),
                "close" => json!({ "closed_target_id": session.close_tab(index, tid.as_deref()).await? }),
                _ => unreachable!(),
            };
            let ts = session.last_action_at();
            if let (Some(pid), Some(ts)) = (pid, ts) { self.record_profile_action_at(&pid, ts); }
            return Ok(tool_json_result(&out));
        }

        if name == "browser_navigate" {
            validate_navigation_url(req_str(args, "url")?, false)?;
        }
        let save_path = if name == "browser_take_screenshot" {
            opt_str(args, "path").map(|p| resolve_screenshot_path(&self.bridge.data_dir().join(SCREENSHOTS_DIR), p)).transpose()?
        } else { None };
        let upload_paths = if name == "browser_file_upload" {
            let raw = req_string_array(args, "paths")?;
            validate_upload_paths_for_data_dir(&raw, Some(self.bridge.data_dir()))?;
            Some(raw)
        } else { None };

        let tab_override = opt_str(args, "tab_id").map(str::to_owned);
        let pid = self.selected_profile_id.clone();
        let session = self.active_cdp_session().await?;
        let prev_tab = if let Some(ref tid) = tab_override {
            session.validate_target_exists(tid).await?;
            let prev = session.active_target_id().map(str::to_owned);
            session.set_active_target_id_raw(Some(tid.clone()));
            Some(prev)
        } else { None };
        let result = run_tab_scoped_browser_tool(session, name, args, save_path, upload_paths).await;
        if let Some(prev) = prev_tab { session.set_active_target_id_raw(prev); }
        let ts = session.last_action_at();
        if let (Some(pid), Some(ts)) = (pid, ts) { self.record_profile_action_at(&pid, ts); }
        result
    }

    fn session_status_snapshot(&self, profile_id: &str) -> (Option<String>, Vec<String>, Option<Value>) {
        let Some(s) = self.sessions.get(profile_id) else { return (None, Vec::new(), None) };
        let mut owned: Vec<String> = s.owned_tab_ids().iter().cloned().collect();
        owned.sort();
        (s.active_target_id().map(str::to_owned), owned, s.active_pending_dialog().and_then(|d| serde_json::to_value(d).ok()))
    }

    async fn reconcile_profile_ownership(
        &mut self,
        profile_id: &str,
        live_started_at: Option<i64>,
        keep_open: bool,
    ) -> bool {
        let prev_owned_sa = self.owned_profiles.get(profile_id).copied();
        let prev_meta_sa = self.profile_meta.get(profile_id).and_then(|m| m.started_at);
        let prev_saved_sa = self.saved_tab_states.get(profile_id).and_then(|s| s.started_at);

        if keep_open {
            self.owned_profiles.remove(profile_id);
        }
        let owned_mismatch = prev_owned_sa.is_some_and(|owned_sa| live_started_at != Some(owned_sa));
        if owned_mismatch {
            self.owned_profiles.remove(profile_id);
        }
        let instance_changed = owned_mismatch
            || prev_meta_sa.is_some_and(|sa| live_started_at != Some(sa))
            || prev_saved_sa.is_some_and(|sa| live_started_at != Some(sa));

        if instance_changed {
            if let Some(old_sa) = prev_owned_sa.or(prev_meta_sa).or(prev_saved_sa) {
                self.revoked_owned_started_at.insert(profile_id.to_owned(), old_sa);
            }
            self.forget_session(profile_id).await;
            self.saved_tab_states.remove(profile_id);
            self.profile_meta.remove(profile_id);
        }

        let isolate = keep_open || !self.owned_profiles.contains_key(profile_id);
        if let Some(s) = self.sessions.get_mut(profile_id) {
            s.set_isolate_user_tabs(isolate);
        }
        instance_changed
    }

    fn update_ownership_after_open(&mut self, opened: &OpenProfileResponse) {
        let owned = match opened.started_at {
            Some(sa) if !opened.keep_open => {
                if opened.already_open {
                    self.owned_profiles.get(&opened.profile_id) == Some(&sa)
                } else {
                    opened.owned_by_connection
                }
            }
            _ => false,
        };
        match opened.started_at {
            Some(sa) if owned => { self.owned_profiles.insert(opened.profile_id.clone(), sa); }
            _ => { self.owned_profiles.remove(&opened.profile_id); }
        }
    }

    fn lookup_started_at(&self, target: &str) -> Option<i64> {
        let trimmed = target.trim();
        let canonical = self.profile_aliases.get(trimmed).map(String::as_str).unwrap_or(trimmed);
        if let Some(revoked_sa) = self.revoked_owned_started_at.get(canonical).copied() {
            if !self.owned_profiles.contains_key(canonical) {
                return Some(revoked_sa);
            }
        }
        self.profile_meta.get(canonical).and_then(|m| m.started_at)
            .or_else(|| self.owned_profiles.get(canonical).copied())
    }

    fn cache_credential_origins(&mut self, profile_id: &str, creds: &[antidebrowser_core::models::CredentialSummary]) {
        for c in creds {
            if let Some(url) = origin_pattern_to_probe_url(&c.origin_pattern) {
                self.credential_origins.insert((profile_id.to_owned(), c.id.clone()), url);
            }
        }
    }

    async fn resolve_credential_probe_url(
        &mut self,
        canonical_id: &str,
        cred_id: &str,
        debug_port: Option<u16>,
        target_id: &str,
    ) -> Option<String> {
        if let Some(url) = self.credential_origins.get(&(canonical_id.to_owned(), cred_id.to_owned())) {
            return Some(url.clone());
        }
        if let Ok(creds) = self.bridge.list_credentials(canonical_id).await {
            self.cache_credential_origins(&creds.profile_id, &creds.credentials);
            if let Some(url) = self.credential_origins.get(&(canonical_id.to_owned(), cred_id.to_owned())) {
                return Some(url.clone());
            }
        }
        if let Some(port) = debug_port {
            if let Some(url) = fetch_cdp_target_url(port, target_id).await {
                return Some(url);
            }
        }
        None
    }

    fn record_profile_action_at(&mut self, profile_id: &str, ts: Instant) {
        self.profile_last_action_at
            .entry(profile_id.to_owned())
            .and_modify(|prev| { if ts > *prev { *prev = ts; } })
            .or_insert(ts);
    }

    fn preserve_session_tab_state(&mut self, profile_id: &str, started_at: Option<i64>) {
        if let Some(prev_session) = self.sessions.get(profile_id) {
            let active_target_id = prev_session.active_target_id().map(str::to_owned);
            let owned_tab_ids = prev_session.owned_tab_ids().clone();
            if active_target_id.is_some() || !owned_tab_ids.is_empty() {
                let effective_sa = started_at
                    .or_else(|| self.profile_meta.get(profile_id).and_then(|m| m.started_at))
                    .or_else(|| self.owned_profiles.get(profile_id).copied());
                self.saved_tab_states
                    .entry(profile_id.to_owned())
                    .and_modify(|s| {
                        if effective_sa.is_some() { s.started_at = effective_sa; }
                        if active_target_id.is_some() { s.active_target_id = active_target_id.clone(); }
                        s.owned_tab_ids.extend(owned_tab_ids.iter().cloned());
                    })
                    .or_insert(SavedTabState {
                        started_at: effective_sa,
                        active_target_id,
                        owned_tab_ids,
                    });
            }
        }
    }

    async fn forget_session(&mut self, profile_id: &str) {
        if let Some(mut s) = self.sessions.remove(profile_id) {
            if let Some(ts) = s.last_action_at() {
                self.record_profile_action_at(profile_id, ts);
            }
            s.disconnect().await;
        }
    }

    async fn revoke_blocked_profile(&mut self, target: &str) {
        let trimmed = target.trim();
        let mut ids: HashSet<String> = HashSet::new();
        if !trimmed.is_empty() { ids.insert(trimmed.to_owned()); }
        if let Some(cid) = self.profile_aliases.get(trimmed) {
            ids.insert(cid.clone());
        }
        if trimmed.eq_ignore_ascii_case("default") {
            if let Some(def) = self.bridge.health().await.ok().and_then(|h| h.default_agent_profile_id) {
                ids.insert(def);
            }
        }
        for id in ids {
            self.forget_session(&id).await;
            self.profile_meta.remove(&id);
            self.owned_profiles.remove(&id);
            self.revoked_owned_started_at.remove(&id);
            self.saved_tab_states.remove(&id);
            self.profile_last_action_at.remove(&id);
            self.credential_origins.retain(|(p, _), _| p != &id);
            if self.selected_profile_id.as_deref() == Some(id.as_str()) {
                self.selected_profile_id = None;
            }
        }
    }

    async fn sync_pacing_config(&mut self, force: bool) {
        if force || self.pacing_fetched_at.is_none_or(|t| t.elapsed() >= PACING_CACHE_TTL) {
            if let Ok(cfg) = self.bridge.get_pacing().await {
                self.pacing_config = cfg;
                self.pacing_fetched_at = Some(Instant::now());
            }
        }
        self.apply_pacing_to_sessions();
    }

    fn apply_pacing_to_sessions(&mut self) {
        for s in self.sessions.values_mut() {
            s.set_pacing_config(self.pacing_config.clone());
            s.set_session_pacing_override(self.session_pacing_override);
            s.set_session_domain_overrides(self.session_domain_overrides.clone());
        }
    }

    async fn fetch_open_tabs_best_effort(&mut self, profile_id: &str) -> Option<Vec<Value>> {
        let format_tabs = |tabs: Vec<crate::cdp_session::TabInfo>| -> Vec<Value> {
            tabs.into_iter()
                .map(|t| {
                    json!({
                        "id": t.target_id,
                        "title": t.title,
                        "url": t.url,
                        "active": t.active,
                        "owned": t.owned,
                    })
                })
                .collect()
        };

        if let Some(session) = self.sessions.get_mut(profile_id) {
            return tokio::time::timeout(Duration::from_secs(2), session.list_tabs())
                .await
                .ok()
                .and_then(Result::ok)
                .map(format_tabs);
        }

        let meta = self.profile_meta.get(profile_id)?.clone();
        if meta.ws_url.trim().is_empty() && meta.debug_port.is_none() {
            return None;
        }
        let mut session = tokio::time::timeout(
            Duration::from_secs(2),
            CdpBrowserSession::connect(&meta.ws_url, meta.debug_port),
        )
        .await
        .ok()?
        .ok()?;

        let isolate_user_tabs = meta.keep_open || !self.owned_profiles.contains_key(profile_id);
        session.set_pacing_config(self.pacing_config.clone());
        session.set_session_pacing_override(self.session_pacing_override);
        session.set_session_domain_overrides(self.session_domain_overrides.clone());
        session.set_last_action_at(self.profile_last_action_at.get(profile_id).copied());
        session.set_blocked_data_dir(self.bridge.data_dir().to_path_buf());
        session.set_isolate_user_tabs(isolate_user_tabs);

        if let Some(saved) = self.saved_tab_states.get(profile_id).cloned() {
            session.set_owned_tab_ids_raw(saved.owned_tab_ids.clone());
            session.set_active_target_id_raw(saved.active_target_id.clone());
            let tabs = match tokio::time::timeout(Duration::from_secs(2), session.list_tabs()).await {
                Ok(Ok(tabs)) => tabs,
                _ => {
                    session.disconnect().await;
                    return None;
                }
            };
            let prev_active_still_exists = saved
                .active_target_id
                .as_deref()
                .is_none_or(|tid| tabs.iter().any(|t| t.target_id == tid));
            if prev_active_still_exists {
                self.saved_tab_states.remove(profile_id);
                self.sessions.insert(profile_id.to_owned(), session);
            } else {
                session.disconnect().await;
            }
            return Some(format_tabs(tabs));
        }

        let tabs = match tokio::time::timeout(Duration::from_secs(2), session.list_tabs()).await {
            Ok(Ok(tabs)) => tabs,
            _ => {
                session.disconnect().await;
                return None;
            }
        };
        self.sessions.insert(profile_id.to_owned(), session);
        Some(format_tabs(tabs))
    }

    async fn active_cdp_session(&mut self) -> Result<&mut CdpBrowserSession, String> {
        let pid = self.selected_profile_id.clone().ok_or_else(|| {
            "no browser profile selected; call antidebrowser_browser_open or antidebrowser_browser_select first".to_owned()
        })?;
        let prev_active_target_id = self.sessions.get(&pid)
            .and_then(|s| s.active_target_id().map(str::to_owned))
            .or_else(|| self.saved_tab_states.get(&pid).and_then(|s| s.active_target_id.clone()));
        let prev_started_at = self.profile_meta.get(&pid).and_then(|m| m.started_at)
            .or_else(|| self.saved_tab_states.get(&pid).and_then(|s| s.started_at))
            .or_else(|| self.owned_profiles.get(&pid).copied());
        let status_res = self.bridge.profile_status(&pid).await;
        let mut effective_status = self.map_bridge(&pid, status_res).await?;
        self.record_alias(&effective_status.name, &effective_status.profile_id);
        let mut instance_changed = self.reconcile_profile_ownership(&pid, effective_status.started_at, effective_status.keep_open).await;
        if let Some(meta) = self.profile_meta.get_mut(&pid) {
            meta.keep_open = effective_status.keep_open;
            if effective_status.started_at.is_some() { meta.started_at = effective_status.started_at; }
        }
        self.sync_pacing_config(false).await;

        if !self.sessions.contains_key(&pid) {
            if effective_status.state != "running" {
                return Err(format!("profile '{pid}' is not running"));
            }
            let (ws_url, debug_port, cached_started_at) = {
                let live_ws = effective_status.ws_url.clone().unwrap_or_default();
                if !live_ws.is_empty() || effective_status.debug_port.is_some() {
                    (live_ws, effective_status.debug_port, effective_status.started_at)
                } else if let Some(m) = self.profile_meta.get(&pid) {
                    (m.ws_url.clone(), m.debug_port, m.started_at)
                } else {
                    (live_ws, effective_status.debug_port, effective_status.started_at)
                }
            };

            let mut session = match CdpBrowserSession::connect(&ws_url, debug_port).await {
                Ok(s) => s,
                Err(CdpSessionError::Connection(_) | CdpSessionError::WebSocket(_)) => {
                    let st_res = self.bridge.profile_status(&pid).await;
                    let st = self.map_bridge(&pid, st_res).await?;
                    if self.reconcile_profile_ownership(&pid, st.started_at, st.keep_open).await {
                        instance_changed = true;
                    }
                    if st.state != "running" { return Err(format!("profile '{pid}' is no longer running")); }
                    let s = CdpBrowserSession::connect(st.ws_url.as_deref().unwrap_or(""), st.debug_port).await.map_err(|e| e.to_string())?;
                    effective_status = st;
                    s
                }
                Err(e) => return Err(e.to_string()),
            };
            let isolate_user_tabs = effective_status.keep_open || !self.owned_profiles.contains_key(&pid);
            session.set_pacing_config(self.pacing_config.clone());
            session.set_session_pacing_override(self.session_pacing_override);
            session.set_session_domain_overrides(self.session_domain_overrides.clone());
            session.set_last_action_at(self.profile_last_action_at.get(&pid).copied());
            session.set_blocked_data_dir(self.bridge.data_dir().to_path_buf());
            session.set_isolate_user_tabs(isolate_user_tabs);

            let saved = self.saved_tab_states.remove(&pid);
            let effective_started_at = effective_status.started_at.or(cached_started_at).or_else(|| saved.as_ref().and_then(|s| s.started_at));
            self.profile_meta.insert(pid.clone(), OpenedProfileMeta {
                debug_port: effective_status.debug_port,
                ws_url: session.ws_url().to_owned(),
                keep_open: effective_status.keep_open,
                started_at: effective_started_at,
            });

            let restarted = instance_changed || match (prev_started_at, effective_status.started_at) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let restore_err = if restarted {
                prev_active_target_id
                    .or_else(|| saved.and_then(|s| s.active_target_id))
                    .map(|tid| {
                        format!("browser for profile '{pid}' restarted and previously active tab '{tid}' no longer exists; open or select a tab with browser_tabs before continuing")
                    })
            } else if let Some(saved) = saved {
                match session.restore_and_verify_tab_state(saved.active_target_id, saved.owned_tab_ids).await {
                    Ok(()) => None,
                    Err(CdpSessionError::TabNotFound(tid)) => Some(format!(
                        "CDP reconnected to profile '{pid}', but previously active tab '{tid}' no longer exists (tab closed or browser restarted); open or select a tab with browser_tabs before continuing"
                    )),
                    Err(e) => Some(e.to_string()),
                }
            } else {
                None
            };

            self.sessions.insert(pid.clone(), session);
            if let Some(msg) = restore_err {
                return Err(msg);
            }
        }
        let isolate_user_tabs = effective_status.keep_open || !self.owned_profiles.contains_key(&pid);
        let session = self.sessions.get_mut(&pid).ok_or_else(|| "failed to obtain CDP session".to_owned())?;
        session.set_isolate_user_tabs(isolate_user_tabs);
        Ok(session)
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

async fn close_saved_tabs_on_status(
    status: &crate::bridge::ProfileStatusResponse,
    owned_tab_ids: HashSet<String>,
) -> Vec<String> {
    if owned_tab_ids.is_empty() || status.state != "running" {
        return Vec::new();
    }
    let fallback: Vec<String> = {
        let mut v: Vec<String> = owned_tab_ids.iter().cloned().collect();
        v.sort();
        v
    };
    let ws_url = status.ws_url.as_deref().unwrap_or("");
    let attempt = tokio::time::timeout(Duration::from_secs(3), async {
        let Ok(mut session) = CdpBrowserSession::connect(ws_url, status.debug_port).await else {
            return fallback.clone();
        };
        session.set_owned_tab_ids_raw(owned_tab_ids);
        let _ = session.list_tabs().await;
        let remaining = session.close_owned_tabs().await;
        session.disconnect().await;
        remaining
    })
    .await;
    attempt.unwrap_or(fallback)
}

/// Closes agent-owned tabs on an owned non-`keep_open` profile before `close_profile_if_instance`
/// so Chromium does not record agent tabs in `Default/Sessions/Session_*`.
/// Returns `(remaining_session, tabs_handled, instance_already_changed, remaining_owned_tabs)`.
async fn close_owned_tabs_for_closing_profile(
    bridge: &mut LocalApiBridge,
    profile_id: &str,
    expected_started_at: i64,
    session: Option<CdpBrowserSession>,
    saved: Option<&SavedTabState>,
) -> (Option<CdpBrowserSession>, bool, bool, Vec<String>) {
    let has_owned = session.as_ref().is_some_and(|s| !s.owned_tab_ids().is_empty())
        || saved.is_some_and(|sv| !sv.owned_tab_ids.is_empty());
    if !has_owned {
        return (session, true, false, Vec::new());
    }

    let Ok(Ok(status)) = tokio::time::timeout(Duration::from_secs(4), bridge.profile_status(profile_id)).await else {
        return (session, false, false, Vec::new());
    };
    if status.started_at != Some(expected_started_at) {
        if let Some(mut s) = session {
            s.disconnect().await;
        }
        return (None, true, true, Vec::new());
    }
    if status.state != "running" {
        if let Some(mut s) = session {
            s.disconnect().await;
        }
        return (None, true, false, Vec::new());
    }

    let mut owned_ids: HashSet<String> = HashSet::new();
    if let Some(ref s) = session {
        owned_ids.extend(s.owned_tab_ids().iter().cloned());
    }
    if let Some(sv) = saved {
        owned_ids.extend(sv.owned_tab_ids.iter().cloned());
    }
    if owned_ids.is_empty() {
        return (session, true, false, Vec::new());
    }

    if let Some(mut s) = session {
        s.set_owned_tab_ids_raw(owned_ids.clone());
        match tokio::time::timeout(Duration::from_secs(2), s.list_tabs()).await {
            Ok(Ok(tabs)) => {
                let live_owned_count = tabs.iter().filter(|t| s.owned_tab_ids().contains(&t.target_id)).count();
                let all_tabs_owned = !tabs.is_empty() && live_owned_count == tabs.len();
                if live_owned_count > 0 {
                    let mut remaining = tokio::time::timeout(Duration::from_secs(3), s.close_owned_tabs())
                        .await
                        .unwrap_or_else(|_| {
                            let mut v: Vec<String> = s.owned_tab_ids().iter().cloned().collect();
                            v.sort();
                            v
                        });
                    s.disconnect().await;
                    if !all_tabs_owned && !remaining.is_empty() {
                        remaining = close_saved_tabs_on_status(&status, remaining.into_iter().collect()).await;
                    }
                    return (None, true, false, remaining);
                }
                s.disconnect().await;
                return (None, true, false, Vec::new());
            }
            _ => {
                s.disconnect().await;
                let remaining = close_saved_tabs_on_status(&status, owned_ids).await;
                return (None, true, false, remaining);
            }
        }
    }

    let remaining = close_saved_tabs_on_status(&status, owned_ids).await;
    (None, true, false, remaining)
}

async fn close_saved_tabs_guarded(
    bridge: &mut LocalApiBridge,
    profile_id: &str,
    expected_started_at: Option<i64>,
    owned_tab_ids: HashSet<String>,
) -> Vec<String> {
    if owned_tab_ids.is_empty() {
        return Vec::new();
    }
    let fallback: Vec<String> = {
        let mut v: Vec<String> = owned_tab_ids.iter().cloned().collect();
        v.sort();
        v
    };
    let attempt = tokio::time::timeout(Duration::from_secs(3), async {
        let Ok(status) = bridge.profile_status(profile_id).await else { return fallback.clone() };
        if status.state != "running" {
            return Vec::new();
        }
        let same_instance = match (expected_started_at, status.started_at) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        if !same_instance {
            return Vec::new();
        }
        let ws_url = status.ws_url.as_deref().unwrap_or("");
        let Ok(mut session) = CdpBrowserSession::connect(ws_url, status.debug_port).await else { return fallback.clone() };
        session.set_owned_tab_ids_raw(owned_tab_ids);
        let remaining = session.close_owned_tabs().await;
        session.disconnect().await;
        remaining
    }).await;
    attempt.unwrap_or(fallback)
}

async fn close_profile_owned_tabs(
    bridge: &mut LocalApiBridge,
    profile_id: &str,
    session: Option<CdpBrowserSession>,
    saved: Option<SavedTabState>,
    fallback_started_at: Option<i64>,
) -> Vec<String> {
    let expected_sa = saved.as_ref().and_then(|s| s.started_at).or(fallback_started_at);
    if let Some(mut s) = session {
        if let Some(sv) = saved {
            let mut merged = s.owned_tab_ids().clone();
            merged.extend(sv.owned_tab_ids);
            s.set_owned_tab_ids_raw(merged);
        }
        let owned_snapshot: HashSet<String> = s.owned_tab_ids().clone();
        let remaining = match tokio::time::timeout(Duration::from_secs(3), s.close_owned_tabs()).await {
            Ok(rem) => rem,
            Err(_) => {
                let mut v: Vec<String> = owned_snapshot.into_iter().collect();
                v.sort();
                v
            }
        };
        s.disconnect().await;
        if remaining.is_empty() {
            return Vec::new();
        }
        return close_saved_tabs_guarded(bridge, profile_id, expected_sa, remaining.into_iter().collect()).await;
    }
    if let Some(sv) = saved {
        if !sv.owned_tab_ids.is_empty() {
            return close_saved_tabs_guarded(bridge, profile_id, expected_sa, sv.owned_tab_ids).await;
        }
    }
    Vec::new()
}

async fn run_tab_scoped_browser_tool(
    session: &mut CdpBrowserSession,
    name: &str,
    args: &Value,
    save_path: Option<PathBuf>,
    upload_paths: Option<Vec<String>>,
) -> Result<Value, BrowserToolError> {
    match name {
        "browser_navigate" => Ok(tool_json_result(&json!(session.navigate(req_str(args, "url")?, None).await?))),
        "browser_navigate_back" => Ok(tool_json_result(&json!(session.navigate_back().await?))),
        "browser_snapshot" => Ok(tool_text_result(session.snapshot().await?.text)),
        "browser_click" => Ok(tool_json_result(&session.click(opt_str(args, "ref"), opt_str(args, "selector")).await?)),
        "browser_type" => Ok(tool_json_result(&session.type_text(
            opt_str(args, "ref"), opt_str(args, "selector"), req_str_allow_empty(args, "text")?,
            opt_bool(args, "clear").unwrap_or(false), opt_bool(args, "submit").unwrap_or(false),
        ).await?)),
        "browser_press_key" => Ok(tool_json_result(&session.press_key(req_str(args, "key")?).await?)),
        "browser_evaluate" => Ok(tool_json_result(&json!({ "value": session.evaluate(req_str(args, "expression")?).await? }))),
        "browser_take_screenshot" => {
            let full_page = opt_bool(args, "full_page").unwrap_or(false);
            let shot = session.take_screenshot(full_page).await?;
            if let Some(ref p) = save_path { write_screenshot_file(p, &shot.png_bytes, opt_bool(args, "overwrite").unwrap_or(false))?; }
            let meta = json!({ "target_id": shot.target_id, "bytes": shot.png_bytes.len(), "full_page": full_page, "path": save_path.as_ref().map(|p| p.to_string_lossy().into_owned()) });
            Ok(json!({ "content": [{ "type": "image", "data": shot.base64_png, "mimeType": "image/png" }, { "type": "text", "text": serde_json::to_string_pretty(&meta).unwrap_or_default() }], "isError": false }))
        }
        "browser_wait_for" => Ok(tool_json_result(&session.wait_for(opt_str(args, "selector"), opt_str(args, "text"), args.get("timeout_ms").and_then(Value::as_u64).unwrap_or(10_000)).await?)),
        "browser_console_messages" => Ok(tool_json_result(&json!({ "messages": session.console_messages(opt_bool(args, "clear").unwrap_or(false)).await? }))),
        "browser_file_upload" => {
            let paths = match upload_paths { Some(p) => p, None => req_string_array(args, "paths")? };
            Ok(tool_json_result(&session.file_upload(&paths, opt_str(args, "ref"), opt_str(args, "selector")).await?))
        }
        "browser_hover" => Ok(tool_json_result(&session.hover(opt_str(args, "ref"), opt_str(args, "selector")).await?)),
        "browser_select_option" => Ok(tool_json_result(&session.select_option(opt_str(args, "ref"), opt_str(args, "selector"), &req_string_array(args, "values")?).await?)),
        "browser_scroll" => Ok(tool_json_result(&session.scroll(opt_str(args, "direction"), opt_i64(args, "amount").and_then(|n| i32::try_from(n).ok()), opt_str(args, "ref"), opt_str(args, "selector")).await?)),
        "browser_handle_dialog" => {
            let accept = opt_bool(args, "accept").ok_or_else(|| "missing required boolean argument 'accept'".to_owned())?;
            Ok(tool_json_result(&session.handle_dialog(accept, args.get("prompt_text").and_then(Value::as_str)).await?))
        }
        "browser_fill_form" => {
            let val = args.get("fields").ok_or_else(|| "missing required array argument 'fields'".to_owned())?;
            let fields: Vec<FormFieldInput> = serde_json::from_value(val.clone()).map_err(|e| format!("invalid 'fields' argument: {e}"))?;
            Ok(tool_json_result(&session.fill_form(&fields).await?))
        }
        "browser_network_requests" => Ok(tool_json_result(&session.network_requests(opt_str(args, "action").unwrap_or("list"), opt_str(args, "filter"), opt_usize(args, "limit")).await?)),
        other => Err(format!("Unknown tool: {other}").into()),
    }
}

// ============================================================================
// Argument, JSON-RPC, Screenshot Security & Tool Schema Helpers
// ============================================================================

fn profile_target(args: &Value, fallback: Option<&str>) -> String {
    opt_str(args, "profile_id").or_else(|| opt_str(args, "profile_name"))
        .or_else(|| fallback.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("default").to_owned()
}
fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> { args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) }
fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> { opt_str(args, key).ok_or_else(|| format!("missing required string argument '{key}'")) }
fn req_str_allow_empty<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> { args.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing required string argument '{key}'")) }
fn opt_bool(args: &Value, key: &str) -> Option<bool> { args.get(key).and_then(Value::as_bool) }
fn opt_i64(args: &Value, key: &str) -> Option<i64> { args.get(key).and_then(Value::as_i64) }
fn opt_usize(args: &Value, key: &str) -> Option<usize> { args.get(key).and_then(Value::as_u64).map(|n| n as usize) }

fn opt_strict_usize(args: &Value, key: &str) -> Result<Option<usize>, String> {
    let Some(val) = args.get(key) else { return Ok(None) };
    val.as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .map(Some)
        .ok_or_else(|| format!("invalid '{key}' argument: expected a non-negative integer"))
}

fn opt_strict_non_empty_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    let Some(val) = args.get(key) else { return Ok(None) };
    val.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Some)
        .ok_or_else(|| format!("invalid '{key}' argument: expected a non-empty string"))
}

fn req_string_array(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let arr = args.get(key).and_then(Value::as_array).ok_or_else(|| format!("missing required string array argument '{key}'"))?;
    arr.iter().enumerate().map(|(i, v)| v.as_str().map(str::to_owned).ok_or_else(|| format!("argument '{key}[{i}]' must be a string"))).collect()
}

fn copy_opt_fields(src: &Value, dst: &mut Value, keys: &[&str]) {
    for &k in keys { if let Some(v) = src.get(k).filter(|v| !v.is_null()) { dst[k] = v.clone(); } }
}

fn valid_jsonrpc_id(v: &Value) -> Option<Value> {
    matches!(v, Value::String(_) | Value::Number(_) | Value::Null).then(|| v.clone())
}

fn origin_pattern_to_probe_url(pattern: &str) -> Option<String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() { return None; }
    if trimmed.contains("://") {
        Some(trimmed.to_owned())
    } else {
        let host = trimmed.strip_prefix("*.").unwrap_or(trimmed);
        (!host.is_empty()).then(|| format!("https://{host}/"))
    }
}

async fn fetch_cdp_target_url(port: u16, target_id: &str) -> Option<String> {
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(1)).pool_max_idle_per_host(0).build().ok()?;
    let url = format!("http://127.0.0.1:{port}/json/list");
    let resp = tokio::time::timeout(Duration::from_secs(1), client.get(&url).send()).await.ok()?.ok()?;
    if !resp.status().is_success() { return None; }
    let list: Vec<Value> = tokio::time::timeout(Duration::from_secs(1), resp.json()).await.ok()?.ok()?;
    list.into_iter()
        .find(|t| t.get("id").and_then(Value::as_str) == Some(target_id))
        .and_then(|t| t.get("url").and_then(Value::as_str).map(str::to_owned))
        .filter(|u| !u.is_empty())
}

fn jsonrpc_ok(id: Value, result: Value) -> Value { json!({ "jsonrpc": "2.0", "id": id, "result": result }) }
fn jsonrpc_error(id: Value, code: i64, msg: impl Into<String>) -> Value { json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg.into() } }) }
fn tool_text_result(text: String) -> Value { json!({ "content": [{ "type": "text", "text": text }], "isError": false }) }
fn tool_json_result(val: &Value) -> Value { tool_text_result(serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())) }
fn tool_error_result(msg: String) -> Value { json!({ "content": [{ "type": "text", "text": msg }], "isError": true }) }

/// Removes raw CDP transport fields (`ws_url`, `debug_port`) from MCP tool JSON responses
/// so callers cannot bypass MCP guardrails (tab isolation, pacing, upload/network guards).
fn strip_cdp_transport_fields(mut value: Value) -> Value {
    fn strip_in_place(v: &mut Value) {
        match v {
            Value::Object(map) => {
                map.remove("ws_url");
                map.remove("debug_port");
                for child in map.values_mut() {
                    strip_in_place(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    strip_in_place(item);
                }
            }
            _ => {}
        }
    }
    strip_in_place(&mut value);
    value
}

fn is_safe_to_repeat(name: &str, args: &Value) -> bool {
    match name {
        "browser_snapshot" | "browser_take_screenshot" | "browser_wait_for" | "browser_console_messages" => true,
        "browser_tabs" => matches!(args.get("action").and_then(Value::as_str), Some("list" | "select")),
        "browser_network_requests" => matches!(args.get("action").and_then(Value::as_str), None | Some("list")),
        _ => false,
    }
}

fn resolve_screenshot_path(screenshots_root: &Path, requested: &str) -> Result<PathBuf, String> {
    let req_path = Path::new(requested);
    let rel = if req_path.is_absolute() {
        req_path.strip_prefix(screenshots_root)
            .map_err(|_| format!("screenshot path must be a file name or a path inside {}", screenshots_root.display()))?
    } else { req_path };
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("invalid screenshot path '{requested}': use a plain file name inside {}", screenshots_root.display()));
    }
    let target = screenshots_root.join(rel);
    let parent = target.parent().ok_or_else(|| format!("invalid screenshot path '{requested}'"))?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create screenshot dir: {e}"))?;
    let canon_root = screenshots_root.canonicalize().map_err(|e| format!("failed to resolve screenshot dir: {e}"))?;
    let canon_parent = parent.canonicalize().map_err(|e| format!("failed to resolve screenshot dir: {e}"))?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(format!("screenshot path '{requested}' escapes {}", screenshots_root.display()));
    }
    Ok(target)
}

fn write_screenshot_file(path: &Path, png: &[u8], overwrite: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(format!("refusing to write screenshot over non-regular file {}", path.display())),
        Ok(_) if !overwrite => return Err(format!("screenshot file {} already exists; pass overwrite=true to replace it", path.display())),
        Ok(_) => fs::remove_file(path).map_err(|e| format!("failed to replace screenshot {}: {e}", path.display()))?,
        Err(_) => {}
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)
        .map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to set screenshot permissions on {}: {e}", path.display()))?;
    }
    file.write_all(png).map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))
}

fn parse_pacing_mode(raw: &str) -> Result<PacingMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fast" => Ok(PacingMode::Fast),
        "normal" => Ok(PacingMode::Normal),
        "careful" => Ok(PacingMode::Careful),
        other => Err(format!("invalid pacing mode '{other}'; expected 'fast', 'normal', or 'careful'")),
    }
}

fn str_prop(desc: &str) -> Value { if desc.is_empty() { json!({ "type": "string" }) } else { json!({ "type": "string", "description": desc }) } }
fn bool_prop(desc: &str) -> Value { if desc.is_empty() { json!({ "type": "boolean" }) } else { json!({ "type": "boolean", "description": desc }) } }
fn enum_prop(values: &[&str], desc: &str) -> Value {
    let mut v = json!({ "type": "string", "enum": values });
    if !desc.is_empty() { v["description"] = json!(desc); }
    v
}
fn int_prop(min: Option<i64>, max: Option<i64>, desc: &str) -> Value {
    let mut v = json!({ "type": "integer", "description": desc });
    if let Some(m) = min { v["minimum"] = json!(m); }
    if let Some(m) = max { v["maximum"] = json!(m); }
    v
}
fn str_arr_prop(min_items: Option<usize>, desc: &str) -> Value {
    let mut v = json!({ "type": "array", "items": { "type": "string" } });
    if let Some(m) = min_items { v["minItems"] = json!(m); }
    if !desc.is_empty() { v["description"] = json!(desc); }
    v
}
fn tool_def(name: &str, desc: &str, props: &[(&str, Value)], required: &[&str]) -> Value {
    let properties: Map<String, Value> = props.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
    let mut schema = json!({ "type": "object", "properties": properties, "additionalProperties": false });
    if !required.is_empty() { schema["required"] = json!(required); }
    json!({ "name": name, "description": desc, "inputSchema": schema })
}

pub fn tool_definitions() -> Vec<Value> {
    let tab = || ("tab_id", str_prop("Optional specific tab targetId."));
    let el_ref = || ("ref", str_prop("Element reference from browser_snapshot (e.g. 'e1')."));
    let sel = || ("selector", str_prop("CSS selector fallback."));
    let prof_pair = || [("profile_id", str_prop("Optional profile ID (or 'default').")), ("profile_name", str_prop("Optional profile name (supports Unicode)."))];

    vec![
        tool_def("antidebrowser_profiles_list", "List AntiDebrowser profiles with live runtime status and default_agent_profile_id (credentials redacted).",
            &[("query", str_prop("Optional search query across name, group, tags, notes, proxy host.")), ("group", str_prop("Optional group name filter.")), ("group_name", str_prop("Alias for group.")), ("keep_open", bool_prop("Optional filter for persistent keep_open profiles."))], &[]),
        tool_def("antidebrowser_profile_create", "Create a new isolated Chromium antidetect profile.",
            &[("id", str_prop("Optional explicit profile ID.")), ("custom_no", str_prop("Optional custom profile number/code.")),
              ("name", str_prop("Human-readable profile name.")),
              ("proxy_raw", str_prop("Optional proxy string (http://, https://, socks5://, or host:port[:user[:pass]]).")),
              ("group_name", str_prop("Optional folder/group name.")), ("tags", str_arr_prop(None, "Optional list of tags.")),
              ("notes", str_prop("Optional notes.")), ("keep_open", bool_prop("Keep persistently open in windowed mode across MCP disconnects.")),
              ("webrtc_policy", enum_prop(&["disable_non_proxied_udp", "default_public_interface_only", "disabled"], "Optional WebRTC IP handling policy."))], &["name"]),
        tool_def("antidebrowser_profile_update", "Update an existing AntiDebrowser profile's metadata, proxy, or keep_open setting.",
            &[("profile_id", str_prop("Profile ID, name, or 'default' to update.")), ("name", str_prop("")), ("proxy_raw", str_prop("New proxy string.")),
              ("clear_proxy", bool_prop("Set true to remove the proxy.")), ("group_name", str_prop("")), ("tags", str_arr_prop(None, "")), ("notes", str_prop("")),
              ("keep_open", bool_prop("")), ("webrtc_policy", enum_prop(&["disable_non_proxied_udp", "default_public_interface_only", "disabled"], "Optional WebRTC IP handling policy."))], &["profile_id"]),
        tool_def("antidebrowser_profile_delete", "Move a stopped profile into the trash (rejects running profiles with 409 Conflict).",
            &[("profile_id", str_prop("Stopped profile ID, name, or 'default' to trash."))], &["profile_id"]),
        tool_def("antidebrowser_browser_open", "Launch or attach to a profile's Chromium instance and select it as active (defaults to default agent profile).",
            &[prof_pair()[0].clone(), prof_pair()[1].clone(), ("headless", bool_prop("Launch headless when not keep_open (default false).")), ("sync_geoip", bool_prop("Sync timezone/locale to proxy exit GeoIP before launch."))], &[]),
        tool_def("antidebrowser_browser_select", "Switch active MCP browser context to an already-running profile without raising OS windows.", &prof_pair(), &[]),
        tool_def("antidebrowser_browser_status", "Inspect runtime status, default_agent_profile_id, owned tabs, and pending JS dialog.", &prof_pair(), &[]),
        tool_def("antidebrowser_browser_close", "Close a running profile via automation (keep_open profiles stay running and clean up only session-owned tabs).", &prof_pair(), &[]),
        tool_def("antidebrowser_credentials_list", "Call this FIRST when you see a login/sign-in form to check saved credentials for a profile. Lists saved login credential summaries (passwords are NEVER returned).", &prof_pair(), &[]),
        tool_def("antidebrowser_set_pacing", "Set human-like action pacing ('fast', 'normal', or 'careful'); effective_mode is floored by configured default_mode and stricter domain rules.",
            &[("mode", enum_prop(&["fast", "normal", "careful"], "Desired pacing mode.")), ("domain", str_prop("Optional domain scope (for persist=true or session-only domain override; defaults to active tab host when persist=true).")),
              ("persist", bool_prop("Persist domain rule in settings (cannot weaken stricter rule; default false)."))], &["mode"]),
        tool_def("browser_tabs", "List, select (MCP-internal only), open (strictly background, owned), or close tabs in the active profile. To work with a page the user already has open, inspect open_tabs (from browser_open/browser_select) or call action='list', then pick it via action='select' instead of opening a duplicate tab.",
            &[("action", enum_prop(&["list", "new", "select", "close"], "")), ("url", str_prop("Initial URL for action='new'.")),
              ("new_window", bool_prop("For action='new', open a separate background window behind the user's active window (default false). Use ONLY as a rare fallback when a regular background tab is actually blocked by a document.visibilityState === 'hidden' check (do not use upfront for ordinary sites).")),
              ("index", int_prop(Some(0), None, "0-based tab index for select/close.")), ("tab_id", str_prop("CDP targetId for select/close.")), ("target_id", str_prop("Alias for tab_id."))], &["action"]),
        tool_def("browser_navigate", "Navigate the active tab (or create an isolated background tab) to a URL without stealing OS focus.", &[("url", str_prop("Destination URL.")), tab()], &["url"]),
        tool_def("browser_navigate_back", "Navigate back one entry in the active tab's history.", &[tab()], &[]),
        tool_def("browser_snapshot", "Capture a compact accessibility/DOM text snapshot with [ref=eN] handles and any pending JS dialog.", &[tab()], &[]),
        tool_def("browser_click", "Click an element by snapshot ref or CSS selector under scoped focus emulation.", &[el_ref(), sel(), tab()], &[]),
        tool_def("browser_type", "Type text into an input/editable element by ref or CSS selector under scoped focus emulation.",
            &[el_ref(), sel(), ("text", str_prop("Text to insert.")), ("clear", bool_prop("Clear existing value (default false).")), ("submit", bool_prop("Press Enter after typing (default false).")), tab()], &["text"]),
        tool_def("browser_press_key", "Press a keyboard key (e.g. 'Enter', 'Tab', 'Escape', 'Meta+a') under scoped focus emulation.", &[("key", str_prop("Key name or modifier combo.")), tab()], &["key"]),
        tool_def("browser_evaluate", "Evaluate a JavaScript expression in the active tab (awaits promises, returns JSON).", &[("expression", str_prop("JavaScript expression.")), tab()], &["expression"]),
        tool_def("browser_take_screenshot", "Capture a PNG screenshot of the active tab without raising the browser window.",
            &[("full_page", bool_prop("Capture beyond viewport (default false).")), ("path", str_prop("Optional file name inside <data_dir>/screenshots/.")), ("overwrite", bool_prop("Replace existing file (default false).")), tab()], &[]),
        tool_def("browser_wait_for", "Wait until a CSS selector exists and/or text appears on the active page.",
            &[("selector", str_prop("CSS selector.")), ("text", str_prop("Substring in document.body.innerText.")), ("timeout_ms", int_prop(Some(100), Some(120_000), "Timeout in ms (default 10000).")), tab()], &[]),
        tool_def("browser_console_messages", "Read captured console API messages and uncaught exceptions from the active tab.", &[("clear", bool_prop("Clear console buffer (default false).")), tab()], &[]),
        tool_def("browser_file_upload", "Upload existing local files into an <input type=\"file\"> via CDP DOM.setFileInputFiles.", &[("paths", str_arr_prop(Some(1), "Local file paths.")), el_ref(), sel(), tab()], &["paths"]),
        tool_def("browser_hover", "Move mouse pointer over the center of an element under scoped focus emulation.", &[el_ref(), sel(), tab()], &[]),
        tool_def("browser_select_option", "Select <option> values inside a <select> by value or visible label and dispatch input+change.", &[el_ref(), sel(), ("values", str_arr_prop(Some(1), "Option values or labels.")), tab()], &["values"]),
        tool_def("browser_scroll", "Scroll an element into view or scroll window/container by amount pixels (default 600).",
            &[("direction", enum_prop(&["up", "down", "left", "right"], "Scroll direction.")), ("amount", int_prop(Some(1), None, "Scroll distance in pixels (default 600).")), el_ref(), sel(), tab()], &[]),
        tool_def("browser_handle_dialog", "Accept or dismiss the active JavaScript dialog via CDP Page.handleJavaScriptDialog.",
            &[("accept", bool_prop("True to accept, false to dismiss.")), ("prompt_text", str_prop("Optional prompt text.")), tab()], &["accept"]),
        tool_def("browser_fill_form", "Fill multiple form fields (text, checkbox, radio, select) using React/Vue-compatible setters.",
            &[("fields", json!({
                "type": "array", "minItems": 1, "description": "Ordered list of form fields.",
                "items": {
                    "type": "object", "required": ["value"], "additionalProperties": false,
                    "properties": { "ref": el_ref().1, "selector": sel().1, "value": str_prop("Field value."), "kind": enum_prop(&["text", "checkbox", "radio", "select"], "Optional field kind.") }
                }
            })), tab()], &["fields"]),
        tool_def("browser_network_requests", "Inspect or control per-tab network request ring buffer (up to 200 entries; NEVER records headers/cookies/bodies).",
            &[("action", enum_prop(&["list", "clear", "start", "stop"], "Operation (default 'list').")), ("filter", str_prop("Optional substring filter.")), ("limit", int_prop(Some(1), Some(200), "Max recent entries.")), tab()], &[]),
        tool_def("browser_fill_credential", "Autofill a saved credential via AntiDebrowser core CDP after strict origin verification. Supports both single-step and two-step login forms: in default mode='auto', step 1 fills only the username/email without sending the password to the page when no visible password field exists yet (and clicks Next/Continue if submit=true), then a second call on step 2 fills the password once the password field appears. Passwords are never returned by vault, snapshot, or network MCP tools, though arbitrary browser_evaluate JS on the page can still read DOM values.",
            &[("credential_id", str_prop("Credential ID.")), ("username_selector", str_prop("Optional username selector.")), ("password_selector", str_prop("Optional password selector.")),
              ("mode", enum_prop(&["auto", "username_only", "password_only", "both"], "Fill mode: 'auto' (default: fills username+password if password field is visible, or username-only on step 1 of a two-step login without sending password), 'username_only' (step 1 only, password never sent), 'password_only' (step 2 only), or 'both' (strictly requires <input type=\"password\">).")),
              ("submit", bool_prop("Submit after filling (default false).")), prof_pair()[0].clone(), prof_pair()[1].clone(), tab(), ("target_id", str_prop("Alias for tab_id."))], &["credential_id"]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        close_response, open_response, status_response, status_response_with_started_at, FakeCdp,
        FakeCdpOptions, FakeLocalApi, FakeReply,
    };
    use antidebrowser_core::models::DomainPacingRule;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const P1: &str = "p1";

    fn test_server() -> McpServer { McpServer::new(LocalApiBridge::new(PathBuf::from("/tmp/antidebrowser-mcp-unit-nonexistent"), true)) }
    fn server_for(fake: &FakeLocalApi) -> McpServer { McpServer::new(LocalApiBridge::new(fake.data_dir.clone(), true)) }
    async fn call_tool(srv: &mut McpServer, name: &str, args: Value) -> Value {
        srv.handle_message(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } })).await.unwrap()["result"].clone()
    }
    fn result_json(res: &Value) -> Value {
        assert_eq!(res["isError"], false, "tool failed: {res}");
        serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn assert_err(res: &Value, needle: &str) {
        assert_eq!(res["isError"], true, "expected error: {res}");
        let txt = res["content"][0]["text"].as_str().unwrap_or("");
        assert!(txt.contains(needle), "expected '{needle}' in '{txt}'");
    }
    async fn owned_profiles(srv: &mut McpServer) -> Vec<String> {
        serde_json::from_value(result_json(&call_tool(srv, "antidebrowser_browser_status", json!({})).await)["owned_profiles"].clone()).unwrap()
    }
    fn close_requests(fake: &FakeLocalApi) -> Vec<Value> {
        fake.requests().into_iter().filter(|(r, _)| r == "POST /v1/profiles/p1/close").map(|(_, b)| b).collect()
    }

    async fn fake_api_with_opens(opens: Vec<(bool, bool, i64)>, close_status: u16) -> FakeLocalApi {
        let count = Arc::new(AtomicUsize::new(0));
        let last_sa = Arc::new(Mutex::new(None::<i64>));
        let lsa = last_sa.clone();
        FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => {
                let (o, a, s) = opens[count.fetch_add(1, Ordering::SeqCst).min(opens.len() - 1)];
                *lsa.lock().unwrap() = Some(s);
                FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", o, a, s))
            }
            "POST /v1/profiles/p1/close" if close_status != 200 => FakeReply::Json(close_status, json!({ "error": "boom", "code": "launcher_error" })),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some("ws://127.0.0.1:1/x"), *lsa.lock().unwrap())),
            _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
        }).await
    }

    async fn open_with_cdp(options: FakeCdpOptions) -> (FakeCdp, Arc<Mutex<Option<String>>>, FakeLocalApi, McpServer) {
        let cdp = FakeCdp::start(options).await;
        let current_ws = Arc::new(Mutex::new(Some(cdp.ws_url.clone())));
        let ws_ref = current_ws.clone();
        let fake = FakeLocalApi::start(move |route, _| {
            let ws = ws_ref.lock().unwrap().clone();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, ws.as_deref().unwrap_or(""), true, false, 1)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, ws.as_deref())),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            }
        }).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        (cdp, current_ws, fake, srv)
    }

    #[tokio::test]
    async fn initialize_ping_tools_list_batch_and_jsonrpc_errors() {
        let mut srv = test_server();
        let init = srv.handle_message(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05" } })).await.unwrap();
        assert_eq!((init["result"]["protocolVersion"].as_str(), init["result"]["serverInfo"]["name"].as_str()), (Some("2024-11-05"), Some("antidebrowser-mcp")));
        assert!(srv.handle_message(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await.is_none());
        assert_eq!(srv.handle_message(json!({ "jsonrpc": "2.0", "id": "p1", "method": "ping" })).await.unwrap()["result"], json!({}));

        let tools = srv.handle_message(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await.unwrap()["result"]["tools"].as_array().unwrap().clone();
        assert_eq!((ALL_TOOL_NAMES.len(), tools.len()), (29, 29));
        let names: std::collections::HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), 29);
        for expected in ALL_TOOL_NAMES { assert!(names.contains(expected), "missing {expected}"); }
        for t in &tools {
            assert!(!t["description"].as_str().unwrap_or("").is_empty());
            assert_eq!((t["inputSchema"]["type"].as_str(), t["inputSchema"]["additionalProperties"].as_bool()), (Some("object"), Some(false)));
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            for req in t["inputSchema"].get("required").and_then(Value::as_array).into_iter().flatten() {
                assert!(props.contains_key(req.as_str().unwrap()));
            }
        }

        assert_eq!(srv.handle_message(json!({ "jsonrpc": "2.0", "id": 3, "method": "nope" })).await.unwrap()["error"]["code"], -32601);
        assert_eq!(srv.handle_message(json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "browser_nope", "arguments": {} } })).await.unwrap()["error"]["code"], -32602);
        assert_eq!(serde_json::from_str::<Value>(&srv.handle_line("{bad").await.unwrap()).unwrap()["error"]["code"], -32700);

        let batch: Value = serde_json::from_str(&srv.handle_line(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#).await.unwrap()).unwrap();
        let items = batch.as_array().unwrap();
        assert_eq!((items.len(), items[0]["id"].as_i64(), items[1]["error"]["code"].as_i64()), (2, Some(1), Some(-32601)));
        assert_eq!(serde_json::from_str::<Value>(&srv.handle_line("[]").await.unwrap()).unwrap()["error"]["code"], -32600);
        assert!(srv.handle_line(r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#).await.is_none());
    }

    #[tokio::test]
    async fn ownership_lifecycle_reopen_relaunch_and_close_retries() {
        let fake = fake_api_with_opens(vec![(true, false, 100), (false, true, 100)], 200).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(owned_profiles(&mut srv).await, vec![P1]);
        srv.shutdown().await;
        assert_eq!((close_requests(&fake).len(), close_requests(&fake)[0]["expected_started_at"].as_i64()), (1, Some(100)));

        let fake = fake_api_with_opens(vec![(true, false, 100), (false, true, 200)], 200).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv).await.is_empty());
        srv.shutdown().await;
        assert!(close_requests(&fake).is_empty());

        let fake_err = fake_api_with_opens(vec![(true, false, 100)], 500).await;
        let mut srv = server_for(&fake_err);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await["isError"], true);
        assert_eq!(owned_profiles(&mut srv).await, vec![P1]);
        srv.shutdown().await;
        assert_eq!((close_requests(&fake_err).len(), close_requests(&fake_err)[1]["expected_started_at"].as_i64()), (2, Some(100)));

        let fake_ok = fake_api_with_opens(vec![(true, false, 100)], 200).await;
        let mut srv = server_for(&fake_ok);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv).await.is_empty());
        srv.shutdown().await;
        assert_eq!(close_requests(&fake_ok).len(), 1);
    }

    #[tokio::test]
    async fn cdp_reconnect_select_runtime_hygiene_stale_load_and_wait_timeout() {
        let (old_cdp, current_ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(old_cdp.connections(), 1);

        let new_cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        *current_ws.lock().unwrap() = Some(new_cdp.ws_url.clone());
        old_cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await)["tabs"][0]["target_id"], "T1");
        assert_eq!(new_cdp.connections(), 1);

        new_cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(call_tool(&mut srv, "browser_click", json!({ "selector": "#b" })).await["isError"], true);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);

        let third_cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        *current_ws.lock().unwrap() = Some(third_cdp.ws_url.clone());
        result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(third_cdp.connections(), 1);

        *current_ws.lock().unwrap() = None;
        third_cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_err(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await, "not running");
        srv.shutdown().await;

        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1" })).await);
        assert!(cdp.methods().contains(&"Target.attachToTarget".into()) && !cdp.methods().contains(&"Runtime.enable".into()));
        assert_eq!(result_json(&call_tool(&mut srv, "browser_console_messages", json!({})).await)["messages"][0]["text"], "REPLAYED");
        let m = cdp.methods();
        assert!(m.iter().rposition(|x| x == "Runtime.disable") > m.iter().rposition(|x| x == "Runtime.enable"));
        assert_eq!(result_json(&call_tool(&mut srv, "browser_console_messages", json!({})).await)["messages"].as_array().unwrap().len(), 1);
        srv.shutdown().await;

        let (_cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions { stale_load_event_on_page_enable: true, navigation_delay_ms: 400, ..Default::default() }).await;
        assert_eq!(result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://fake.test/next" })).await)["title"], "New");
        srv.shutdown().await;

        let (_cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions { hang_wait_checks: true, ..Default::default() }).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        let t0 = Instant::now();
        assert_eq!(call_tool(&mut srv, "browser_wait_for", json!({ "selector": "#x", "timeout_ms": 300 })).await["isError"], true);
        assert!(t0.elapsed() < Duration::from_secs(3));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn screenshot_confinement_file_upload_dialog_and_network_ring_buffer() {
        let (cdp, _ws, fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        let shots = fake.data_dir.join("screenshots");

        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await["isError"], false);
        assert_eq!(fs::read(shots.join("shot.png")).unwrap(), b"PNGDATA");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(shots.join("shot.png")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "screenshot must be created with 0600 permissions");
        }
        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await["isError"], true);
        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png", "overwrite": true })).await["isError"], false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(shots.join("shot.png")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "overwritten screenshot must keep 0600 permissions");
        }

        let outside = std::env::temp_dir().join(format!("adb-outside-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        let mut bad_paths = vec![
            victim.to_string_lossy().into_owned(),
            "../escape.png".into(),
            "sub/../../escape.png".into(),
        ];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, shots.join("link.png")).unwrap();
            bad_paths.push("link.png".into());
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&victim, shots.join("link.png")).is_ok() {
                bad_paths.push("link.png".into());
            }
        }
        for bad in bad_paths {
            for overwrite in [false, true] {
                assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": bad, "overwrite": overwrite })).await["isError"], true);
            }
        }
        assert!(fs::read(&victim).unwrap() == b"keep" && !fake.data_dir.join("escape.png").exists());
        let inside = shots.join("nested/abs.png");
        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": inside.to_string_lossy() })).await["isError"], false);
        assert!(inside.is_file());
        let _ = fs::remove_dir_all(&outside);

        let missing = std::env::temp_dir().join(format!("adb-no-file-{}", uuid::Uuid::new_v4()));
        assert_err(&call_tool(&mut srv, "browser_file_upload", json!({ "paths": [missing.to_string_lossy()] })).await, "does not exist");
        let runtime_file = fake.data_dir.join("agent-runtime.json");
        assert_err(&call_tool(&mut srv, "browser_file_upload", json!({ "paths": [runtime_file.to_string_lossy()] })).await, "protected file");
        let real = std::env::temp_dir().join(format!("adb-real-upload-{}.txt", uuid::Uuid::new_v4()));
        fs::write(&real, b"payload").unwrap();
        assert_eq!(result_json(&call_tool(&mut srv, "browser_file_upload", json!({ "paths": [real.to_string_lossy()] })).await)["uploaded"], true);
        assert!(cdp.methods().contains(&"DOM.setFileInputFiles".into()));
        let _ = fs::remove_file(&real);

        cdp.emit_event(json!({
            "method": "Page.javascriptDialogOpening", "sessionId": "S1",
            "params": { "url": "https://fake.test/confirm", "message": "Delete this item?", "type": "prompt", "defaultPrompt": "yes", "hasBrowserHandler": true }
        }));
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap_txt = call_tool(&mut srv, "browser_snapshot", json!({})).await["content"][0]["text"].as_str().unwrap().to_owned();
        assert!(snap_txt.contains("PENDING JAVASCRIPT DIALOG") && snap_txt.contains("Delete this item?"));
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["pending_dialog"]["type"], "prompt");
        let handled = result_json(&call_tool(&mut srv, "browser_handle_dialog", json!({ "accept": true, "prompt_text": "confirmed" })).await);
        assert_eq!((handled["handled"].as_bool(), handled["dialog"]["message"].as_str()), (Some(true), Some("Delete this item?")));
        let cmd = cdp.commands().into_iter().find(|c| c["method"] == "Page.handleJavaScriptDialog").unwrap();
        assert_eq!((cmd["params"]["accept"].as_bool(), cmd["params"]["promptText"].as_str()), (Some(true), Some("confirmed")));
        assert!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["pending_dialog"].is_null());

        assert_eq!(result_json(&call_tool(&mut srv, "browser_network_requests", json!({ "action": "start" })).await)["monitoring"], true);
        for i in 0..210 {
            cdp.emit_event(json!({
                "method": "Network.requestWillBeSent", "sessionId": "S1",
                "params": { "requestId": format!("r{i}"), "type": "XHR", "wallTime": i as f64,
                    "request": { "url": format!("https://api.test/v1/items/{i}"), "method": "POST",
                        "headers": { "Authorization": "Bearer ULTRA_SECRET_HEADER_TOKEN", "Cookie": "sid=ULTRA_SECRET_COOKIE" },
                        "postData": "{\"secret\":\"ULTRA_SECRET_BODY\"}" } }
            }));
            cdp.emit_event(json!({
                "method": "Network.responseReceived", "sessionId": "S1",
                "params": { "requestId": format!("r{i}"), "type": "XHR", "response": { "url": format!("https://api.test/v1/items/{i}"), "status": 201, "mimeType": "application/json" } }
            }));
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let net_raw = call_tool(&mut srv, "browser_network_requests", json!({ "action": "list", "limit": 5 })).await;
        let net_txt = net_raw["content"][0]["text"].as_str().unwrap();
        for s in ["ULTRA_SECRET_HEADER_TOKEN", "ULTRA_SECRET_COOKIE", "ULTRA_SECRET_BODY"] { assert!(!net_txt.contains(s)); }
        let net = result_json(&net_raw);
        assert_eq!((net["total"].as_u64(), net["requests"].as_array().unwrap().len(), net["requests"][4]["request_id"].as_str()), (Some(200), 5, Some("r209")));
        assert_eq!(result_json(&call_tool(&mut srv, "browser_network_requests", json!({ "action": "stop" })).await)["monitoring"], false);
        assert!(cdp.methods().contains(&"Network.disable".into()));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn block_agent_access_mid_session_default_russian_name_and_owned_tabs() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let blocked = Arc::new(AtomicBool::new(false));
        let bf = blocked.clone();
        let fake = FakeLocalApi::start(move |route, _| {
            if bf.load(Ordering::SeqCst) && route.contains("/v1/profiles/p1") {
                return FakeReply::Json(403, json!({ "error": "blocked", "code": "agent_access_blocked" }));
            }
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 1)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some(&ws))),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            }
        }).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        let before = cdp.methods().len();
        blocked.store(true, Ordering::SeqCst);
        assert_err(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await, "agent_access_blocked");
        assert_eq!(cdp.methods().len(), before);
        assert!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["selected_profile_id"].is_null());
        assert_err(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await, "no browser profile selected");
        srv.shutdown().await;

        let (ru, enc, cid) = ("Профиль для агентов", "%D0%9F%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2", "p_canonical_ru");
        let fake_ru = FakeLocalApi::start_with_default(Some(cid.into()), move |route, _| match route {
            "POST /v1/profiles/default/open" => FakeReply::Json(200, open_response(cid, "ws://127.0.0.1:1/ru", true, false, 77)),
            r if r == format!("POST /v1/profiles/{enc}/open") => FakeReply::Json(200, open_response(cid, "ws://127.0.0.1:1/ru", true, false, 77)),
            "GET /v1/profiles/default/status" => FakeReply::Json(200, status_response_with_started_at(cid, Some("ws://127.0.0.1:1/ru"), Some(77))),
            r if r == format!("GET /v1/profiles/{enc}/status") || r == format!("GET /v1/profiles/{cid}/status") => FakeReply::Json(200, status_response_with_started_at(cid, Some("ws://127.0.0.1:1/ru"), Some(77))),
            r if r == format!("POST /v1/profiles/{cid}/close") => FakeReply::Json(200, close_response(cid, true, false)),
            "GET /v1/profiles" => FakeReply::Json(200, json!({ "profiles": [], "default_agent_profile_id": cid })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv = server_for(&fake_ru);
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_profiles_list", json!({})).await)["default_agent_profile_id"], cid);
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({})).await)["profile_id"], cid);
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_name": ru })).await)["selected_profile_id"], cid);
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_name": ru })).await)["profile_id"], cid);
        srv.shutdown().await;
        assert_eq!(fake_ru.requests().into_iter().filter(|(r, _)| r.ends_with("/close")).map(|(r, _)| r).collect::<Vec<_>>(), vec![format!("POST /v1/profiles/{cid}/close")]);

        let cdp_k = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_k = cdp_k.ws_url.clone();
        let fake_k = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({ "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws_k, "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 1 })),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({ "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null, "ws_url": ws_k, "keep_open": true, "pid": null, "headless": false, "started_at": 1 })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv = server_for(&fake_k);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        let init_tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!((init_tabs["tabs"][0]["owned"].as_bool(), init_tabs["tabs"][0]["selected"].as_bool()), (Some(false), Some(false)));
        assert_eq!(result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://fake.test/a" })).await)["target_id"], "T2");
        assert_eq!(result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"], "T3");
        assert_eq!(result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await)["tab"]["selected"], true);
        srv.shutdown().await;
        assert_eq!(cdp_k.closed_targets(), vec!["T2", "T3"]);
        assert!(!cdp_k.methods().iter().any(|m| m == "Target.activateTarget") && fake_k.requests().iter().all(|(r, _)| !r.ends_with("/close")));
    }

    #[tokio::test]
    async fn credentials_never_expose_passwords_and_distinguish_403_origin_mismatch() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let mode = Arc::new(AtomicU8::new(0));
        let ms = mode.clone();
        let fake = FakeLocalApi::start(move |route, body| match (route, ms.load(Ordering::SeqCst)) {
            ("POST /v1/profiles/p1/open", _) => FakeReply::Json(200, open_response(P1, &ws, true, false, 1)),
            ("GET /v1/profiles/p1/status", 2) => FakeReply::Json(403, json!({ "error": "blocked", "code": "agent_access_blocked" })),
            ("GET /v1/profiles/p1/status", _) => FakeReply::Json(200, status_response(P1, Some(&ws))),
            ("GET /v1/profiles/p1/credentials", _) => FakeReply::Json(200, json!({
                "profile_id": P1,
                "credentials": [{ "id": "cred_suno", "profile_id": P1, "label": "Suno", "origin_pattern": "suno.com", "username": "yuri@example.com", "notes": "main", "created_at": 10, "updated_at": 20 }]
            })),
            ("POST /v1/profiles/p1/credentials/cred_suno/fill", 0) => {
                assert_eq!(body["target_id"], "T2");
                FakeReply::Json(200, json!({ "filled": true, "username_filled": true, "password_filled": true, "submitted": true, "origin": "https://suno.com/login", "label": "Suno" }))
            }
            ("POST /v1/profiles/p1/credentials/cred_suno/fill", 1) => FakeReply::Json(403, json!({ "error": "mismatch", "code": "origin_mismatch" })),
            ("POST /v1/profiles/p1/credentials/cred_suno/fill", _) => FakeReply::Json(403, json!({ "error": "blocked", "code": "agent_access_blocked" })),
            ("POST /v1/profiles/p1/close", _) => FakeReply::Json(200, close_response(P1, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);

        let creds = call_tool(&mut srv, "antidebrowser_credentials_list", json!({})).await;
        assert!(!creds["content"][0]["text"].as_str().unwrap().contains("password") && result_json(&creds)["credentials"][0]["id"] == "cred_suno");
        let filled = result_json(&call_tool(&mut srv, "browser_fill_credential", json!({ "credential_id": "cred_suno", "submit": true })).await);
        assert!(filled["filled"] == true && filled.get("password").is_none());

        mode.store(1, Ordering::SeqCst);
        assert_err(&call_tool(&mut srv, "browser_fill_credential", json!({ "credential_id": "cred_suno" })).await, "origin_mismatch");
        assert_eq!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["selected_profile_id"], P1);

        mode.store(2, Ordering::SeqCst);
        assert_err(&call_tool(&mut srv, "browser_fill_credential", json!({ "credential_id": "cred_suno" })).await, "agent_access_blocked");
        assert!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["selected_profile_id"].is_null());
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn pacing_enforces_normal_careful_delays_and_rejects_weakening_403() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Normal, domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }] },
            move |route, body| match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 10)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws), Some(10))),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                "POST /v1/pacing/domain" => {
                    let (dom, mode) = (body["domain"].as_str().unwrap_or(""), body["mode"].as_str().unwrap_or(""));
                    if dom == "suno.com" && mode != "careful" {
                        FakeReply::Json(403, json!({ "code": "cannot_weaken_pacing_rule", "error": "cannot weaken" }))
                    } else {
                        FakeReply::Json(200, serde_json::to_value(PacingConfig {
                            default_mode: PacingMode::Normal,
                            domain_rules: vec![
                                DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful },
                                DomainPacingRule { domain: dom.into(), mode: PacingMode::Careful },
                            ],
                        }).unwrap())
                    }
                }
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            },
        ).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);

        let t0 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1+1" })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert!(t0.elapsed() < Duration::from_millis(350));

        let t1 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);
        assert!(t1.elapsed() >= Duration::from_millis(380));

        let fast = result_json(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast" })).await);
        assert_eq!((fast["session_mode"].as_str(), fast["effective_mode"].as_str()), (Some("fast"), Some("normal")));
        let t2 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://suno.com/create" })).await);
        assert!(t2.elapsed() >= Duration::from_millis(1900));

        let on_suno = result_json(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast" })).await);
        assert_eq!((on_suno["effective_mode"].as_str(), on_suno["domain"].as_str()), (Some("careful"), Some("suno.com")));

        assert_err(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast", "domain": "suno.com", "persist": true })).await, "cannot_weaken_pacing_rule");
        assert_eq!(fake.count("POST /v1/pacing/domain"), 1);

        let saved = result_json(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "careful", "domain": "https://Instagram.com/reels", "persist": true })).await);
        assert_eq!((saved["persisted"].as_bool(), saved["domain"].as_str()), (Some(true), Some("instagram.com")));
        assert!(saved["pacing"]["domain_rules"].as_array().unwrap().iter().any(|r| r["domain"] == "instagram.com" && r["mode"] == "careful"));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn jsonrpc_strict_validation_rejects_missing_version_or_method() {
        let mut srv = test_server();
        for (invalid, expected_id) in [
            (json!({}), Value::Null),
            (json!({ "id": 1 }), json!(1)),
            (json!({ "jsonrpc": "1.0", "id": "req-7", "method": "ping" }), json!("req-7")),
            (json!({ "jsonrpc": "1.0", "method": "ping" }), Value::Null),
            (json!({ "jsonrpc": "2.0", "method": "" }), Value::Null),
            (json!({ "jsonrpc": "2.0", "id": [1, 2], "method": "" }), Value::Null),
            (json!({ "jsonrpc": "2.0", "id": { "bad": true }, "method": "ping" }), Value::Null),
        ] {
            let resp = srv.handle_message(invalid.clone()).await
                .unwrap_or_else(|| panic!("must return -32600 error, not swallow {invalid}"));
            assert_eq!(resp["id"], expected_id, "invalid request {invalid} returned wrong id");
            assert_eq!(resp["error"]["code"], -32600, "invalid request {invalid} must return -32600");
        }
    }

    #[tokio::test]
    async fn reconnect_never_repeats_navigate_preserves_tabs_and_errors_if_active_tab_gone() {
        let (cdp1, current_ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");

        // 1. Drop connection on the SAME browser instance: browser_navigate must NOT auto-repeat.
        cdp1.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let nav_err = call_tool(&mut srv, "browser_navigate", json!({ "url": "https://fake.test/oauth-cb" })).await;
        assert_err(&nav_err, "not repeated automatically");
        assert!(!cdp1.methods().contains(&"Page.navigate".into()), "browser_navigate must never be blindly repeated on reconnect");

        // 2. Active tab T2 and owned_tab_ids were preserved after reconnecting to the same instance.
        let status = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_eq!(status["active_tab_id"], "T2");
        assert_eq!(status["owned_tabs"], json!(["T2"]));

        // 3. Now simulate browser restart where T2 disappeared (only T1 exists in cdp2).
        let cdp2 = FakeCdp::start(FakeCdpOptions::default()).await;
        *current_ws.lock().unwrap() = Some(cdp2.ws_url.clone());
        cdp1.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap_err = call_tool(&mut srv, "browser_snapshot", json!({})).await;
        assert_eq!(snap_err["isError"], true, "must fail explicitly instead of silently snapshotting user's T1");
        assert!(!cdp2.methods().contains(&"Runtime.evaluate".into()), "must not run snapshot JS on user's tab T1");

        // Subsequent browser_tabs(list) recovers on the reconnected session.
        let tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(tabs["tabs"][0]["target_id"], "T1");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn fill_credential_resolves_default_and_russian_name_and_requires_active_tab() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let (ru, enc, cid) = ("Профиль для агентов", "%D0%9F%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2", "p_ru_cred");
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }] },
            move |route, body| match route {
            "POST /v1/profiles/default/open" => FakeReply::Json(200, open_response(cid, &ws, true, false, 7)),
            "GET /v1/profiles/default/status" => FakeReply::Json(200, json!({
                "profile_id": cid, "name": ru, "state": "running", "debug_port": null, "ws_url": ws, "keep_open": false, "pid": 1, "headless": true, "started_at": 7
            })),
            r if r == format!("GET /v1/profiles/{enc}/status") || r == format!("GET /v1/profiles/{cid}/status") => FakeReply::Json(200, json!({
                "profile_id": cid, "name": ru, "state": "running", "debug_port": null, "ws_url": ws, "keep_open": false, "pid": 1, "headless": true, "started_at": 7
            })),
            r if r == format!("POST /v1/profiles/{cid}/credentials/cred_1/fill")
                || r == "POST /v1/profiles/default/credentials/cred_1/fill"
                || r == format!("POST /v1/profiles/{enc}/credentials/cred_1/fill") => {
                assert_eq!(body["target_id"].as_str(), Some("T2"), "must pass agent tab T2, not None");
                FakeReply::Json(200, json!({ "filled": true, "username_filled": true, "password_filled": true, "submitted": false, "origin": "https://suno.com/login", "label": "Suno" }))
            }
            r if r == format!("POST /v1/profiles/{cid}/close") => FakeReply::Json(200, close_response(cid, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({})).await);

        // Before selecting/opening a tab, browser_fill_credential without tab_id must error explicitly.
        let no_tab = call_tool(&mut srv, "browser_fill_credential", json!({ "profile_id": "default", "credential_id": "cred_1" })).await;
        assert_eq!(no_tab["isError"], true, "must refuse to fill credential without selected tab");
        assert!(fake.requests().iter().all(|(r, _)| !r.contains("/credentials/")), "must not call bridge fill without tab");

        // Open agent tab T2, then fill via "default" and via Russian profile_name.
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");
        cdp.set_target_url(&t2, "https://suno.com/login");
        assert_eq!(result_json(&call_tool(&mut srv, "browser_fill_credential", json!({ "profile_id": "default", "credential_id": "cred_1" })).await)["filled"], true);
        let t_pace = Instant::now();
        assert_eq!(result_json(&call_tool(&mut srv, "browser_fill_credential", json!({ "profile_name": ru, "credential_id": "cred_1" })).await)["filled"], true);
        assert!(t_pace.elapsed() >= Duration::from_millis(1900), "browser_fill_credential must apply target tab URL pacing (suno.com careful)");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_closes_owned_tabs_when_keep_open_enabled_mid_session() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 55)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws), Some(55))),
            // User turned keep_open=true in UI mid-session, so close returns kept_open=true.
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, json!({
                "profile_id": P1, "closed": false, "kept_open": true, "keep_open": true, "instance_changed": false
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");

        srv.shutdown().await;
        assert_eq!(cdp.closed_targets(), vec!["T2"], "owned tab T2 must be closed when profile stays kept_open on shutdown");
    }

    #[tokio::test]
    async fn new_tab_with_url_applies_pacing_and_revoke_blocked_handles_aliases() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let blocked = Arc::new(AtomicBool::new(false));
        let bf = blocked.clone();
        let (ru, enc, cid) = ("Профиль для агентов", "%D0%9F%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2", "p_alias_test");
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }] },
            move |route, _| {
                if bf.load(Ordering::SeqCst) && (route.contains(enc) || route.contains("default") || route.contains(cid)) {
                    return FakeReply::Json(403, json!({ "error": "blocked", "code": "agent_access_blocked" }));
                }
                match route {
                    "POST /v1/profiles/default/open" => FakeReply::Json(200, json!({
                        "profile_id": cid, "name": ru, "debug_port": null, "ws_url": ws,
                        "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 9
                    })),
                    r if r == format!("GET /v1/profiles/{cid}/status") => FakeReply::Json(200, json!({
                        "profile_id": cid, "name": ru, "state": "running", "debug_port": null, "ws_url": ws, "keep_open": false, "pid": 1, "headless": true, "started_at": 9
                    })),
                    r if r == format!("POST /v1/profiles/{cid}/close") => FakeReply::Json(200, close_response(cid, true, false)),
                    _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
                }
            },
        ).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({})).await);
        // Prime last_action_at with a click, then open new tab to suno.com -> must wait careful delay (~2s).
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);
        let t0 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "https://suno.com/create" })).await);
        assert!(t0.elapsed() >= Duration::from_millis(1900), "browser_tabs(new, url=suno.com) must enforce careful pacing");

        // Block profile mid-session and trigger 403 via Russian profile_name alias -> must revoke canonical session/selection!
        blocked.store(true, Ordering::SeqCst);
        assert_err(&call_tool(&mut srv, "antidebrowser_credentials_list", json!({ "profile_name": ru })).await, "agent_access_blocked");
        assert!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["selected_profile_id"].is_null());
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn keep_open_profile_isolates_user_tab_until_explicit_select() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 11
            })),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                "ws_url": ws, "keep_open": true, "pid": 1, "headless": false, "started_at": 11
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);

        // Must NOT silently hijack user's T1 on snapshot / evaluate / close without explicit select.
        assert_eq!(call_tool(&mut srv, "browser_snapshot", json!({})).await["isError"], true);
        assert_eq!(call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1+1" })).await["isError"], true);
        assert!(!cdp.methods().contains(&"Runtime.evaluate".into()), "must never evaluate JS on user's T1 without explicit select");
        assert_eq!(call_tool(&mut srv, "browser_tabs", json!({ "action": "close" })).await["isError"], true);
        assert!(cdp.closed_targets().is_empty(), "must never close user's T1");

        // Explicit select allows operating on T1.
        assert_eq!(result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await)["tab"]["target_id"], "T1");
        assert_eq!(call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1+1" })).await["isError"], false);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn set_pacing_checks_block_agent_access_and_scopes_domain_override() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp.set_target_url("T1", "https://secret-bank.example/account");
        let ws = cdp.ws_url.clone();
        let blocked = Arc::new(AtomicBool::new(false));
        let bf = blocked.clone();
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] },
            move |route, _| {
                if bf.load(Ordering::SeqCst) && route.contains("/v1/profiles/p1") {
                    return FakeReply::Json(403, json!({ "error": "blocked", "code": "agent_access_blocked" }));
                }
                match route {
                    "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 10)),
                    "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws), Some(10))),
                    "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                    _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
                }
            },
        ).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        // Prime active tab and session.
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);

        // Domain-scoped non-persistent override must ONLY apply to slow.test, NOT to other domains!
        let scoped = result_json(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({
            "mode": "careful", "domain": "slow.test", "persist": false
        })).await);
        assert_eq!((scoped["effective_mode"].as_str(), scoped["domain"].as_str()), (Some("careful"), Some("slow.test")));

        let t_other = Instant::now();
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);
        assert!(t_other.elapsed() < Duration::from_millis(400), "domain-scoped override for slow.test must not slow down secret-bank.example");

        let t_slow = Instant::now();
        result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://slow.test/page" })).await);
        assert!(t_slow.elapsed() >= Duration::from_millis(1900), "domain-scoped override for slow.test must enforce careful pacing");

        // Block profile mid-session: set_pacing must check status, revoke session, and NEVER leak active tab host!
        blocked.store(true, Ordering::SeqCst);
        let err = call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "careful", "persist": true })).await;
        assert_err(&err, "agent_access_blocked");
        let err_txt = err["content"][0]["text"].as_str().unwrap_or("");
        assert!(!err_txt.contains("slow.test") && !err_txt.contains("secret-bank.example"));
        assert!(result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await)["selected_profile_id"].is_null());
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn browser_close_checks_started_at_open_clears_saved_tabs_and_shutdown_cleans_saved_tabs() {
        // 1. antidebrowser_browser_close sends expected_started_at from profile_meta.
        let fake1 = fake_api_with_opens(vec![(true, false, 777)], 200).await;
        let mut srv1 = server_for(&fake1);
        result_json(&call_tool(&mut srv1, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv1, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(close_requests(&fake1)[0]["expected_started_at"].as_i64(), Some(777));
        srv1.shutdown().await;

        // 2. browser_open on new instance clears saved_tab_states even when self.sessions has no entry.
        let cdp_a = FakeCdp::start(FakeCdpOptions::default()).await;
        let cdp_b = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_b.set_target_url("T1", "about:blank");
        let current_ws = Arc::new(Mutex::new(Some(cdp_a.ws_url.clone())));
        let current_sa = Arc::new(Mutex::new(100i64));
        let (ws_r, sa_r) = (current_ws.clone(), current_sa.clone());
        let fake2 = FakeLocalApi::start(move |route, _| {
            let ws = ws_r.lock().unwrap().clone();
            let sa = *sa_r.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, ws.as_deref().unwrap_or(""), true, false, sa)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": if ws.is_some() { "running" } else { "stopped" },
                    "debug_port": null, "ws_url": ws, "keep_open": false, "pid": null, "headless": true, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv2 = server_for(&fake2);
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv2, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        // Browser dies -> reconnect fails -> saved_tab_states holds T2, sessions is empty.
        *current_ws.lock().unwrap() = None;
        cdp_a.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(call_tool(&mut srv2, "browser_snapshot", json!({})).await["isError"], true);
        // Re-open fresh instance (cdp_b, started_at=200): must clear saved_tab_states so next tool succeeds!
        *current_ws.lock().unwrap() = Some(cdp_b.ws_url.clone());
        *current_sa.lock().unwrap() = 200;
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(call_tool(&mut srv2, "browser_evaluate", json!({ "expression": "1+1" })).await["isError"], false);
        srv2.shutdown().await;

        // 3. shutdown() reconnects and closes owned tabs from saved_tab_states if same started_at is still running.
        let cdp_k = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_k = cdp_k.ws_url.clone();
        let status_fail_after = Arc::new(AtomicUsize::new(usize::MAX));
        let status_calls = Arc::new(AtomicUsize::new(0));
        let (sfa, sc) = (status_fail_after.clone(), status_calls.clone());
        let fake3 = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws_k,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 300
            })),
            "GET /v1/profiles/p_keep/status" => {
                let n = sc.fetch_add(1, Ordering::SeqCst);
                if n >= sfa.load(Ordering::SeqCst) {
                    FakeReply::Json(503, json!({ "error": "transient", "code": "unavailable" }))
                } else {
                    FakeReply::Json(200, json!({
                        "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                        "ws_url": ws_k, "keep_open": true, "pid": 1, "headless": false, "started_at": 300
                    }))
                }
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv3 = server_for(&fake3);
        result_json(&call_tool(&mut srv3, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        let t2 = result_json(&call_tool(&mut srv3, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");
        // Allow initial profile_status of browser_snapshot to pass so CDP hits closed WS,
        // saves T2 in saved_tab_states, forgets session, and then fails reconnect on 503.
        let cur_calls = status_calls.load(Ordering::SeqCst);
        status_fail_after.store(cur_calls + 1, Ordering::SeqCst);
        cdp_k.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(call_tool(&mut srv3, "browser_snapshot", json!({})).await["isError"], true);
        assert!(srv3.sessions.is_empty(), "session must be dropped after failed reconnect");
        assert!(srv3.saved_tab_states.contains_key("p_keep"), "owned tab T2 must be preserved in saved_tab_states");
        // Status recovers before shutdown: shutdown() must reconnect and close owned tab T2!
        status_fail_after.store(usize::MAX, Ordering::SeqCst);
        srv3.shutdown().await;
        assert_eq!(cdp_k.closed_targets(), vec!["T2"], "shutdown must close owned tabs saved in saved_tab_states");

        // 4. shutdown() does NOT close tabs if browser restarted with a different started_at.
        let cdp_old = FakeCdp::start(FakeCdpOptions::default()).await;
        let cdp_new = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_cur = Arc::new(Mutex::new(cdp_old.ws_url.clone()));
        let sa_cur = Arc::new(Mutex::new(300i64));
        let (wc, sac) = (ws_cur.clone(), sa_cur.clone());
        let fake4 = FakeLocalApi::start(move |route, _| {
            let ws = wc.lock().unwrap().clone();
            let sa = *sac.lock().unwrap();
            match route {
                "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                    "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws,
                    "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": sa
                })),
                "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                    "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": true, "pid": 1, "headless": false, "started_at": sa
                })),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv4 = server_for(&fake4);
        result_json(&call_tool(&mut srv4, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        result_json(&call_tool(&mut srv4, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        cdp_old.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        *ws_cur.lock().unwrap() = cdp_new.ws_url.clone();
        *sa_cur.lock().unwrap() = 400;
        srv4.shutdown().await;
        assert!(cdp_new.closed_targets().is_empty(), "shutdown must not touch tabs on a restarted instance with different started_at");
    }

    #[tokio::test]
    async fn fill_credential_explicit_tab_id_without_cdp_session_paces_by_origin() {
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig {
                default_mode: PacingMode::Fast,
                domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }],
            },
            move |route, body| match route {
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some("ws://127.0.0.1:1/unused"))),
                "GET /v1/profiles/p1/credentials" => FakeReply::Json(200, json!({
                    "profile_id": P1,
                    "credentials": [{
                        "id": "cred_suno", "profile_id": P1, "label": "Suno",
                        "origin_pattern": "suno.com", "username": "u@example.com", "notes": "", "created_at": 1, "updated_at": 2
                    }]
                })),
                "POST /v1/profiles/p1/credentials/cred_suno/fill" => {
                    assert_eq!(body["target_id"].as_str(), Some("T_EXPLICIT"));
                    FakeReply::Json(200, json!({
                        "filled": true, "username_filled": true, "password_filled": true,
                        "submitted": false, "origin": "https://suno.com/login", "label": "Suno"
                    }))
                }
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            },
        ).await;

        let mut srv = server_for(&fake);
        // No CDP session opened at all! Call list_credentials then two explicit-tab fill_credential calls.
        result_json(&call_tool(&mut srv, "antidebrowser_credentials_list", json!({ "profile_id": P1 })).await);
        assert_eq!(result_json(&call_tool(&mut srv, "browser_fill_credential", json!({
            "profile_id": P1, "credential_id": "cred_suno", "tab_id": "T_EXPLICIT"
        })).await)["filled"], true);
        let t0 = Instant::now();
        assert_eq!(result_json(&call_tool(&mut srv, "browser_fill_credential", json!({
            "profile_id": P1, "credential_id": "cred_suno", "tab_id": "T_EXPLICIT"
        })).await)["filled"], true);
        assert!(t0.elapsed() >= Duration::from_millis(1900), "explicit tab_id fill_credential without CDP session must enforce careful pacing for suno.com");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_closes_keep_open_tabs_first_and_closes_multiple_profiles_in_parallel() {
        let cdp_keep = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_keep = cdp_keep.ws_url.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws_keep,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 1
            })),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                "ws_url": ws_keep, "keep_open": true, "pid": 1, "headless": false, "started_at": 1
            })),
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response("p1", "ws://127.0.0.1:1/p1", true, false, 11)),
            "POST /v1/profiles/p2/open" => FakeReply::Json(200, open_response("p2", "ws://127.0.0.1:1/p2", true, false, 22)),
            "POST /v1/profiles/p1/close" => FakeReply::DelayJson(1100, 200, close_response("p1", true, false)),
            "POST /v1/profiles/p2/close" => FakeReply::DelayJson(1100, 200, close_response("p2", true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p1" })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p2" })).await);

        let t0 = Instant::now();
        srv.shutdown().await;
        let elapsed = t0.elapsed();
        assert_eq!(cdp_keep.closed_targets(), vec!["T2"], "keep_open owned tab must be closed");
        assert_eq!(fake.count("POST /v1/profiles/p1/close"), 1);
        assert_eq!(fake.count("POST /v1/profiles/p2/close"), 1);
        assert!(elapsed < Duration::from_millis(1900), "multiple owned profiles must close in parallel, took {elapsed:?}");
    }

    #[tokio::test]
    async fn browser_tabs_close_rejects_invalid_addressing_args_without_closing_active_tab() {
        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");
        let methods_before = cdp.methods().len();

        for bad_args in [
            json!({ "action": "close", "tab_id": "" }),
            json!({ "action": "close", "tab_id": "   " }),
            json!({ "action": "close", "target_id": "" }),
            json!({ "action": "close", "index": -1 }),
            json!({ "action": "close", "index": "0" }),
            json!({ "action": "close", "index": Value::Null }),
            json!({ "action": "close", "tab_id": 123 }),
        ] {
            let res = call_tool(&mut srv, "browser_tabs", bad_args.clone()).await;
            assert_eq!(res["isError"], true, "invalid close args {bad_args} must fail");
        }
        assert!(cdp.closed_targets().is_empty(), "invalid close args must never close active tab T2");
        assert_eq!(cdp.methods().len(), methods_before, "invalid close args must be rejected before calling CDP");

        // Closing with NO addressing parameters at all closes active tab T2.
        assert_eq!(result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "close" })).await)["closed_target_id"], "T2");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn browser_close_keep_open_reconnects_saved_tabs_and_preserves_remaining_on_failure() {
        // 1. After WS drop -> saved_tab_states (no live session), browser_close reconnects and closes owned tab.
        let cdp1 = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws1 = cdp1.ws_url.clone();
        let status_fail = Arc::new(AtomicBool::new(false));
        let sf = status_fail.clone();
        let fake1 = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws1,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 500
            })),
            "GET /v1/profiles/p_keep/status" => {
                if sf.load(Ordering::SeqCst) {
                    FakeReply::Json(503, json!({ "error": "transient", "code": "unavailable" }))
                } else {
                    FakeReply::Json(200, json!({
                        "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                        "ws_url": ws1, "keep_open": true, "pid": 1, "headless": false, "started_at": 500
                    }))
                }
            }
            "POST /v1/profiles/p_keep/close" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "closed": false, "kept_open": true, "keep_open": true, "instance_changed": false
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv1 = server_for(&fake1);
        result_json(&call_tool(&mut srv1, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        result_json(&call_tool(&mut srv1, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        cdp1.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Make reconnect fail so T2 moves into saved_tab_states and sessions becomes empty.
        let status_hit = Arc::new(AtomicUsize::new(0));
        // Drop live session directly by simulating a tool call when status fails after first check:
        status_fail.store(true, Ordering::SeqCst);
        let _ = call_tool(&mut srv1, "browser_snapshot", json!({})).await;
        // Manually check: if profile_status failed on initial check before hitting WS, reconnect path wasn't entered;
        // instead move session to saved_tab_states cleanly via real drop with second-call failure:
        let _ = status_hit;
        status_fail.store(false, Ordering::SeqCst);
        // Simulate exact neon#1 state: live session removed, saved_tab_states holds T2.
        srv1.sessions.remove("p_keep");
        srv1.saved_tab_states.insert("p_keep".into(), SavedTabState {
            started_at: Some(500),
            active_target_id: Some("T2".into()),
            owned_tab_ids: ["T2".to_owned()].into_iter().collect(),
        });
        let closed1 = result_json(&call_tool(&mut srv1, "antidebrowser_browser_close", json!({ "profile_id": "p_keep" })).await);
        assert_eq!(closed1["kept_open"], true);
        assert!(closed1.get("remaining_owned_tabs").is_none());
        assert_eq!(cdp1.closed_targets(), vec!["T2"], "browser_close must reconnect and close saved owned tabs");
        srv1.shutdown().await;

        // 2. Partial Target.closeTarget failure reports remaining_owned_tabs and preserves them for shutdown().
        let cdp2 = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws2 = cdp2.ws_url.clone();
        let fake2 = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws2,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 600
            })),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                "ws_url": ws2, "keep_open": true, "pid": 1, "headless": false, "started_at": 600
            })),
            "POST /v1/profiles/p_keep/close" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "closed": false, "kept_open": true, "keep_open": true, "instance_changed": false
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv2 = server_for(&fake2);
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        result_json(&call_tool(&mut srv2, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        result_json(&call_tool(&mut srv2, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        cdp2.set_fail_close_target("T3", true);

        let closed2 = result_json(&call_tool(&mut srv2, "antidebrowser_browser_close", json!({ "profile_id": "p_keep" })).await);
        assert_eq!(closed2["remaining_owned_tabs"], json!(["T3"]), "must report remaining unclosed owned tabs");
        assert_eq!(cdp2.closed_targets(), vec!["T2"]);

        // Once CDP allows closing T3, shutdown() retries from saved_tab_states and closes T3.
        cdp2.set_fail_close_target("T3", false);
        srv2.shutdown().await;
        assert_eq!(cdp2.closed_targets(), vec!["T2", "T3"], "shutdown must retry remaining_owned_tabs saved by browser_close");
    }

    #[tokio::test]
    async fn set_pacing_succeeds_after_selected_profile_deleted_and_preserves_ws_url_ownership_and_credential_pacing() {
        // 1. Selected profile deleted (404): set_pacing global and explicit domain persist still work!
        let deleted = Arc::new(AtomicBool::new(false));
        let df = deleted.clone();
        let fake1 = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] },
            move |route, body| {
                if df.load(Ordering::SeqCst) && route == "GET /v1/profiles/p1/status" {
                    return FakeReply::Json(404, json!({ "error": "not found", "code": "not_found" }));
                }
                match route {
                    "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", true, false, 1)),
                    "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some("ws://127.0.0.1:1/x"))),
                    "POST /v1/pacing/domain" => FakeReply::Json(200, serde_json::to_value(PacingConfig {
                        default_mode: PacingMode::Fast,
                        domain_rules: vec![DomainPacingRule { domain: body["domain"].as_str().unwrap().into(), mode: PacingMode::Careful }],
                    }).unwrap()),
                    _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
                }
            },
        ).await;
        let mut srv1 = server_for(&fake1);
        result_json(&call_tool(&mut srv1, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        deleted.store(true, Ordering::SeqCst);
        let global_res = result_json(&call_tool(&mut srv1, "antidebrowser_set_pacing", json!({ "mode": "careful" })).await);
        assert_eq!(global_res["effective_mode"], "careful");
        let dom_res = result_json(&call_tool(&mut srv1, "antidebrowser_set_pacing", json!({ "mode": "careful", "domain": "suno.com", "persist": true })).await);
        assert_eq!((dom_res["persisted"].as_bool(), dom_res["domain"].as_str()), (Some(true), Some("suno.com")));
        srv1.shutdown().await;

        // 2. ws_url change with SAME started_at preserves owned_tab_ids and active_target_id.
        let cdp_a = FakeCdp::start(FakeCdpOptions::default()).await;
        let cdp_b = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_b.add_target("T2", "New Tab", "about:blank");
        let cur_ws = Arc::new(Mutex::new(cdp_a.ws_url.clone()));
        let ws_r = cur_ws.clone();
        let fake2 = FakeLocalApi::start(move |route, _| {
            let ws = ws_r.lock().unwrap().clone();
            match route {
                "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                    "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws,
                    "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 888
                })),
                "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                    "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": true, "pid": 1, "headless": false, "started_at": 888
                })),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv2 = server_for(&fake2);
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);
        result_json(&call_tool(&mut srv2, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        *cur_ws.lock().unwrap() = cdp_b.ws_url.clone();
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_select", json!({ "profile_id": "p_keep" })).await);
        let tabs_after = result_json(&call_tool(&mut srv2, "browser_tabs", json!({ "action": "list" })).await);
        let t2_entry = tabs_after["tabs"].as_array().unwrap().iter().find(|t| t["target_id"] == "T2").unwrap();
        assert_eq!((t2_entry["owned"].as_bool(), t2_entry["selected"].as_bool()), (Some(true), Some(true)), "ws_url change with same started_at must preserve owned and active tab");
        srv2.shutdown().await;
        assert_eq!(cdp_b.closed_targets(), vec!["T2"]);

        // 3. fill_credential without CDP session passes last_action_at to newly connected CDP session.
        let cdp_c = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_c.set_target_url("T1", "https://suno.com/login");
        let ws_c = cdp_c.ws_url.clone();
        let fake3 = FakeLocalApi::start_with_pacing(
            PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }] },
            move |route, _| match route {
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some(&ws_c))),
                "POST /v1/profiles/p1/credentials/cred_suno/fill" => FakeReply::Json(200, json!({
                    "filled": true, "username_filled": true, "password_filled": true,
                    "submitted": false, "origin": "https://suno.com/login", "label": "Suno"
                })),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            },
        ).await;
        let mut srv3 = server_for(&fake3);
        result_json(&call_tool(&mut srv3, "browser_fill_credential", json!({
            "profile_id": P1, "credential_id": "cred_suno", "tab_id": "T1"
        })).await);
        result_json(&call_tool(&mut srv3, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv3, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        let t0 = Instant::now();
        result_json(&call_tool(&mut srv3, "browser_click", json!({ "selector": "#btn" })).await);
        assert!(t0.elapsed() >= Duration::from_millis(1900), "new CDP session must inherit last_action_at from prior fill_credential");
        srv3.shutdown().await;

        // 4. Schema sync & honest browser_fill_credential description.
        let defs = tool_definitions();
        let find_def = |n: &str| defs.iter().find(|d| d["name"] == n).unwrap().clone();
        let create_props = find_def("antidebrowser_profile_create")["inputSchema"]["properties"].as_object().unwrap().clone();
        for k in ["id", "custom_no", "webrtc_policy"] {
            assert!(create_props.contains_key(k), "antidebrowser_profile_create schema missing '{k}'");
        }
        assert!(!create_props.contains_key("platform_os"), "antidebrowser_profile_create schema must not expose 'platform_os'");
        let update_props = find_def("antidebrowser_profile_update")["inputSchema"]["properties"].as_object().unwrap().clone();
        assert!(update_props.contains_key("webrtc_policy"), "antidebrowser_profile_update schema missing 'webrtc_policy'");
        let fill_def = find_def("browser_fill_credential");
        assert!(fill_def["inputSchema"]["properties"].as_object().unwrap().contains_key("target_id"), "browser_fill_credential schema missing 'target_id'");
        let fill_desc = fill_def["description"].as_str().unwrap();
        assert!(!fill_desc.contains("passwords never enter MCP"), "browser_fill_credential description must not overclaim absolute guarantee: {fill_desc}");
    }

    #[tokio::test]
    async fn browser_tabs_new_window_schema_cdp_params_ownership_and_shutdown_cleanup() {
        let defs = tool_definitions();
        let tabs_def = defs.iter().find(|d| d["name"] == "browser_tabs").unwrap();
        let new_win_prop = tabs_def["inputSchema"]["properties"]["new_window"].clone();
        assert_eq!(new_win_prop["type"], json!("boolean"));
        assert!(new_win_prop["description"].as_str().unwrap_or("").contains("visibilityState"));

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "debug_port": null, "ws_url": ws,
                "already_open": true, "owned_by_connection": false, "keep_open": true, "headless": false, "started_at": 900
            })),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null,
                "ws_url": ws, "keep_open": true, "pid": 1, "headless": false, "started_at": 900
            })),
            "POST /v1/profiles/p_keep/close" => FakeReply::Json(200, json!({
                "profile_id": "p_keep", "closed": false, "kept_open": true, "keep_open": true, "instance_changed": false
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);

        let created = result_json(&call_tool(&mut srv, "browser_tabs", json!({
            "action": "new",
            "url": "https://vk.com/video",
            "new_window": true
        })).await);
        assert_eq!(created["new_window"], json!(true));
        let tid = created["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(created["tab"]["owned"], json!(true));
        assert_eq!(created["tab"]["selected"], json!(true));

        let create_cmd = cdp
            .commands()
            .into_iter()
            .find(|c| c["method"] == "Target.createTarget")
            .expect("Target.createTarget must be sent");
        assert_eq!(create_cmd["params"]["url"], json!("https://vk.com/video"));
        assert_eq!(create_cmd["params"]["newWindow"], json!(true));
        assert_eq!(create_cmd["params"]["background"], json!(true));

        let status = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_eq!(status["owned_tabs"], json!([tid.clone()]));
        assert_eq!(status["active_tab_id"], json!(tid.clone()));

        srv.shutdown().await;
        assert_eq!(cdp.closed_targets(), vec![tid], "new_window tab must be closed automatically on shutdown");
    }

    #[tokio::test]
    async fn restarted_owned_profile_revokes_ownership_and_enforces_user_tab_isolation() {
        // Path A: agent opens owned profile (started_at=1000) -> user restarts manually (started_at=2000)
        // -> agent calls browser_select -> ownership revoked, isolate_user_tabs=true, snapshot rejected.
        let cdp1 = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp1.set_target_url("T1", "about:blank");
        let cdp2 = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp2.set_target_url("T1", "https://private-bank.example/user-tab");
        let cur_ws = Arc::new(Mutex::new(cdp1.ws_url.clone()));
        let cur_sa = Arc::new(Mutex::new(1000i64));
        let (ws_r, sa_r) = (cur_ws.clone(), cur_sa.clone());
        let fake_a = FakeLocalApi::start(move |route, _| {
            let ws = ws_r.lock().unwrap().clone();
            let sa = *sa_r.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, sa)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;

        let mut srv_a = server_for(&fake_a);
        result_json(&call_tool(&mut srv_a, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(owned_profiles(&mut srv_a).await, vec![P1]);
        assert_eq!(call_tool(&mut srv_a, "browser_snapshot", json!({})).await["isError"], false);

        // User stops profile and restarts it manually with new started_at=2000 and new CDP endpoint.
        *cur_ws.lock().unwrap() = cdp2.ws_url.clone();
        *cur_sa.lock().unwrap() = 2000;

        result_json(&call_tool(&mut srv_a, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv_a).await.is_empty(), "browser_select after manual restart must revoke ownership");
        assert_err(&call_tool(&mut srv_a, "browser_snapshot", json!({})).await, "no agent tab is active");
        assert!(!cdp2.methods().contains(&"Runtime.evaluate".into()), "must never read user's private tab on restarted profile");
        srv_a.shutdown().await;
        assert!(close_requests(&fake_a).is_empty(), "shutdown must not close manually restarted profile");

        // Path B: agent skips browser_select and calls browser_snapshot directly while old session is still open.
        let cdp_b1 = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_b1.set_target_url("T1", "about:blank");
        let cdp_b2 = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_b2.set_target_url("T1", "https://private-mail.example/inbox");
        let cur_ws_b = Arc::new(Mutex::new(cdp_b1.ws_url.clone()));
        let cur_sa_b = Arc::new(Mutex::new(Some(1000i64)));
        let (ws_rb, sa_rb) = (cur_ws_b.clone(), cur_sa_b.clone());
        let fake_b = FakeLocalApi::start(move |route, _| {
            let ws = ws_rb.lock().unwrap().clone();
            let sa = *sa_rb.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, sa.unwrap_or(1000))),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;

        let mut srv_b = server_for(&fake_b);
        result_json(&call_tool(&mut srv_b, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(call_tool(&mut srv_b, "browser_snapshot", json!({})).await["isError"], false);

        // Profile restarts manually with started_at=2000; agent calls browser_snapshot directly.
        *cur_ws_b.lock().unwrap() = cdp_b2.ws_url.clone();
        *cur_sa_b.lock().unwrap() = Some(2000);

        assert_err(
            &call_tool(&mut srv_b, "browser_snapshot", json!({})).await,
            "restarted and previously active tab 'T1' no longer exists",
        );
        assert_err(&call_tool(&mut srv_b, "browser_snapshot", json!({})).await, "no agent tab is active");
        assert!(!cdp_b2.methods().contains(&"Runtime.evaluate".into()), "direct browser_snapshot must not read user's tab after restart");
        assert!(owned_profiles(&mut srv_b).await.is_empty(), "active_cdp_session must revoke ownership after restart");
        srv_b.shutdown().await;
        assert!(close_requests(&fake_b).is_empty(), "shutdown must not close restarted profile");

        // Path C: antidebrowser_browser_status with specific profile_id revokes ownership when started_at becomes None.
        let sa_c = Arc::new(Mutex::new(Some(1000i64)));
        let sa_rc = sa_c.clone();
        let fake_c = FakeLocalApi::start(move |route, _| {
            let sa = *sa_rc.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", true, false, 1000)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": if sa.is_some() { "running" } else { "stopped" },
                    "debug_port": null, "ws_url": sa.map(|_| "ws://127.0.0.1:1/x"), "keep_open": false, "pid": null, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv_c = server_for(&fake_c);
        result_json(&call_tool(&mut srv_c, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        *sa_c.lock().unwrap() = None;
        result_json(&call_tool(&mut srv_c, "antidebrowser_browser_status", json!({ "profile_id": P1 })).await);
        assert!(srv_c.owned_profiles.is_empty(), "browser_status with started_at=None must revoke ownership");
        srv_c.shutdown().await;
        assert!(close_requests(&fake_c).is_empty());
    }

    #[tokio::test]
    async fn cancelled_in_flight_open_uses_client_request_id_and_skips_pre_running_or_keep_open() {
        // 1. Even when pre_status fails with 500 (unknown pre-status) OR before started_at exists (GeoIP stage),
        //    cancelled open sends close_profile_if_request with exact client_request_id from /open.
        for pre_status_500 in [true, false] {
            let open_hit = Arc::new(tokio::sync::Notify::new());
            let oh = open_hit.clone();
            let fake = FakeLocalApi::start(move |route, _| match route {
                "GET /v1/profiles/p1/status" => {
                    if pre_status_500 {
                        FakeReply::Json(500, json!({ "error": "transient error", "code": "internal" }))
                    } else {
                        FakeReply::Json(200, json!({
                            "profile_id": P1, "name": "Fake", "state": "stopped", "debug_port": null,
                            "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null
                        }))
                    }
                }
                "POST /v1/profiles/p1/open" => { oh.notify_one(); FakeReply::Hang }
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }).await;
            let mut srv = server_for(&fake);
            tokio::select! {
                _ = call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })) => panic!("open should hang"),
                _ = open_hit.notified() => {}
            }
            srv.shutdown().await;
            let reqs = fake.requests();
            let open_req_id = reqs.iter()
                .find(|(r, _)| r == "POST /v1/profiles/p1/open")
                .and_then(|(_, b)| b["client_request_id"].as_str())
                .expect("browser_open must send client_request_id");
            assert!(open_req_id.starts_with("mcp-"));
            let closes = close_requests(&fake);
            assert_eq!(closes.len(), 1, "shutdown must send expected_request_id close (pre_status_500={pre_status_500})");
            assert_eq!(closes[0]["expected_request_id"].as_str(), Some(open_req_id));
            assert!(closes[0].get("expected_started_at").is_none(), "in-flight cancel must use expected_request_id, not expected_started_at");
        }

        // 2. When pre_status shows keep_open=true OR state=running, shutdown must NOT send /close.
        for (state, keep_open) in [("running", false), ("stopped", true)] {
            let open_hit = Arc::new(tokio::sync::Notify::new());
            let oh = open_hit.clone();
            let fake = FakeLocalApi::start(move |route, _| match route {
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": state, "debug_port": null,
                    "ws_url": (state == "running").then_some("ws://127.0.0.1:1/x"),
                    "keep_open": keep_open, "pid": (state == "running").then_some(1), "headless": false, "started_at": (state == "running").then_some(50)
                })),
                "POST /v1/profiles/p1/open" => { oh.notify_one(); FakeReply::Hang }
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }).await;
            let mut srv = server_for(&fake);
            tokio::select! {
                _ = call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })) => panic!("open should hang"),
                _ = open_hit.notified() => {}
            }
            srv.shutdown().await;
            assert!(close_requests(&fake).is_empty(), "shutdown must NOT close when state={state}, keep_open={keep_open}");
        }
    }

    #[tokio::test]
    async fn shutdown_owned_profile_closes_agent_tabs_before_closing_profile() {
        // 1. Owned non-keep_open profile with user tab T1 + agent tab T2:
        //    shutdown() must close T2 (not T1) BEFORE calling close_profile_if_instance.
        let cdp = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        let ws = cdp.ws_url.clone();
        let closed_at_profile_close: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
        let (cdp_ref, snap_ref) = (cdp.clone(), closed_at_profile_close.clone());
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 500)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": 500
            })),
            "POST /v1/profiles/p1/close" => {
                *snap_ref.lock().unwrap() = Some(cdp_ref.closed_targets());
                FakeReply::Json(200, close_response(P1, true, false))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");

        srv.shutdown().await;
        assert_eq!(
            *closed_at_profile_close.lock().unwrap(),
            Some(vec!["T2".to_owned()]),
            "agent tab T2 (and never user tab T1) must be closed BEFORE close_profile_if_instance"
        );
        let closes = close_requests(&fake);
        assert_eq!(closes.len(), 1);
        assert_eq!(closes[0]["expected_started_at"].as_i64(), Some(500));

        // 2. When ALL tabs belong to the agent (last tab is owned), shutdown closes it AND still calls close_profile_if_instance.
        let cdp_all = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        let ws_all = cdp_all.ws_url.clone();
        let closed_at_profile_close_all: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
        let (cdp_all_ref, snap_all_ref) = (cdp_all.clone(), closed_at_profile_close_all.clone());
        let fake_all = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws_all, true, false, 600)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                "ws_url": ws_all, "keep_open": false, "pid": 1, "headless": false, "started_at": 600
            })),
            "POST /v1/profiles/p1/close" => {
                *snap_all_ref.lock().unwrap() = Some(cdp_all_ref.closed_targets());
                FakeReply::Json(200, close_response(P1, true, false))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv_all = server_for(&fake_all);
        result_json(&call_tool(&mut srv_all, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv_all, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        result_json(&call_tool(&mut srv_all, "browser_tabs", json!({ "action": "close", "tab_id": "T1" })).await);

        srv_all.shutdown().await;
        assert_eq!(
            *closed_at_profile_close_all.lock().unwrap(),
            Some(vec!["T1".to_owned(), "T2".to_owned()]),
            "last owned tab T2 must be closed before close_profile_if_instance"
        );
        let closes_all = close_requests(&fake_all);
        assert_eq!(closes_all.len(), 1);
        assert_eq!(closes_all[0]["expected_started_at"].as_i64(), Some(600));

        // 3. If owned profile was restarted externally (started_at changed) before shutdown(),
        //    shutdown must NOT close tabs or close the new user instance.
        let cdp_old = FakeCdp::start(FakeCdpOptions::default()).await;
        let cdp_new = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_cur = Arc::new(Mutex::new(cdp_old.ws_url.clone()));
        let sa_cur = Arc::new(Mutex::new(700i64));
        let (ws_c, sa_c) = (ws_cur.clone(), sa_cur.clone());
        let fake_restarted = FakeLocalApi::start(move |route, _| {
            let ws = ws_c.lock().unwrap().clone();
            let sa = *sa_c.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, sa)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv_restarted = server_for(&fake_restarted);
        result_json(&call_tool(&mut srv_restarted, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv_restarted, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        *ws_cur.lock().unwrap() = cdp_new.ws_url.clone();
        *sa_cur.lock().unwrap() = 800;
        srv_restarted.shutdown().await;
        assert!(cdp_new.closed_targets().is_empty(), "shutdown must not touch tabs on externally restarted instance");
        assert!(close_requests(&fake_restarted).is_empty(), "shutdown must not close externally restarted instance");
    }

    #[tokio::test]
    async fn explicit_browser_close_closes_agent_tabs_before_closing_non_keep_open_profile() {
        let cdp = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        cdp.set_target_url("T1", "https://user-personal.example/");
        let ws = cdp.ws_url.clone();
        let closed_at_profile_close: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
        let (cdp_ref, snap_ref) = (cdp.clone(), closed_at_profile_close.clone());
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, 500)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": 500
            })),
            "POST /v1/profiles/p1/close" => {
                *snap_ref.lock().unwrap() = Some(cdp_ref.closed_targets());
                FakeReply::Json(200, close_response(P1, true, false))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let t2 = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");

        let closed = result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(closed["closed"], true);
        assert_eq!(
            *closed_at_profile_close.lock().unwrap(),
            Some(vec!["T2".to_owned()]),
            "explicit antidebrowser_browser_close must close agent tab T2 (and never user tab T1) BEFORE calling /close"
        );
        let closes = close_requests(&fake);
        assert_eq!(closes.len(), 1);
        assert_eq!(closes[0]["expected_started_at"].as_i64(), Some(500));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn owned_profile_protects_restored_user_tab_and_reports_restart_and_delete_cleans_state() {
        // 1. Owned non-keep_open profile with restored user tab must reject implicit snapshot/click until selected.
        let cdp_u = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp_u.set_target_url("T1", "https://bank.example/account");
        let ws_u = cdp_u.ws_url.clone();
        let fake_u = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws_u, true, false, 100)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws_u), Some(100))),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_u = server_for(&fake_u);
        result_json(&call_tool(&mut srv_u, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_err(&call_tool(&mut srv_u, "browser_snapshot", json!({})).await, "browser_tabs");
        assert_err(&call_tool(&mut srv_u, "browser_click", json!({ "selector": "#btn" })).await, "browser_tabs");
        assert!(!cdp_u.methods().contains(&"Runtime.evaluate".into()), "must not execute JS on restored user tab");
        // Fresh about:blank single tab works automatically on owned profile.
        cdp_u.set_target_url("T1", "about:blank");
        assert_eq!(call_tool(&mut srv_u, "browser_snapshot", json!({})).await["isError"], false);
        srv_u.shutdown().await;

        // 2. Restart diagnostic (#24): live session with active tab T2 + started_at change returns clear restart diagnostic.
        let cdp1 = FakeCdp::start(FakeCdpOptions::default()).await;
        let cdp2 = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp2.set_target_url("T1", "https://private.example/");
        let cur_ws = Arc::new(Mutex::new(cdp1.ws_url.clone()));
        let cur_sa = Arc::new(Mutex::new(1000i64));
        let (ws_r, sa_r) = (cur_ws.clone(), cur_sa.clone());
        let fake_r = FakeLocalApi::start(move |route, _| {
            let ws = ws_r.lock().unwrap().clone();
            let sa = *sa_r.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws, true, false, sa)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": ws, "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;
        let mut srv_r = server_for(&fake_r);
        result_json(&call_tool(&mut srv_r, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let t2 = result_json(&call_tool(&mut srv_r, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await)["tab"]["target_id"].as_str().unwrap().to_owned();
        assert_eq!(t2, "T2");
        *cur_ws.lock().unwrap() = cdp2.ws_url.clone();
        *cur_sa.lock().unwrap() = 2000;
        assert_err(
            &call_tool(&mut srv_r, "browser_snapshot", json!({})).await,
            "restarted and previously active tab 'T2' no longer exists",
        );
        assert!(!cdp2.methods().contains(&"Runtime.evaluate".into()));
        // Subsequent browser_tabs(list) recovers on the new session.
        let tabs_after = result_json(&call_tool(&mut srv_r, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(tabs_after["tabs"][0]["target_id"], "T1");
        srv_r.shutdown().await;

        // 3. profile_delete (#35) forgets active CDP session and clears all profile_aliases pointing to canonical ID.
        let cdp_d = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws_d = cdp_d.ws_url.clone();
        let fake_d = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p_del/open" => FakeReply::Json(200, json!({
                "profile_id": "p_del", "name": "Delete Me", "debug_port": null, "ws_url": ws_d,
                "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 10
            })),
            "GET /v1/profiles/p_del/status" => FakeReply::Json(200, json!({
                "profile_id": "p_del", "name": "Delete Me", "state": "running", "debug_port": null,
                "ws_url": ws_d, "keep_open": false, "pid": 1, "headless": true, "started_at": 10
            })),
            "DELETE /v1/profiles/p_del" => FakeReply::Json(200, json!({ "deleted": true, "profile_id": "p_del" })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_d = server_for(&fake_d);
        result_json(&call_tool(&mut srv_d, "antidebrowser_browser_open", json!({ "profile_id": "p_del" })).await);
        result_json(&call_tool(&mut srv_d, "browser_tabs", json!({ "action": "list" })).await);
        assert!(srv_d.sessions.contains_key("p_del"));
        assert_eq!(srv_d.profile_aliases.get("Delete Me").map(String::as_str), Some("p_del"));

        result_json(&call_tool(&mut srv_d, "antidebrowser_profile_delete", json!({ "profile_id": "p_del" })).await);
        assert!(!srv_d.sessions.contains_key("p_del"), "profile_delete must forget CDP session");
        assert!(!srv_d.profile_aliases.values().any(|v| v == "p_del"), "profile_delete must clear profile_aliases");
        assert!(srv_d.selected_profile_id.is_none());
        srv_d.shutdown().await;
    }

    #[tokio::test]
    async fn browser_close_after_manual_restart_and_status_preserves_instance_guard() {
        let cur_sa = Arc::new(Mutex::new(1000i64));
        let closed_new_instance = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sa_r, closed_r) = (cur_sa.clone(), closed_new_instance.clone());
        let fake = FakeLocalApi::start(move |route, body| {
            let sa = *sa_r.lock().unwrap();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", true, false, sa)),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": "ws://127.0.0.1:1/x", "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                })),
                "POST /v1/profiles/p1/close" => {
                    match body.get("expected_started_at").and_then(Value::as_i64) {
                        Some(exp) if exp != sa => FakeReply::Json(200, close_response(P1, false, true)),
                        _ => {
                            if sa == 2000 {
                                closed_r.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            FakeReply::Json(200, close_response(P1, true, false))
                        }
                    }
                }
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        }).await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(owned_profiles(&mut srv).await, vec![P1]);

        // User manually restarts the profile -> new started_at=2000.
        *cur_sa.lock().unwrap() = 2000;

        // Agent calls browser_status -> reconciles & revokes ownership.
        result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv).await.is_empty());

        // Agent calls browser_close -> must NOT fall back to unguarded close_profile and must NOT close sa=2000.
        let close1 = result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(close1["closed"], false, "must NOT close user's restarted instance");
        assert_eq!(close1["instance_changed"], true, "must report instance_changed=true");
        assert!(!closed_new_instance.load(std::sync::atomic::Ordering::SeqCst), "user's sa=2000 instance must remain running");

        // Repeating browser_close without re-selecting must still stay guarded.
        let close2 = result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(close2["closed"], false);
        assert_eq!(close2["instance_changed"], true);
        assert!(!closed_new_instance.load(std::sync::atomic::Ordering::SeqCst));

        // Explicit browser_select on the new instance clears the tombstone and guards with new started_at=2000.
        result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        let close3 = result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(close3["closed"], true);
        assert_eq!(close3["instance_changed"], false);
        let closes = close_requests(&fake);
        assert_eq!(closes.len(), 3);
        assert_eq!(closes[0]["expected_started_at"].as_i64(), Some(1000));
        assert_eq!(closes[1]["expected_started_at"].as_i64(), Some(1000));
        assert_eq!(closes[2]["expected_started_at"].as_i64(), Some(2000));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn browser_open_ambiguous_transport_failure_cancels_by_request_id_and_retries_on_shutdown() {
        // 1. Immediate cancellation succeeds after POST /open drops mid-response.
        let fake_ok = FakeLocalApi::start(|route, _| match route {
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "stopped", "debug_port": null,
                "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null
            })),
            "POST /v1/profiles/p1/open" => FakeReply::Drop,
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_ok = server_for(&fake_ok);
        let res_ok = call_tool(&mut srv_ok, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await;
        assert_eq!(res_ok["isError"], true);
        let open_req_id_1 = fake_ok.requests().iter()
            .find(|(r, _)| r == "POST /v1/profiles/p1/open")
            .and_then(|(_, b)| b["client_request_id"].as_str().map(str::to_owned))
            .expect("open must send client_request_id");
        let closes_before_shutdown = close_requests(&fake_ok);
        assert_eq!(closes_before_shutdown.len(), 1, "ambiguous open failure must immediately cancel via close_profile_if_request");
        assert_eq!(closes_before_shutdown[0]["expected_request_id"].as_str(), Some(open_req_id_1.as_str()));
        srv_ok.shutdown().await;
        assert_eq!(close_requests(&fake_ok).len(), 1, "already-cancelled open must not be retried on shutdown");

        // 2. Immediate cancellation fails (500) -> queued in pending_cancelled_requests -> retried on shutdown().
        let close_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ca = close_attempts.clone();
        let fake_retry = FakeLocalApi::start(move |route, _| match route {
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "stopped", "debug_port": null,
                "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null
            })),
            "POST /v1/profiles/p1/open" => FakeReply::Drop,
            "POST /v1/profiles/p1/close" => {
                if ca.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    FakeReply::Json(500, json!({ "error": "temporary error", "code": "internal" }))
                } else {
                    FakeReply::Json(200, close_response(P1, true, false))
                }
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_retry = server_for(&fake_retry);
        let res_retry = call_tool(&mut srv_retry, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await;
        assert_eq!(res_retry["isError"], true);
        let open_req_id_2 = fake_retry.requests().iter()
            .find(|(r, _)| r == "POST /v1/profiles/p1/open")
            .and_then(|(_, b)| b["client_request_id"].as_str().map(str::to_owned))
            .expect("open must send client_request_id");
        assert_eq!(close_requests(&fake_retry).len(), 1);
        srv_retry.shutdown().await;
        let all_closes = close_requests(&fake_retry);
        assert_eq!(all_closes.len(), 2, "shutdown must retry failed cancellation by expected_request_id");
        assert_eq!(all_closes[0]["expected_request_id"].as_str(), Some(open_req_id_2.as_str()));
        assert_eq!(all_closes[1]["expected_request_id"].as_str(), Some(open_req_id_2.as_str()));

        // 3. Timeout during POST /open also triggers immediate cancellation by expected_request_id.
        let fake_timeout = FakeLocalApi::start(|route, _| match route {
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "stopped", "debug_port": null,
                "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null
            })),
            "POST /v1/profiles/p1/open" => FakeReply::Hang,
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut timeout_bridge = LocalApiBridge::new(fake_timeout.data_dir.clone(), true);
        timeout_bridge.set_open_timeout_for_test(Duration::from_millis(150));
        let mut srv_timeout = McpServer::new(timeout_bridge);
        let res_timeout = call_tool(&mut srv_timeout, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await;
        assert_eq!(res_timeout["isError"], true);
        let open_req_id_t = fake_timeout.requests().iter()
            .find(|(r, _)| r == "POST /v1/profiles/p1/open")
            .and_then(|(_, b)| b["client_request_id"].as_str().map(str::to_owned))
            .expect("timed out open must send client_request_id");
        let closes_timeout = close_requests(&fake_timeout);
        assert_eq!(closes_timeout.len(), 1, "timed out open must immediately cancel via close_profile_if_request");
        assert_eq!(closes_timeout[0]["expected_request_id"].as_str(), Some(open_req_id_t.as_str()));
        srv_timeout.shutdown().await;

        // 4. pre_running or pre_keep_open profiles must NEVER be cancelled on ambiguous open failure.
        for (state, keep_open) in [("running", false), ("stopped", true)] {
            let fake_skip = FakeLocalApi::start(move |route, _| match route {
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                    "profile_id": P1, "name": "Fake", "state": state, "debug_port": null,
                    "ws_url": (state == "running").then_some("ws://127.0.0.1:1/x"),
                    "keep_open": keep_open, "pid": (state == "running").then_some(1), "headless": false, "started_at": (state == "running").then_some(50)
                })),
                "POST /v1/profiles/p1/open" => FakeReply::Drop,
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }).await;
            let mut srv_skip = server_for(&fake_skip);
            let _ = call_tool(&mut srv_skip, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await;
            srv_skip.shutdown().await;
            assert!(close_requests(&fake_skip).is_empty(), "must not cancel when state={state}, keep_open={keep_open}");
        }
    }

    #[tokio::test]
    async fn browser_close_pre_closes_owned_tabs_when_status_is_slow_or_times_out() {
        // 1. /status responds in 2.5s (within 4s budget, slower than old 2s budget).
        let cdp_slow = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        cdp_slow.set_target_url("T1", "https://user-personal.example/");
        let ws_slow = cdp_slow.ws_url.clone();
        let slow_phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_at_close_slow: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
        let (cdp_s, snap_s, phase_s) = (cdp_slow.clone(), closed_at_close_slow.clone(), slow_phase.clone());
        let fake_slow = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws_slow, true, false, 500)),
            "GET /v1/profiles/p1/status" => {
                let body = json!({
                    "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                    "ws_url": ws_slow, "keep_open": false, "pid": 1, "headless": false, "started_at": 500
                });
                if phase_s.load(std::sync::atomic::Ordering::SeqCst) {
                    FakeReply::DelayJson(2500, 200, body)
                } else {
                    FakeReply::Json(200, body)
                }
            }
            "POST /v1/profiles/p1/close" => {
                *snap_s.lock().unwrap() = Some(cdp_s.closed_targets());
                FakeReply::Json(200, close_response(P1, true, false))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_slow = server_for(&fake_slow);
        result_json(&call_tool(&mut srv_slow, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv_slow, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        slow_phase.store(true, std::sync::atomic::Ordering::SeqCst);
        let closed = result_json(&call_tool(&mut srv_slow, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(closed["closed"], true);
        assert_eq!(*closed_at_close_slow.lock().unwrap(), Some(vec!["T2".to_owned()]), "owned tab T2 must close before /close even when /status takes 2.5s");
        srv_slow.shutdown().await;

        // 2. /status fails/times out completely -> must NOT blindly close tabs without confirmed started_at;
        //    relies on guarded close_profile_if_instance instead.
        let cdp_err = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        cdp_err.set_target_url("T1", "https://user-personal.example/");
        let ws_err = cdp_err.ws_url.clone();
        let fail_status = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_at_close_err: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
        let (cdp_e, snap_e, fail_e) = (cdp_err.clone(), closed_at_close_err.clone(), fail_status.clone());
        let fake_err = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws_err, true, false, 500)),
            "GET /v1/profiles/p1/status" => {
                if fail_e.load(std::sync::atomic::Ordering::SeqCst) {
                    FakeReply::Json(500, json!({ "error": "busy", "code": "internal" }))
                } else {
                    FakeReply::Json(200, json!({
                        "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                        "ws_url": ws_err, "keep_open": false, "pid": 1, "headless": false, "started_at": 500
                    }))
                }
            }
            "POST /v1/profiles/p1/close" => {
                *snap_e.lock().unwrap() = Some(cdp_e.closed_targets());
                FakeReply::Json(200, close_response(P1, true, false))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_err = server_for(&fake_err);
        result_json(&call_tool(&mut srv_err, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv_err, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        fail_status.store(true, std::sync::atomic::Ordering::SeqCst);
        let closed_err = result_json(&call_tool(&mut srv_err, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert_eq!(closed_err["closed"], true);
        assert_eq!(
            *closed_at_close_err.lock().unwrap(),
            Some(Vec::new()),
            "must NOT blindly close tabs when /status fails without confirmed started_at"
        );
        let closes_err = close_requests(&fake_err);
        assert_eq!(closes_err.len(), 1);
        assert_eq!(closes_err[0]["expected_started_at"].as_i64(), Some(500));
        srv_err.shutdown().await;
    }

    #[tokio::test]
    async fn browser_close_after_select_or_already_open_restart_and_status_preserves_instance_guard() {
        for mode in ["select", "already_open"] {
            let cur_sa = Arc::new(Mutex::new(1000i64));
            let closed_new_instance = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (sa_r, closed_r) = (cur_sa.clone(), closed_new_instance.clone());
            let fake = FakeLocalApi::start(move |route, body| {
                let sa = *sa_r.lock().unwrap();
                match route {
                    "POST /v1/profiles/p1/open" => FakeReply::Json(200, json!({
                        "profile_id": P1, "name": "Fake", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x",
                        "already_open": true, "owned_by_connection": false, "keep_open": false, "headless": false, "started_at": sa
                    })),
                    "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                        "profile_id": P1, "name": "Fake", "state": "running", "debug_port": null,
                        "ws_url": "ws://127.0.0.1:1/x", "keep_open": false, "pid": 1, "headless": false, "started_at": sa
                    })),
                    "POST /v1/profiles/p1/close" => {
                        match body.get("expected_started_at").and_then(Value::as_i64) {
                            Some(exp) if exp != sa => FakeReply::Json(200, close_response(P1, false, true)),
                            _ => {
                                if sa == 2000 {
                                    closed_r.store(true, std::sync::atomic::Ordering::SeqCst);
                                }
                                FakeReply::Json(200, close_response(P1, true, false))
                            }
                        }
                    }
                    _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
                }
            }).await;

            let mut srv = server_for(&fake);
            if mode == "select" {
                result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
            } else {
                result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
            }
            assert!(owned_profiles(&mut srv).await.is_empty(), "mode={mode} should not be owned");

            // User restarts profile -> new started_at=2000.
            *cur_sa.lock().unwrap() = 2000;

            // Agent checks status -> reconciles instance_changed and records revoked_owned_started_at=1000.
            result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({ "profile_id": P1 })).await);

            // Agent calls browser_close -> must send guarded expected_started_at=1000 and NOT close sa=2000.
            let close_res = result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
            assert_eq!(close_res["closed"], false, "mode={mode}: must NOT close user's restarted instance");
            assert_eq!(close_res["instance_changed"], true, "mode={mode}: must report instance_changed=true");
            assert!(!closed_new_instance.load(std::sync::atomic::Ordering::SeqCst), "mode={mode}: sa=2000 must remain running");
            let closes = close_requests(&fake);
            assert_eq!(closes.len(), 1, "mode={mode}: expected 1 close call");
            assert_eq!(closes[0]["expected_started_at"].as_i64(), Some(1000), "mode={mode}: close must guard with old sa=1000");
            srv.shutdown().await;
        }
    }

    #[tokio::test]
    async fn browser_close_error_cleans_local_state_only_when_profile_already_stopped() {
        // 1. /close returns 500 StopFailed, but profile is already stopped -> local state is cleaned before returning error.
        let cdp1 = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        let ws1 = cdp1.ws_url.clone();
        let stopped_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_r = stopped_flag.clone();
        let fake1 = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws1, true, false, 500)),
            "GET /v1/profiles/p1/status" => {
                if stopped_r.load(std::sync::atomic::Ordering::SeqCst) {
                    FakeReply::Json(200, json!({
                        "profile_id": P1, "name": "Fake", "state": "stopped", "debug_port": null,
                        "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null
                    }))
                } else {
                    FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws1), Some(500)))
                }
            }
            "POST /v1/profiles/p1/close" => {
                stopped_r.store(true, std::sync::atomic::Ordering::SeqCst);
                FakeReply::Json(500, json!({ "error": "cleanup failed after stop", "code": "stop_failed" }))
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv1 = server_for(&fake1);
        result_json(&call_tool(&mut srv1, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv1, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        assert!(srv1.owned_profiles.contains_key(P1));
        assert!(srv1.profile_meta.contains_key(P1));
        assert_eq!(srv1.selected_profile_id.as_deref(), Some(P1));

        let err_res = call_tool(&mut srv1, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await;
        assert_eq!(err_res["isError"], true, "must still return the StopFailed error");
        assert!(!srv1.owned_profiles.contains_key(P1), "owned_profiles must be cleared when profile is stopped");
        assert!(!srv1.profile_meta.contains_key(P1), "profile_meta must be cleared when profile is stopped");
        assert!(!srv1.sessions.contains_key(P1), "sessions must be cleared when profile is stopped");
        assert!(!srv1.saved_tab_states.contains_key(P1), "saved_tab_states must be cleared when profile is stopped");
        assert!(srv1.selected_profile_id.is_none(), "selected_profile_id must be cleared when profile is stopped");
        srv1.shutdown().await;

        // 2. /close returns 500, and /status still reports running -> local state is preserved.
        let cdp2 = Arc::new(FakeCdp::start(FakeCdpOptions::default()).await);
        let ws2 = cdp2.ws_url.clone();
        let fake2 = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, &ws2, true, false, 600)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some(&ws2), Some(600))),
            "POST /v1/profiles/p1/close" => FakeReply::Json(500, json!({ "error": "still running", "code": "stop_failed" })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv2 = server_for(&fake2);
        result_json(&call_tool(&mut srv2, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let err_res2 = call_tool(&mut srv2, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await;
        assert_eq!(err_res2["isError"], true);
        assert!(srv2.owned_profiles.contains_key(P1), "owned_profiles must remain when profile is still running");
        assert!(srv2.profile_meta.contains_key(P1), "profile_meta must remain when profile is still running");
        assert_eq!(srv2.selected_profile_id.as_deref(), Some(P1), "selected_profile_id must remain when profile is still running");
        srv2.shutdown().await;
    }

    #[tokio::test]
    async fn two_step_fill_credential_mode_schema_validation_and_forwarding() {
        // 1. Schema exposes 'mode' enum and helpful two-step descriptions without overclaiming.
        let defs = tool_definitions();
        let find_def = |n: &str| defs.iter().find(|d| d["name"] == n).unwrap().clone();
        let list_desc = find_def("antidebrowser_credentials_list")["description"].as_str().unwrap().to_lowercase();
        assert!(list_desc.contains("first") || list_desc.contains("login"), "credentials_list desc should mention checking saved credentials on login forms: {list_desc}");

        let fill_def = find_def("browser_fill_credential");
        let mode_prop = fill_def["inputSchema"]["properties"]["mode"].clone();
        assert_eq!(mode_prop["type"], json!("string"), "mode must be a string property");
        assert_eq!(
            mode_prop["enum"],
            json!(["auto", "username_only", "password_only", "both"]),
            "mode enum must list all four supported fill modes"
        );
        let fill_desc = fill_def["description"].as_str().unwrap();
        assert!(!fill_desc.contains("passwords never enter MCP"), "must not overclaim: {fill_desc}");
        assert!(fill_desc.to_lowercase().contains("two-step"), "description should explain two-step flow: {fill_desc}");

        // 2. Forwarding valid mode + returning step/next_step; rejecting invalid mode immediately.
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp.set_target_url("T1", "https://accounts.example.com/signin");
        let ws = cdp.ws_url.clone();
        let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = seen_bodies.clone();
        let fake = FakeLocalApi::start(move |route, body| match route {
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some(&ws))),
            "POST /v1/profiles/p1/credentials/cred_2step/fill" => {
                seen_c.lock().unwrap().push(body.clone());
                match body.get("mode").and_then(Value::as_str) {
                    Some("username_only") => FakeReply::Json(200, json!({
                        "filled": true, "username_filled": true, "password_filled": false,
                        "submitted": true, "origin": "https://accounts.example.com", "label": "Example",
                        "step": "username_only", "next_step": "Wait for password field and call browser_fill_credential again."
                    })),
                    _ => FakeReply::Json(200, json!({
                        "filled": true, "username_filled": false, "password_filled": true,
                        "submitted": true, "origin": "https://accounts.example.com", "label": "Example",
                        "step": "password_only"
                    })),
                }
            }
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        // Invalid mode rejected before hitting Local API.
        assert_err(
            &call_tool(&mut srv, "browser_fill_credential", json!({
                "profile_id": P1, "credential_id": "cred_2step", "tab_id": "T1", "mode": "bogus"
            })).await,
            "mode",
        );
        assert!(seen_bodies.lock().unwrap().is_empty(), "invalid mode must not call Local API");

        // Step 1: username_only forwarded cleanly and step/next_step preserved in response.
        let step1 = result_json(&call_tool(&mut srv, "browser_fill_credential", json!({
            "profile_id": P1, "credential_id": "cred_2step", "tab_id": "T1",
            "mode": "username_only", "submit": true
        })).await);
        assert_eq!(step1["username_filled"], json!(true));
        assert_eq!(step1["password_filled"], json!(false));
        assert_eq!(step1["step"], json!("username_only"));
        assert!(step1["next_step"].as_str().map(|s| !s.is_empty()).unwrap_or(false));

        // Step 2: password_only forwarded cleanly.
        let step2 = result_json(&call_tool(&mut srv, "browser_fill_credential", json!({
            "profile_id": P1, "credential_id": "cred_2step", "tab_id": "T1",
            "mode": "password_only", "submit": true
        })).await);
        assert_eq!(step2["password_filled"], json!(true));
        assert_eq!(step2["step"], json!("password_only"));

        let bodies = seen_bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["mode"], json!("username_only"));
        assert_eq!(bodies[1]["mode"], json!("password_only"));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_profile_and_browser_tools_never_expose_ws_url_or_debug_port() {
        use crate::test_support::fake_profile_json;

        fn assert_no_cdp_transport_keys(val: &Value, context: &str) {
            match val {
                Value::Object(map) => {
                    assert!(
                        !map.contains_key("ws_url"),
                        "{context} must not expose 'ws_url': {val}"
                    );
                    assert!(
                        !map.contains_key("debug_port"),
                        "{context} must not expose 'debug_port': {val}"
                    );
                    for (k, v) in map {
                        assert_no_cdp_transport_keys(v, &format!("{context}.{k}"));
                    }
                }
                Value::Array(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        assert_no_cdp_transport_keys(item, &format!("{context}[{idx}]"));
                    }
                }
                _ => {}
            }
        }

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let port = url::Url::parse(&ws).unwrap().port().unwrap();
        let ws_open = ws.clone();
        let ws_list = ws.clone();
        let ws_status = ws.clone();
        let ws_create = ws.clone();
        let ws_update = ws.clone();

        let fake = FakeLocalApi::start_with_default(Some(P1.into()), move |route, _| match route {
            "GET /v1/profiles" => {
                let mut profile = fake_profile_json(P1)["profile"].clone();
                profile["runtime"] = json!({
                    "state": "running", "pid": 4321, "debug_port": port, "ws_url": ws_list,
                    "headless": true, "needs_restart": false, "started_at": 123
                });
                FakeReply::Json(200, json!({ "profiles": [profile], "default_agent_profile_id": P1 }))
            }
            "POST /v1/profiles" => {
                let mut resp = fake_profile_json("p_new");
                resp["profile"]["runtime"]["debug_port"] = json!(port);
                resp["profile"]["runtime"]["ws_url"] = json!(ws_create);
                FakeReply::Json(200, resp)
            }
            "PATCH /v1/profiles/p1" => {
                let mut resp = fake_profile_json(P1);
                resp["profile"]["runtime"]["state"] = json!("running");
                resp["profile"]["runtime"]["debug_port"] = json!(port);
                resp["profile"]["runtime"]["ws_url"] = json!(ws_update);
                FakeReply::Json(200, resp)
            }
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "debug_port": port, "ws_url": ws_open,
                "already_open": false, "owned_by_connection": true, "keep_open": false,
                "headless": true, "started_at": 123
            })),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Fake", "state": "running",
                "debug_port": port, "ws_url": ws_status, "keep_open": false,
                "pid": 4321, "headless": true, "started_at": 123
            })),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);

        let list_raw = call_tool(&mut srv, "antidebrowser_profiles_list", json!({})).await;
        let list_json = result_json(&list_raw);
        assert_no_cdp_transport_keys(&list_json, "antidebrowser_profiles_list");
        assert_eq!(list_json["profiles"][0]["runtime"]["state"], "running");
        assert!(!list_raw["content"][0]["text"].as_str().unwrap().contains(&ws));

        let create_json = result_json(&call_tool(&mut srv, "antidebrowser_profile_create", json!({ "name": "New" })).await);
        assert_no_cdp_transport_keys(&create_json, "antidebrowser_profile_create");

        let update_json = result_json(&call_tool(&mut srv, "antidebrowser_profile_update", json!({ "profile_id": P1, "notes": "n" })).await);
        assert_no_cdp_transport_keys(&update_json, "antidebrowser_profile_update");

        let open_raw = call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await;
        let open_json = result_json(&open_raw);
        assert_no_cdp_transport_keys(&open_json, "antidebrowser_browser_open");
        assert_eq!(open_json["profile_id"], P1);
        assert!(!open_raw["content"][0]["text"].as_str().unwrap().contains(&ws));

        let select_raw = call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await;
        let select_json = result_json(&select_raw);
        assert_no_cdp_transport_keys(&select_json, "antidebrowser_browser_select");
        assert_eq!(select_json["selected_profile_id"], P1);
        assert_eq!(select_json["status"]["state"], "running");
        assert!(!select_raw["content"][0]["text"].as_str().unwrap().contains(&ws));

        let status_explicit = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({ "profile_id": P1 })).await);
        assert_no_cdp_transport_keys(&status_explicit, "antidebrowser_browser_status(explicit)");
        assert_eq!(status_explicit["status"]["state"], "running");

        let status_implicit = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_no_cdp_transport_keys(&status_implicit, "antidebrowser_browser_status(implicit)");
        assert_eq!(status_implicit["active_status"]["state"], "running");

        // Internal MCP connection still works seamlessly via bridge ws_url/debug_port.
        let tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(tabs["tabs"][0]["target_id"], "T1");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn browser_open_already_open_and_select_return_open_tabs_and_tolerate_cdp_errors() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        cdp.set_target_url("T1", "https://user-page.example/dashboard");
        cdp.add_target("T2", "Docs", "https://docs.example/guide");
        let ws = cdp.ws_url.clone();
        let port = url::Url::parse(&ws).unwrap().port().unwrap();
        let ws_open = ws.clone();
        let ws_status = ws.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Keep", "debug_port": port, "ws_url": ws_open,
                "already_open": true, "owned_by_connection": false, "keep_open": true,
                "headless": false, "started_at": 42
            })),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, json!({
                "profile_id": P1, "name": "Keep", "state": "running",
                "debug_port": port, "ws_url": ws_status, "keep_open": true,
                "pid": 1234, "headless": false, "started_at": 42
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut srv = server_for(&fake);
        let opened = result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert!(opened.get("ws_url").is_none() && opened.get("debug_port").is_none());
        let open_tabs = opened["open_tabs"].as_array().expect("already_open browser_open must include open_tabs");
        assert_eq!(open_tabs.len(), 2);
        assert_eq!(open_tabs[0]["id"], "T1");
        assert_eq!(open_tabs[0]["url"], "https://user-page.example/dashboard");
        assert_eq!(open_tabs[0]["active"], false);
        assert_eq!(open_tabs[0]["owned"], false);
        assert_eq!(open_tabs[1]["id"], "T2");
        assert_eq!(open_tabs[1]["title"], "Docs");

        let selected = result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        assert!(selected.get("ws_url").is_none() && selected.get("debug_port").is_none());
        assert!(selected["status"].get("ws_url").is_none() && selected["status"].get("debug_port").is_none());
        let sel_tabs = selected["open_tabs"].as_array().expect("browser_select must include open_tabs");
        assert_eq!(sel_tabs.len(), 2);
        assert_eq!(sel_tabs[0]["id"], "T1");
        assert_eq!(sel_tabs[1]["id"], "T2");
        srv.shutdown().await;

        // When CDP endpoint is unreachable, open(already_open=true) and select still succeed without failing.
        let fake_dead = FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/dead", false, true, 42)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response_with_started_at(P1, Some("ws://127.0.0.1:1/dead"), Some(42))),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;
        let mut srv_dead = server_for(&fake_dead);
        let opened_dead = result_json(&call_tool(&mut srv_dead, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(opened_dead["profile_id"], P1);
        let selected_dead = result_json(&call_tool(&mut srv_dead, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        assert_eq!(selected_dead["selected_profile_id"], P1);
        srv_dead.shutdown().await;
    }

    #[test]
    fn browser_tabs_schema_guides_select_first_and_new_window_as_rare_fallback() {
        let defs = tool_definitions();
        let tabs_def = defs.iter().find(|d| d["name"] == "browser_tabs").expect("browser_tabs tool");
        let desc = tabs_def["description"].as_str().unwrap();
        assert!(desc.contains("open_tabs"), "browser_tabs description must mention open_tabs: {desc}");
        assert!(desc.contains("list"), "browser_tabs description must mention action='list': {desc}");
        assert!(desc.contains("select"), "browser_tabs description must mention action='select': {desc}");

        let new_window_desc = tabs_def["inputSchema"]["properties"]["new_window"]["description"].as_str().unwrap();
        assert!(new_window_desc.contains("default false"), "new_window must state default false: {new_window_desc}");
        assert!(new_window_desc.to_lowercase().contains("fallback"), "new_window must state rare fallback: {new_window_desc}");
        assert!(new_window_desc.contains("hidden"), "new_window must mention visibilityState === 'hidden': {new_window_desc}");
    }
}
