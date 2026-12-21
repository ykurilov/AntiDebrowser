//! MCP JSON-RPC 2.0 protocol router and 29-tool implementation for `antidebrowser-mcp`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use antidebrowser_core::credentials::normalize_domain_pattern;
use antidebrowser_core::models::{PacingConfig, PacingMode};
use serde_json::{json, Map, Value};

use crate::bridge::{BridgeError, LocalApiBridge, OpenProfileResponse};
use crate::cdp_session::{
    inter_action_delay, validate_upload_paths, CdpBrowserSession, CdpSessionError, FormFieldInput,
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
    profile_meta: HashMap<String, OpenedProfileMeta>,
    sessions: HashMap<String, CdpBrowserSession>,
    pacing_config: PacingConfig,
    pacing_fetched_at: Option<Instant>,
    session_pacing_override: Option<PacingMode>,
    last_credential_action_at: Option<Instant>,
}

impl McpServer {
    pub fn new(bridge: LocalApiBridge) -> Self {
        Self {
            bridge,
            selected_profile_id: None,
            owned_profiles: HashMap::new(),
            profile_meta: HashMap::new(),
            sessions: HashMap::new(),
            pacing_config: PacingConfig::default(),
            pacing_fetched_at: None,
            session_pacing_override: None,
            last_credential_action_at: None,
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
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return id.map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing 'method'"));
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        let req_id = id?;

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
        for (profile_id, mut session) in self.sessions.drain() {
            let keep_open = self.profile_meta.get(&profile_id).is_some_and(|m| m.keep_open);
            if !(self.owned_profiles.contains_key(&profile_id) && !keep_open) {
                let _ = session.close_owned_tabs().await;
            }
            session.disconnect().await;
        }
        for (profile_id, started_at) in self.owned_profiles.drain().collect::<Vec<_>>() {
            if !self.profile_meta.get(&profile_id).is_some_and(|m| m.keep_open) {
                let _ = self.bridge.close_profile_if_instance(&profile_id, started_at).await;
            }
        }
        self.profile_meta.clear();
        self.selected_profile_id = None;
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

    fn record_profile_meta(&mut self, id: &str, debug_port: Option<u16>, ws_url: String, keep_open: bool) {
        self.selected_profile_id = Some(id.to_owned());
        self.profile_meta.insert(id.to_owned(), OpenedProfileMeta { debug_port, ws_url, keep_open });
    }

    async fn dispatch_tool(&mut self, name: &str, args: Value) -> Result<Value, String> {
        match name {
            "antidebrowser_profiles_list" => {
                let group = opt_str(&args, "group").or_else(|| opt_str(&args, "group_name"));
                let res = self.bridge.list_profiles(opt_str(&args, "query"), group, opt_bool(&args, "keep_open")).await.map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({ "profiles": res.profiles, "default_agent_profile_id": res.default_agent_profile_id })))
            }
            "antidebrowser_profile_create" => {
                let mut payload = json!({ "name": req_str(&args, "name")? });
                copy_opt_fields(&args, &mut payload, &["platform_os", "proxy_raw", "group_name", "tags", "notes", "keep_open", "webrtc_policy", "id", "custom_no"]);
                Ok(tool_json_result(&json!({ "profile": self.bridge.create_profile(payload).await.map_err(|e| e.to_string())? })))
            }
            "antidebrowser_profile_update" => {
                let id = req_str(&args, "profile_id")?;
                let mut payload = json!({});
                copy_opt_fields(&args, &mut payload, &["name", "proxy_raw", "clear_proxy", "group_name", "tags", "notes", "keep_open", "webrtc_policy"]);
                let res = self.bridge.update_profile(id, payload).await;
                let profile = self.map_bridge(id, res).await?;
                if let Some(meta) = self.profile_meta.get_mut(&profile.id) {
                    meta.keep_open = profile.keep_open;
                    if profile.keep_open { self.owned_profiles.remove(&profile.id); }
                }
                Ok(tool_json_result(&json!({ "profile": profile })))
            }
            "antidebrowser_profile_delete" => {
                let id = req_str(&args, "profile_id")?;
                let res = self.bridge.delete_profile(id).await;
                let val = self.map_bridge(id, res).await?;
                let canonical = val.get("profile_id").and_then(Value::as_str).unwrap_or(id);
                self.owned_profiles.remove(canonical);
                self.profile_meta.remove(canonical);
                if self.selected_profile_id.as_deref() == Some(canonical) { self.selected_profile_id = None; }
                Ok(tool_json_result(&val))
            }
            "antidebrowser_browser_open" => {
                let target = profile_target(&args, None);
                let res = self.bridge.open_profile(&target, opt_bool(&args, "headless").unwrap_or(false), opt_bool(&args, "sync_geoip").unwrap_or(false)).await;
                let opened = self.map_bridge(&target, res).await?;
                self.update_ownership_after_open(&opened);
                if self.sessions.get(&opened.profile_id).is_some_and(|s| s.ws_url() != opened.ws_url) {
                    self.forget_session(&opened.profile_id).await;
                }
                self.record_profile_meta(&opened.profile_id, opened.debug_port, opened.ws_url.clone(), opened.keep_open);
                Ok(tool_json_result(&json!(opened)))
            }
            "antidebrowser_browser_select" => {
                let target = profile_target(&args, None);
                let res = self.bridge.profile_status(&target).await;
                let status = self.map_bridge(&target, res).await?;
                if status.state != "running" {
                    return Err(format!("profile '{}' is not running (state={}); call antidebrowser_browser_open first", status.profile_id, status.state));
                }
                let ws_url = status.ws_url.clone().unwrap_or_default();
                if self.sessions.get(&status.profile_id).is_some_and(|s| ws_url.is_empty() || s.ws_url() != ws_url) {
                    self.forget_session(&status.profile_id).await;
                }
                self.record_profile_meta(&status.profile_id, status.debug_port, ws_url, status.keep_open);
                Ok(tool_json_result(&json!({ "selected_profile_id": status.profile_id, "status": status })))
            }
            "antidebrowser_browser_status" => {
                let default_id = self.bridge.health().await.ok().and_then(|h| h.default_agent_profile_id);
                if let Some(target) = opt_str(&args, "profile_id").or_else(|| opt_str(&args, "profile_name")) {
                    let res = self.bridge.profile_status(target).await;
                    let status = self.map_bridge(target, res).await?;
                    let (tab, owned_tabs, dialog) = self.session_status_snapshot(&status.profile_id);
                    return Ok(tool_json_result(&json!({
                        "selected_profile_id": self.selected_profile_id, "default_agent_profile_id": default_id,
                        "status": status, "active_tab_id": tab, "owned_tabs": owned_tabs, "pending_dialog": dialog,
                    })));
                }
                let active_status = if let Some(pid) = self.selected_profile_id.clone() {
                    let res = self.bridge.profile_status(&pid).await;
                    self.map_bridge(&pid, res).await.ok()
                } else if default_id.is_some() {
                    self.bridge.profile_status("default").await.ok()
                } else { None };
                let mut owned: Vec<String> = self.owned_profiles.keys().cloned().collect();
                owned.sort();
                let (tab, owned_tabs, dialog) = self.selected_profile_id.as_deref()
                    .map(|p| self.session_status_snapshot(p)).unwrap_or_else(|| (None, Vec::new(), None));
                Ok(tool_json_result(&json!({
                    "selected_profile_id": self.selected_profile_id, "default_agent_profile_id": default_id,
                    "owned_profiles": owned, "active_status": active_status,
                    "active_tab_id": tab, "owned_tabs": owned_tabs, "pending_dialog": dialog,
                })))
            }
            "antidebrowser_browser_close" => {
                let target = profile_target(&args, self.selected_profile_id.as_deref());
                let res = self.bridge.close_profile(&target).await;
                let closed = self.map_bridge(&target, res).await?;
                let canonical = closed.profile_id.clone();
                if let Some(mut s) = self.sessions.remove(&canonical) {
                    if !closed.closed { let _ = s.close_owned_tabs().await; }
                    s.disconnect().await;
                }
                if target != canonical { self.forget_session(&target).await; }
                self.owned_profiles.remove(&canonical);
                if closed.closed {
                    self.profile_meta.remove(&canonical);
                    if self.selected_profile_id.as_deref() == Some(canonical.as_str()) { self.selected_profile_id = None; }
                }
                Ok(tool_json_result(&json!(closed)))
            }
            "antidebrowser_credentials_list" => {
                let target = profile_target(&args, self.selected_profile_id.as_deref());
                let res = self.bridge.list_credentials(&target).await;
                Ok(tool_json_result(&json!(self.map_bridge(&target, res).await?)))
            }
            "antidebrowser_set_pacing" => self.handle_set_pacing(&args).await,
            "browser_fill_credential" => self.handle_fill_credential(&args).await,
            other => Err(format!("Unknown tool: {other}")),
        }
    }

    async fn handle_set_pacing(&mut self, args: &Value) -> Result<Value, String> {
        let mode = parse_pacing_mode(req_str(args, "mode")?)?;
        let persist = opt_bool(args, "persist").unwrap_or(false);
        let current_url = match self.selected_profile_id.clone().and_then(|p| self.sessions.get_mut(&p)) {
            Some(s) => s.current_active_url().await,
            None => None,
        };
        let resolved_domain = match opt_str(args, "domain") {
            Some(raw) => Some(normalize_domain_pattern(raw)?),
            None => current_url.as_deref().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_ascii_lowercase)),
        };

        if persist {
            let dom = resolved_domain.as_deref()
                .ok_or_else(|| "persist=true requires 'domain' or an active tab with an http/https URL".to_owned())?;
            self.pacing_config = self.bridge.set_domain_pacing(dom, mode).await.map_err(|e| e.to_string())?;
            self.pacing_fetched_at = Some(Instant::now());
        } else {
            self.sync_pacing_config(true).await;
        }
        self.session_pacing_override = Some(mode);
        self.apply_pacing_to_sessions();

        let probe_url = current_url.or_else(|| resolved_domain.as_deref().map(|d| format!("https://{d}/")));
        let effective = self.pacing_config.effective_mode_for_url(probe_url.as_deref(), self.session_pacing_override);
        Ok(tool_json_result(&json!({
            "session_mode": mode, "effective_mode": effective, "persisted": persist, "domain": resolved_domain, "pacing": self.pacing_config,
        })))
    }

    async fn handle_fill_credential(&mut self, args: &Value) -> Result<Value, String> {
        let cred_id = req_str(args, "credential_id")?;
        let explicit = opt_str(args, "profile_id").or_else(|| opt_str(args, "profile_name"));
        let target = profile_target(args, self.selected_profile_id.as_deref());
        self.sync_pacing_config(false).await;

        let session_key = if self.sessions.contains_key(&target) {
            Some(target.clone())
        } else if explicit.is_none() {
            self.selected_profile_id.clone().filter(|p| self.sessions.contains_key(p))
        } else { None };

        if let Some(s) = session_key.as_ref().and_then(|k| self.sessions.get_mut(k)) {
            let _ = s.pace_before_action(None).await;
        } else if let Some(prev) = self.last_credential_action_at {
            let delay = inter_action_delay(self.pacing_config.effective_mode_for_url(None, self.session_pacing_override));
            if let Some(rem) = delay.checked_sub(prev.elapsed()).filter(|d| !d.is_zero()) {
                tokio::time::sleep(rem).await;
            }
        }

        let target_id = opt_str(args, "tab_id").or_else(|| opt_str(args, "target_id")).map(str::to_owned)
            .or_else(|| session_key.as_ref().and_then(|k| self.sessions.get(k)).and_then(|s| s.active_target_id().map(str::to_owned)));
        let res = self.bridge.fill_credential(
            &target, cred_id, target_id.as_deref(),
            opt_str(args, "username_selector"), opt_str(args, "password_selector"),
            opt_bool(args, "submit").unwrap_or(false),
        ).await;
        let fill_res = self.map_bridge(&target, res).await?;
        self.last_credential_action_at = Some(Instant::now());
        if let Some(s) = session_key.as_ref().and_then(|k| self.sessions.get_mut(k)) { s.mark_action_completed(); }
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
            let (action, url, index) = (req_str(args, "action")?, opt_str(args, "url").map(str::to_owned), opt_usize(args, "index"));
            let tid = opt_str(args, "tab_id").or_else(|| opt_str(args, "target_id")).map(str::to_owned);
            let session = self.active_cdp_session().await?;
            let out = match action {
                "list" => json!({ "tabs": session.list_tabs().await? }),
                "new" => json!({ "tab": session.new_tab(url.as_deref()).await? }),
                "select" => json!({ "tab": session.select_tab(index, tid.as_deref()).await? }),
                "close" => json!({ "closed_target_id": session.close_tab(index, tid.as_deref()).await? }),
                other => return Err(format!("invalid browser_tabs action '{other}'; expected list|new|select|close").into()),
            };
            return Ok(tool_json_result(&out));
        }

        let save_path = if name == "browser_take_screenshot" {
            opt_str(args, "path").map(|p| resolve_screenshot_path(&self.bridge.data_dir().join(SCREENSHOTS_DIR), p)).transpose()?
        } else { None };
        let upload_paths = if name == "browser_file_upload" {
            let raw = req_string_array(args, "paths")?;
            validate_upload_paths(&raw)?;
            Some(raw)
        } else { None };

        let tab_override = opt_str(args, "tab_id").map(str::to_owned);
        let session = self.active_cdp_session().await?;
        let prev_tab = if let Some(ref tid) = tab_override {
            session.validate_target_exists(tid).await?;
            let prev = session.active_target_id().map(str::to_owned);
            session.set_active_target_id_raw(Some(tid.clone()));
            Some(prev)
        } else { None };
        let result = run_tab_scoped_browser_tool(session, name, args, save_path, upload_paths).await;
        if let Some(prev) = prev_tab { session.set_active_target_id_raw(prev); }
        result
    }

    fn session_status_snapshot(&self, profile_id: &str) -> (Option<String>, Vec<String>, Option<Value>) {
        let Some(s) = self.sessions.get(profile_id) else { return (None, Vec::new(), None) };
        let mut owned: Vec<String> = s.owned_tab_ids().iter().cloned().collect();
        owned.sort();
        (s.active_target_id().map(str::to_owned), owned, s.active_pending_dialog().and_then(|d| serde_json::to_value(d).ok()))
    }

    fn update_ownership_after_open(&mut self, opened: &OpenProfileResponse) {
        let owned = match opened.started_at {
            Some(sa) if !opened.keep_open => opened.owned_by_connection || (opened.already_open && self.owned_profiles.get(&opened.profile_id) == Some(&sa)),
            _ => false,
        };
        match opened.started_at {
            Some(sa) if owned => { self.owned_profiles.insert(opened.profile_id.clone(), sa); }
            _ => { self.owned_profiles.remove(&opened.profile_id); }
        }
    }

    async fn forget_session(&mut self, profile_id: &str) {
        if let Some(mut s) = self.sessions.remove(profile_id) { s.disconnect().await; }
    }

    async fn revoke_blocked_profile(&mut self, profile_id: &str) {
        self.forget_session(profile_id).await;
        self.profile_meta.remove(profile_id);
        self.owned_profiles.remove(profile_id);
        if self.selected_profile_id.as_deref() == Some(profile_id) { self.selected_profile_id = None; }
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
        }
    }

    async fn active_cdp_session(&mut self) -> Result<&mut CdpBrowserSession, String> {
        let pid = self.selected_profile_id.clone().ok_or_else(|| {
            "no browser profile selected; call antidebrowser_browser_open or antidebrowser_browser_select first".to_owned()
        })?;
        let status_res = self.bridge.profile_status(&pid).await;
        let live_status = self.map_bridge(&pid, status_res).await?;
        self.sync_pacing_config(false).await;

        if !self.sessions.contains_key(&pid) {
            let (ws_url, debug_port) = if let Some(m) = self.profile_meta.get(&pid) {
                (m.ws_url.clone(), m.debug_port)
            } else if live_status.state != "running" {
                return Err(format!("profile '{pid}' is not running"));
            } else {
                (live_status.ws_url.unwrap_or_default(), live_status.debug_port)
            };

            let mut session = match CdpBrowserSession::connect(&ws_url, debug_port).await {
                Ok(s) => s,
                Err(CdpSessionError::Connection(_) | CdpSessionError::WebSocket(_)) => {
                    let st_res = self.bridge.profile_status(&pid).await;
                    let st = self.map_bridge(&pid, st_res).await?;
                    if st.state != "running" { return Err(format!("profile '{pid}' is no longer running")); }
                    CdpBrowserSession::connect(st.ws_url.as_deref().unwrap_or(""), st.debug_port).await.map_err(|e| e.to_string())?
                }
                Err(e) => return Err(e.to_string()),
            };
            session.set_pacing_config(self.pacing_config.clone());
            session.set_session_pacing_override(self.session_pacing_override);
            self.sessions.insert(pid.clone(), session);
        }
        self.sessions.get_mut(&pid).ok_or_else(|| "failed to obtain CDP session".into())
    }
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

fn req_string_array(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let arr = args.get(key).and_then(Value::as_array).ok_or_else(|| format!("missing required string array argument '{key}'"))?;
    arr.iter().enumerate().map(|(i, v)| v.as_str().map(str::to_owned).ok_or_else(|| format!("argument '{key}[{i}]' must be a string"))).collect()
}

fn copy_opt_fields(src: &Value, dst: &mut Value, keys: &[&str]) {
    for &k in keys { if let Some(v) = src.get(k).filter(|v| !v.is_null()) { dst[k] = v.clone(); } }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value { json!({ "jsonrpc": "2.0", "id": id, "result": result }) }
fn jsonrpc_error(id: Value, code: i64, msg: impl Into<String>) -> Value { json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg.into() } }) }
fn tool_text_result(text: String) -> Value { json!({ "content": [{ "type": "text", "text": text }], "isError": false }) }
fn tool_json_result(val: &Value) -> Value { tool_text_result(serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())) }
fn tool_error_result(msg: String) -> Value { json!({ "content": [{ "type": "text", "text": msg }], "isError": true }) }

fn is_safe_to_repeat(name: &str, args: &Value) -> bool {
    match name {
        "browser_navigate" | "browser_snapshot" | "browser_take_screenshot" | "browser_wait_for" | "browser_console_messages" => true,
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
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)
        .map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))?;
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
            &[("query", str_prop("Optional search query across name, group, tags, notes, proxy host.")), ("group", str_prop("Optional group name filter.")), ("keep_open", bool_prop("Optional filter for persistent keep_open profiles."))], &[]),
        tool_def("antidebrowser_profile_create", "Create a new isolated Chromium antidetect profile.",
            &[("name", str_prop("Human-readable profile name.")), ("platform_os", enum_prop(&["macos", "windows", "linux"], "Target OS persona.")),
              ("proxy_raw", str_prop("Optional proxy string (http://, https://, socks5://, or host:port[:user[:pass]]).")),
              ("group_name", str_prop("Optional folder/group name.")), ("tags", str_arr_prop(None, "Optional list of tags.")),
              ("notes", str_prop("Optional notes.")), ("keep_open", bool_prop("Keep persistently open in windowed mode across MCP disconnects."))], &["name"]),
        tool_def("antidebrowser_profile_update", "Update an existing AntiDebrowser profile's metadata, proxy, or keep_open setting.",
            &[("profile_id", str_prop("Profile ID, name, or 'default' to update.")), ("name", str_prop("")), ("proxy_raw", str_prop("New proxy string.")),
              ("clear_proxy", bool_prop("Set true to remove the proxy.")), ("group_name", str_prop("")), ("tags", str_arr_prop(None, "")), ("notes", str_prop("")), ("keep_open", bool_prop(""))], &["profile_id"]),
        tool_def("antidebrowser_profile_delete", "Move a stopped profile into the trash (rejects running profiles with 409 Conflict).",
            &[("profile_id", str_prop("Stopped profile ID, name, or 'default' to trash."))], &["profile_id"]),
        tool_def("antidebrowser_browser_open", "Launch or attach to a profile's Chromium instance and select it as active (defaults to default agent profile).",
            &[prof_pair()[0].clone(), prof_pair()[1].clone(), ("headless", bool_prop("Launch headless when not keep_open (default false).")), ("sync_geoip", bool_prop("Sync timezone/locale to proxy exit GeoIP before launch."))], &[]),
        tool_def("antidebrowser_browser_select", "Switch active MCP browser context to an already-running profile without raising OS windows.", &prof_pair(), &[]),
        tool_def("antidebrowser_browser_status", "Inspect runtime status, default_agent_profile_id, owned tabs, and pending JS dialog.", &prof_pair(), &[]),
        tool_def("antidebrowser_browser_close", "Close a running profile via automation (keep_open profiles stay running and clean up only session-owned tabs).", &prof_pair(), &[]),
        tool_def("antidebrowser_credentials_list", "List saved login credential summaries for a profile (passwords are NEVER returned).", &prof_pair(), &[]),
        tool_def("antidebrowser_set_pacing", "Set human-like action pacing ('fast', 'normal', or 'careful'); cannot weaken stricter configured domain rules.",
            &[("mode", enum_prop(&["fast", "normal", "careful"], "Desired pacing mode.")), ("domain", str_prop("Optional domain when persist=true (defaults to active tab host).")),
              ("persist", bool_prop("Persist domain rule in settings (cannot weaken stricter rule; default false)."))], &["mode"]),
        tool_def("browser_tabs", "List, open (strictly background, owned), select (MCP-internal only), or close tabs in the active profile.",
            &[("action", enum_prop(&["list", "new", "select", "close"], "")), ("url", str_prop("Initial URL for action='new'.")),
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
        tool_def("browser_fill_credential", "Autofill a saved credential via AntiDebrowser core CDP after strict origin verification (passwords never enter MCP).",
            &[("credential_id", str_prop("Credential ID.")), ("username_selector", str_prop("Optional username selector.")), ("password_selector", str_prop("Optional password selector.")),
              ("submit", bool_prop("Submit after filling (default false).")), prof_pair()[0].clone(), prof_pair()[1].clone(), tab()], &["credential_id"]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        close_response, open_response, status_response, FakeCdp, FakeCdpOptions, FakeLocalApi, FakeReply,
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
        FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => {
                let (o, a, s) = opens[count.fetch_add(1, Ordering::SeqCst).min(opens.len() - 1)];
                FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", o, a, s))
            }
            "POST /v1/profiles/p1/close" if close_status != 200 => FakeReply::Json(close_status, json!({ "error": "boom", "code": "launcher_error" })),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some("ws://127.0.0.1:1/x"))),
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
        let t0 = Instant::now();
        assert_eq!(call_tool(&mut srv, "browser_wait_for", json!({ "selector": "#x", "timeout_ms": 300 })).await["isError"], true);
        assert!(t0.elapsed() < Duration::from_secs(3));
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn screenshot_confinement_file_upload_dialog_and_network_ring_buffer() {
        let (cdp, _ws, fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        let shots = fake.data_dir.join("screenshots");

        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await["isError"], false);
        assert_eq!(fs::read(shots.join("shot.png")).unwrap(), b"PNGDATA");
        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await["isError"], true);
        assert_eq!(call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png", "overwrite": true })).await["isError"], false);

        let outside = std::env::temp_dir().join(format!("adb-outside-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, shots.join("link.png")).unwrap();
        for bad in [victim.to_string_lossy().into_owned(), "../escape.png".into(), "sub/../../escape.png".into(), "link.png".into()] {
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
            "GET /v1/profiles/default/status" => FakeReply::Json(200, status_response(cid, Some("ws://127.0.0.1:1/ru"))),
            r if r == format!("GET /v1/profiles/{enc}/status") || r == format!("GET /v1/profiles/{cid}/status") => FakeReply::Json(200, status_response(cid, Some("ws://127.0.0.1:1/ru"))),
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
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(200, json!({ "profile_id": "p_keep", "name": "Keep", "state": "running", "debug_port": null, "ws_url": ws_k, "keep_open": true, "pid": null, "headless": false })),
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
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, Some(&ws))),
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
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);

        let t0 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1+1" })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert!(t0.elapsed() < Duration::from_millis(350));

        let t1 = Instant::now();
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);
        assert!(t1.elapsed() >= Duration::from_millis(380));

        let fast = result_json(&call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast" })).await);
        assert_eq!((fast["session_mode"].as_str(), fast["effective_mode"].as_str()), (Some("fast"), Some("fast")));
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
}
