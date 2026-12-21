//! MCP JSON-RPC 2.0 protocol router and 29-tool implementation for `antidebrowser-mcp`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use antidebrowser_core::credentials::normalize_domain_pattern;
use antidebrowser_core::models::{PacingConfig, PacingMode};
use serde_json::{json, Value};

use crate::bridge::{LocalApiBridge, OpenProfileResponse};
use crate::cdp_session::{
    inter_action_delay, validate_upload_paths, CdpBrowserSession, CdpSessionError, FormFieldInput,
};

/// Default MCP protocol version echoed when the client does not specify one.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Lightweight cache TTL for syncing `PacingConfig` from LocalApi without restarting MCP.
const PACING_CACHE_TTL: Duration = Duration::from_secs(5);

/// Exact list of all 29 MCP tool names exposed by `antidebrowser-mcp`.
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

/// Failure of a `browser_*` tool, keeping CDP errors typed so a lost socket can be recovered.
enum BrowserToolError {
    Message(String),
    Cdp(CdpSessionError),
}

impl From<String> for BrowserToolError {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

impl From<CdpSessionError> for BrowserToolError {
    fn from(err: CdpSessionError) -> Self {
        Self::Cdp(err)
    }
}

impl BrowserToolError {
    fn is_connection_lost(&self) -> bool {
        matches!(
            self,
            Self::Cdp(CdpSessionError::WebSocket(_) | CdpSessionError::Connection(_))
        )
    }

    fn into_message(self) -> String {
        match self {
            Self::Message(message) => message,
            Self::Cdp(err) => err.to_string(),
        }
    }
}

/// Folder under `<data_dir>` where `browser_take_screenshot(path)` may write files.
const SCREENSHOTS_DIR: &str = "screenshots";

/// Stateful MCP JSON-RPC 2.0 server managing profile bridge calls, active profile selection,
/// connection-owned profile lifecycle, and focus-safe raw CDP sessions.
pub struct McpServer {
    bridge: LocalApiBridge,
    selected_profile_id: Option<String>,
    /// Profiles opened by THIS MCP connection: `profile_id -> started_at` of the owned instance.
    /// Never contains `keep_open` profiles or instances launched by someone else.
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

    pub fn from_env() -> Self {
        Self::new(LocalApiBridge::from_env())
    }

    /// Processes a single newline-delimited JSON-RPC 2.0 line.
    /// Returns `None` for notifications (requests without `id`) or blank lines.
    pub async fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, format!("Parse error: {err}"));
                return Some(resp.to_string());
            }
        };
        match msg {
            Value::Array(batch) => self.handle_batch(batch).await.map(|v| v.to_string()),
            single => self.handle_message(single).await.map(|v| v.to_string()),
        }
    }

    /// Processes a JSON-RPC 2.0 batch; returns `None` when every element was a notification.
    async fn handle_batch(&mut self, batch: Vec<Value>) -> Option<Value> {
        if batch.is_empty() {
            return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: empty batch"));
        }
        let mut responses = Vec::with_capacity(batch.len());
        for msg in batch {
            if let Some(resp) = self.handle_message(msg).await {
                responses.push(resp);
            }
        }
        (!responses.is_empty()).then_some(Value::Array(responses))
    }

    /// Processes a parsed JSON-RPC 2.0 message value.
    pub async fn handle_message(&mut self, msg: Value) -> Option<Value> {
        if !msg.is_object() {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON object",
            ));
        }
        let id = msg.get("id").cloned();
        let method = match msg.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return id.map(|req_id| {
                    jsonrpc_error(req_id, -32600, "Invalid Request: missing 'method'")
                });
            }
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and must not emit a response.
        let Some(req_id) = id else {
            if method == "notifications/initialized" || method == "notifications/cancelled" {
                tracing::debug!(method, "received MCP notification");
            }
            return None;
        };

        let response = match method {
            "initialize" => {
                let proto = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);

                jsonrpc_ok(
                    req_id,
                    json!({
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "antidebrowser-mcp",
                            "version": env!("CARGO_PKG_VERSION"),
                        }
                    }),
                )
            }
            "ping" => jsonrpc_ok(req_id, json!({})),
            "tools/list" => jsonrpc_ok(req_id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(req_id, params).await,
            other => jsonrpc_error(req_id, -32601, format!("Method not found: {other}")),
        };

        Some(response)
    }

    /// Gracefully shuts down the MCP session on stdin EOF / SIGTERM / SIGINT:
    /// - For profiles that stay open (`keep_open` or opened externally), closes ONLY the tabs
    ///   created by this MCP session (`owned_tab_ids`), leaving user & other-agent tabs untouched.
    /// - Disconnects all CDP sockets.
    /// - Closes ONLY profiles owned by this connection (NEVER closing `keep_open` or user-opened profiles).
    pub async fn shutdown(&mut self) {
        for (profile_id, mut session) in self.sessions.drain() {
            let is_keep_open = self
                .profile_meta
                .get(&profile_id)
                .is_some_and(|m| m.keep_open);
            let will_close_profile =
                self.owned_profiles.contains_key(&profile_id) && !is_keep_open;
            if !will_close_profile {
                let closed_tabs = session.close_owned_tabs().await;
                if !closed_tabs.is_empty() {
                    tracing::info!(
                        %profile_id,
                        closed_tabs = ?closed_tabs,
                        "closed session-owned tabs on MCP shutdown"
                    );
                }
            }
            session.disconnect().await;
        }

        let to_close: Vec<(String, i64)> = self.owned_profiles.drain().collect();
        for (profile_id, started_at) in to_close {
            let is_keep_open = self
                .profile_meta
                .get(&profile_id)
                .is_some_and(|m| m.keep_open);
            if is_keep_open {
                continue;
            }
            tracing::info!(%profile_id, "closing connection-owned profile on MCP shutdown");
            match self
                .bridge
                .close_profile_if_instance(&profile_id, started_at)
                .await
            {
                Ok(closed) if closed.instance_changed => {
                    tracing::info!(%profile_id, "profile was relaunched by someone else; left open");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(%profile_id, error = %err, "failed to close owned profile during MCP shutdown");
                }
            }
        }
        self.profile_meta.clear();
        self.selected_profile_id = None;
    }

    async fn handle_tools_call(&mut self, req_id: Value, params: Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if !ALL_TOOL_NAMES.contains(&name) {
            return jsonrpc_error(req_id, -32602, format!("Unknown tool: {name}"));
        }

        let outcome = if name == "browser_fill_credential" {
            self.dispatch_tool(name, args).await
        } else if name.starts_with("browser_") {
            self.call_browser_tool(name, &args).await
        } else {
            self.dispatch_tool(name, args).await
        };
        match outcome {
            Ok(result) => jsonrpc_ok(req_id, result),
            Err(err_msg) => jsonrpc_ok(req_id, tool_error_result(err_msg)),
        }
    }

    async fn dispatch_tool(&mut self, name: &str, args: Value) -> Result<Value, String> {
        match name {
            "antidebrowser_profiles_list" => {
                let query = opt_str(&args, "query");
                let group = opt_str(&args, "group").or_else(|| opt_str(&args, "group_name"));
                let keep_open = args.get("keep_open").and_then(Value::as_bool);
                let res = self
                    .bridge
                    .list_profiles(query, group, keep_open)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({
                    "profiles": res.profiles,
                    "default_agent_profile_id": res.default_agent_profile_id,
                })))
            }
            "antidebrowser_profile_create" => {
                let prof_name = req_str(&args, "name")?;
                let mut payload = json!({ "name": prof_name });
                copy_opt_field(&args, &mut payload, "platform_os");
                copy_opt_field(&args, &mut payload, "proxy_raw");
                copy_opt_field(&args, &mut payload, "group_name");
                copy_opt_field(&args, &mut payload, "tags");
                copy_opt_field(&args, &mut payload, "notes");
                copy_opt_field(&args, &mut payload, "keep_open");
                copy_opt_field(&args, &mut payload, "webrtc_policy");
                copy_opt_field(&args, &mut payload, "id");
                copy_opt_field(&args, &mut payload, "custom_no");
                let profile = self
                    .bridge
                    .create_profile(payload)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({ "profile": profile })))
            }
            "antidebrowser_profile_update" => {
                let profile_id = req_str(&args, "profile_id")?;
                let mut payload = json!({});
                copy_opt_field(&args, &mut payload, "name");
                copy_opt_field(&args, &mut payload, "proxy_raw");
                copy_opt_field(&args, &mut payload, "clear_proxy");
                copy_opt_field(&args, &mut payload, "group_name");
                copy_opt_field(&args, &mut payload, "tags");
                copy_opt_field(&args, &mut payload, "notes");
                copy_opt_field(&args, &mut payload, "keep_open");
                copy_opt_field(&args, &mut payload, "webrtc_policy");
                let profile = match self.bridge.update_profile(profile_id, payload).await {
                    Ok(p) => p,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(profile_id).await;
                        }
                        return Err(err.to_string());
                    }
                };
                if let Some(meta) = self.profile_meta.get_mut(&profile.id) {
                    meta.keep_open = profile.keep_open;
                    if profile.keep_open {
                        self.owned_profiles.remove(&profile.id);
                    }
                }
                Ok(tool_json_result(&json!({ "profile": profile })))
            }
            "antidebrowser_profile_delete" => {
                let profile_id = req_str(&args, "profile_id")?;
                let res = match self.bridge.delete_profile(profile_id).await {
                    Ok(r) => r,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(profile_id).await;
                        }
                        return Err(err.to_string());
                    }
                };
                let canonical_id = res
                    .get("profile_id")
                    .and_then(Value::as_str)
                    .unwrap_or(profile_id);
                self.owned_profiles.remove(canonical_id);
                self.profile_meta.remove(canonical_id);
                if self.selected_profile_id.as_deref() == Some(canonical_id) {
                    self.selected_profile_id = None;
                }
                Ok(tool_json_result(&res))
            }
            "antidebrowser_browser_open" => {
                let target = resolve_profile_arg(&args, None);
                let headless = args
                    .get("headless")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let sync_geoip = args
                    .get("sync_geoip")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let opened: OpenProfileResponse = match self
                    .bridge
                    .open_profile(&target, headless, sync_geoip)
                    .await
                {
                    Ok(o) => o,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&target).await;
                        }
                        return Err(err.to_string());
                    }
                };

                self.selected_profile_id = Some(opened.profile_id.clone());
                self.update_ownership_after_open(&opened);

                // Drop stale session if ws_url changed.
                let needs_reset = self
                    .sessions
                    .get(&opened.profile_id)
                    .is_some_and(|s| s.ws_url() != opened.ws_url);
                if needs_reset {
                    if let Some(mut old) = self.sessions.remove(&opened.profile_id) {
                        old.disconnect().await;
                    }
                }

                self.profile_meta.insert(
                    opened.profile_id.clone(),
                    OpenedProfileMeta {
                        debug_port: opened.debug_port,
                        ws_url: opened.ws_url.clone(),
                        keep_open: opened.keep_open,
                    },
                );

                Ok(tool_json_result(&json!(opened)))
            }
            "antidebrowser_browser_select" => {
                let target = resolve_profile_arg(&args, None);
                let status = match self.bridge.profile_status(&target).await {
                    Ok(s) => s,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&target).await;
                        }
                        return Err(err.to_string());
                    }
                };
                if status.state != "running" {
                    return Err(format!(
                        "profile '{}' is not running (state={}); call antidebrowser_browser_open first",
                        status.profile_id, status.state
                    ));
                }
                let ws_url = status.ws_url.clone().unwrap_or_default();
                let session_is_stale = self
                    .sessions
                    .get(&status.profile_id)
                    .is_some_and(|s| ws_url.is_empty() || s.ws_url() != ws_url);
                if session_is_stale {
                    self.forget_session(&status.profile_id).await;
                }
                self.selected_profile_id = Some(status.profile_id.clone());
                self.profile_meta.insert(
                    status.profile_id.clone(),
                    OpenedProfileMeta {
                        debug_port: status.debug_port,
                        ws_url,
                        keep_open: status.keep_open,
                    },
                );
                Ok(tool_json_result(&json!({
                    "selected_profile_id": status.profile_id,
                    "status": status,
                })))
            }
            "antidebrowser_browser_status" => {
                let default_agent_profile_id = self
                    .bridge
                    .health()
                    .await
                    .ok()
                    .and_then(|h| h.default_agent_profile_id);

                if let Some(target) = opt_str(&args, "profile_id").or_else(|| opt_str(&args, "profile_name")) {
                    let status = match self.bridge.profile_status(target).await {
                        Ok(s) => s,
                        Err(err) => {
                            if err.is_agent_access_blocked() {
                                self.revoke_blocked_profile(target).await;
                            }
                            return Err(err.to_string());
                        }
                    };
                    let (active_tab_id, owned_tabs, pending_dialog) =
                        self.session_status_snapshot(&status.profile_id);
                    return Ok(tool_json_result(&json!({
                        "selected_profile_id": self.selected_profile_id,
                        "default_agent_profile_id": default_agent_profile_id,
                        "status": status,
                        "active_tab_id": active_tab_id,
                        "owned_tabs": owned_tabs,
                        "pending_dialog": pending_dialog,
                    })));
                }

                let active_status = if let Some(pid) = self.selected_profile_id.clone() {
                    match self.bridge.profile_status(&pid).await {
                        Ok(status) => Some(status),
                        Err(err) if err.is_agent_access_blocked() => {
                            self.revoke_blocked_profile(&pid).await;
                            None
                        }
                        Err(_) => None,
                    }
                } else if default_agent_profile_id.is_some() {
                    self.bridge.profile_status("default").await.ok()
                } else {
                    None
                };

                let mut owned: Vec<String> = self.owned_profiles.keys().cloned().collect();
                owned.sort();
                let (active_tab_id, owned_tabs, pending_dialog) = self
                    .selected_profile_id
                    .as_deref()
                    .map(|pid| self.session_status_snapshot(pid))
                    .unwrap_or_else(|| (None, Vec::new(), None));
                Ok(tool_json_result(&json!({
                    "selected_profile_id": self.selected_profile_id,
                    "default_agent_profile_id": default_agent_profile_id,
                    "owned_profiles": owned,
                    "active_status": active_status,
                    "active_tab_id": active_tab_id,
                    "owned_tabs": owned_tabs,
                    "pending_dialog": pending_dialog,
                })))
            }
            "antidebrowser_browser_close" => {
                let target = resolve_profile_arg(&args, self.selected_profile_id.as_deref());

                // Ownership is released only after a successful close, so `shutdown()` can retry.
                let closed = match self.bridge.close_profile(&target).await {
                    Ok(c) => c,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&target).await;
                        }
                        return Err(err.to_string());
                    }
                };

                let canonical_id = closed.profile_id.clone();
                if let Some(mut session) = self.sessions.remove(&canonical_id) {
                    if !closed.closed {
                        // Profile remained open (e.g., keep_open): clean up ONLY our session-owned tabs.
                        let _ = session.close_owned_tabs().await;
                    }
                    session.disconnect().await;
                }
                if target != canonical_id {
                    self.forget_session(&target).await;
                }

                self.owned_profiles.remove(&canonical_id);
                if closed.closed {
                    self.profile_meta.remove(&canonical_id);
                    if self.selected_profile_id.as_deref() == Some(canonical_id.as_str()) {
                        self.selected_profile_id = None;
                    }
                }

                Ok(tool_json_result(&json!(closed)))
            }
            "antidebrowser_credentials_list" => {
                let target = resolve_profile_arg(&args, self.selected_profile_id.as_deref());
                let listed = match self.bridge.list_credentials(&target).await {
                    Ok(r) => r,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&target).await;
                        }
                        return Err(err.to_string());
                    }
                };
                Ok(tool_json_result(&json!(listed)))
            }
            "antidebrowser_set_pacing" => {
                let raw_mode = req_str(&args, "mode")?;
                let mode = parse_pacing_mode(raw_mode)?;
                let persist = args
                    .get("persist")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let explicit_domain = opt_str(&args, "domain").map(str::to_owned);

                // Resolve current active tab URL if a CDP session is open.
                let current_url = if let Some(pid) = self.selected_profile_id.clone() {
                    if let Some(session) = self.sessions.get_mut(&pid) {
                        session.current_active_url().await
                    } else {
                        None
                    }
                } else {
                    None
                };

                let tab_host = current_url
                    .as_deref()
                    .and_then(|u| url::Url::parse(u).ok())
                    .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

                let resolved_domain = match explicit_domain {
                    Some(raw) => Some(normalize_domain_pattern(&raw)?),
                    None => tab_host,
                };

                if persist {
                    let target_domain = resolved_domain.as_deref().ok_or_else(|| {
                        "persist=true requires 'domain' or an active tab with an http/https URL"
                            .to_owned()
                    })?;
                    let updated = self
                        .bridge
                        .set_domain_pacing(target_domain, mode)
                        .await
                        .map_err(|e| e.to_string())?;
                    self.pacing_config = updated;
                    self.pacing_fetched_at = Some(Instant::now());
                } else {
                    self.sync_pacing_config(true).await;
                }

                self.session_pacing_override = Some(mode);
                self.apply_pacing_to_sessions();

                let probe_url = current_url.or_else(|| {
                    resolved_domain
                        .as_deref()
                        .map(|d| format!("https://{d}/"))
                });
                let effective_mode = self
                    .pacing_config
                    .effective_mode_for_url(probe_url.as_deref(), self.session_pacing_override);

                Ok(tool_json_result(&json!({
                    "session_mode": mode,
                    "effective_mode": effective_mode,
                    "persisted": persist,
                    "domain": resolved_domain,
                    "pacing": self.pacing_config,
                })))
            }
            "browser_fill_credential" => {
                let credential_id = req_str(&args, "credential_id")?;
                let username_selector = opt_str(&args, "username_selector");
                let password_selector = opt_str(&args, "password_selector");
                let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);

                let explicit_profile =
                    opt_str(&args, "profile_id").or_else(|| opt_str(&args, "profile_name"));
                let profile_target =
                    resolve_profile_arg(&args, self.selected_profile_id.as_deref());

                // Refresh pacing config and pace before filling credentials.
                self.sync_pacing_config(false).await;
                let session_key = if self.sessions.contains_key(&profile_target) {
                    Some(profile_target.clone())
                } else if explicit_profile.is_none() {
                    self.selected_profile_id
                        .clone()
                        .filter(|pid| self.sessions.contains_key(pid))
                } else {
                    None
                };

                if let Some(ref skey) = session_key {
                    if let Some(session) = self.sessions.get_mut(skey) {
                        let _ = session.pace_before_action(None).await;
                    }
                } else if let Some(prev) = self.last_credential_action_at {
                    let effective = self
                        .pacing_config
                        .effective_mode_for_url(None, self.session_pacing_override);
                    let target_delay = inter_action_delay(effective);
                    if !target_delay.is_zero() {
                        let elapsed = prev.elapsed();
                        if elapsed < target_delay {
                            tokio::time::sleep(target_delay - elapsed).await;
                        }
                    }
                }

                // Pass this agent's isolated active_tab_id so LocalApi fills strictly the right tab.
                let target_id = opt_str(&args, "tab_id")
                    .or_else(|| opt_str(&args, "target_id"))
                    .map(str::to_owned)
                    .or_else(|| {
                        self.sessions
                            .get(&profile_target)
                            .and_then(|s| s.active_target_id().map(str::to_owned))
                    })
                    .or_else(|| {
                        if explicit_profile.is_none() {
                            self.selected_profile_id.as_deref().and_then(|pid| {
                                self.sessions
                                    .get(pid)
                                    .and_then(|s| s.active_target_id().map(str::to_owned))
                            })
                        } else {
                            None
                        }
                    });

                let fill_res = match self
                    .bridge
                    .fill_credential(
                        &profile_target,
                        credential_id,
                        target_id.as_deref(),
                        username_selector,
                        password_selector,
                        submit,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&profile_target).await;
                        }
                        // Note: 403 origin_mismatch intentionally does NOT revoke the profile/session.
                        return Err(err.to_string());
                    }
                };
                self.last_credential_action_at = Some(Instant::now());
                if let Some(ref skey) = session_key {
                    if let Some(session) = self.sessions.get_mut(skey) {
                        session.mark_action_completed();
                    }
                }
                Ok(tool_json_result(&json!(fill_res)))
            }
            other => Err(format!("Unknown tool: {other}")),
        }
    }

    /// Runs a `browser_*` tool. When the CDP socket turned out to be dead (profile restarted or
    /// stopped), drops the session, reconnects through a fresh `profile_status`, and repeats the
    /// call once if it is safe to repeat.
    async fn call_browser_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let err = match self.run_browser_tool(name, args).await {
            Ok(value) => return Ok(value),
            Err(err) if err.is_connection_lost() => err,
            Err(err) => return Err(err.into_message()),
        };

        let Some(profile_id) = self.selected_profile_id.clone() else {
            return Err(err.into_message());
        };
        tracing::info!(%profile_id, error = %err.into_message(), "CDP connection lost; reconnecting");
        self.forget_session(&profile_id).await;
        // Cached ws_url may belong to the previous browser instance.
        self.profile_meta.remove(&profile_id);

        if is_safe_to_repeat(name, args) {
            return self
                .run_browser_tool(name, args)
                .await
                .map_err(BrowserToolError::into_message);
        }

        self.active_cdp_session().await?;
        Err(format!(
            "CDP connection to profile '{profile_id}' was lost (browser restarted?); the session \
             was reconnected but '{name}' was not repeated automatically: check the page state \
             and retry"
        ))
    }

    async fn run_browser_tool(&mut self, name: &str, args: &Value) -> Result<Value, BrowserToolError> {
        if name == "browser_tabs" {
            let action = req_str(args, "action")?;
            let url = opt_str(args, "url").map(str::to_owned);
            let index = args
                .get("index")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let target_id = opt_str(args, "tab_id")
                .or_else(|| opt_str(args, "target_id"))
                .map(str::to_owned);

            let session = self.active_cdp_session().await?;
            let out = match action {
                "list" => {
                    let tabs = session.list_tabs().await?;
                    json!({ "tabs": tabs })
                }
                "new" => {
                    let tab = session.new_tab(url.as_deref()).await?;
                    json!({ "tab": tab })
                }
                "select" => {
                    let tab = session.select_tab(index, target_id.as_deref()).await?;
                    json!({ "tab": tab })
                }
                "close" => {
                    let closed_id = session.close_tab(index, target_id.as_deref()).await?;
                    json!({ "closed_target_id": closed_id })
                }
                other => {
                    return Err(format!(
                        "invalid browser_tabs action '{other}'; expected list|new|select|close"
                    )
                    .into())
                }
            };
            return Ok(tool_json_result(&out));
        }

        // Pre-validate screenshot save path and upload file paths before touching CDP.
        let save_path = if name == "browser_take_screenshot" {
            match opt_str(args, "path") {
                Some(requested) => Some(resolve_screenshot_path(
                    &self.bridge.data_dir().join(SCREENSHOTS_DIR),
                    requested,
                )?),
                None => None,
            }
        } else {
            None
        };

        let upload_paths = if name == "browser_file_upload" {
            let raw_paths = req_string_array(args, "paths")?;
            validate_upload_paths(&raw_paths)?;
            Some(raw_paths)
        } else {
            None
        };

        let tab_override = opt_str(args, "tab_id").map(str::to_owned);
        let session = self.active_cdp_session().await?;
        let prev_tab = if let Some(ref tid) = tab_override {
            session.validate_target_exists(tid).await?;
            let prev = session.active_target_id().map(str::to_owned);
            session.set_active_target_id_raw(Some(tid.clone()));
            Some(prev)
        } else {
            None
        };

        let result = run_tab_scoped_browser_tool(session, name, args, save_path, upload_paths).await;

        if let Some(prev) = prev_tab {
            session.set_active_target_id_raw(prev);
        }

        result
    }

    fn session_status_snapshot(
        &self,
        profile_id: &str,
    ) -> (Option<String>, Vec<String>, Option<Value>) {
        let Some(session) = self.sessions.get(profile_id) else {
            return (None, Vec::new(), None);
        };
        let active_tab_id = session.active_target_id().map(str::to_owned);
        let mut owned_tabs: Vec<String> = session.owned_tab_ids().iter().cloned().collect();
        owned_tabs.sort();
        let pending_dialog = session
            .active_pending_dialog()
            .and_then(|d| serde_json::to_value(d).ok());
        (active_tab_id, owned_tabs, pending_dialog)
    }

    /// Records ownership after `antidebrowser_browser_open`: only a non-`keep_open` instance this
    /// connection launched (or re-attached to, with the same `started_at`) stays owned.
    fn update_ownership_after_open(&mut self, opened: &OpenProfileResponse) {
        let still_owned = match opened.started_at {
            Some(started_at) if !opened.keep_open => {
                opened.owned_by_connection
                    || (opened.already_open
                        && self.owned_profiles.get(&opened.profile_id) == Some(&started_at))
            }
            _ => false,
        };
        match opened.started_at {
            Some(started_at) if still_owned => {
                self.owned_profiles
                    .insert(opened.profile_id.clone(), started_at);
            }
            _ => {
                self.owned_profiles.remove(&opened.profile_id);
            }
        }
    }

    async fn forget_session(&mut self, profile_id: &str) {
        if let Some(mut session) = self.sessions.remove(profile_id) {
            session.disconnect().await;
        }
    }

    async fn revoke_blocked_profile(&mut self, profile_id: &str) {
        self.forget_session(profile_id).await;
        self.profile_meta.remove(profile_id);
        self.owned_profiles.remove(profile_id);
        if self.selected_profile_id.as_deref() == Some(profile_id) {
            self.selected_profile_id = None;
        }
    }

    async fn sync_pacing_config(&mut self, force: bool) {
        let stale = force
            || self
                .pacing_fetched_at
                .is_none_or(|ts| ts.elapsed() >= PACING_CACHE_TTL);
        if stale {
            if let Ok(cfg) = self.bridge.get_pacing().await {
                self.pacing_config = cfg;
                self.pacing_fetched_at = Some(Instant::now());
            }
        }
        self.apply_pacing_to_sessions();
    }

    fn apply_pacing_to_sessions(&mut self) {
        for session in self.sessions.values_mut() {
            session.set_pacing_config(self.pacing_config.clone());
            session.set_session_pacing_override(self.session_pacing_override);
        }
    }

    async fn active_cdp_session(&mut self) -> Result<&mut CdpBrowserSession, String> {
        let profile_id = self.selected_profile_id.clone().ok_or_else(|| {
            "no browser profile selected; call antidebrowser_browser_open or antidebrowser_browser_select first".to_owned()
        })?;

        // Always verify live agent access via local loopback API so toggling `block_agent_access`
        // immediately revokes any already-open CDP session.
        let live_status = match self.bridge.profile_status(&profile_id).await {
            Ok(status) => status,
            Err(err) if err.is_agent_access_blocked() => {
                self.revoke_blocked_profile(&profile_id).await;
                return Err(err.to_string());
            }
            Err(err) => return Err(err.to_string()),
        };

        // Refresh pacing config with a lightweight 5s cache so UI changes apply immediately without restarting MCP.
        self.sync_pacing_config(false).await;

        if !self.sessions.contains_key(&profile_id) {
            let (ws_url, debug_port) = if let Some(meta) = self.profile_meta.get(&profile_id) {
                (meta.ws_url.clone(), meta.debug_port)
            } else {
                if live_status.state != "running" {
                    return Err(format!("profile '{profile_id}' is not running"));
                }
                (
                    live_status.ws_url.unwrap_or_default(),
                    live_status.debug_port,
                )
            };

            let mut session = match CdpBrowserSession::connect(&ws_url, debug_port).await {
                Ok(s) => s,
                Err(CdpSessionError::Connection(_)) | Err(CdpSessionError::WebSocket(_)) => {
                    // Re-fetch fresh status from local API in case profile was restarted.
                    let status = match self.bridge.profile_status(&profile_id).await {
                        Ok(s) => s,
                        Err(err) if err.is_agent_access_blocked() => {
                            self.revoke_blocked_profile(&profile_id).await;
                            return Err(err.to_string());
                        }
                        Err(err) => return Err(err.to_string()),
                    };
                    if status.state != "running" {
                        return Err(format!("profile '{profile_id}' is no longer running"));
                    }
                    let fresh_ws = status.ws_url.unwrap_or_default();
                    CdpBrowserSession::connect(&fresh_ws, status.debug_port)
                        .await
                        .map_err(|e| e.to_string())?
                }
                Err(err) => return Err(err.to_string()),
            };
            session.set_pacing_config(self.pacing_config.clone());
            session.set_session_pacing_override(self.session_pacing_override);
            self.sessions.insert(profile_id.clone(), session);
        }

        self.sessions
            .get_mut(&profile_id)
            .ok_or_else(|| "failed to obtain CDP session".to_owned())
    }
}

// ============================================================================
// Tab-Scoped Browser Tool Dispatch & JSON-RPC 2.0 / Tool Schema Helpers
// ============================================================================

async fn run_tab_scoped_browser_tool(
    session: &mut CdpBrowserSession,
    name: &str,
    args: &Value,
    save_path: Option<PathBuf>,
    upload_paths: Option<Vec<String>>,
) -> Result<Value, BrowserToolError> {
    match name {
        "browser_navigate" => {
            let url = req_str(args, "url")?;
            let res = session.navigate(url, None).await?;
            Ok(tool_json_result(&json!(res)))
        }
        "browser_navigate_back" => {
            let res = session.navigate_back().await?;
            Ok(tool_json_result(&json!(res)))
        }
        "browser_snapshot" => {
            let snap = session.snapshot().await?;
            Ok(tool_text_result(snap.text))
        }
        "browser_click" => {
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let res = session.click(ref_id, selector).await?;
            Ok(tool_json_result(&res))
        }
        "browser_type" => {
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let text = req_str_allow_empty(args, "text")?;
            let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
            let res = session
                .type_text(ref_id, selector, text, clear, submit)
                .await?;
            Ok(tool_json_result(&res))
        }
        "browser_press_key" => {
            let key = req_str(args, "key")?;
            let res = session.press_key(key).await?;
            Ok(tool_json_result(&res))
        }
        "browser_evaluate" => {
            let expression = req_str(args, "expression")?;
            let val = session.evaluate(expression).await?;
            Ok(tool_json_result(&json!({ "value": val })))
        }
        "browser_take_screenshot" => {
            let full_page = args
                .get("full_page")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let overwrite = args
                .get("overwrite")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let shot = session.take_screenshot(full_page).await?;

            if let Some(ref path) = save_path {
                write_screenshot_file(path, &shot.png_bytes, overwrite)?;
            }

            let meta = json!({
                "target_id": shot.target_id,
                "bytes": shot.png_bytes.len(),
                "full_page": full_page,
                "path": save_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            });

            Ok(json!({
                "content": [
                    {
                        "type": "image",
                        "data": shot.base64_png,
                        "mimeType": "image/png"
                    },
                    {
                        "type": "text",
                        "text": serde_json::to_string_pretty(&meta).unwrap_or_default()
                    }
                ],
                "isError": false
            }))
        }
        "browser_wait_for" => {
            let selector = opt_str(args, "selector");
            let text = opt_str(args, "text");
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000);
            let res = session.wait_for(selector, text, timeout_ms).await?;
            Ok(tool_json_result(&res))
        }
        "browser_console_messages" => {
            let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
            let messages = session.console_messages(clear).await?;
            Ok(tool_json_result(&json!({ "messages": messages })))
        }
        "browser_file_upload" => {
            let paths = match upload_paths {
                Some(p) => p,
                None => req_string_array(args, "paths")?,
            };
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let res = session.file_upload(&paths, ref_id, selector).await?;
            Ok(tool_json_result(&res))
        }
        "browser_hover" => {
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let res = session.hover(ref_id, selector).await?;
            Ok(tool_json_result(&res))
        }
        "browser_select_option" => {
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let values = req_string_array(args, "values")?;
            let res = session.select_option(ref_id, selector, &values).await?;
            Ok(tool_json_result(&res))
        }
        "browser_scroll" => {
            let direction = opt_str(args, "direction");
            let amount = args
                .get("amount")
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok());
            let ref_id = opt_str(args, "ref");
            let selector = opt_str(args, "selector");
            let res = session.scroll(direction, amount, ref_id, selector).await?;
            Ok(tool_json_result(&res))
        }
        "browser_handle_dialog" => {
            let accept = args
                .get("accept")
                .and_then(Value::as_bool)
                .ok_or_else(|| "missing required boolean argument 'accept'".to_owned())?;
            let prompt_text = args.get("prompt_text").and_then(Value::as_str);
            let res = session.handle_dialog(accept, prompt_text).await?;
            Ok(tool_json_result(&res))
        }
        "browser_fill_form" => {
            let fields_val = args
                .get("fields")
                .ok_or_else(|| "missing required array argument 'fields'".to_owned())?;
            let fields: Vec<FormFieldInput> = serde_json::from_value(fields_val.clone())
                .map_err(|e| format!("invalid 'fields' argument: {e}"))?;
            let res = session.fill_form(&fields).await?;
            Ok(tool_json_result(&res))
        }
        "browser_network_requests" => {
            let action = opt_str(args, "action").unwrap_or("list");
            let filter = opt_str(args, "filter");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let res = session.network_requests(action, filter, limit).await?;
            Ok(tool_json_result(&res))
        }
        other => Err(format!("Unknown tool: {other}").into()),
    }
}

fn resolve_profile_arg(args: &Value, fallback: Option<&str>) -> String {
    if let Some(pid) = opt_str(args, "profile_id") {
        return pid.to_owned();
    }
    if let Some(name) = opt_str(args, "profile_name") {
        return name.to_owned();
    }
    if let Some(fb) = fallback.map(str::trim).filter(|s| !s.is_empty()) {
        return fb.to_owned();
    }
    "default".to_owned()
}

fn req_string_array(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let arr = args
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing required string array argument '{key}'"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(format!("argument '{key}[{idx}]' must be a string"));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_text_result(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

fn tool_json_result(val: &Value) -> Value {
    let text = serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
    tool_text_result(text)
}

fn tool_error_result(message: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true,
    })
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    opt_str(args, key).ok_or_else(|| format!("missing required string argument '{key}'"))
}

fn req_str_allow_empty<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing required string argument '{key}'"))
}

/// `browser_*` tools that can be repeated after a reconnect without side effects on the page.
fn is_safe_to_repeat(name: &str, args: &Value) -> bool {
    match name {
        "browser_navigate" | "browser_snapshot" | "browser_take_screenshot" | "browser_wait_for"
        | "browser_console_messages" => true,
        "browser_tabs" => matches!(
            args.get("action").and_then(Value::as_str),
            Some("list" | "select")
        ),
        "browser_network_requests" => matches!(
            args.get("action").and_then(Value::as_str),
            None | Some("list")
        ),
        _ => false,
    }
}

/// Resolves a requested screenshot path strictly inside `screenshots_root`.
///
/// Accepts a relative path (joined to the root) or an absolute path inside the root. Rejects
/// `..`, paths outside the root, and directories that resolve outside it through symlinks.
fn resolve_screenshot_path(screenshots_root: &Path, requested: &str) -> Result<PathBuf, String> {
    let requested_path = Path::new(requested);
    let relative = if requested_path.is_absolute() {
        requested_path.strip_prefix(screenshots_root).map_err(|_| {
            format!(
                "screenshot path must be a file name or a path inside {}",
                screenshots_root.display()
            )
        })?
    } else {
        requested_path
    };

    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "invalid screenshot path '{requested}': use a plain file name inside {}",
            screenshots_root.display()
        ));
    }

    let target = screenshots_root.join(relative);
    let parent = target
        .parent()
        .ok_or_else(|| format!("invalid screenshot path '{requested}'"))?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create screenshot dir: {e}"))?;

    let canonical_root = screenshots_root
        .canonicalize()
        .map_err(|e| format!("failed to resolve screenshot dir: {e}"))?;
    let canonical_parent = parent
        .canonicalize()
        .map_err(|e| format!("failed to resolve screenshot dir: {e}"))?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(format!(
            "screenshot path '{requested}' escapes {}",
            screenshots_root.display()
        ));
    }
    Ok(target)
}

/// Writes PNG bytes without ever following a symlink at `path`; an existing file is replaced
/// only when `overwrite` is set.
fn write_screenshot_file(path: &Path, png: &[u8], overwrite: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "refusing to write screenshot over non-regular file {}",
                path.display()
            ));
        }
        Ok(_) if !overwrite => {
            return Err(format!(
                "screenshot file {} already exists; pass overwrite=true to replace it",
                path.display()
            ));
        }
        Ok(_) => fs::remove_file(path)
            .map_err(|e| format!("failed to replace screenshot {}: {e}", path.display()))?,
        Err(_) => {}
    }

    // `create_new` refuses to follow a symlink planted between the check and the open.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))?;
    file.write_all(png)
        .map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))
}

fn parse_pacing_mode(raw: &str) -> Result<PacingMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fast" => Ok(PacingMode::Fast),
        "normal" => Ok(PacingMode::Normal),
        "careful" => Ok(PacingMode::Careful),
        other => Err(format!(
            "invalid pacing mode '{other}'; expected 'fast', 'normal', or 'careful'"
        )),
    }
}

fn copy_opt_field(src: &Value, dst: &mut Value, key: &str) {
    if let Some(val) = src.get(key) {
        if !val.is_null() {
            dst[key] = val.clone();
        }
    }
}

/// Returns the complete MCP tool catalog (all 29 tools with strict JSON Schemas).
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "antidebrowser_profiles_list",
            "description": "List AntiDebrowser profiles with live runtime status and default_agent_profile_id (credentials redacted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Optional search query across name, group, tags, notes, proxy host." },
                    "group": { "type": "string", "description": "Optional group name filter." },
                    "keep_open": { "type": "boolean", "description": "Optional filter for persistent keep_open profiles." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_profile_create",
            "description": "Create a new isolated Chromium antidetect profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Human-readable profile name." },
                    "platform_os": { "type": "string", "enum": ["macos", "windows", "linux"], "description": "Target OS persona." },
                    "proxy_raw": { "type": "string", "description": "Optional proxy string (http://, https://, socks5://, or host:port[:user[:pass]])." },
                    "group_name": { "type": "string", "description": "Optional folder/group name." },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "Optional list of tags." },
                    "notes": { "type": "string", "description": "Optional notes." },
                    "keep_open": { "type": "boolean", "description": "Keep this profile persistently open in windowed mode across MCP disconnects." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_profile_update",
            "description": "Update an existing AntiDebrowser profile's metadata, proxy, or keep_open setting.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Profile ID, name, or 'default' to update." },
                    "name": { "type": "string" },
                    "proxy_raw": { "type": "string", "description": "New proxy string to set." },
                    "clear_proxy": { "type": "boolean", "description": "Set true to remove the profile's proxy." },
                    "group_name": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "notes": { "type": "string" },
                    "keep_open": { "type": "boolean" }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_profile_delete",
            "description": "Move a stopped profile into the trash (rejects running profiles with 409 Conflict).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Stopped profile ID, name, or 'default' to trash." }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_open",
            "description": "Launch or attach to a profile's Chromium instance and select it as the active browser for MCP commands. Defaults to the configured default agent profile when neither profile_id nor profile_name is provided.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID (or 'default')." },
                    "profile_name": { "type": "string", "description": "Optional profile name (case-insensitive, supports Unicode/Cyrillic)." },
                    "headless": { "type": "boolean", "description": "Launch headless when not keep_open (default false)." },
                    "sync_geoip": { "type": "boolean", "description": "Sync timezone/locale to proxy exit GeoIP before launch." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_select",
            "description": "Switch the active MCP browser context to another already-running profile without raising OS windows. Defaults to the configured default agent profile when omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional running profile ID (or 'default')." },
                    "profile_name": { "type": "string", "description": "Optional running profile name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_status",
            "description": "Inspect runtime status, default_agent_profile_id, owned tabs, and pending JS dialog of a specific profile or the currently selected MCP browser session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID (or 'default')." },
                    "profile_name": { "type": "string", "description": "Optional profile name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_close",
            "description": "Close a running profile via automation. Persistent keep_open profiles stay running (cleaning up only tabs created by this MCP session) and return kept_open=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID; defaults to currently selected profile or 'default'." },
                    "profile_name": { "type": "string", "description": "Optional profile name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_credentials_list",
            "description": "List saved login credential summaries for a profile (id, label, origin_pattern, username, notes). Passwords are NEVER returned.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID; defaults to active profile or 'default'." },
                    "profile_name": { "type": "string", "description": "Optional profile name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_set_pacing",
            "description": "Set human-like action pacing for this MCP session ('fast', 'normal', or 'careful'). Session overrides can never speed up domains with a stricter configured rule (such as suno.com -> careful). Pass persist=true to save a domain rule (cannot weaken an existing stricter rule).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["fast", "normal", "careful"],
                        "description": "Desired pacing mode: 'fast' (no pauses), 'normal' (400-900ms), or 'careful' (2.0-3.2s)."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain when persist=true (defaults to the host of the active tab)."
                    },
                    "persist": {
                        "type": "boolean",
                        "description": "Save this pacing rule for the domain in AntiDebrowser settings (cannot weaken an existing stricter rule; default false)."
                    }
                },
                "required": ["mode"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_tabs",
            "description": "List (with selected/owned flags), open (strictly background, added to owned_tab_ids), select (MCP-internal only, never raises window), or close tabs in the active profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"] },
                    "url": { "type": "string", "description": "Initial URL for action='new' (default about:blank)." },
                    "index": { "type": "integer", "minimum": 0, "description": "0-based tab index for select/close." },
                    "tab_id": { "type": "string", "description": "CDP targetId for select/close." },
                    "target_id": { "type": "string", "description": "Alias for tab_id (CDP targetId)." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_navigate",
            "description": "Navigate the active tab (creating an isolated background tab on first navigation if none is selected) to a URL without stealing OS focus.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Destination URL." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_navigate_back",
            "description": "Navigate back one entry in the active tab's history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture a compact accessibility/DOM text snapshot of the active tab with [ref=eN] handles on visible interactive elements (and report any pending JS dialog).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_click",
            "description": "Click an element by snapshot ref (e.g. 'e3') or CSS selector using scoped focus emulation (zero idle GPU overhead, no OS focus steal).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element reference from browser_snapshot (e.g. 'e1')." },
                    "selector": { "type": "string", "description": "CSS selector fallback when ref is not provided." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_type",
            "description": "Type text into an input/editable element by ref or CSS selector under scoped focus emulation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element reference from browser_snapshot (e.g. 'e1')." },
                    "selector": { "type": "string", "description": "CSS selector fallback." },
                    "text": { "type": "string", "description": "Text to insert." },
                    "clear": { "type": "boolean", "description": "Clear existing value before typing (default false)." },
                    "submit": { "type": "boolean", "description": "Press Enter after typing (default false)." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_press_key",
            "description": "Press a keyboard key (e.g. 'Enter', 'Tab', 'Escape', 'Backspace', 'ArrowDown', 'Meta+a') under scoped focus emulation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string", "description": "Key name or modifier combo." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_evaluate",
            "description": "Evaluate a JavaScript expression in the active tab (awaits promises, returns JSON value).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expression": { "type": "string", "description": "JavaScript expression to evaluate." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["expression"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_take_screenshot",
            "description": "Capture a PNG screenshot of the active tab without raising the browser window.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "full_page": { "type": "boolean", "description": "Capture beyond viewport (default false)." },
                    "path": { "type": "string", "description": "Optional file name (or path inside <data_dir>/screenshots/) to save the PNG. Paths outside that folder are rejected." },
                    "overwrite": { "type": "boolean", "description": "Replace an existing file with the same name (default false)." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_wait_for",
            "description": "Wait until a CSS selector exists and/or text appears on the active page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string", "description": "CSS selector to wait for." },
                    "text": { "type": "string", "description": "Substring to wait for in document.body.innerText." },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000, "description": "Timeout in milliseconds (default 10000)." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_console_messages",
            "description": "Read captured console API messages and uncaught exceptions from the active tab.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "clear": { "type": "boolean", "description": "Clear the console buffer after reading (default false)." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_file_upload",
            "description": "Upload one or more existing local files into an <input type=\"file\"> element (by ref/selector or the sole file input on the page) via CDP DOM.setFileInputFiles.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Local file paths to upload." },
                    "ref": { "type": "string", "description": "Optional element reference from browser_snapshot." },
                    "selector": { "type": "string", "description": "Optional CSS selector for <input type=\"file\">." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["paths"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_hover",
            "description": "Move the mouse pointer over the center of an element by ref or CSS selector under scoped focus emulation without stealing OS focus.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element reference from browser_snapshot." },
                    "selector": { "type": "string", "description": "CSS selector fallback." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_select_option",
            "description": "Select one or more <option> values inside a <select> element by option value or visible label text and dispatch input+change events.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element reference from browser_snapshot." },
                    "selector": { "type": "string", "description": "CSS selector fallback." },
                    "values": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Option values or visible labels to select." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["values"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_scroll",
            "description": "Scroll an element into view (ref/selector without direction) or scroll the window/container by amount pixels (default 600).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"], "description": "Scroll direction." },
                    "amount": { "type": "integer", "minimum": 1, "description": "Scroll distance in pixels (default 600)." },
                    "ref": { "type": "string", "description": "Optional element reference to scroll into view or scroll as container." },
                    "selector": { "type": "string", "description": "Optional CSS selector to scroll into view or scroll as container." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_handle_dialog",
            "description": "Accept or dismiss the active JavaScript dialog (alert, confirm, prompt, beforeunload) via CDP Page.handleJavaScriptDialog.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "accept": { "type": "boolean", "description": "True to accept/confirm, false to dismiss/cancel." },
                    "prompt_text": { "type": "string", "description": "Optional text to enter for window.prompt()." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["accept"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_fill_form",
            "description": "Fill multiple form fields (text, checkbox, radio, select) in a single call using React/Vue-compatible value/checked setters and input+change events.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fields": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "ref": { "type": "string", "description": "Element reference from browser_snapshot." },
                                "selector": { "type": "string", "description": "CSS selector fallback." },
                                "value": { "type": "string", "description": "Text value, option value/label, or boolean string ('true'/'false') for checkbox/radio." },
                                "kind": { "type": "string", "enum": ["text", "checkbox", "radio", "select"], "description": "Optional field kind (auto-detected when omitted)." }
                            },
                            "required": ["value"],
                            "additionalProperties": false
                        },
                        "description": "Ordered list of form fields to fill."
                    },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "required": ["fields"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_network_requests",
            "description": "Inspect or control the lightweight per-tab network request ring buffer (up to 200 entries; NEVER records Authorization/Cookie headers or request bodies).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "clear", "start", "stop"], "description": "Operation to perform (default 'list')." },
                    "filter": { "type": "string", "description": "Optional case-insensitive substring filter on url, method, resource_type, mime_type, or error_text." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Optional max number of most recent matching entries to return." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_fill_credential",
            "description": "Autofill a saved profile credential directly via AntiDebrowser core CDP into the active tab after strict origin verification. Passwords NEVER enter MCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "credential_id": { "type": "string", "description": "Credential ID from antidebrowser_credentials_list." },
                    "username_selector": { "type": "string", "description": "Optional custom CSS selector for the username/email field." },
                    "password_selector": { "type": "string", "description": "Optional custom CSS selector for the password field." },
                    "submit": { "type": "boolean", "description": "Submit the form after filling (default false)." },
                    "profile_id": { "type": "string", "description": "Optional profile ID; defaults to active profile or 'default'." },
                    "profile_name": { "type": "string", "description": "Optional profile name." },
                    "tab_id": { "type": "string", "description": "Optional specific tab targetId; defaults to this session's active tab." }
                },
                "required": ["credential_id"],
                "additionalProperties": false
            }
        }),
    ]
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_server() -> McpServer {
        McpServer::new(LocalApiBridge::new(
            PathBuf::from("/tmp/antidebrowser-mcp-unit-nonexistent"),
            true,
        ))
    }

    #[tokio::test]
    async fn initialize_ping_tools_list_and_error_handling() {
        let mut srv = test_server();

        // 1. initialize echoes client protocolVersion
        let init_resp = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }))
            .await
            .expect("initialize response");
        assert_eq!(init_resp["jsonrpc"], "2.0");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "antidebrowser-mcp");

        // 2. notifications/initialized emits NO response
        let notif = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .await;
        assert!(notif.is_none(), "notification must not produce a response");

        // 3. ping returns empty object
        let ping_resp = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": "p1",
                "method": "ping"
            }))
            .await
            .expect("ping response");
        assert_eq!(ping_resp["id"], "p1");
        assert_eq!(ping_resp["result"], json!({}));

        // 4. tools/list returns all 29 tools with valid schemas
        let list_resp = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }))
            .await
            .expect("tools/list response");
        let tools = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(ALL_TOOL_NAMES.len(), 29, "ALL_TOOL_NAMES must have 29 entries");
        assert_eq!(tools.len(), 29, "must expose exactly 29 MCP tools");

        let returned_names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        let unique_names: std::collections::HashSet<&str> =
            returned_names.iter().copied().collect();
        assert_eq!(unique_names.len(), 29, "tool names must be unique");
        for expected in ALL_TOOL_NAMES {
            assert!(
                returned_names.contains(expected),
                "missing tool '{expected}'"
            );
        }
        for tool in tools {
            let name = tool["name"].as_str().unwrap_or("");
            assert!(
                !tool["description"].as_str().unwrap_or("").is_empty(),
                "tool {name} missing description"
            );
            assert_eq!(
                tool["inputSchema"]["type"], "object",
                "tool {name} inputSchema must be object"
            );
            assert_eq!(
                tool["inputSchema"]["additionalProperties"], false,
                "tool {name} inputSchema must disallow additionalProperties"
            );
            let props = tool["inputSchema"]["properties"]
                .as_object()
                .unwrap_or_else(|| panic!("tool {name} inputSchema missing properties"));
            if let Some(required) = tool["inputSchema"].get("required").and_then(Value::as_array) {
                for req_field in required {
                    let key = req_field.as_str().expect("required field name");
                    assert!(
                        props.contains_key(key),
                        "tool {name} requires '{key}' which is absent from properties"
                    );
                }
            }
        }

        // 5. Unknown method -> -32601
        let unknown_method = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "nonexistent/method"
            }))
            .await
            .expect("unknown method error");
        assert_eq!(unknown_method["error"]["code"], -32601);

        // 6. Unknown tool -> -32602
        let unknown_tool = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "browser_does_not_exist",
                    "arguments": {}
                }
            }))
            .await
            .expect("unknown tool error");
        assert_eq!(unknown_tool["error"]["code"], -32602);

        // 7. Invalid JSON line -> -32700
        let bad_json = srv.handle_line("{not valid json").await.expect("parse error");
        let parsed_err: Value = serde_json::from_str(&bad_json).expect("valid error json");
        assert_eq!(parsed_err["error"]["code"], -32700);
    }

    use crate::test_support::{
        close_response, open_response, status_response, FakeCdp, FakeCdpOptions, FakeLocalApi,
        FakeReply,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const P1: &str = "p1";

    fn server_for(fake: &FakeLocalApi) -> McpServer {
        McpServer::new(LocalApiBridge::new(fake.data_dir.clone(), true))
    }

    async fn call_tool(srv: &mut McpServer, name: &str, arguments: Value) -> Value {
        let resp = srv
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .await
            .expect("tools/call response");
        resp["result"].clone()
    }

    fn result_json(result: &Value) -> Value {
        assert_eq!(result["isError"], false, "tool failed: {result}");
        let text = result["content"][0]["text"].as_str().expect("text content");
        serde_json::from_str(text).expect("tool json")
    }

    async fn owned_profiles(srv: &mut McpServer) -> Vec<String> {
        let status = result_json(&call_tool(srv, "antidebrowser_browser_status", json!({})).await);
        serde_json::from_value(status["owned_profiles"].clone()).expect("owned list")
    }

    fn close_requests(fake: &FakeLocalApi) -> Vec<Value> {
        fake.requests()
            .into_iter()
            .filter(|(route, _)| route == "POST /v1/profiles/p1/close")
            .map(|(_, body)| body)
            .collect()
    }

    /// Fake API whose n-th `open` returns `opens[n]` as (owned_by_connection, already_open, started_at).
    async fn fake_api_with_opens(opens: Vec<(bool, bool, i64)>, close_status: u16) -> FakeLocalApi {
        let opens_done = Arc::new(AtomicUsize::new(0));
        FakeLocalApi::start(move |route, _| match route {
            "POST /v1/profiles/p1/open" => {
                let n = opens_done.fetch_add(1, Ordering::SeqCst);
                let (owned, already, started) = opens[n.min(opens.len() - 1)];
                FakeReply::Json(200, open_response(P1, "ws://127.0.0.1:1/x", owned, already, started))
            }
            "POST /v1/profiles/p1/close" if close_status != 200 => FakeReply::Json(
                close_status,
                json!({ "error": "boom", "code": "launcher_error" }),
            ),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
            "GET /v1/profiles/p1/status" => {
                FakeReply::Json(200, status_response(P1, Some("ws://127.0.0.1:1/x")))
            }
            _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
        })
        .await
    }

    #[tokio::test]
    async fn reopening_owned_profile_keeps_ownership_and_shutdown_guards_instance() {
        let fake = fake_api_with_opens(vec![(true, false, 100), (false, true, 100)], 200).await;
        let mut srv = server_for(&fake);

        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert_eq!(owned_profiles(&mut srv).await, vec![P1.to_owned()]);

        srv.shutdown().await;
        let closes = close_requests(&fake);
        assert_eq!(closes.len(), 1, "shutdown must close the owned instance once");
        assert_eq!(closes[0]["expected_started_at"], 100);
    }

    #[tokio::test]
    async fn relaunch_by_someone_else_drops_ownership() {
        let fake = fake_api_with_opens(vec![(true, false, 100), (false, true, 200)], 200).await;
        let mut srv = server_for(&fake);

        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv).await.is_empty());

        srv.shutdown().await;
        assert!(close_requests(&fake).is_empty(), "foreign instance must never be closed");
    }

    #[tokio::test]
    async fn failed_close_keeps_ownership_for_shutdown() {
        let fake = fake_api_with_opens(vec![(true, false, 100)], 500).await;
        let mut srv = server_for(&fake);

        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let closed = call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await;
        assert_eq!(closed["isError"], true);
        assert_eq!(owned_profiles(&mut srv).await, vec![P1.to_owned()]);

        srv.shutdown().await;
        let closes = close_requests(&fake);
        assert_eq!(closes.len(), 2, "shutdown must retry closing the still-owned profile");
        assert_eq!(closes[1]["expected_started_at"], 100);
    }

    #[tokio::test]
    async fn successful_close_releases_ownership() {
        let fake = fake_api_with_opens(vec![(true, false, 100)], 200).await;
        let mut srv = server_for(&fake);

        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_close", json!({ "profile_id": P1 })).await);
        assert!(owned_profiles(&mut srv).await.is_empty());

        srv.shutdown().await;
        assert_eq!(close_requests(&fake).len(), 1, "no second close on shutdown");
    }

    #[tokio::test]
    async fn jsonrpc_batch_returns_array_and_empty_batch_is_invalid() {
        let mut srv = test_server();
        let reply = srv
            .handle_line(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#)
            .await
            .expect("batch reply");
        let parsed: Value = serde_json::from_str(&reply).expect("batch json");
        let items = parsed.as_array().expect("batch reply must be an array");
        assert_eq!(items.len(), 2, "notifications get no reply");
        assert_eq!(items[0]["id"], 1);
        assert_eq!(items[0]["result"], json!({}));
        assert_eq!(items[1]["error"]["code"], -32601);

        let empty = srv.handle_line("[]").await.expect("empty batch reply");
        let parsed_empty: Value = serde_json::from_str(&empty).expect("json");
        assert_eq!(parsed_empty["error"]["code"], -32600);

        let only_notifications = srv
            .handle_line(r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#)
            .await;
        assert!(only_notifications.is_none());
    }

    /// Fake API pointing profile `p1` at a CDP endpoint that tests can swap (simulated restart).
    async fn fake_api_with_cdp(current_ws: Arc<Mutex<Option<String>>>) -> FakeLocalApi {
        FakeLocalApi::start(move |route, _| {
            let ws = current_ws.lock().unwrap().clone();
            match route {
                "POST /v1/profiles/p1/open" => FakeReply::Json(
                    200,
                    open_response(P1, ws.as_deref().unwrap_or(""), true, false, 1),
                ),
                "GET /v1/profiles/p1/status" => FakeReply::Json(200, status_response(P1, ws.as_deref())),
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            }
        })
        .await
    }

    async fn open_with_cdp(options: FakeCdpOptions) -> (FakeCdp, Arc<Mutex<Option<String>>>, FakeLocalApi, McpServer) {
        let cdp = FakeCdp::start(options).await;
        let current_ws = Arc::new(Mutex::new(Some(cdp.ws_url.clone())));
        let fake = fake_api_with_cdp(current_ws.clone()).await;
        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        (cdp, current_ws, fake, srv)
    }

    #[tokio::test]
    async fn dead_cdp_socket_is_replaced_and_idempotent_tool_retried() {
        let (old_cdp, current_ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(old_cdp.connections(), 1);

        // Profile restarts: old socket dies, the API now reports a new endpoint.
        let new_cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        *current_ws.lock().unwrap() = Some(new_cdp.ws_url.clone());
        old_cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(tabs["tabs"][0]["target_id"], "T1");
        assert_eq!(new_cdp.connections(), 1, "must reconnect to the fresh ws_url");

        // Non-idempotent actions are not repeated blindly, but the next call works again.
        new_cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let click = call_tool(&mut srv, "browser_click", json!({ "selector": "#b" })).await;
        assert_eq!(click["isError"], true);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn dead_cdp_socket_of_stopped_profile_reports_clean_error() {
        let (cdp, current_ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        *current_ws.lock().unwrap() = None;
        cdp.drop_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let res = call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await;
        assert_eq!(res["isError"], true);
        let text = res["content"][0]["text"].as_str().unwrap_or("");
        assert!(text.contains("not running"), "unexpected error text: {text}");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn browser_select_replaces_session_when_ws_url_changed() {
        let (old_cdp, current_ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);

        let new_cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        *current_ws.lock().unwrap() = Some(new_cdp.ws_url.clone());
        result_json(&call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_id": P1 })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);

        assert_eq!(new_cdp.connections(), 1, "select must switch to the new ws_url");
        assert_eq!(old_cdp.methods().len(), 1, "old socket must not be used after select");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn runtime_domain_is_enabled_only_while_reading_console() {
        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1" })).await);
        assert!(cdp.methods().contains(&"Target.attachToTarget".to_owned()));
        assert!(
            !cdp.methods().contains(&"Runtime.enable".to_owned()),
            "attach must not enable Runtime on user tabs: {:?}",
            cdp.methods()
        );

        let console = result_json(&call_tool(&mut srv, "browser_console_messages", json!({})).await);
        let texts: Vec<&str> = console["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .filter_map(|m| m["text"].as_str())
            .collect();
        assert_eq!(texts, vec!["REPLAYED"], "console replay must be reported exactly once");
        let methods = cdp.methods();
        let enable = methods.iter().rposition(|m| m == "Runtime.enable").expect("Runtime.enable");
        let disable = methods.iter().rposition(|m| m == "Runtime.disable").expect("Runtime.disable");
        assert!(disable > enable, "Runtime must be disabled again: {methods:?}");

        let again = result_json(&call_tool(&mut srv, "browser_console_messages", json!({})).await);
        assert_eq!(again["messages"].as_array().map(Vec::len), Some(1), "no duplicates on re-read");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn stale_load_event_does_not_finish_next_navigation() {
        let options = FakeCdpOptions {
            stale_load_event_on_page_enable: true,
            navigation_delay_ms: 400,
            ..FakeCdpOptions::default()
        };
        let (_cdp, _ws, _fake, mut srv) = open_with_cdp(options).await;
        let nav = result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://fake.test/next" })).await);
        assert_eq!(nav["title"], "New", "navigate returned before the new page loaded");
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn wait_for_respects_short_timeout_when_page_hangs() {
        let options = FakeCdpOptions {
            hang_wait_checks: true,
            ..FakeCdpOptions::default()
        };
        let (_cdp, _ws, _fake, mut srv) = open_with_cdp(options).await;
        let started = Instant::now();
        let res = call_tool(&mut srv, "browser_wait_for", json!({ "selector": "#x", "timeout_ms": 300 })).await;
        assert_eq!(res["isError"], true);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "wait_for(300ms) took {:?}",
            started.elapsed()
        );
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn screenshot_path_is_confined_to_screenshots_dir() {
        let (_cdp, _ws, fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;
        let shots_dir = fake.data_dir.join("screenshots");

        // Plain file name lands inside <data_dir>/screenshots.
        let ok = call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await;
        assert_eq!(ok["isError"], false, "plain name must be accepted: {ok}");
        assert_eq!(std::fs::read(shots_dir.join("shot.png")).expect("saved"), b"PNGDATA");

        // Existing file is not overwritten unless asked explicitly.
        let again = call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png" })).await;
        assert_eq!(again["isError"], true);
        let forced = call_tool(&mut srv, "browser_take_screenshot", json!({ "path": "shot.png", "overwrite": true })).await;
        assert_eq!(forced["isError"], false, "{forced}");

        // Outside paths, traversal and symlinks are rejected without touching the target.
        let outside_dir = std::env::temp_dir().join(format!("adb-outside-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&outside_dir).unwrap();
        let victim = outside_dir.join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, shots_dir.join("link.png")).unwrap();

        for bad in [
            victim.to_string_lossy().into_owned(),
            "../escape.png".to_owned(),
            "sub/../../escape.png".to_owned(),
            "link.png".to_owned(),
        ] {
            for overwrite in [false, true] {
                let res = call_tool(
                    &mut srv,
                    "browser_take_screenshot",
                    json!({ "path": bad, "overwrite": overwrite }),
                )
                .await;
                assert_eq!(res["isError"], true, "path {bad:?} must be rejected: {res}");
            }
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(!fake.data_dir.join("escape.png").exists());

        // Absolute path strictly inside the screenshots dir is fine.
        let inside = shots_dir.join("nested").join("abs.png");
        let abs = call_tool(&mut srv, "browser_take_screenshot", json!({ "path": inside.to_string_lossy() })).await;
        assert_eq!(abs["isError"], false, "{abs}");
        assert!(inside.is_file());

        let _ = std::fs::remove_dir_all(&outside_dir);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn enabling_block_agent_access_mid_session_immediately_revokes_cdp_and_selection() {
        use std::sync::atomic::AtomicBool;

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let blocked = Arc::new(AtomicBool::new(false));
        let blocked_flag = blocked.clone();

        let fake = FakeLocalApi::start(move |route, _| {
            let is_blocked = blocked_flag.load(Ordering::SeqCst);
            if is_blocked && route.contains("/v1/profiles/p1") {
                return FakeReply::Json(
                    403,
                    json!({
                        "error": "Доступ к этому профилю закрыт для ИИ-агентов",
                        "code": "agent_access_blocked"
                    }),
                );
            }
            match route {
                "POST /v1/profiles/p1/open" => {
                    FakeReply::Json(200, open_response(P1, &ws, true, false, 1))
                }
                "GET /v1/profiles/p1/status" => {
                    FakeReply::Json(200, status_response(P1, Some(&ws)))
                }
                "POST /v1/profiles/p1/close" => {
                    FakeReply::Json(200, close_response(P1, true, false))
                }
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            }
        })
        .await;

        let mut srv = server_for(&fake);

        // 1. Open profile and establish an active CDP session.
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        let tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(tabs["tabs"][0]["target_id"], "T1");
        let methods_before = cdp.methods().len();

        // 2. User enables block_agent_access on the fly.
        blocked.store(true, Ordering::SeqCst);

        // 3. Next browser_* call must immediately fail with agent_access_blocked without hitting CDP.
        let denied = call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await;
        assert_eq!(denied["isError"], true);
        let denied_text = denied["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            denied_text.contains("agent_access_blocked"),
            "expected agent_access_blocked error, got: {denied_text}"
        );
        assert_eq!(
            cdp.methods().len(),
            methods_before,
            "CDP must not be called once profile is blocked"
        );

        // 4. Selection and cached session must be cleared immediately.
        let status = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert!(status["selected_profile_id"].is_null());
        assert_eq!(status["owned_profiles"], json!([]));

        let after_clear = call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await;
        assert_eq!(after_clear["isError"], true);
        let after_text = after_clear["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            after_text.contains("no browser profile selected"),
            "expected cleared selection, got: {after_text}"
        );

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn default_profile_and_russian_profile_name_resolve_to_canonical_id() {
        let ru_name = "Профиль для агентов";
        let encoded_ru = "%D0%9F%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2";
        let canonical_id = "p_canonical_ru";

        let fake = FakeLocalApi::start_with_default(
            Some(canonical_id.to_owned()),
            move |route, _| {
                if route == "POST /v1/profiles/default/open"
                    || route == format!("POST /v1/profiles/{encoded_ru}/open")
                {
                    return FakeReply::Json(
                        200,
                        open_response(canonical_id, "ws://127.0.0.1:1/ru", true, false, 77),
                    );
                }
                if route == "GET /v1/profiles/default/status"
                    || route == format!("GET /v1/profiles/{encoded_ru}/status")
                    || route == format!("GET /v1/profiles/{canonical_id}/status")
                {
                    return FakeReply::Json(
                        200,
                        status_response(canonical_id, Some("ws://127.0.0.1:1/ru")),
                    );
                }
                if route == format!("POST /v1/profiles/{canonical_id}/close") {
                    return FakeReply::Json(200, close_response(canonical_id, true, false));
                }
                if route == "GET /v1/profiles" {
                    return FakeReply::Json(
                        200,
                        json!({
                            "profiles": [],
                            "default_agent_profile_id": canonical_id
                        }),
                    );
                }
                FakeReply::Json(404, json!({ "error": route, "code": "not_found" }))
            },
        )
        .await;

        let mut srv = server_for(&fake);

        // 1. profiles_list exposes default_agent_profile_id
        let list = result_json(&call_tool(&mut srv, "antidebrowser_profiles_list", json!({})).await);
        assert_eq!(list["default_agent_profile_id"], canonical_id);

        // 2. browser_open without profile_id/profile_name uses "default" and stores canonical_id
        let opened_default = result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({})).await);
        assert_eq!(opened_default["profile_id"], canonical_id);

        let status = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_eq!(status["selected_profile_id"], canonical_id);
        assert_eq!(status["default_agent_profile_id"], canonical_id);
        assert_eq!(status["owned_profiles"], json!([canonical_id]));

        // 3. browser_select by Russian profile_name stores canonical_id
        let selected = result_json(
            &call_tool(&mut srv, "antidebrowser_browser_select", json!({ "profile_name": ru_name })).await,
        );
        assert_eq!(selected["selected_profile_id"], canonical_id);

        // 4. browser_open by Russian profile_name percent-encodes cleanly
        let opened_ru = result_json(
            &call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_name": ru_name })).await,
        );
        assert_eq!(opened_ru["profile_id"], canonical_id);

        // 5. shutdown closes by canonical_id (not by "default" or raw Russian name)
        srv.shutdown().await;
        let close_routes: Vec<String> = fake
            .requests()
            .into_iter()
            .filter(|(r, _)| r.ends_with("/close"))
            .map(|(r, _)| r)
            .collect();
        assert_eq!(close_routes, vec![format!("POST /v1/profiles/{canonical_id}/close")]);
    }

    #[tokio::test]
    async fn owned_tabs_are_isolated_and_only_owned_tabs_close_on_shutdown() {
        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start(move |route, _| match route {
            // Simulate a keep_open profile that will NOT be closed on MCP shutdown.
            "POST /v1/profiles/p_keep/open" => FakeReply::Json(
                200,
                json!({
                    "profile_id": "p_keep",
                    "name": "KeepOpen",
                    "debug_port": null,
                    "ws_url": ws,
                    "already_open": true,
                    "owned_by_connection": false,
                    "keep_open": true,
                    "headless": false,
                    "started_at": 1
                }),
            ),
            "GET /v1/profiles/p_keep/status" => FakeReply::Json(
                200,
                json!({
                    "profile_id": "p_keep",
                    "name": "KeepOpen",
                    "state": "running",
                    "debug_port": null,
                    "ws_url": ws,
                    "keep_open": true,
                    "pid": null,
                    "headless": false
                }),
            ),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        })
        .await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": "p_keep" })).await);

        // Initial user tab T1 is NOT owned and NOT selected yet.
        let initial_tabs = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        assert_eq!(initial_tabs["tabs"].as_array().unwrap().len(), 1);
        assert_eq!(initial_tabs["tabs"][0]["target_id"], "T1");
        assert_eq!(initial_tabs["tabs"][0]["owned"], false);
        assert_eq!(initial_tabs["tabs"][0]["selected"], false);

        // First navigate with no active tab opens an isolated background tab T2 (owned=true).
        let nav = result_json(&call_tool(&mut srv, "browser_navigate", json!({ "url": "https://fake.test/a" })).await);
        assert_eq!(nav["target_id"], "T2");

        // Opening another tab creates T3 (owned=true, selected=true).
        let new_tab = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);
        assert_eq!(new_tab["tab"]["target_id"], "T3");
        assert_eq!(new_tab["tab"]["owned"], true);
        assert_eq!(new_tab["tab"]["selected"], true);

        // Selecting user tab T1 via tab_id switches MCP selection internally without Target.activateTarget.
        let selected = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "select", "tab_id": "T1" })).await);
        assert_eq!(selected["tab"]["target_id"], "T1");
        assert_eq!(selected["tab"]["selected"], true);
        assert_eq!(selected["tab"]["owned"], false);

        let listed = result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        let tabs = listed["tabs"].as_array().unwrap();
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[0]["target_id"], "T1");
        assert_eq!(tabs[0]["selected"], true);
        assert_eq!(tabs[0]["owned"], false);
        assert_eq!(tabs[1]["target_id"], "T2");
        assert_eq!(tabs[1]["selected"], false);
        assert_eq!(tabs[1]["owned"], true);
        assert_eq!(tabs[2]["target_id"], "T3");
        assert_eq!(tabs[2]["selected"], false);
        assert_eq!(tabs[2]["owned"], true);

        // Shutdown on keep_open profile MUST close ONLY T2 and T3, leaving user tab T1 intact!
        srv.shutdown().await;
        assert_eq!(cdp.closed_targets(), vec!["T2".to_owned(), "T3".to_owned()]);
        assert!(
            !cdp.methods().iter().any(|m| m == "Target.activateTarget"),
            "select must NEVER invoke Target.activateTarget"
        );
        assert!(
            fake.requests().iter().all(|(r, _)| !r.ends_with("/close")),
            "keep_open profile must NOT be closed on shutdown"
        );
    }

    #[tokio::test]
    async fn credentials_list_and_fill_never_expose_passwords_and_handle_403_errors() {
        use std::sync::atomic::AtomicU8;

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        // 0 = ok, 1 = 403 origin_mismatch, 2 = 403 agent_access_blocked
        let fill_mode = Arc::new(AtomicU8::new(0));
        let fill_mode_srv = fill_mode.clone();

        let fake = FakeLocalApi::start(move |route, body| {
            let mode = fill_mode_srv.load(Ordering::SeqCst);
            match route {
                "POST /v1/profiles/p1/open" => {
                    FakeReply::Json(200, open_response(P1, &ws, true, false, 1))
                }
                "GET /v1/profiles/p1/status" => {
                    if mode == 2 {
                        FakeReply::Json(
                            403,
                            json!({
                                "error": "Доступ к этому профилю закрыт для ИИ-агентов",
                                "code": "agent_access_blocked"
                            }),
                        )
                    } else {
                        FakeReply::Json(200, status_response(P1, Some(&ws)))
                    }
                }
                "GET /v1/profiles/p1/credentials" => FakeReply::Json(
                    200,
                    json!({
                        "profile_id": P1,
                        "credentials": [{
                            "id": "cred_suno",
                            "profile_id": P1,
                            "label": "Suno",
                            "origin_pattern": "suno.com",
                            "username": "yuri@example.com",
                            "notes": "main",
                            "created_at": 10,
                            "updated_at": 20
                        }]
                    }),
                ),
                "POST /v1/profiles/p1/credentials/cred_suno/fill" => match mode {
                    0 => {
                        assert_eq!(body["target_id"], "T2");
                        FakeReply::Json(
                            200,
                            json!({
                                "filled": true,
                                "username_filled": true,
                                "password_filled": true,
                                "submitted": true,
                                "origin": "https://suno.com/login",
                                "label": "Suno"
                            }),
                        )
                    }
                    1 => FakeReply::Json(
                        403,
                        json!({
                            "error": "page URL 'https://evil-suno.com/login' does not match credential pattern 'suno.com'",
                            "code": "origin_mismatch"
                        }),
                    ),
                    _ => FakeReply::Json(
                        403,
                        json!({
                            "error": "Доступ к этому профилю закрыт для ИИ-агентов",
                            "code": "agent_access_blocked"
                        }),
                    ),
                },
                "POST /v1/profiles/p1/close" => FakeReply::Json(200, close_response(P1, true, false)),
                _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
            }
        })
        .await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);
        // Open an isolated tab T2 so active_tab_id is T2.
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "new", "url": "about:blank" })).await);

        // 1. credentials_list never contains password field
        let creds_res = call_tool(&mut srv, "antidebrowser_credentials_list", json!({})).await;
        let creds_text = creds_res["content"][0]["text"].as_str().unwrap();
        assert!(!creds_text.contains("password"), "credentials list must never expose password: {creds_text}");
        let creds_json = result_json(&creds_res);
        assert_eq!(creds_json["credentials"][0]["id"], "cred_suno");

        // 2. fill_credential passes active_tab_id="T2" and succeeds without returning any password
        let fill_ok = call_tool(
            &mut srv,
            "browser_fill_credential",
            json!({ "credential_id": "cred_suno", "submit": true }),
        )
        .await;
        let fill_json = result_json(&fill_ok);
        assert_eq!(fill_json["filled"], true);
        assert_eq!(fill_json["origin"], "https://suno.com/login");
        assert!(fill_json.get("password").is_none());

        // 3. 403 origin_mismatch returns error WITHOUT revoking selected profile/session
        fill_mode.store(1, Ordering::SeqCst);
        let mismatch = call_tool(
            &mut srv,
            "browser_fill_credential",
            json!({ "credential_id": "cred_suno" }),
        )
        .await;
        assert_eq!(mismatch["isError"], true);
        let mismatch_txt = mismatch["content"][0]["text"].as_str().unwrap_or("");
        assert!(mismatch_txt.contains("origin_mismatch"), "got: {mismatch_txt}");
        let status_after_mismatch =
            result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_eq!(
            status_after_mismatch["selected_profile_id"], P1,
            "origin_mismatch must NOT revoke active profile selection"
        );

        // 4. 403 agent_access_blocked returns error AND revokes active profile selection
        fill_mode.store(2, Ordering::SeqCst);
        let blocked = call_tool(
            &mut srv,
            "browser_fill_credential",
            json!({ "credential_id": "cred_suno" }),
        )
        .await;
        assert_eq!(blocked["isError"], true);
        let blocked_txt = blocked["content"][0]["text"].as_str().unwrap_or("");
        assert!(blocked_txt.contains("agent_access_blocked"), "got: {blocked_txt}");
        let status_after_blocked =
            result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert!(
            status_after_blocked["selected_profile_id"].is_null(),
            "agent_access_blocked must immediately revoke profile selection"
        );

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn file_upload_rejects_missing_file_before_cdp_and_uploads_valid_file() {
        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;

        let missing = std::env::temp_dir().join(format!("adb-no-such-file-{}", uuid::Uuid::new_v4()));
        let err = call_tool(
            &mut srv,
            "browser_file_upload",
            json!({ "paths": [missing.to_string_lossy()] }),
        )
        .await;
        assert_eq!(err["isError"], true);
        let err_txt = err["content"][0]["text"].as_str().unwrap_or("");
        assert!(err_txt.contains("does not exist"), "got: {err_txt}");
        assert!(
            cdp.methods().is_empty(),
            "missing local file must fail before sending any CDP commands: {:?}",
            cdp.methods()
        );

        let real_file = std::env::temp_dir().join(format!("adb-real-upload-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&real_file, b"payload").unwrap();
        let ok = result_json(
            &call_tool(
                &mut srv,
                "browser_file_upload",
                json!({ "paths": [real_file.to_string_lossy()] }),
            )
            .await,
        );
        assert_eq!(ok["uploaded"], true);
        assert!(cdp.methods().contains(&"DOM.setFileInputFiles".to_owned()));
        let _ = std::fs::remove_file(&real_file);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn network_requests_ring_buffer_filters_and_strips_secret_headers() {
        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;

        // Start network monitoring (attaches T1 -> session S1 and calls Network.enable).
        let started = result_json(
            &call_tool(&mut srv, "browser_network_requests", json!({ "action": "start" })).await,
        );
        assert_eq!(started["monitoring"], true);

        // Emit 210 CDP request/response pairs containing Authorization, Cookie, and POST bodies.
        for i in 0..210 {
            cdp.emit_event(json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "S1",
                "params": {
                    "requestId": format!("r{i}"),
                    "type": if i % 2 == 0 { "XHR" } else { "Fetch" },
                    "wallTime": i as f64,
                    "request": {
                        "url": format!("https://api.test/v1/items/{i}"),
                        "method": "POST",
                        "headers": {
                            "Authorization": "Bearer ULTRA_SECRET_HEADER_TOKEN",
                            "Cookie": "sid=ULTRA_SECRET_COOKIE"
                        },
                        "postData": "{\"secret\":\"ULTRA_SECRET_BODY\"}"
                    }
                }
            }));
            cdp.emit_event(json!({
                "method": "Network.responseReceived",
                "sessionId": "S1",
                "params": {
                    "requestId": format!("r{i}"),
                    "type": if i % 2 == 0 { "XHR" } else { "Fetch" },
                    "response": {
                        "url": format!("https://api.test/v1/items/{i}"),
                        "status": 201,
                        "mimeType": "application/json"
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let listed_raw = call_tool(&mut srv, "browser_network_requests", json!({ "action": "list", "limit": 5 })).await;
        let listed_text = listed_raw["content"][0]["text"].as_str().unwrap();
        assert!(!listed_text.contains("ULTRA_SECRET_HEADER_TOKEN"));
        assert!(!listed_text.contains("ULTRA_SECRET_COOKIE"));
        assert!(!listed_text.contains("ULTRA_SECRET_BODY"));

        let listed = result_json(&listed_raw);
        assert_eq!(listed["total"], 200, "ring buffer must hold at most 200 entries");
        let reqs = listed["requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[4]["request_id"], "r209");
        assert_eq!(reqs[4]["status"], 201);

        let stopped = result_json(
            &call_tool(&mut srv, "browser_network_requests", json!({ "action": "stop" })).await,
        );
        assert_eq!(stopped["monitoring"], false);
        assert!(cdp.methods().contains(&"Network.disable".to_owned()));

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn handle_dialog_tracks_opening_shows_in_snapshot_and_clears_after_handling() {
        let (cdp, _ws, _fake, mut srv) = open_with_cdp(FakeCdpOptions::default()).await;

        // Attach T1 (session S1) by running a quick evaluate.
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1" })).await);

        // Inject Page.javascriptDialogOpening event from Chromium.
        cdp.emit_event(json!({
            "method": "Page.javascriptDialogOpening",
            "sessionId": "S1",
            "params": {
                "url": "https://fake.test/confirm",
                "message": "Delete this item?",
                "type": "prompt",
                "defaultPrompt": "yes",
                "hasBrowserHandler": true
            }
        }));
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Snapshot reports pending dialog immediately instead of hanging in Runtime.evaluate.
        let snap = call_tool(&mut srv, "browser_snapshot", json!({})).await;
        assert_eq!(snap["isError"], false);
        let snap_text = snap["content"][0]["text"].as_str().unwrap_or("");
        assert!(snap_text.contains("PENDING JAVASCRIPT DIALOG"), "got: {snap_text}");
        assert!(snap_text.contains("Delete this item?"), "got: {snap_text}");

        // Status also surfaces pending_dialog.
        let status_before = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert_eq!(status_before["pending_dialog"]["type"], "prompt");
        assert_eq!(status_before["pending_dialog"]["message"], "Delete this item?");

        // Handle the dialog and verify Page.handleJavaScriptDialog was invoked and flag cleared.
        let handled = result_json(
            &call_tool(
                &mut srv,
                "browser_handle_dialog",
                json!({ "accept": true, "prompt_text": "confirmed" }),
            )
            .await,
        );
        assert_eq!(handled["handled"], true);
        assert_eq!(handled["accept"], true);
        assert_eq!(handled["dialog"]["message"], "Delete this item?");
        let handle_cmd = cdp
            .commands()
            .into_iter()
            .find(|c| c["method"] == "Page.handleJavaScriptDialog")
            .expect("Page.handleJavaScriptDialog command");
        assert_eq!(handle_cmd["params"]["accept"], true);
        assert_eq!(handle_cmd["params"]["promptText"], "confirmed");

        let status_after = result_json(&call_tool(&mut srv, "antidebrowser_browser_status", json!({})).await);
        assert!(status_after["pending_dialog"].is_null(), "pending_dialog must clear after handling");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn pacing_enforces_normal_and_careful_delays_but_reads_stay_instant() {
        use antidebrowser_core::models::DomainPacingRule;

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig {
                default_mode: PacingMode::Normal,
                domain_rules: vec![DomainPacingRule {
                    domain: "suno.com".to_owned(),
                    mode: PacingMode::Careful,
                }],
            },
            move |route, _body| match route {
                "POST /v1/profiles/p1/open" => {
                    FakeReply::Json(200, open_response(P1, &ws, true, false, 10))
                }
                "GET /v1/profiles/p1/status" => {
                    FakeReply::Json(200, status_response(P1, Some(&ws)))
                }
                "POST /v1/profiles/p1/close" => {
                    FakeReply::Json(200, close_response(P1, true, false))
                }
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            },
        )
        .await;

        let mut srv = server_for(&fake);
        result_json(&call_tool(&mut srv, "antidebrowser_browser_open", json!({ "profile_id": P1 })).await);

        // First active action sets last_action_at.
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);

        // Read tools (evaluate, snapshot, screenshot, tabs list) must NOT wait for pacing.
        let read_start = Instant::now();
        result_json(&call_tool(&mut srv, "browser_evaluate", json!({ "expression": "1+1" })).await);
        result_json(&call_tool(&mut srv, "browser_tabs", json!({ "action": "list" })).await);
        let read_elapsed = read_start.elapsed();
        assert!(
            read_elapsed < Duration::from_millis(350),
            "read operations must stay instant without pacing delays, took {read_elapsed:?}"
        );

        // Second active action in Normal mode must wait 400..=900ms (plus click micro-pauses).
        let normal_start = Instant::now();
        result_json(&call_tool(&mut srv, "browser_click", json!({ "selector": "#btn" })).await);
        let normal_elapsed = normal_start.elapsed();
        assert!(
            normal_elapsed >= Duration::from_millis(380),
            "Normal pacing must wait >=400ms between actions (plus click pauses), took {normal_elapsed:?}"
        );

        // Even if the agent sets session pacing to 'fast', navigating to suno.com MUST enforce Careful (2000..=3200ms).
        let fast_set = result_json(
            &call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast" })).await,
        );
        assert_eq!(fast_set["session_mode"], "fast");
        assert_eq!(fast_set["effective_mode"], "fast");

        let careful_start = Instant::now();
        result_json(
            &call_tool(
                &mut srv,
                "browser_navigate",
                json!({ "url": "https://suno.com/create" }),
            )
            .await,
        );
        let careful_elapsed = careful_start.elapsed();
        assert!(
            careful_elapsed >= Duration::from_millis(1900),
            "Careful domain rule for suno.com must wait >=2000ms even with fast session override, took {careful_elapsed:?}"
        );

        // Calling antidebrowser_set_pacing(fast) while on suno.com must report effective_mode == careful!
        let on_suno = result_json(
            &call_tool(&mut srv, "antidebrowser_set_pacing", json!({ "mode": "fast" })).await,
        );
        assert_eq!(on_suno["session_mode"], "fast");
        assert_eq!(on_suno["effective_mode"], "careful");
        assert_eq!(on_suno["domain"], "suno.com");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn set_pacing_persist_saves_domain_and_rejects_weakening_403() {
        use antidebrowser_core::models::DomainPacingRule;

        let cdp = FakeCdp::start(FakeCdpOptions::default()).await;
        let ws = cdp.ws_url.clone();
        let fake = FakeLocalApi::start_with_pacing(
            PacingConfig::default(),
            move |route, body| match route {
                "POST /v1/profiles/p1/open" => {
                    FakeReply::Json(200, open_response(P1, &ws, true, false, 10))
                }
                "GET /v1/profiles/p1/status" => {
                    FakeReply::Json(200, status_response(P1, Some(&ws)))
                }
                "POST /v1/profiles/p1/close" => {
                    FakeReply::Json(200, close_response(P1, true, false))
                }
                "POST /v1/pacing/domain" => {
                    let domain = body["domain"].as_str().unwrap_or("");
                    let mode = body["mode"].as_str().unwrap_or("");
                    if domain == "suno.com" && mode != "careful" {
                        FakeReply::Json(
                            403,
                            json!({
                                "code": "cannot_weaken_pacing_rule",
                                "error": "cannot weaken pacing rule for domain 'suno.com'"
                            }),
                        )
                    } else {
                        FakeReply::Json(
                            200,
                            serde_json::to_value(PacingConfig {
                                default_mode: PacingMode::Normal,
                                domain_rules: vec![
                                    DomainPacingRule {
                                        domain: "suno.com".to_owned(),
                                        mode: PacingMode::Careful,
                                    },
                                    DomainPacingRule {
                                        domain: domain.to_owned(),
                                        mode: PacingMode::Careful,
                                    },
                                ],
                            })
                            .unwrap(),
                        )
                    }
                }
                _ => FakeReply::Json(404, json!({ "error": "nope", "code": "not_found" })),
            },
        )
        .await;

        let mut srv = server_for(&fake);

        // Attempting to weaken suno.com -> error 403 cannot_weaken_pacing_rule, never retried.
        let denied = call_tool(
            &mut srv,
            "antidebrowser_set_pacing",
            json!({ "mode": "fast", "domain": "suno.com", "persist": true }),
        )
        .await;
        assert_eq!(denied["isError"], true);
        let err_text = denied["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            err_text.contains("cannot_weaken_pacing_rule"),
            "expected cannot_weaken_pacing_rule, got: {err_text}"
        );
        assert_eq!(
            fake.count("POST /v1/pacing/domain"),
            1,
            "403 must not be retried"
        );

        // Persisting a new domain rule succeeds and returns updated pacing config.
        let saved = result_json(
            &call_tool(
                &mut srv,
                "antidebrowser_set_pacing",
                json!({ "mode": "careful", "domain": "https://Instagram.com/reels", "persist": true }),
            )
            .await,
        );
        assert_eq!(saved["session_mode"], "careful");
        assert_eq!(saved["effective_mode"], "careful");
        assert_eq!(saved["persisted"], true);
        assert_eq!(saved["domain"], "instagram.com");
        assert!(saved["pacing"]["domain_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain"] == "instagram.com" && r["mode"] == "careful"));

        srv.shutdown().await;
    }
}
