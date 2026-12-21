//! MCP JSON-RPC 2.0 protocol router and 19-tool implementation for `antidebrowser-mcp`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

use crate::bridge::{LocalApiBridge, OpenProfileResponse};
use crate::cdp_session::{CdpBrowserSession, CdpSessionError};

/// Default MCP protocol version echoed when the client does not specify one.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Exact list of all 19 MCP tool names exposed by `antidebrowser-mcp`.
pub const ALL_TOOL_NAMES: &[&str] = &[
    "antidebrowser_profiles_list",
    "antidebrowser_profile_create",
    "antidebrowser_profile_update",
    "antidebrowser_profile_delete",
    "antidebrowser_browser_open",
    "antidebrowser_browser_select",
    "antidebrowser_browser_status",
    "antidebrowser_browser_close",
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
}

impl McpServer {
    pub fn new(bridge: LocalApiBridge) -> Self {
        Self {
            bridge,
            selected_profile_id: None,
            owned_profiles: HashMap::new(),
            profile_meta: HashMap::new(),
            sessions: HashMap::new(),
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

    /// Gracefully shuts down the MCP session on stdin EOF:
    /// disconnects all CDP sockets and closes ONLY profiles owned by this connection
    /// (NEVER closing `keep_open` or user-opened profiles).
    pub async fn shutdown(&mut self) {
        for (_, mut session) in self.sessions.drain() {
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

        let outcome = if name.starts_with("browser_") {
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
                let profiles = self
                    .bridge
                    .list_profiles(query, group, keep_open)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({ "profiles": profiles })))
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
                if let Some(meta) = self.profile_meta.get_mut(profile_id) {
                    meta.keep_open = profile.keep_open;
                    if profile.keep_open {
                        self.owned_profiles.remove(profile_id);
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
                self.owned_profiles.remove(profile_id);
                self.profile_meta.remove(profile_id);
                if self.selected_profile_id.as_deref() == Some(profile_id) {
                    self.selected_profile_id = None;
                }
                Ok(tool_json_result(&res))
            }
            "antidebrowser_browser_open" => {
                let profile_id = req_str(&args, "profile_id")?;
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
                    .open_profile(profile_id, headless, sync_geoip)
                    .await
                {
                    Ok(o) => o,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(profile_id).await;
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
                let profile_id = req_str(&args, "profile_id")?;
                let status = match self.bridge.profile_status(profile_id).await {
                    Ok(s) => s,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(profile_id).await;
                        }
                        return Err(err.to_string());
                    }
                };
                if status.state != "running" {
                    return Err(format!(
                        "profile '{}' is not running (state={}); call antidebrowser_browser_open first",
                        profile_id, status.state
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
                if let Some(pid) = opt_str(&args, "profile_id") {
                    let status = match self.bridge.profile_status(pid).await {
                        Ok(s) => s,
                        Err(err) => {
                            if err.is_agent_access_blocked() {
                                self.revoke_blocked_profile(pid).await;
                            }
                            return Err(err.to_string());
                        }
                    };
                    return Ok(tool_json_result(&json!({
                        "selected_profile_id": self.selected_profile_id,
                        "status": status,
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
                } else {
                    None
                };
                let mut owned: Vec<String> = self.owned_profiles.keys().cloned().collect();
                owned.sort();
                Ok(tool_json_result(&json!({
                    "selected_profile_id": self.selected_profile_id,
                    "owned_profiles": owned,
                    "active_status": active_status,
                })))
            }
            "antidebrowser_browser_close" => {
                let profile_id = match opt_str(&args, "profile_id") {
                    Some(id) => id.to_owned(),
                    None => self
                        .selected_profile_id
                        .clone()
                        .ok_or_else(|| "no active profile selected; provide 'profile_id'".to_owned())?,
                };

                self.forget_session(&profile_id).await;

                // Ownership is released only after a successful close, so `shutdown()` can retry.
                let closed = match self.bridge.close_profile(&profile_id).await {
                    Ok(c) => c,
                    Err(err) => {
                        if err.is_agent_access_blocked() {
                            self.revoke_blocked_profile(&profile_id).await;
                        }
                        return Err(err.to_string());
                    }
                };
                self.owned_profiles.remove(&profile_id);

                if closed.closed {
                    self.profile_meta.remove(&profile_id);
                    if self.selected_profile_id.as_deref() == Some(profile_id.as_str()) {
                        self.selected_profile_id = None;
                    }
                }

                Ok(tool_json_result(&json!(closed)))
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
        match name {
            "browser_tabs" => {
                let action = req_str(args, "action")?;
                let url = opt_str(args, "url").map(str::to_owned);
                let index = args
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let target_id = opt_str(args, "target_id").map(str::to_owned);

                let session = self.active_cdp_session().await?;
                let out = match action {
                    "list" => {
                        let tabs = session.list_tabs().await?;
                        json!({ "tabs": tabs })
                    }
                    "new" => {
                        let tab = session
                            .new_tab(url.as_deref())
                            .await
                            ?;
                        json!({ "tab": tab })
                    }
                    "select" => {
                        let tab = session
                            .select_tab(index, target_id.as_deref())
                            .await
                            ?;
                        json!({ "tab": tab })
                    }
                    "close" => {
                        let closed_id = session
                            .close_tab(index, target_id.as_deref())
                            .await
                            ?;
                        json!({ "closed_target_id": closed_id })
                    }
                    other => {
                        return Err(format!(
                            "invalid browser_tabs action '{other}'; expected list|new|select|close"
                        )
                        .into())
                    }
                };
                Ok(tool_json_result(&out))
            }
            "browser_navigate" => {
                let url = req_str(args, "url")?.to_owned();
                let session = self.active_cdp_session().await?;
                let res = session
                    .navigate(&url, None)
                    .await
                    ?;
                Ok(tool_json_result(&json!(res)))
            }
            "browser_navigate_back" => {
                let session = self.active_cdp_session().await?;
                let res = session.navigate_back().await?;
                Ok(tool_json_result(&json!(res)))
            }
            "browser_snapshot" => {
                let session = self.active_cdp_session().await?;
                let snap = session.snapshot().await?;
                Ok(tool_text_result(snap.text))
            }
            "browser_click" => {
                let ref_id = opt_str(args, "ref").map(str::to_owned);
                let selector = opt_str(args, "selector").map(str::to_owned);
                let session = self.active_cdp_session().await?;
                let res = session
                    .click(ref_id.as_deref(), selector.as_deref())
                    .await
                    ?;
                Ok(tool_json_result(&res))
            }
            "browser_type" => {
                let ref_id = opt_str(args, "ref").map(str::to_owned);
                let selector = opt_str(args, "selector").map(str::to_owned);
                let text = req_str_allow_empty(args, "text")?.to_owned();
                let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
                let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
                let session = self.active_cdp_session().await?;
                let res = session
                    .type_text(ref_id.as_deref(), selector.as_deref(), &text, clear, submit)
                    .await
                    ?;
                Ok(tool_json_result(&res))
            }
            "browser_press_key" => {
                let key = req_str(args, "key")?.to_owned();
                let session = self.active_cdp_session().await?;
                let res = session.press_key(&key).await?;
                Ok(tool_json_result(&res))
            }
            "browser_evaluate" => {
                let expression = req_str(args, "expression")?.to_owned();
                let session = self.active_cdp_session().await?;
                let val = session
                    .evaluate(&expression)
                    .await
                    ?;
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
                let save_path = match opt_str(args, "path") {
                    Some(requested) => Some(resolve_screenshot_path(
                        &self.bridge.data_dir().join(SCREENSHOTS_DIR),
                        requested,
                    )?),
                    None => None,
                };
                let session = self.active_cdp_session().await?;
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
                let selector = opt_str(args, "selector").map(str::to_owned);
                let text = opt_str(args, "text").map(str::to_owned);
                let timeout_ms = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(10_000);
                let session = self.active_cdp_session().await?;
                let res = session
                    .wait_for(selector.as_deref(), text.as_deref(), timeout_ms)
                    .await
                    ?;
                Ok(tool_json_result(&res))
            }
            "browser_console_messages" => {
                let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
                let session = self.active_cdp_session().await?;
                let messages = session
                    .console_messages(clear)
                    .await
                    ?;
                Ok(tool_json_result(&json!({ "messages": messages })))
            }
            other => Err(format!("Unknown tool: {other}").into()),
        }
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

            let session = match CdpBrowserSession::connect(&ws_url, debug_port).await {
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
            self.sessions.insert(profile_id.clone(), session);
        }

        self.sessions
            .get_mut(&profile_id)
            .ok_or_else(|| "failed to obtain CDP session".to_owned())
    }
}

// ============================================================================
// JSON-RPC 2.0 & Tool Schema Helpers
// ============================================================================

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

fn copy_opt_field(src: &Value, dst: &mut Value, key: &str) {
    if let Some(val) = src.get(key) {
        if !val.is_null() {
            dst[key] = val.clone();
        }
    }
}

/// Returns the complete MCP tool catalog (all 19 tools with strict JSON Schemas).
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "antidebrowser_profiles_list",
            "description": "List AntiDebrowser profiles with live runtime status (credentials redacted).",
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
                    "profile_id": { "type": "string", "description": "Profile ID to update." },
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
                    "profile_id": { "type": "string", "description": "Stopped profile ID to trash." }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_open",
            "description": "Launch or attach to a profile's Chromium instance and select it as the active browser for MCP commands. Respects keep_open without mode_conflict.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Profile ID to launch or attach to." },
                    "headless": { "type": "boolean", "description": "Launch headless when not keep_open (default false)." },
                    "sync_geoip": { "type": "boolean", "description": "Sync timezone/locale to proxy exit GeoIP before launch." }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_select",
            "description": "Switch the active MCP browser context to another already-running profile without raising OS windows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Running profile ID to select." }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_status",
            "description": "Inspect runtime status of a specific profile or the currently selected MCP browser session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID; defaults to currently selected profile." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "antidebrowser_browser_close",
            "description": "Close a running profile via automation. Persistent keep_open profiles stay running and return kept_open=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Optional profile ID; defaults to currently selected profile." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_tabs",
            "description": "List, open (strictly background), select (MCP-internal only, never raises window), or close tabs in the active profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"] },
                    "url": { "type": "string", "description": "Initial URL for action='new' (default about:blank)." },
                    "index": { "type": "integer", "minimum": 0, "description": "0-based tab index for select/close." },
                    "target_id": { "type": "string", "description": "CDP targetId for select/close." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_navigate",
            "description": "Navigate the active tab to a URL without stealing OS focus.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Destination URL." }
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
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture a compact accessibility/DOM text snapshot of the active tab with [ref=eN] handles on visible interactive elements.",
            "inputSchema": {
                "type": "object",
                "properties": {},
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
                    "selector": { "type": "string", "description": "CSS selector fallback when ref is not provided." }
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
                    "submit": { "type": "boolean", "description": "Press Enter after typing (default false)." }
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
                    "key": { "type": "string", "description": "Key name or modifier combo." }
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
                    "expression": { "type": "string", "description": "JavaScript expression to evaluate." }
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
                    "overwrite": { "type": "boolean", "description": "Replace an existing file with the same name (default false)." }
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
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000, "description": "Timeout in milliseconds (default 10000)." }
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
                    "clear": { "type": "boolean", "description": "Clear the console buffer after reading (default false)." }
                },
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

        // 4. tools/list returns all 19 tools with valid schemas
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
        assert_eq!(tools.len(), 19, "must expose exactly 19 MCP tools");

        let returned_names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        for expected in ALL_TOOL_NAMES {
            assert!(
                returned_names.contains(expected),
                "missing tool '{expected}'"
            );
        }
        for tool in tools {
            assert!(
                !tool["description"].as_str().unwrap_or("").is_empty(),
                "tool {} missing description",
                tool["name"]
            );
            assert_eq!(
                tool["inputSchema"]["type"], "object",
                "tool {} inputSchema must be object",
                tool["name"]
            );
            assert!(
                tool["inputSchema"]["properties"].is_object(),
                "tool {} inputSchema missing properties",
                tool["name"]
            );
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
}
