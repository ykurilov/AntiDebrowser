//! MCP JSON-RPC 2.0 protocol router and 19-tool implementation for `antidebrowser-mcp`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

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

/// Stateful MCP JSON-RPC 2.0 server managing profile bridge calls, active profile selection,
/// connection-owned profile lifecycle, and focus-safe raw CDP sessions.
pub struct McpServer {
    bridge: LocalApiBridge,
    selected_profile_id: Option<String>,
    /// Profiles strictly opened & owned by THIS MCP connection (never contains `keep_open` or `already_open`).
    owned_profiles: HashSet<String>,
    profile_meta: HashMap<String, OpenedProfileMeta>,
    sessions: HashMap<String, CdpBrowserSession>,
}

impl McpServer {
    pub fn new(bridge: LocalApiBridge) -> Self {
        Self {
            bridge,
            selected_profile_id: None,
            owned_profiles: HashSet::new(),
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
        self.handle_message(msg).await.map(|v| v.to_string())
    }

    /// Processes a parsed JSON-RPC 2.0 message value.
    pub async fn handle_message(&mut self, msg: Value) -> Option<Value> {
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

        let to_close: Vec<String> = self.owned_profiles.drain().collect();
        for profile_id in to_close {
            let is_keep_open = self
                .profile_meta
                .get(&profile_id)
                .is_some_and(|m| m.keep_open);
            if is_keep_open {
                continue;
            }
            tracing::info!(%profile_id, "closing connection-owned profile on MCP shutdown");
            if let Err(err) = self.bridge.close_profile(&profile_id).await {
                tracing::warn!(%profile_id, error = %err, "failed to close owned profile during MCP shutdown");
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

        match self.dispatch_tool(name, args).await {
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
                let profile = self
                    .bridge
                    .update_profile(profile_id, payload)
                    .await
                    .map_err(|e| e.to_string())?;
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
                let res = self
                    .bridge
                    .delete_profile(profile_id)
                    .await
                    .map_err(|e| e.to_string())?;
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
                let opened: OpenProfileResponse = self
                    .bridge
                    .open_profile(profile_id, headless, sync_geoip)
                    .await
                    .map_err(|e| e.to_string())?;

                self.selected_profile_id = Some(opened.profile_id.clone());
                if opened.owned_by_connection && !opened.keep_open {
                    self.owned_profiles.insert(opened.profile_id.clone());
                } else {
                    self.owned_profiles.remove(&opened.profile_id);
                }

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
                let status = self
                    .bridge
                    .profile_status(profile_id)
                    .await
                    .map_err(|e| e.to_string())?;
                if status.state != "running" {
                    return Err(format!(
                        "profile '{}' is not running (state={}); call antidebrowser_browser_open first",
                        profile_id, status.state
                    ));
                }
                let ws_url = status.ws_url.clone().unwrap_or_default();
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
                    let status = self
                        .bridge
                        .profile_status(pid)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(tool_json_result(&json!({
                        "selected_profile_id": self.selected_profile_id,
                        "status": status,
                    })));
                }

                let active_status = if let Some(ref pid) = self.selected_profile_id {
                    self.bridge.profile_status(pid).await.ok()
                } else {
                    None
                };
                let owned: Vec<String> = self.owned_profiles.iter().cloned().collect();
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

                if let Some(mut sess) = self.sessions.remove(&profile_id) {
                    sess.disconnect().await;
                }
                self.owned_profiles.remove(&profile_id);

                let closed = self
                    .bridge
                    .close_profile(&profile_id)
                    .await
                    .map_err(|e| e.to_string())?;

                if closed.closed {
                    self.profile_meta.remove(&profile_id);
                    if self.selected_profile_id.as_deref() == Some(profile_id.as_str()) {
                        self.selected_profile_id = None;
                    }
                }

                Ok(tool_json_result(&json!(closed)))
            }
            "browser_tabs" => {
                let action = req_str(&args, "action")?;
                let url = opt_str(&args, "url").map(str::to_owned);
                let index = args
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let target_id = opt_str(&args, "target_id").map(str::to_owned);

                let session = self.active_cdp_session().await?;
                let out = match action {
                    "list" => {
                        let tabs = session.list_tabs().await.map_err(|e| e.to_string())?;
                        json!({ "tabs": tabs })
                    }
                    "new" => {
                        let tab = session
                            .new_tab(url.as_deref())
                            .await
                            .map_err(|e| e.to_string())?;
                        json!({ "tab": tab })
                    }
                    "select" => {
                        let tab = session
                            .select_tab(index, target_id.as_deref())
                            .await
                            .map_err(|e| e.to_string())?;
                        json!({ "tab": tab })
                    }
                    "close" => {
                        let closed_id = session
                            .close_tab(index, target_id.as_deref())
                            .await
                            .map_err(|e| e.to_string())?;
                        json!({ "closed_target_id": closed_id })
                    }
                    other => {
                        return Err(format!(
                            "invalid browser_tabs action '{other}'; expected list|new|select|close"
                        ))
                    }
                };
                Ok(tool_json_result(&out))
            }
            "browser_navigate" => {
                let url = req_str(&args, "url")?.to_owned();
                let session = self.active_cdp_session().await?;
                let res = session
                    .navigate(&url, None)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!(res)))
            }
            "browser_navigate_back" => {
                let session = self.active_cdp_session().await?;
                let res = session.navigate_back().await.map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!(res)))
            }
            "browser_snapshot" => {
                let session = self.active_cdp_session().await?;
                let snap = session.snapshot().await.map_err(|e| e.to_string())?;
                Ok(tool_text_result(snap.text))
            }
            "browser_click" => {
                let ref_id = opt_str(&args, "ref").map(str::to_owned);
                let selector = opt_str(&args, "selector").map(str::to_owned);
                let session = self.active_cdp_session().await?;
                let res = session
                    .click(ref_id.as_deref(), selector.as_deref())
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&res))
            }
            "browser_type" => {
                let ref_id = opt_str(&args, "ref").map(str::to_owned);
                let selector = opt_str(&args, "selector").map(str::to_owned);
                let text = req_str_allow_empty(&args, "text")?.to_owned();
                let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
                let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
                let session = self.active_cdp_session().await?;
                let res = session
                    .type_text(ref_id.as_deref(), selector.as_deref(), &text, clear, submit)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&res))
            }
            "browser_press_key" => {
                let key = req_str(&args, "key")?.to_owned();
                let session = self.active_cdp_session().await?;
                let res = session.press_key(&key).await.map_err(|e| e.to_string())?;
                Ok(tool_json_result(&res))
            }
            "browser_evaluate" => {
                let expression = req_str(&args, "expression")?.to_owned();
                let session = self.active_cdp_session().await?;
                let val = session
                    .evaluate(&expression)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({ "value": val })))
            }
            "browser_take_screenshot" => {
                let full_page = args
                    .get("full_page")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let save_path = opt_str(&args, "path").map(PathBuf::from);
                let session = self.active_cdp_session().await?;
                let shot = session
                    .take_screenshot(full_page)
                    .await
                    .map_err(|e| e.to_string())?;

                if let Some(ref path) = save_path {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("failed to create screenshot dir: {e}"))?;
                        }
                    }
                    fs::write(path, &shot.png_bytes)
                        .map_err(|e| format!("failed to write screenshot to {}: {e}", path.display()))?;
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
                let selector = opt_str(&args, "selector").map(str::to_owned);
                let text = opt_str(&args, "text").map(str::to_owned);
                let timeout_ms = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(10_000);
                let session = self.active_cdp_session().await?;
                let res = session
                    .wait_for(selector.as_deref(), text.as_deref(), timeout_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&res))
            }
            "browser_console_messages" => {
                let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
                let session = self.active_cdp_session().await?;
                let messages = session
                    .console_messages(clear)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(tool_json_result(&json!({ "messages": messages })))
            }
            other => Err(format!("Unknown tool: {other}")),
        }
    }

    async fn active_cdp_session(&mut self) -> Result<&mut CdpBrowserSession, String> {
        let profile_id = self.selected_profile_id.clone().ok_or_else(|| {
            "no browser profile selected; call antidebrowser_browser_open or antidebrowser_browser_select first".to_owned()
        })?;

        if !self.sessions.contains_key(&profile_id) {
            let (ws_url, debug_port) = if let Some(meta) = self.profile_meta.get(&profile_id) {
                (meta.ws_url.clone(), meta.debug_port)
            } else {
                let status = self
                    .bridge
                    .profile_status(&profile_id)
                    .await
                    .map_err(|e| e.to_string())?;
                if status.state != "running" {
                    return Err(format!("profile '{profile_id}' is not running"));
                }
                (status.ws_url.unwrap_or_default(), status.debug_port)
            };

            let session = match CdpBrowserSession::connect(&ws_url, debug_port).await {
                Ok(s) => s,
                Err(CdpSessionError::Connection(_)) | Err(CdpSessionError::WebSocket(_)) => {
                    // Re-fetch fresh status from local API in case profile was restarted.
                    let status = self
                        .bridge
                        .profile_status(&profile_id)
                        .await
                        .map_err(|e| e.to_string())?;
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
                    "path": { "type": "string", "description": "Optional file path to save the PNG." }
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
}
