//! In-process fakes of the AntiDebrowser local API and a Chromium CDP endpoint for unit tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antidebrowser_core::local_api::{write_runtime_descriptor, RuntimeDescriptor};
use antidebrowser_core::models::{PacingConfig, PacingMode};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message;

pub enum FakeReply {
    Json(u16, Value),
    Hang,
    Drop,
}

type Handler = dyn Fn(&str, &Value) -> FakeReply + Send + Sync;

pub struct FakeLocalApi {
    pub data_dir: PathBuf,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
}

impl FakeLocalApi {
    pub async fn start<F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static>(handler: F) -> Self {
        Self::start_with_options(None, PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] }, handler).await
    }

    pub async fn start_with_default<F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static>(
        default_id: Option<String>,
        handler: F,
    ) -> Self {
        Self::start_with_options(default_id, PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] }, handler).await
    }

    pub async fn start_with_pacing<F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static>(
        pacing_config: PacingConfig,
        handler: F,
    ) -> Self {
        Self::start_with_options(None, pacing_config, handler).await
    }

    async fn start_with_options<F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static>(
        default_id: Option<String>,
        pacing_config: PacingConfig,
        handler: F,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind fake api");
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-fake-api-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).expect("write descriptor");

        let (requests, pacing, handler, default_id) = (
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(pacing_config),
            Arc::new(handler) as Arc<Handler>,
            Arc::new(default_id),
        );
        let recorded = requests.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(serve_http(sock, handler.clone(), recorded.clone(), default_id.clone(), pacing.clone()));
            }
        });
        Self { data_dir, requests }
    }

    pub fn requests(&self) -> Vec<(String, Value)> { self.requests.lock().unwrap().clone() }
    pub fn count(&self, route: &str) -> usize { self.requests().iter().filter(|(r, _)| r == route).count() }
}

impl Drop for FakeLocalApi {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.data_dir); }
}

async fn serve_http(
    mut sock: TcpStream,
    handler: Arc<Handler>,
    recorded: Arc<Mutex<Vec<(String, Value)>>>,
    default_id: Arc<Option<String>>,
    pacing: Arc<PacingConfig>,
) {
    let Some((route, body)) = read_http_request(&mut sock).await else { return };
    if route == "GET /v1/health" {
        let p = serde_json::to_value(pacing.as_ref()).unwrap_or(json!({}));
        write_http_json(&mut sock, 200, &json!({
            "ok": true, "app_version": "test", "pid": 1, "generation": "g",
            "active_profiles": 0, "default_agent_profile_id": default_id.as_ref(), "pacing": p,
        })).await;
        return;
    }
    if route == "GET /v1/pacing" {
        write_http_json(&mut sock, 200, &serde_json::to_value(pacing.as_ref()).unwrap_or(json!({}))).await;
        return;
    }
    recorded.lock().unwrap().push((route.clone(), body.clone()));
    match handler(&route, &body) {
        FakeReply::Json(status, value) => write_http_json(&mut sock, status, &value).await,
        FakeReply::Hang => tokio::time::sleep(Duration::from_secs(60)).await,
        FakeReply::Drop => drop(sock),
    }
}

async fn read_http_request(sock: &mut TcpStream) -> Option<(String, Value)> {
    let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos; }
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head.lines()
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok()))
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 { return None; }
        body.extend_from_slice(&tmp[..n]);
    }
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
    Some((format!("{method} {path}"), serde_json::from_slice(&body).unwrap_or(Value::Null)))
}

async fn write_http_json(sock: &mut TcpStream, status: u16, body: &Value) {
    let text = body.to_string();
    let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.flush().await;
}

pub fn fake_profile_json(id: &str) -> Value {
    json!({ "profile": {
        "id": id, "serial": 1, "custom_no": null, "name": "Fake", "group_name": "",
        "tags": [], "notes": "", "proxy": null, "proxy_error": null, "platform_os": "macos",
        "timezone": "UTC", "locale": "en-US", "screen_width": 1440, "screen_height": 900,
        "webrtc_policy": "disable_non_proxied_udp", "keep_open": false, "extensions": [],
        "created_at": 0, "updated_at": 0, "last_open_at": null,
        "runtime": { "state": "stopped", "pid": null, "debug_port": null, "ws_url": null,
                     "headless": null, "needs_restart": false, "started_at": null }
    }})
}

pub fn open_response(profile_id: &str, ws_url: &str, owned: bool, already_open: bool, started_at: i64) -> Value {
    json!({ "profile_id": profile_id, "name": "Fake", "debug_port": null, "ws_url": ws_url,
            "already_open": already_open, "owned_by_connection": owned, "keep_open": false, "headless": true, "started_at": started_at })
}

pub fn status_response(profile_id: &str, ws_url: Option<&str>) -> Value {
    json!({ "profile_id": profile_id, "name": "Fake", "state": if ws_url.is_some() { "running" } else { "stopped" },
            "debug_port": null, "ws_url": ws_url, "keep_open": false, "pid": null, "headless": true })
}

pub fn close_response(profile_id: &str, closed: bool, instance_changed: bool) -> Value {
    json!({ "profile_id": profile_id, "closed": closed, "kept_open": false, "keep_open": false, "instance_changed": instance_changed })
}

// --- Fake Chromium CDP endpoint ---

#[derive(Clone, Copy, Default)]
pub struct FakeCdpOptions {
    pub stale_load_event_on_page_enable: bool,
    pub navigation_delay_ms: u64,
    pub hang_wait_checks: bool,
    pub stay_complete_during_nav: bool,
    pub shadow_only_file_input: bool,
}

struct FakePageState {
    loaded: bool,
    title: String,
    targets: Vec<(String, String, String)>,
    next_target_num: usize,
    closed_targets: Vec<String>,
    dead_targets: std::collections::HashMap<String, String>,
}

pub struct FakeCdp {
    pub ws_url: String,
    methods: Arc<Mutex<Vec<String>>>,
    commands: Arc<Mutex<Vec<Value>>>,
    page: Arc<Mutex<FakePageState>>,
    connections: Arc<AtomicUsize>,
    drop_all: Arc<Notify>,
    event_tx: tokio::sync::broadcast::Sender<Value>,
}

impl FakeCdp {
    pub async fn start(options: FakeCdpOptions) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind fake cdp");
        let port = listener.local_addr().unwrap().port();
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/fake-{}", uuid::Uuid::new_v4());
        let (methods, commands, connections, drop_all) = (
            Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()),
        );
        let (event_tx, _) = tokio::sync::broadcast::channel::<Value>(2048);
        let page = Arc::new(Mutex::new(FakePageState {
            loaded: true, title: "Old".into(),
            targets: vec![("T1".into(), "Fake".into(), "https://fake.test/".into())],
            next_target_num: 2, closed_targets: Vec::new(),
            dead_targets: std::collections::HashMap::new(),
        }));

        let (m, cmds, c, d, p, ev_tx) = (methods.clone(), commands.clone(), connections.clone(), drop_all.clone(), page.clone(), event_tx.clone());
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let Ok(ws) = tokio_tungstenite::accept_async(sock).await else { continue };
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve_cdp(ws, options, m.clone(), cmds.clone(), d.clone(), p.clone(), ev_tx.subscribe()));
            }
        });
        Self { ws_url, methods, commands, page, connections, drop_all, event_tx }
    }

    pub fn methods(&self) -> Vec<String> { self.methods.lock().unwrap().clone() }
    pub fn commands(&self) -> Vec<Value> { self.commands.lock().unwrap().clone() }
    pub fn closed_targets(&self) -> Vec<String> { self.page.lock().unwrap().closed_targets.clone() }
    pub fn emit_event(&self, event: Value) { let _ = self.event_tx.send(event); }
    pub fn connections(&self) -> usize { self.connections.load(Ordering::SeqCst) }
    pub fn drop_connections(&self) { self.drop_all.notify_waiters(); }
    pub fn kill_target_with_error(&self, target_id: &str, err_msg: &str) {
        let mut st = self.page.lock().unwrap();
        st.targets.retain(|(t, _, _)| t != target_id);
        st.dead_targets.insert(target_id.to_owned(), err_msg.to_owned());
    }
    pub fn set_target_url(&self, target_id: &str, url: &str) {
        let mut st = self.page.lock().unwrap();
        if let Some(e) = st.targets.iter_mut().find(|(t, _, _)| t == target_id) {
            e.2 = url.to_owned();
        }
    }
}

async fn serve_cdp(
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    options: FakeCdpOptions,
    methods: Arc<Mutex<Vec<String>>>,
    commands: Arc<Mutex<Vec<Value>>>,
    drop_all: Arc<Notify>,
    page: Arc<Mutex<FakePageState>>,
    mut event_rx: tokio::sync::broadcast::Receiver<Value>,
) {
    let (mut tx, mut rx) = ws.split();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    loop {
        tokio::select! {
            _ = drop_all.notified() => return,
            ev = event_rx.recv() => match ev {
                Ok(v) if tx.send(Message::Text(v.to_string().into())).await.is_err() => return,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                _ => {}
            },
            Some(msg) = out_rx.recv() => { if tx.send(Message::Text(msg.to_string().into())).await.is_err() { return; } }
            frame = rx.next() => {
                let Some(Ok(Message::Text(text))) = frame else { return };
                let Ok(cmd) = serde_json::from_str::<Value>(text.as_ref()) else { continue };
                let method = cmd["method"].as_str().unwrap_or("").to_owned();
                methods.lock().unwrap().push(method.clone());
                commands.lock().unwrap().push(cmd.clone());
                for reply in fake_cdp_replies(&cmd, &method, options, &page, &out_tx) {
                    if tx.send(Message::Text(reply.to_string().into())).await.is_err() { return; }
                }
            }
        }
    }
}

fn sid_to_tid(sid: &str) -> &str {
    if sid == "S1" { "T1" } else { sid.strip_prefix("S_").unwrap_or("T1") }
}

fn fake_cdp_replies(
    cmd: &Value,
    method: &str,
    options: FakeCdpOptions,
    page: &Arc<Mutex<FakePageState>>,
    out_tx: &tokio::sync::mpsc::UnboundedSender<Value>,
) -> Vec<Value> {
    let sid = cmd.get("sessionId").and_then(Value::as_str).unwrap_or("S1");
    let ok = |result: Value| json!({ "id": cmd["id"], "result": result, "sessionId": cmd.get("sessionId") });

    // Simulate dead target/session errors when a target was closed externally.
    {
        let st = page.lock().unwrap();
        let target_key = cmd.get("sessionId").and_then(Value::as_str).map(sid_to_tid)
            .or_else(|| cmd.pointer("/params/targetId").and_then(Value::as_str));
        if let Some(err_msg) = target_key.and_then(|t| st.dead_targets.get(t)) {
            return vec![json!({ "id": cmd["id"], "error": { "code": -32000, "message": err_msg }, "sessionId": cmd.get("sessionId") })];
        }
    }

    match method {
        "Target.getTargets" => vec![ok(json!({
            "targetInfos": page.lock().unwrap().targets.iter()
                .map(|(tid, title, url)| json!({ "targetId": tid, "type": "page", "title": title, "url": url })).collect::<Vec<_>>()
        }))],
        "Target.createTarget" => {
            let mut st = page.lock().unwrap();
            let tid = format!("T{}", st.next_target_num);
            st.next_target_num += 1;
            st.targets.push((tid.clone(), "New Tab".into(), cmd.pointer("/params/url").and_then(Value::as_str).unwrap_or("about:blank").into()));
            vec![ok(json!({ "targetId": tid }))]
        }
        "Target.closeTarget" => {
            if let Some(tid) = cmd.pointer("/params/targetId").and_then(Value::as_str) {
                let mut st = page.lock().unwrap();
                st.closed_targets.push(tid.into());
                st.targets.retain(|(t, _, _)| t != tid);
            }
            vec![ok(json!({ "success": true }))]
        }
        "Target.attachToTarget" => {
            let tid = cmd.pointer("/params/targetId").and_then(Value::as_str).unwrap_or("T1");
            vec![ok(json!({ "sessionId": if tid == "T1" { "S1".into() } else { format!("S_{tid}") } }))]
        }
        "DOM.getDocument" => vec![ok(json!({ "root": { "nodeId": 1 } }))],
        "DOM.querySelector" => vec![ok(json!({ "nodeId": if options.shadow_only_file_input { 0 } else { 42 } }))],
        "DOM.querySelectorAll" => vec![ok(json!({ "nodeIds": if options.shadow_only_file_input { json!([]) } else { json!([42]) } }))],
        "DOM.requestNode" => vec![ok(json!({ "nodeId": 99 }))],
        "DOM.describeNode" => {
            let nid = cmd.pointer("/params/nodeId").and_then(Value::as_i64).unwrap_or(42);
            vec![ok(json!({ "node": { "nodeId": nid, "nodeName": "INPUT", "attributes": ["type", "file"] } }))]
        }
        "Page.captureScreenshot" => vec![ok(json!({ "data": "UE5HREFUQQ==" }))],
        "Page.enable" => {
            let mut out = Vec::new();
            if options.stale_load_event_on_page_enable {
                out.push(json!({ "method": "Page.loadEventFired", "sessionId": sid, "params": { "timestamp": 1.0 } }));
            }
            out.push(ok(json!({})));
            out
        }
        "Runtime.enable" => vec![
            json!({ "method": "Runtime.consoleAPICalled", "sessionId": sid, "params": { "type": "log", "timestamp": 5.0, "args": [{ "type": "string", "value": "REPLAYED" }] } }),
            ok(json!({})),
        ],
        "Page.navigate" => {
            let (tid, sid_owned) = (sid_to_tid(sid).to_owned(), sid.to_owned());
            let new_url = cmd.pointer("/params/url").and_then(Value::as_str).unwrap_or("");
            let is_hash_only = {
                let mut st = page.lock().unwrap();
                let cur_url = st.targets.iter().find(|(t, _, _)| t == &tid).map(|(_, _, u)| u.clone()).unwrap_or_default();
                let cur_base = cur_url.split('#').next().unwrap_or("");
                let new_base = new_url.split('#').next().unwrap_or("");
                let hash_only = new_url.contains('#') && cur_base == new_base;
                if !hash_only && !options.stay_complete_during_nav {
                    st.loaded = false;
                }
                if !new_url.is_empty() {
                    if let Some(e) = st.targets.iter_mut().find(|(t, _, _)| t == &tid) { e.2 = new_url.into(); }
                }
                hash_only
            };
            if is_hash_only {
                return vec![ok(json!({ "frameId": "F1" }))];
            }
            let (page_bg, out_bg, delay) = (page.clone(), out_tx.clone(), options.navigation_delay_ms);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "New".into(); }
                let _ = out_bg.send(json!({ "method": "Page.loadEventFired", "sessionId": sid_owned, "params": { "timestamp": 2.0 } }));
            });
            vec![ok(json!({ "frameId": "F1", "loaderId": "L1" }))]
        }
        "Runtime.evaluate" => {
            let expr = cmd.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
            if expr.contains("querySelector(sel)") && options.hang_wait_checks { return Vec::new(); }
            if options.shadow_only_file_input && expr.contains("input[type=\\\"file\\\"]") {
                if cmd.pointer("/params/returnByValue").and_then(Value::as_bool) == Some(false) {
                    return vec![ok(json!({ "result": { "type": "object", "objectId": "OBJ_SHADOW_FILE" } }))];
                }
                return vec![ok(json!({ "result": { "type": "number", "value": 1 } }))];
            }
            let st = page.lock().unwrap();
            let cur_url = st.targets.iter().find(|(t, _, _)| t == sid_to_tid(sid)).map_or("https://fake.test/", |(_, _, u)| u.as_str());
            let value = if expr == "document.readyState" { json!(if st.loaded { "complete" } else { "loading" }) }
                else if expr.contains("window.location.href") { json!({ "url": cur_url, "title": st.title }) }
                else if expr.contains("getBoundingClientRect") { json!({ "found": true, "visible": true, "x": 100.0, "y": 100.0, "tag": "button" }) }
                else { json!(true) };
            vec![ok(json!({ "result": { "type": "object", "value": value } }))]
        }
        _ => vec![ok(json!({}))],
    }
}
