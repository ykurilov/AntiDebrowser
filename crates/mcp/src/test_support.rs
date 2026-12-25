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
    DelayJson(u64, u16, Value),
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
        FakeReply::DelayJson(ms, status, value) => {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            write_http_json(&mut sock, status, &value).await;
        }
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
    status_response_with_started_at(profile_id, ws_url, ws_url.map(|_| 1))
}

pub fn status_response_with_started_at(profile_id: &str, ws_url: Option<&str>, started_at: Option<i64>) -> Value {
    json!({ "profile_id": profile_id, "name": "Fake", "state": if ws_url.is_some() { "running" } else { "stopped" },
            "debug_port": null, "ws_url": ws_url, "keep_open": false, "pid": null, "headless": true, "started_at": started_at })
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
    pub dialog_on_navigate: bool,
    pub never_fire_load_event: bool,
    pub dom_content_only: bool,
    pub iframe_stopped_loading_first: bool,
    pub wait_returns_false: bool,
    pub spa_history_back: bool,
    pub one_shot_console_replay: bool,
    pub radio_fill_returns_unchecked: bool,
    pub stale_old_loader_events_during_nav: bool,
    pub dcl_then_complete_without_load_event: bool,
    pub fail_console_discard: bool,
    pub console_replay_count: usize,
    pub invalid_selector_syntax_error: bool,
    pub select_multiple_missing_option: bool,
    pub text_fill_mismatch: bool,
}

struct FakePageState {
    loaded: bool,
    title: String,
    targets: Vec<(String, String, String)>,
    next_target_num: usize,
    next_loader_num: usize,
    closed_targets: Vec<String>,
    dead_targets: std::collections::HashMap<String, String>,
    fail_close_targets: std::collections::HashSet<String>,
    dialog_open: bool,
    history: Vec<(i64, String)>,
    history_index: usize,
    console_discarded: bool,
    console_replayed_once: bool,
    console_replay_count: usize,
    blank_link_probe_result: Option<Value>,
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
            next_target_num: 2, next_loader_num: 1, closed_targets: Vec::new(),
            dead_targets: std::collections::HashMap::new(),
            fail_close_targets: std::collections::HashSet::new(),
            dialog_open: false,
            history: vec![(1, "https://fake.test/".into())],
            history_index: 0,
            console_discarded: false,
            console_replayed_once: false,
            console_replay_count: options.console_replay_count,
            blank_link_probe_result: None,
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
    pub fn set_history(&self, entries: Vec<(i64, String)>, current_index: usize) {
        let mut st = self.page.lock().unwrap();
        st.history = entries;
        st.history_index = current_index;
    }
    pub fn add_target(&self, tid: &str, title: &str, url: &str) {
        let mut st = self.page.lock().unwrap();
        if !st.targets.iter().any(|(t, _, _)| t == tid) {
            st.targets.push((tid.to_owned(), title.to_owned(), url.to_owned()));
        }
    }
    pub fn set_fail_close_target(&self, tid: &str, fail: bool) {
        let mut st = self.page.lock().unwrap();
        if fail {
            st.fail_close_targets.insert(tid.to_owned());
        } else {
            st.fail_close_targets.remove(tid);
        }
    }
    pub fn set_console_replay_count(&self, count: usize) {
        self.page.lock().unwrap().console_replay_count = count;
    }
    pub fn set_dialog_open(&self, open: bool) {
        self.page.lock().unwrap().dialog_open = open;
    }
    pub fn set_blank_link_probe_result(&self, result: Option<Value>) {
        self.page.lock().unwrap().blank_link_probe_result = result;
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
                if st.fail_close_targets.contains(tid) {
                    return vec![json!({ "id": cmd["id"], "error": { "code": -32000, "message": format!("failed to close target {tid}") }, "sessionId": cmd.get("sessionId") })];
                }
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
            let b_nid = match cmd.pointer("/params/objectId").and_then(Value::as_str) {
                Some("OBJ_SHADOW_FILE") => 99,
                Some("OBJ_REF_FILE") => 77,
                _ => nid,
            };
            vec![ok(json!({ "node": { "nodeId": nid, "backendNodeId": b_nid, "nodeName": "INPUT", "attributes": ["type", "file"] } }))]
        }
        "Page.captureScreenshot" => vec![ok(json!({ "data": "UE5HREFUQQ==" }))],
        "Page.getFrameTree" => vec![ok(json!({ "frameTree": { "frame": { "id": "F1" } } }))],
        "Page.createIsolatedWorld" => vec![ok(json!({ "executionContextId": 77 }))],
        "Page.getNavigationHistory" => {
            let st = page.lock().unwrap();
            let entries: Vec<Value> = st.history.iter().map(|(id, url)| json!({ "id": id, "url": url })).collect();
            vec![ok(json!({ "currentIndex": st.history_index, "entries": entries }))]
        }
        "Page.handleJavaScriptDialog" => {
            page.lock().unwrap().dialog_open = false;
            vec![ok(json!({}))]
        }
        "Page.enable" => {
            let mut out = Vec::new();
            if options.stale_load_event_on_page_enable {
                out.push(json!({ "method": "Page.loadEventFired", "sessionId": sid, "params": { "timestamp": 1.0 } }));
            }
            out.push(ok(json!({})));
            out
        }
        "Runtime.discardConsoleEntries" => {
            if options.fail_console_discard {
                return vec![json!({ "id": cmd["id"], "error": { "code": -32000, "message": "discard console failed" }, "sessionId": cmd.get("sessionId") })];
            }
            page.lock().unwrap().console_discarded = true;
            vec![ok(json!({}))]
        }
        "Runtime.enable" => {
            let mut st = page.lock().unwrap();
            let should_replay = !st.console_discarded && !(options.one_shot_console_replay && st.console_replayed_once);
            if should_replay {
                st.console_replayed_once = true;
                let replay_count = st.console_replay_count;
                if replay_count > 0 {
                    let mut out = Vec::with_capacity(replay_count + 1);
                    for i in 0..replay_count {
                        out.push(json!({
                            "method": "Runtime.consoleAPICalled", "sessionId": sid,
                            "params": { "type": "log", "timestamp": (i + 1) as f64, "args": [{ "type": "string", "value": format!("msg-{i}") }] }
                        }));
                    }
                    out.push(ok(json!({})));
                    out
                } else {
                    vec![
                        json!({ "method": "Runtime.consoleAPICalled", "sessionId": sid, "params": { "type": "log", "timestamp": 5.0, "args": [{ "type": "string", "value": "REPLAYED" }] } }),
                        ok(json!({})),
                    ]
                }
            } else {
                vec![ok(json!({}))]
            }
        }
        "Page.navigateToHistoryEntry" => {
            let (tid, sid_owned) = (sid_to_tid(sid).to_owned(), sid.to_owned());
            let entry_id = cmd.pointer("/params/entryId").and_then(Value::as_i64).unwrap_or(0);
            let target_url = {
                let mut st = page.lock().unwrap();
                let found = st.history.iter().enumerate().find(|(_, (id, _))| *id == entry_id).map(|(i, (_, u))| (i, u.clone()));
                if let Some((idx, ref url)) = found {
                    st.history_index = idx;
                    if let Some(e) = st.targets.iter_mut().find(|(t, _, _)| t == &tid) { e.2 = url.clone(); }
                }
                if !options.spa_history_back && !options.stay_complete_during_nav {
                    st.loaded = false;
                }
                found.map(|(_, u)| u).unwrap_or_default()
            };
            let (page_bg, out_bg, delay) = (page.clone(), out_tx.clone(), options.navigation_delay_ms);
            if options.dialog_on_navigate {
                page.lock().unwrap().dialog_open = true;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_bg.send(json!({
                        "method": "Page.javascriptDialogOpening", "sessionId": sid_owned,
                        "params": { "url": target_url, "message": "Leave page?", "type": "beforeunload", "defaultPrompt": "", "hasBrowserHandler": true }
                    }));
                });
            } else if options.spa_history_back {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "SPA Back".into(); }
                    let _ = out_bg.send(json!({
                        "method": "Page.navigatedWithinDocument", "sessionId": sid_owned,
                        "params": { "frameId": "F1", "url": target_url }
                    }));
                });
            } else if !options.never_fire_load_event {
                tokio::spawn(async move {
                    if options.iframe_stopped_loading_first {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = out_bg.send(json!({ "method": "Page.frameStoppedLoading", "sessionId": sid_owned, "params": { "frameId": "IFRAME_99" } }));
                    }
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "Back".into(); }
                    let _ = out_bg.send(json!({ "method": "Page.frameStoppedLoading", "sessionId": sid_owned, "params": { "frameId": "F1" } }));
                });
            }
            vec![ok(json!({}))]
        }
        "Page.navigate" => {
            let (tid, sid_owned) = (sid_to_tid(sid).to_owned(), sid.to_owned());
            let new_url = cmd.pointer("/params/url").and_then(Value::as_str).unwrap_or("").to_owned();
            let (is_hash_only, loader_id) = {
                let mut st = page.lock().unwrap();
                let cur_url = st.targets.iter().find(|(t, _, _)| t == &tid).map(|(_, _, u)| u.clone()).unwrap_or_default();
                let cur_base = cur_url.split('#').next().unwrap_or("");
                let new_base = new_url.split('#').next().unwrap_or("");
                let hash_only = new_url.contains('#') && cur_base == new_base;
                if !hash_only && !options.stay_complete_during_nav {
                    st.loaded = false;
                }
                if !new_url.is_empty() {
                    if let Some(e) = st.targets.iter_mut().find(|(t, _, _)| t == &tid) { e.2 = new_url.clone(); }
                }
                let lid = format!("L{}", st.next_loader_num);
                st.next_loader_num += 1;
                (hash_only, lid)
            };
            if is_hash_only {
                return vec![ok(json!({ "frameId": "F1" }))];
            }
            let (page_bg, out_bg, delay, lid_bg, url_bg) = (page.clone(), out_tx.clone(), options.navigation_delay_ms, loader_id.clone(), new_url.clone());
            if options.dialog_on_navigate {
                page.lock().unwrap().dialog_open = true;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_bg.send(json!({
                        "method": "Page.javascriptDialogOpening", "sessionId": sid_owned,
                        "params": { "url": url_bg, "message": "Alert on load!", "type": "alert", "defaultPrompt": "", "hasBrowserHandler": true }
                    }));
                });
            } else if options.dcl_then_complete_without_load_event {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_bg.send(json!({ "method": "Page.frameNavigated", "sessionId": sid_owned, "params": { "frame": { "id": "F1", "loaderId": lid_bg, "url": url_bg } } }));
                    let _ = out_bg.send(json!({ "method": "Page.domContentEventFired", "sessionId": sid_owned, "params": { "timestamp": 1.5 } }));
                    tokio::time::sleep(Duration::from_millis(delay.max(80))).await;
                    { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "DCL Complete".into(); }
                });
            } else if options.dom_content_only {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_bg.send(json!({ "method": "Page.frameNavigated", "sessionId": sid_owned, "params": { "frame": { "id": "F1", "loaderId": lid_bg, "url": url_bg } } }));
                    let _ = out_bg.send(json!({ "method": "Page.domContentEventFired", "sessionId": sid_owned, "params": { "timestamp": 1.5 } }));
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "New".into(); }
                        let _ = out_bg.send(json!({ "method": "Page.loadEventFired", "sessionId": sid_owned, "params": { "timestamp": 2.0 } }));
                    }
                });
            } else if !options.never_fire_load_event {
                tokio::spawn(async move {
                    if options.stale_old_loader_events_during_nav {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let _ = out_bg.send(json!({ "method": "Page.frameNavigated", "sessionId": sid_owned, "params": { "frame": { "id": "F1", "loaderId": "L_OLD", "url": "https://fake.test/old" } } }));
                        let _ = out_bg.send(json!({ "method": "Page.lifecycleEvent", "sessionId": sid_owned, "params": { "frameId": "F1", "loaderId": "L_OLD", "name": "load", "timestamp": 1.1 } }));
                        let _ = out_bg.send(json!({ "method": "Page.frameStoppedLoading", "sessionId": sid_owned, "params": { "frameId": "F1" } }));
                        let _ = out_bg.send(json!({ "method": "Page.loadEventFired", "sessionId": sid_owned, "params": { "timestamp": 1.2 } }));
                    }
                    if options.iframe_stopped_loading_first {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = out_bg.send(json!({ "method": "Page.frameStoppedLoading", "sessionId": sid_owned, "params": { "frameId": "IFRAME_99" } }));
                    }
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    { let mut st = page_bg.lock().unwrap(); st.loaded = true; st.title = "New".into(); }
                    let _ = out_bg.send(json!({ "method": "Page.frameNavigated", "sessionId": sid_owned, "params": { "frame": { "id": "F1", "loaderId": lid_bg, "url": url_bg } } }));
                    let _ = out_bg.send(json!({ "method": "Page.loadEventFired", "sessionId": sid_owned, "params": { "timestamp": 2.0 } }));
                });
            }
            vec![ok(json!({ "frameId": "F1", "loaderId": loader_id }))]
        }
        "Runtime.evaluate" => {
            let expr = cmd.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
            if page.lock().unwrap().dialog_open { return Vec::new(); }
            if expr.contains("querySelector(sel)") && options.hang_wait_checks { return Vec::new(); }
            if expr.contains("querySelectorDeep(sel)") && options.wait_returns_false {
                return vec![ok(json!({ "result": { "type": "boolean", "value": false } }))];
            }
            if options.invalid_selector_syntax_error && expr.contains("[unclosed") {
                if expr.contains("SyntaxError") {
                    return vec![ok(json!({
                        "exceptionDetails": {
                            "text": "Uncaught",
                            "exception": { "description": "SyntaxError: Failed to execute 'querySelector' on 'Document': '[unclosed' is not a valid selector." }
                        }
                    }))];
                }
                return vec![ok(json!({ "result": { "type": "boolean", "value": false } }))];
            }
            if options.select_multiple_missing_option && expr.contains("findOpt") {
                let val = if expr.contains("el.multiple && missing.length") {
                    json!({ "found": true, "isSelect": true, "missing": ["C"], "matchedValues": [], "available": [{ "value": "A", "label": "A" }, { "value": "B", "label": "B" }] })
                } else {
                    json!({ "found": true, "isSelect": true, "matchedValues": ["B"], "matchedLabels": ["B"] })
                };
                return vec![ok(json!({ "result": { "type": "object", "value": val } }))];
            }
            if expr.contains("__adbFieldInspect") {
                let val = if options.radio_fill_returns_unchecked {
                    json!({ "found": true, "kind": "radio", "matched": true, "alreadyChecked": false, "rect": { "left": 10.0, "top": 10.0, "width": 20.0, "height": 20.0 }, "radioValue": "0" })
                } else if options.text_fill_mismatch {
                    json!({ "found": true, "kind": "text", "currentValue": "", "rect": { "left": 10.0, "top": 10.0, "width": 120.0, "height": 30.0 } })
                } else {
                    json!({ "found": true, "kind": "text", "currentValue": "", "rect": { "left": 10.0, "top": 10.0, "width": 120.0, "height": 30.0 } })
                };
                return vec![ok(json!({ "result": { "type": "object", "value": val } }))];
            }
            if expr.contains("__adbFieldVerify") {
                let val = if options.radio_fill_returns_unchecked {
                    json!({ "ok": false, "checked": false, "value": "0", "error": "radio input is not checked" })
                } else if options.text_fill_mismatch {
                    json!({ "ok": false, "mismatch": true, "expected_len": 4, "actual_len": 0, "error": "field value mismatch (expected_len=4, actual_len=0)" })
                } else {
                    json!({ "ok": true, "checked": true, "value": "ok" })
                };
                return vec![ok(json!({ "result": { "type": "object", "value": val } }))];
            }
            if cmd.pointer("/params/returnByValue").and_then(Value::as_bool) == Some(false) {
                let obj_id = if options.shadow_only_file_input && expr.contains("input[type=\\\"file\\\"]") {
                    "OBJ_SHADOW_FILE"
                } else if expr.contains("\"ref\"") {
                    "OBJ_REF_FILE"
                } else {
                    "OBJ_FILE_NODE"
                };
                return vec![ok(json!({ "result": { "type": "object", "objectId": obj_id } }))];
            }
            if expr.contains("querySelectorAllDeep") && expr.contains(".length") {
                return vec![ok(json!({ "result": { "type": "number", "value": 1 } }))];
            }
            let st = page.lock().unwrap();
            if expr.contains("findAnchor") {
                let value = st.blank_link_probe_result.clone().unwrap_or_else(|| json!({ "intercept": false }));
                return vec![ok(json!({ "result": { "type": "object", "value": value } }))];
            }
            let cur_url = st.targets.iter().find(|(t, _, _)| t == sid_to_tid(sid)).map_or("https://fake.test/", |(_, _, u)| u.as_str());
            let value = if expr == "document.readyState" { json!(if st.loaded { "complete" } else { "loading" }) }
                else if expr.contains("globalThis.__adbRefs") && expr.contains("refsCount") {
                    let start_id = expr
                        .trim_end()
                        .rsplit_once(")(")
                        .and_then(|(_, tail)| tail.strip_suffix(')'))
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(1);
                    let next_id = start_id.saturating_add(1);
                    json!({
                        "url": cur_url,
                        "title": st.title,
                        "refsCount": 1,
                        "nextRefId": next_id,
                        "snapshot": format!("Page: {}\nURL: {}\n---\n- button \"OK\" [ref=e{start_id}]", st.title, cur_url)
                    })
                }
                else if expr.contains("window.location.href") { json!({ "url": cur_url, "title": st.title }) }
                else if expr.contains("isSelect: true") { json!({ "found": true, "isSelect": true, "matchedValues": ["A"], "matchedLabels": ["A"] }) }
                else if expr.contains("mode: 'into_view'") { json!({ "found": true, "mode": "window", "scroll_x": 0, "scroll_y": 600 }) }
                else if expr.contains("const rect = getViewportRect(el)") { json!({ "found": true, "visible": true, "left": 60.0, "top": 80.0, "width": 80.0, "height": 40.0, "x": 100.0, "y": 100.0, "tag": "button" }) }
                else { json!(true) };
            vec![ok(json!({ "result": { "type": "object", "value": value } }))]
        }
        _ => vec![ok(json!({}))],
    }
}
