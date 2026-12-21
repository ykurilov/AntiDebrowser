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

// ============================================================================
// Fake local API (`agent-runtime.json` + loopback HTTP)
// ============================================================================

/// What the fake local API does with a request.
pub enum FakeReply {
    Json(u16, Value),
    /// Never answers.
    Hang,
    /// Drops the connection without any response bytes.
    Drop,
}

type Handler = dyn Fn(&str, &Value) -> FakeReply + Send + Sync;

/// Fake AntiDebrowser local API. The handler receives `"<METHOD> <path>"` and the JSON body.
/// `GET /v1/health` and `GET /v1/pacing` are answered automatically and never recorded.
pub struct FakeLocalApi {
    pub data_dir: PathBuf,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    #[allow(dead_code)]
    pacing: Arc<Mutex<PacingConfig>>,
}

impl FakeLocalApi {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static,
    {
        Self::start_with_options(
            None,
            PacingConfig {
                default_mode: PacingMode::Fast,
                domain_rules: Vec::new(),
            },
            handler,
        )
        .await
    }

    pub async fn start_with_default<F>(
        default_agent_profile_id: Option<String>,
        handler: F,
    ) -> Self
    where
        F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static,
    {
        Self::start_with_options(
            default_agent_profile_id,
            PacingConfig {
                default_mode: PacingMode::Fast,
                domain_rules: Vec::new(),
            },
            handler,
        )
        .await
    }

    pub async fn start_with_pacing<F>(pacing_config: PacingConfig, handler: F) -> Self
    where
        F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static,
    {
        Self::start_with_options(None, pacing_config, handler).await
    }

    async fn start_with_options<F>(
        default_agent_profile_id: Option<String>,
        pacing_config: PacingConfig,
        handler: F,
    ) -> Self
    where
        F: Fn(&str, &Value) -> FakeReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind fake api");
        let port = listener.local_addr().expect("addr").port();
        let data_dir = std::env::temp_dir().join(format!(
            "antidebrowser-mcp-fake-api-{}",
            uuid::Uuid::new_v4()
        ));
        write_runtime_descriptor(
            &data_dir,
            &RuntimeDescriptor {
                protocol: 1,
                app_version: "test".to_owned(),
                generation: "g".repeat(64),
                nonce: "n".repeat(64),
                port,
                pid: std::process::id(),
                started_at: 0,
                readiness: "ready".to_owned(),
            },
        )
        .expect("write descriptor");

        let requests = Arc::new(Mutex::new(Vec::new()));
        let pacing = Arc::new(Mutex::new(pacing_config));
        let handler: Arc<Handler> = Arc::new(handler);
        let recorded = requests.clone();
        let pacing_bg = pacing.clone();
        let default_id = Arc::new(default_agent_profile_id);
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let handler = handler.clone();
                let recorded = recorded.clone();
                let default_id = default_id.clone();
                let pacing_bg = pacing_bg.clone();
                tokio::spawn(serve_http(sock, handler, recorded, default_id, pacing_bg));
            }
        });

        Self {
            data_dir,
            requests,
            pacing,
        }
    }

    #[allow(dead_code)]
    pub fn set_pacing(&self, config: PacingConfig) {
        *self.pacing.lock().unwrap() = config;
    }

    /// Recorded non-health requests as `("<METHOD> <path>", body)`.
    pub fn requests(&self) -> Vec<(String, Value)> {
        self.requests.lock().unwrap().clone()
    }

    pub fn count(&self, route: &str) -> usize {
        self.requests().iter().filter(|(r, _)| r == route).count()
    }
}

impl Drop for FakeLocalApi {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

async fn serve_http(
    mut sock: TcpStream,
    handler: Arc<Handler>,
    recorded: Arc<Mutex<Vec<(String, Value)>>>,
    default_agent_profile_id: Arc<Option<String>>,
    pacing: Arc<Mutex<PacingConfig>>,
) {
    let Some((route, body)) = read_http_request(&mut sock).await else {
        return;
    };
    if route == "GET /v1/health" {
        let pacing_val = serde_json::to_value(pacing.lock().unwrap().clone()).unwrap_or(json!({}));
        let health = json!({
            "ok": true,
            "app_version": "test",
            "pid": 1,
            "generation": "g",
            "active_profiles": 0,
            "default_agent_profile_id": default_agent_profile_id.as_ref(),
            "pacing": pacing_val,
        });
        write_http_json(&mut sock, 200, &health).await;
        return;
    }
    if route == "GET /v1/pacing" {
        let pacing_val = serde_json::to_value(pacing.lock().unwrap().clone()).unwrap_or(json!({}));
        write_http_json(&mut sock, 200, &pacing_val).await;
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
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("").to_owned();
    let json_body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Some((format!("{method} {path}"), json_body))
}

async fn write_http_json(sock: &mut TcpStream, status: u16, body: &Value) {
    let text = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.flush().await;
}

/// JSON of a stopped profile as returned by `POST /v1/profiles`.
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
    json!({
        "profile_id": profile_id, "name": "Fake", "debug_port": null, "ws_url": ws_url,
        "already_open": already_open, "owned_by_connection": owned, "keep_open": false,
        "headless": true, "started_at": started_at
    })
}

pub fn status_response(profile_id: &str, ws_url: Option<&str>) -> Value {
    json!({
        "profile_id": profile_id, "name": "Fake",
        "state": if ws_url.is_some() { "running" } else { "stopped" },
        "debug_port": null, "ws_url": ws_url, "keep_open": false, "pid": null, "headless": true
    })
}

pub fn close_response(profile_id: &str, closed: bool, instance_changed: bool) -> Value {
    json!({
        "profile_id": profile_id, "closed": closed, "kept_open": false,
        "keep_open": false, "instance_changed": instance_changed
    })
}

// ============================================================================
// Fake Chromium CDP endpoint (browser-level WebSocket, one page target)
// ============================================================================

/// Behaviour switches for [`FakeCdp`].
#[derive(Clone, Copy, Default)]
pub struct FakeCdpOptions {
    /// Emits a leftover `Page.loadEventFired` for the page session before answering `Page.enable`.
    pub stale_load_event_on_page_enable: bool,
    /// Delay before the page "finishes loading" after `Page.navigate`.
    pub navigation_delay_ms: u64,
    /// Never answers `Runtime.evaluate` calls of `browser_wait_for` checks.
    pub hang_wait_checks: bool,
}

struct FakePageState {
    loaded: bool,
    title: String,
    targets: Vec<(String, String, String)>,
    next_target_num: usize,
    closed_targets: Vec<String>,
}

/// Minimal fake CDP endpoint with an initial page target `T1` attached as session `S1`,
/// plus dynamic `Target.createTarget` / `Target.closeTarget` and event injection for unit tests.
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
        let port = listener.local_addr().expect("addr").port();
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/fake-{}", uuid::Uuid::new_v4());
        let methods = Arc::new(Mutex::new(Vec::new()));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let drop_all = Arc::new(Notify::new());
        let (event_tx, _) = tokio::sync::broadcast::channel::<Value>(2048);
        let page = Arc::new(Mutex::new(FakePageState {
            loaded: true,
            title: "Old".to_owned(),
            targets: vec![(
                "T1".to_owned(),
                "Fake".to_owned(),
                "https://fake.test/".to_owned(),
            )],
            next_target_num: 2,
            closed_targets: Vec::new(),
        }));

        let (m, cmds, c, d, p, ev_tx) = (
            methods.clone(),
            commands.clone(),
            connections.clone(),
            drop_all.clone(),
            page.clone(),
            event_tx.clone(),
        );
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let Ok(ws) = tokio_tungstenite::accept_async(sock).await else {
                    continue;
                };
                c.fetch_add(1, Ordering::SeqCst);
                let ev_rx = ev_tx.subscribe();
                tokio::spawn(serve_cdp(
                    ws,
                    options,
                    m.clone(),
                    cmds.clone(),
                    d.clone(),
                    p.clone(),
                    ev_rx,
                ));
            }
        });

        Self {
            ws_url,
            methods,
            commands,
            page,
            connections,
            drop_all,
            event_tx,
        }
    }

    pub fn methods(&self) -> Vec<String> {
        self.methods.lock().unwrap().clone()
    }

    pub fn commands(&self) -> Vec<Value> {
        self.commands.lock().unwrap().clone()
    }

    pub fn closed_targets(&self) -> Vec<String> {
        self.page.lock().unwrap().closed_targets.clone()
    }

    pub fn emit_event(&self, event: Value) {
        let _ = self.event_tx.send(event);
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Abruptly closes every open WebSocket (simulates a browser restart or crash).
    pub fn drop_connections(&self) {
        self.drop_all.notify_waiters();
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
            ev_res = event_rx.recv() => {
                match ev_res {
                    Ok(ev) => {
                        if tx.send(Message::Text(ev.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
            Some(msg) = out_rx.recv() => {
                if tx.send(Message::Text(msg.to_string().into())).await.is_err() {
                    return;
                }
            }
            frame = rx.next() => {
                let Some(Ok(Message::Text(text))) = frame else { return };
                let Ok(cmd) = serde_json::from_str::<Value>(text.as_ref()) else { continue };
                let method = cmd["method"].as_str().unwrap_or("").to_owned();
                methods.lock().unwrap().push(method.clone());
                commands.lock().unwrap().push(cmd.clone());
                for reply in fake_cdp_replies(&cmd, &method, options, &page, &out_tx) {
                    if tx.send(Message::Text(reply.to_string().into())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn fake_cdp_replies(
    cmd: &Value,
    method: &str,
    options: FakeCdpOptions,
    page: &Arc<Mutex<FakePageState>>,
    out_tx: &tokio::sync::mpsc::UnboundedSender<Value>,
) -> Vec<Value> {
    let id = cmd["id"].clone();
    let ok = |result: Value| json!({ "id": id, "result": result, "sessionId": cmd.get("sessionId") });
    match method {
        "Target.getTargets" => {
            let st = page.lock().unwrap();
            let infos: Vec<Value> = st
                .targets
                .iter()
                .map(|(tid, title, url)| {
                    json!({
                        "targetId": tid,
                        "type": "page",
                        "title": title,
                        "url": url,
                    })
                })
                .collect();
            vec![ok(json!({ "targetInfos": infos }))]
        }
        "Target.createTarget" => {
            let url = cmd
                .pointer("/params/url")
                .and_then(Value::as_str)
                .unwrap_or("about:blank")
                .to_owned();
            let mut st = page.lock().unwrap();
            let tid = format!("T{}", st.next_target_num);
            st.next_target_num += 1;
            st.targets.push((tid.clone(), "New Tab".to_owned(), url));
            vec![ok(json!({ "targetId": tid }))]
        }
        "Target.closeTarget" => {
            if let Some(tid) = cmd.pointer("/params/targetId").and_then(Value::as_str) {
                let mut st = page.lock().unwrap();
                st.closed_targets.push(tid.to_owned());
                st.targets.retain(|(id, _, _)| id != tid);
            }
            vec![ok(json!({ "success": true }))]
        }
        "Target.attachToTarget" => {
            let tid = cmd
                .pointer("/params/targetId")
                .and_then(Value::as_str)
                .unwrap_or("T1");
            let sid = if tid == "T1" {
                "S1".to_owned()
            } else {
                format!("S_{tid}")
            };
            vec![ok(json!({ "sessionId": sid }))]
        }
        "DOM.getDocument" => vec![ok(json!({ "root": { "nodeId": 1 } }))],
        "DOM.querySelector" => vec![ok(json!({ "nodeId": 42 }))],
        "DOM.querySelectorAll" => vec![ok(json!({ "nodeIds": [42] }))],
        "DOM.describeNode" => vec![ok(json!({
            "node": {
                "nodeId": 42,
                "nodeName": "INPUT",
                "attributes": ["type", "file"]
            }
        }))],
        "DOM.setFileInputFiles" => vec![ok(json!({}))],
        // "PNGDATA" in base64.
        "Page.captureScreenshot" => vec![ok(json!({ "data": "UE5HREFUQQ==" }))],
        "Page.enable" => {
            let mut out = Vec::new();
            let sid = cmd
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or("S1");
            if options.stale_load_event_on_page_enable {
                out.push(json!({ "method": "Page.loadEventFired", "sessionId": sid, "params": { "timestamp": 1.0 } }));
            }
            out.push(ok(json!({})));
            out
        }
        "Runtime.enable" => {
            let sid = cmd
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or("S1");
            vec![
                // V8 replays stored console messages when Runtime is enabled.
                json!({ "method": "Runtime.consoleAPICalled", "sessionId": sid, "params": {
                    "type": "log", "timestamp": 5.0, "args": [{ "type": "string", "value": "REPLAYED" }]
                }}),
                ok(json!({})),
            ]
        }
        "Page.navigate" => {
            let nav_url = cmd
                .pointer("/params/url")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let sid = cmd
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or("S1")
                .to_owned();
            let target_id = if sid == "S1" {
                "T1".to_owned()
            } else {
                sid.strip_prefix("S_").unwrap_or("T1").to_owned()
            };
            {
                let mut st = page.lock().unwrap();
                st.loaded = false;
                if let Some(ref u) = nav_url {
                    if let Some(entry) = st.targets.iter_mut().find(|(tid, _, _)| tid == &target_id)
                    {
                        entry.2 = u.clone();
                    }
                }
            }
            let page = page.clone();
            let out_tx = out_tx.clone();
            let delay = options.navigation_delay_ms;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                {
                    let mut st = page.lock().unwrap();
                    st.loaded = true;
                    st.title = "New".to_owned();
                }
                let _ = out_tx.send(json!({ "method": "Page.loadEventFired", "sessionId": sid, "params": { "timestamp": 2.0 } }));
            });
            vec![ok(json!({ "frameId": "F1", "loaderId": "L1" }))]
        }
        "Runtime.evaluate" => {
            let expr = cmd.pointer("/params/expression").and_then(Value::as_str).unwrap_or("");
            let sid = cmd.get("sessionId").and_then(Value::as_str).unwrap_or("S1");
            let target_id = if sid == "S1" {
                "T1"
            } else {
                sid.strip_prefix("S_").unwrap_or("T1")
            };
            let st = page.lock().unwrap();
            if expr.contains("querySelector(sel)") && options.hang_wait_checks {
                return Vec::new();
            }
            let cur_url = st
                .targets
                .iter()
                .find(|(tid, _, _)| tid == target_id)
                .map(|(_, _, u)| u.as_str())
                .unwrap_or("https://fake.test/");
            let value = if expr == "document.readyState" {
                json!(if st.loaded { "complete" } else { "loading" })
            } else if expr.contains("window.location.href") {
                json!({ "url": cur_url, "title": st.title })
            } else if expr.contains("getBoundingClientRect") {
                json!({ "found": true, "visible": true, "x": 100.0, "y": 100.0, "tag": "button" })
            } else {
                json!(true)
            };
            vec![ok(json!({ "result": { "type": "object", "value": value } }))]
        }
        _ => vec![ok(json!({}))],
    }
}
