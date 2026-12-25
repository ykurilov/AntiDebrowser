//! Live end-to-end integration tests running against a real Chromium / Chrome for Testing binary:
//! 1. Cross-profile isolation (`document.cookie` + `localStorage`) and graceful restart persistence.
//! 2. Chromium -> Rust Proxy Relay -> authenticated SOCKS5 (`[0x05, 0x01, 0x02]` no downgrade +
//!    RFC 1929) + macOS `argv` hygiene + `Default/Preferences` WebRTC + live CDP attestation.
//! 3. `focus_profile` recreating a window at 0 tabs + external `Cmd+Q` (`Browser.close`) detection.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use antidebrowser_core::cdp::{fetch_cdp_version, graceful_browser_close, CdpError};
use antidebrowser_core::launcher::{LaunchOptions, Launcher};
use antidebrowser_core::models::{
    AppSettings, CloseCleanupPolicy, ProfileCreateInput, ProfileLifecycleState, ProfileUpdateInput,
    ProxyScheme, ProxySpec, RedactedString,
};
use antidebrowser_core::process_macos::{find_profile_dir_holders, send_sigkill};
use antidebrowser_core::profile_id::resolve_profile_dir;
use antidebrowser_core::runtime::{discover_runtimes, is_forbidden_runtime_path};
use antidebrowser_core::session_restore::read_saved_session;
use antidebrowser_core::store::Store;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(any(target_os = "macos", target_os = "windows"))]
use antidebrowser_core::process_macos::inspect_process;

struct LiveTestGuard {
    data_dir: PathBuf,
    cancel_tokens: Vec<CancellationToken>,
    profile_ids: Vec<String>,
}

impl LiveTestGuard {
    fn new(prefix: &str) -> Self {
        let data_dir = std::env::temp_dir().join(format!("antidebrowser_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&data_dir).unwrap();
        Self { data_dir, cancel_tokens: Vec::new(), profile_ids: Vec::new() }
    }
    fn path(&self) -> &Path { &self.data_dir }
    fn register_cancel(&mut self, t: CancellationToken) { self.cancel_tokens.push(t); }
    fn register_profile(&mut self, id: impl Into<String>) { self.profile_ids.push(id.into()); }
}

impl Drop for LiveTestGuard {
    fn drop(&mut self) {
        for t in &self.cancel_tokens { t.cancel(); }
        let root = self.data_dir.join("profiles");
        for id in &self.profile_ids {
            if let Ok(dir) = resolve_profile_dir(&root, id) {
                for h in find_profile_dir_holders(&dir).unwrap_or_default() { let _ = send_sigkill(h.pid); }
            }
        }
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

fn setup_store_and_launcher(guard: &LiveTestGuard) -> (Arc<Store>, Launcher) {
    // Allow mock keychain & deterministic test vault key when live_e2e runs headless over SSH on iMac.
    std::env::set_var("ANTIDEBROWSER_ALLOW_MOCK_KEYCHAIN", "1");
    std::env::set_var("ANTIDEBROWSER_VAULT_TEST_KEY", "antidebrowser-live-e2e-test-vault-key");
    let rt = discover_runtimes(guard.path(), None)
        .into_iter()
        .find(|r| !is_forbidden_runtime_path(Path::new(&r.executable_path)))
        .expect("Chromium / Chrome for Testing runtime required for live_e2e tests");
    assert!(!rt.executable_path.to_lowercase().contains("aliasmode"));
    let store = Arc::new(Store::open(&guard.path().join("antidebrowser.sqlite")).unwrap());
    store.save_settings(&AppSettings { active_runtime_id: Some(rt.id), data_dir: guard.path().to_string_lossy().into_owned(), ..Default::default() }).unwrap();
    let launcher = Launcher::new(store.clone(), guard.path().to_path_buf());
    (store, launcher)
}

fn headless_opts() -> LaunchOptions {
    LaunchOptions { headless: true, automation_client: true, sync_geoip: false, ..Default::default() }
}

async fn start_test_http_server(cancel: CancellationToken) -> (u16, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                acc = l.accept() => {
                    let Ok((mut s, _)) = acc else { break };
                    tokio::spawn(async move {
                        let (mut buf, mut chunk, dl) = (Vec::with_capacity(4096), [0u8; 2048], Instant::now() + Duration::from_secs(5));
                        while let Ok(Ok(n)) = tokio::time::timeout(dl.saturating_duration_since(Instant::now()), s.read(&mut chunk)).await {
                            if n == 0 { break; }
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16384 { break; }
                        }
                        let path = String::from_utf8_lossy(&buf).lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_owned();
                        let (extra, body) = if path.starts_with("/set-cookie") {
                            ("Set-Cookie: adb_session=secret_a; Path=/; Max-Age=3600\r\n", "<!doctype html><html><body>COOKIE_SET_OK</body></html>")
                        } else if path.starts_with("/whoami") {
                            ("", "<!doctype html><html><body>WHOAMI_SOCKS5_OK_200</body></html>")
                        } else {
                            ("", "<!doctype html><html><body>ISOLATION_PAGE_OK</body></html>")
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.shutdown().await;
                    });
                }
            }
        }
    });
    (port, handle)
}

#[derive(Clone)]
struct MockSocks5Stats {
    auth_tunneled: Arc<AtomicUsize>,
    saw_downgrade: Arc<AtomicBool>,
    saw_bad_creds: Arc<AtomicBool>,
}

async fn handle_mock_socks5_conn(mut s: TcpStream, exp_u: &[u8], exp_p: &[u8], host: &str, target_port: u16, st: MockSocks5Stats) -> io::Result<()> {
    let mut head = [0u8; 2]; s.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    if head[0] != 0x05 || head[1] == 0 {
        st.saw_downgrade.store(true, Ordering::SeqCst);
        return s.write_all(&[0x05, 0xFF]).await;
    }
    s.read_exact(&mut methods).await?;
    if methods != [0x02] {
        st.saw_downgrade.store(true, Ordering::SeqCst);
        return s.write_all(&[0x05, 0xFF]).await;
    }
    s.write_all(&[0x05, 0x02]).await?;

    let mut auth = [0u8; 2]; s.read_exact(&mut auth).await?;
    let mut u = vec![0u8; auth[1] as usize]; s.read_exact(&mut u).await?;
    let mut pl = [0u8; 1]; s.read_exact(&mut pl).await?;
    let mut p = vec![0u8; pl[0] as usize]; s.read_exact(&mut p).await?;
    if auth[0] != 0x01 || u != exp_u || p != exp_p {
        st.saw_bad_creds.store(true, Ordering::SeqCst);
        return s.write_all(&[0x01, 0x01]).await;
    }
    s.write_all(&[0x01, 0x00]).await?;

    let mut rh = [0u8; 4]; s.read_exact(&mut rh).await?;
    if rh[0] != 0x05 || rh[1] != 0x01 { return s.write_all(&[0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0]).await; }
    let dest_host = match rh[3] {
        0x01 => { let mut b = [0u8; 4]; s.read_exact(&mut b).await?; Ipv4Addr::from(b).to_string() }
        0x03 => { let mut l = [0u8; 1]; s.read_exact(&mut l).await?; let mut d = vec![0u8; l[0] as usize]; s.read_exact(&mut d).await?; String::from_utf8_lossy(&d).into_owned() }
        0x04 => { let mut b = [0u8; 16]; s.read_exact(&mut b).await?; Ipv6Addr::from(b).to_string() }
        _ => return s.write_all(&[0x05, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]).await,
    };
    let mut pb = [0u8; 2]; s.read_exact(&mut pb).await?;
    if !(dest_host.eq_ignore_ascii_case(host) || dest_host == "127.0.0.1") || u16::from_be_bytes(pb) != target_port {
        return s.write_all(&[0x05, 0x02, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
    let Ok(mut up) = TcpStream::connect(("127.0.0.1", target_port)).await else {
        return s.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    st.auth_tunneled.fetch_add(1, Ordering::SeqCst);
    s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (target_port >> 8) as u8, (target_port & 0xFF) as u8]).await?;
    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
    Ok(())
}

async fn start_strict_mock_socks5(user: &'static str, pass: &'static str, host: &'static str, target_port: u16, cancel: CancellationToken) -> (u16, MockSocks5Stats, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let stats = MockSocks5Stats { auth_tunneled: Arc::new(AtomicUsize::new(0)), saw_downgrade: Arc::new(AtomicBool::new(false)), saw_bad_creds: Arc::new(AtomicBool::new(false)) };
    let bg = stats.clone();
    let h = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                acc = l.accept() => {
                    let Ok((sock, _)) = acc else { break };
                    let s = bg.clone();
                    tokio::spawn(async move { let _ = handle_mock_socks5_conn(sock, user.as_bytes(), pass.as_bytes(), host, target_port, s).await; });
                }
            }
        }
    });
    (port, stats, h)
}

struct CdpTestClient { ws: WebSocketStream<MaybeTlsStream<TcpStream>>, next_id: u64 }

impl CdpTestClient {
    async fn connect(port: u16) -> Result<Self, CdpError> {
        let ver = fetch_cdp_version(port, Duration::from_secs(5)).await?;
        let (ws, _) = connect_async(&ver.web_socket_debugger_url).await.map_err(|e| CdpError::WebSocket(e.to_string()))?;
        Ok(Self { ws, next_id: 1 })
    }
    async fn rpc(&mut self, method: &str, params: Value, sid: Option<&str>) -> Result<Value, CdpError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut p = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = sid { p["sessionId"] = Value::String(s.into()); }
        self.ws.send(Message::Text(p.to_string().into())).await.map_err(|e| CdpError::WebSocket(e.to_string()))?;
        let dl = Instant::now() + Duration::from_secs(15);
        loop {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() { return Err(CdpError::Timeout(method.into())); }
            match tokio::time::timeout(rem, self.ws.next()).await.map_err(|_| CdpError::Timeout(method.into()))? {
                Some(Ok(Message::Text(txt))) => {
                    let v: Value = serde_json::from_str(txt.as_ref())?;
                    if v.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = v.get("error") { return Err(CdpError::Protocol { method: method.into(), message: err.to_string() }); }
                        return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(CdpError::WebSocket(e.to_string())),
                None => return Err(CdpError::WebSocket("CDP WebSocket closed".into())),
            }
        }
    }
}

async fn cdp_navigate_and_eval(port: u16, url: &str, marker: &str, js: &str) -> Result<Value, CdpError> {
    let mut cdp = CdpTestClient::connect(port).await?;
    let tid = cdp.rpc("Target.createTarget", json!({ "url": "about:blank", "background": true }), None).await?["targetId"]
        .as_str().ok_or_else(|| CdpError::InvalidResponse("missing targetId".into()))?.to_owned();
    let res: Result<Value, CdpError> = async {
        let sid = cdp.rpc("Target.attachToTarget", json!({ "targetId": tid, "flatten": true }), None).await?["sessionId"]
            .as_str().ok_or_else(|| CdpError::InvalidResponse("missing sessionId".into()))?.to_owned();
        cdp.rpc("Page.enable", json!({}), Some(&sid)).await?;
        cdp.rpc("Page.navigate", json!({ "url": url }), Some(&sid)).await?;
        let mut loaded = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let chk = cdp.rpc("Runtime.evaluate", json!({ "expression": "({ ready: document.readyState, text: document.body ? document.body.innerText : '' })", "returnByValue": true }), Some(&sid)).await?;
            if chk.pointer("/result/value/ready").and_then(Value::as_str) == Some("complete")
                && chk.pointer("/result/value/text").and_then(Value::as_str).unwrap_or("").contains(marker)
            {
                loaded = true;
                break;
            }
        }
        if !loaded { return Err(CdpError::Timeout(format!("page '{url}' missing '{marker}'"))); }
        let eval = cdp.rpc("Runtime.evaluate", json!({ "expression": js, "awaitPromise": true, "returnByValue": true }), Some(&sid)).await?;
        if let Some(exc) = eval.get("exceptionDetails") {
            return Err(CdpError::Protocol { method: "Runtime.evaluate".into(), message: exc.to_string() });
        }
        Ok(eval.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }.await;
    let _ = cdp.rpc("Target.closeTarget", json!({ "targetId": tid }), None).await;
    res
}

fn contains_private_ipv4(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_digit() && c != '.').filter(|t| !t.is_empty()).any(|tok| {
        tok.parse::<Ipv4Addr>().is_ok_and(|ip| {
            let [a, b, _, _] = ip.octets();
            a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b))
        })
    })
}

fn page_target_ids(val: &Value) -> Vec<String> {
    val.get("targetInfos").and_then(Value::as_array)
        .map(|a| a.iter().filter(|t| t.get("type").and_then(Value::as_str) == Some("page")).filter_map(|t| t.get("targetId")?.as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn live_e2e_profile_isolation_and_session_persistence() {
    let mut guard = LiveTestGuard::new("e2e_isolation");
    let http_cancel = CancellationToken::new();
    guard.register_cancel(http_cancel.clone());
    let (http_port, http_srv) = start_test_http_server(http_cancel.clone()).await;
    let (store, launcher) = setup_store_and_launcher(&guard);

    let pa = store.create_profile(ProfileCreateInput { id: Some("p_e2e_iso_a".into()), name: "E2E Iso A".into(), ..Default::default() }, 136, 8).unwrap();
    let pb = store.create_profile(ProfileCreateInput { id: Some("p_e2e_iso_b".into()), name: "E2E Iso B".into(), ..Default::default() }, 136, 8).unwrap();
    guard.register_profile(&pa.id);
    guard.register_profile(&pb.id);

    let (dir_a, dir_b) = (resolve_profile_dir(&launcher.profiles_root(), &pa.id).unwrap(), resolve_profile_dir(&launcher.profiles_root(), &pb.id).unwrap());
    assert_ne!(dir_a, dir_b);

    let la = launcher.start_profile(&pa.id, headless_opts()).await.unwrap();
    let lb = launcher.start_profile(&pb.id, headless_opts()).await.unwrap();
    let (port_a, port_b) = (la.runtime.debug_port.unwrap(), lb.runtime.debug_port.unwrap());
    assert!(port_a != port_b && la.runtime.pid != lb.runtime.pid);

    let (set_url, read_url) = (format!("http://127.0.0.1:{http_port}/set-cookie"), format!("http://127.0.0.1:{http_port}/read"));
    let sa = cdp_navigate_and_eval(port_a, &set_url, "COOKIE_SET_OK", r#"(() => { localStorage.setItem("token", "alpha-123"); return { cookie: document.cookie, token: localStorage.getItem("token") }; })()"#).await.unwrap();
    assert!(sa["cookie"].as_str().unwrap_or("").contains("adb_session=secret_a") && sa["token"].as_str() == Some("alpha-123"));

    let sb = cdp_navigate_and_eval(port_b, &read_url, "ISOLATION_PAGE_OK", r#"({ cookie: document.cookie, token: localStorage.getItem("token") })"#).await.unwrap();
    assert!(sb["cookie"].as_str() == Some("") && sb["token"].is_null());

    assert!(launcher.stop_profile(&pa.id, false).await.unwrap().closed);
    launcher.wait_for_cache_clear(&pa.id).await;
    let port_a2 = launcher.start_profile(&pa.id, headless_opts()).await.unwrap().runtime.debug_port.unwrap();
    let sa2 = cdp_navigate_and_eval(port_a2, &read_url, "ISOLATION_PAGE_OK", r#"({ cookie: document.cookie, token: localStorage.getItem("token") })"#).await.unwrap();
    assert!(sa2["cookie"].as_str().unwrap_or("").contains("adb_session=secret_a") && sa2["token"].as_str() == Some("alpha-123"));

    launcher.stop_all_graceful().await;
    launcher.wait_for_cache_clear(&pa.id).await;
    launcher.wait_for_cache_clear(&pb.id).await;
    assert!(find_profile_dir_holders(&dir_a).unwrap_or_default().is_empty() && find_profile_dir_holders(&dir_b).unwrap_or_default().is_empty());
    http_cancel.cancel();
    http_srv.abort();
}

#[tokio::test]
async fn live_e2e_socks5_relay_argv_hygiene_and_webrtc_attestation() {
    let mut guard = LiveTestGuard::new("e2e_socks5");
    let (http_cancel, socks_cancel) = (CancellationToken::new(), CancellationToken::new());
    guard.register_cancel(http_cancel.clone());
    guard.register_cancel(socks_cancel.clone());
    let (http_port, http_srv) = start_test_http_server(http_cancel.clone()).await;
    let (socks_port, stats, socks_srv) = start_strict_mock_socks5("socks_user", "s3cr3t:p@ss", "test.antidebrowser.local", http_port, socks_cancel.clone()).await;

    let (store, launcher) = setup_store_and_launcher(&guard);
    let ps = store.create_profile(ProfileCreateInput {
        id: Some("p_e2e_socks5".into()), name: "E2E SOCKS5 Relay".into(),
        proxy: Some(ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: socks_port, username: "socks_user".into(), password: RedactedString::new("s3cr3t:p@ss"), has_password: true }),
        ..Default::default()
    }, 136, 8).unwrap();
    guard.register_profile(&ps.id);

    let ls = launcher.start_profile(&ps.id, headless_opts()).await.unwrap();
    let (pid, dp, rp) = (ls.runtime.pid.unwrap(), ls.runtime.debug_port.unwrap(), ls.runtime.relay_port.unwrap());

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let pi = inspect_process(pid).unwrap();
        assert!(pi.argv.iter().any(|a| a == &format!("--proxy-server=socks5://127.0.0.1:{rp}")));
        assert!(!pi.argv.iter().any(|a| a == "--disable-quic"));
        assert!(!pi.argv.iter().any(|a| a.contains("socks_user") || a.contains("s3cr3t")));
        assert!(pi.argv.iter().any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
    }

    let body = cdp_navigate_and_eval(dp, &format!("http://test.antidebrowser.local:{http_port}/whoami"), "WHOAMI_SOCKS5_OK_200", "document.body.innerText").await.unwrap();
    assert!(body.as_str().unwrap_or("").contains("WHOAMI_SOCKS5_OK_200"));
    assert!(stats.auth_tunneled.load(Ordering::SeqCst) > 0 && !stats.saw_downgrade.load(Ordering::SeqCst) && !stats.saw_bad_creds.load(Ordering::SeqCst));

    let dir = resolve_profile_dir(&launcher.profiles_root(), &ps.id).unwrap();
    let prefs: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("Default/Preferences")).unwrap()).unwrap();
    assert_eq!(prefs.pointer("/webrtc/ip_handling_policy").and_then(Value::as_str), Some("disable_non_proxied_udp"));

    let (obs, verdict) = launcher.capture_and_attest_fingerprint(&ps.id).await.unwrap();
    assert!(verdict.matched, "mismatches: {:?}", verdict.mismatches);
    assert_eq!(obs.webdriver, Some(false));
    if let Some(ref w) = obs.webrtc { assert!(!contains_private_ipv4(w), "private IPv4 leaked: {w:?}"); }

    assert!(launcher.stop_profile(&ps.id, false).await.unwrap().closed);
    launcher.wait_for_cache_clear(&ps.id).await;
    assert!(find_profile_dir_holders(&dir).unwrap_or_default().is_empty());
    socks_cancel.cancel(); socks_srv.abort();
    http_cancel.cancel(); http_srv.abort();
}

#[tokio::test]
async fn live_e2e_focus_recreates_window_when_zero_pages_and_detects_external_exit() {
    let mut guard = LiveTestGuard::new("e2e_focus_zero_tabs");
    let (store, launcher) = setup_store_and_launcher(&guard);
    let mut status_rx = launcher.subscribe_status();
    let prof = store.create_profile(ProfileCreateInput { id: Some("p_e2e_focus_0tab".into()), name: "E2E Focus Zero Tabs".into(), ..Default::default() }, 136, 8).unwrap();
    guard.register_profile(&prof.id);

    let dp = launcher.start_profile(&prof.id, headless_opts()).await.unwrap().runtime.debug_port.unwrap();
    let mut cdp = CdpTestClient::connect(dp).await.unwrap();

    let pages = page_target_ids(&cdp.rpc("Target.getTargets", json!({}), None).await.unwrap());
    assert!(!pages.is_empty());
    for tid in pages { let _ = cdp.rpc("Target.closeTarget", json!({ "targetId": tid }), None).await; }
    let zero_dl = Instant::now() + Duration::from_secs(5);
    while !page_target_ids(&cdp.rpc("Target.getTargets", json!({}), None).await.unwrap()).is_empty() {
        assert!(Instant::now() < zero_dl, "timed out waiting for 0 page targets");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    launcher.focus_profile(&prof.id).await.expect("focus_profile recreates window at 0 tabs");
    assert!(!page_target_ids(&cdp.rpc("Target.getTargets", json!({}), None).await.unwrap()).is_empty());
    drop(cdp);

    graceful_browser_close(dp, Duration::from_secs(3)).await.unwrap();
    let exit_dl = Instant::now() + Duration::from_secs(15);
    let mut saw_stopped = false;
    while Instant::now() < exit_dl {
        match tokio::time::timeout(exit_dl.saturating_duration_since(Instant::now()), status_rx.recv()).await {
            Ok(Ok(v)) if v.profile_id == prof.id && v.state == ProfileLifecycleState::Stopped => { saw_stopped = true; break; }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    assert!(saw_stopped && launcher.runtime_view(&prof.id).await.is_none() && store.get_launch(&prof.id).unwrap().is_none());
    launcher.wait_for_cache_clear(&prof.id).await;
    let dir = resolve_profile_dir(&launcher.profiles_root(), &prof.id).unwrap();
    assert!(find_profile_dir_holders(&dir).unwrap_or_default().is_empty());
}

#[tokio::test]
async fn live_e2e_background_launch_preserves_saved_tabs_and_respects_clear_tabs() {
    let mut guard = LiveTestGuard::new("e2e_bg_session_restore");
    let (store, launcher) = setup_store_and_launcher(&guard);
    let http_cancel = CancellationToken::new();
    guard.register_cancel(http_cancel.clone());
    let (http_port, http_srv) = start_test_http_server(http_cancel.clone()).await;

    let prof = store
        .create_profile(
            ProfileCreateInput {
                id: Some("p_e2e_bg_sess1".into()),
                name: "E2E BG Session Restore".into(),
                ..Default::default()
            },
            136,
            8,
        )
        .unwrap();
    guard.register_profile(&prof.id);

    let bg_opts = LaunchOptions { headless: false, automation_client: true, sync_geoip: false, ..Default::default() };
    let expected_urls = vec![
        format!("http://127.0.0.1:{http_port}/tab1"),
        format!("http://127.0.0.1:{http_port}/tab2"),
        format!("http://127.0.0.1:{http_port}/tab3"),
    ];

    // 1. First background launch: open 3 real tabs, remove initial about:blank, stop cleanly.
    let dp1 = launcher.start_profile(&prof.id, bg_opts.clone()).await.unwrap().runtime.debug_port.unwrap();
    let mut cdp1 = CdpTestClient::connect(dp1).await.unwrap();
    let initial_blanks = page_target_ids(&cdp1.rpc("Target.getTargets", json!({}), None).await.unwrap());
    for u in &expected_urls {
        cdp1.rpc("Target.createTarget", json!({ "url": u, "background": true }), None).await.unwrap();
    }
    for blank_id in initial_blanks {
        let _ = cdp1.rpc("Target.closeTarget", json!({ "targetId": blank_id }), None).await;
    }
    let dir = resolve_profile_dir(&launcher.profiles_root(), &prof.id).unwrap();
    // Wait for Chromium's SessionService save debounce (~2.5s) to flush Session_* to disk.
    let flush_dl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < flush_dl {
        if read_saved_session(&dir).tab_count() >= expected_urls.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(cdp1);
    assert!(launcher.stop_profile(&prof.id, false).await.unwrap().closed);
    launcher.wait_for_cache_clear(&prof.id).await;

    let sess_files: Vec<_> = std::fs::read_dir(dir.join("Default").join("Sessions"))
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.metadata().map(|m| m.len()).unwrap_or(0)))
        .collect();
    let parsed_mid = read_saved_session(&dir);
    assert_eq!(
        parsed_mid.tab_count(),
        expected_urls.len(),
        "expected Chromium to persist {} tabs in Default/Sessions before restart; files={sess_files:?}, parsed={parsed_mid:?}",
        expected_urls.len()
    );

    // 2. Second background launch: all 3 user tabs must be restored without stray about:blank.
    let dp2 = launcher.start_profile(&prof.id, bg_opts.clone()).await.unwrap().runtime.debug_port.unwrap();
    let mut cdp2 = CdpTestClient::connect(dp2).await.unwrap();
    let dl = Instant::now() + Duration::from_secs(8);
    let mut page_urls: Vec<String> = Vec::new();
    while Instant::now() < dl {
        let t = cdp2.rpc("Target.getTargets", json!({}), None).await.unwrap();
        page_urls = t
            .get("targetInfos")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|i| i.get("type").and_then(Value::as_str) == Some("page"))
            .filter_map(|i| i.get("url").and_then(Value::as_str).map(str::to_owned))
            .filter(|u| !u.starts_with("devtools://"))
            .collect();
        if expected_urls.iter().all(|u| page_urls.contains(u)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    for u in &expected_urls {
        assert!(page_urls.contains(u), "expected restored tab {u} in {page_urls:?}");
    }
    assert!(!page_urls.iter().any(|u| u == "about:blank"), "unexpected stray about:blank in {page_urls:?}");

    // 3. Agent opens its own 4th tab and closes only it -> all 3 user tabs remain intact.
    let agent_url = format!("http://127.0.0.1:{http_port}/agent-work");
    let agent_tid = cdp2
        .rpc("Target.createTarget", json!({ "url": &agent_url, "background": true }), None)
        .await
        .unwrap()["targetId"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(Duration::from_millis(600)).await;
    cdp2.rpc("Target.closeTarget", json!({ "targetId": agent_tid }), None).await.unwrap();
    // Wait for Chromium's SessionService save debounce (~2.5s) to record the closed agent tab.
    let flush2_dl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < flush2_dl {
        let flat: Vec<String> = read_saved_session(&dir).windows.into_iter().flat_map(|w| w.tabs).collect();
        if expected_urls.iter().all(|u| flat.contains(u)) && !flat.contains(&agent_url) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(cdp2);

    assert!(launcher.stop_profile(&prof.id, false).await.unwrap().closed);
    launcher.wait_for_cache_clear(&prof.id).await;

    // 4. Saved SNSS on disk still preserves all 3 user tabs (without the closed agent tab).
    let saved_after = read_saved_session(&dir);
    let saved_flat: Vec<String> = saved_after.windows.into_iter().flat_map(|w| w.tabs).collect();
    for u in &expected_urls {
        assert!(saved_flat.contains(u), "expected {u} persisted in SNSS after stop, got {saved_flat:?}");
    }
    assert!(!saved_flat.contains(&agent_url), "closed agent tab must not remain in saved session: {saved_flat:?}");

    // 5. With clear_tabs=true, background launch must NOT restore previous tabs.
    store
        .update_profile(
            &prof.id,
            ProfileUpdateInput {
                close_cleanup: Some(CloseCleanupPolicy { clear_tabs: true, ..Default::default() }),
                ..Default::default()
            },
        )
        .unwrap();
    let dp3 = launcher.start_profile(&prof.id, bg_opts).await.unwrap().runtime.debug_port.unwrap();
    let mut cdp3 = CdpTestClient::connect(dp3).await.unwrap();
    let t3 = cdp3.rpc("Target.getTargets", json!({}), None).await.unwrap();
    let urls3: Vec<String> = t3
        .get("targetInfos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|i| i.get("type").and_then(Value::as_str) == Some("page"))
        .filter_map(|i| i.get("url").and_then(Value::as_str).map(str::to_owned))
        .filter(|u| !u.starts_with("devtools://"))
        .collect();
    assert_eq!(urls3, vec!["about:blank".to_owned()], "clear_tabs=true must skip session restore and open about:blank");
    drop(cdp3);

    assert!(launcher.stop_profile(&prof.id, false).await.unwrap().closed);
    launcher.wait_for_cache_clear(&prof.id).await;
    assert!(find_profile_dir_holders(&dir).unwrap_or_default().is_empty());
    http_cancel.cancel();
    http_srv.abort();
}
