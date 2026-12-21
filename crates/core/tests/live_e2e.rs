//! Live end-to-end integration tests running against a real Chrome for Testing binary.
//!
//! Covers:
//! 1. Strict cross-profile isolation (`document.cookie` + `localStorage`) between two
//!    simultaneously running Chromium profiles, and session persistence across a graceful
//!    `Browser.close` restart.
//! 2. Real Chromium traffic routed through the local Rust Proxy Relay into an authenticated
//!    SOCKS5 upstream (strict RFC 1928 `[0x05, 0x01, 0x02]` without `0x00` downgrade +
//!    RFC 1929 credentials), macOS `argv` hygiene via `process_macos::inspect_process`,
//!    `Default/Preferences` WebRTC policy verification, and live CDP fingerprint attestation.
//!
//! Strictly read-only with respect to AliasMode and any external browser profiles.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use antidebrowser_core::cdp::{fetch_cdp_version, CdpError};
use antidebrowser_core::launcher::{LaunchOptions, Launcher};
use antidebrowser_core::models::{
    AppSettings, ProfileCreateInput, ProxyScheme, ProxySpec, RedactedString,
};
use antidebrowser_core::process_macos::{find_profile_dir_holders, send_sigkill};
use antidebrowser_core::profile_id::resolve_profile_dir;
use antidebrowser_core::runtime::{discover_runtimes, is_forbidden_runtime_path};
use antidebrowser_core::store::Store;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(target_os = "macos")]
use antidebrowser_core::process_macos::inspect_process;

// ============================================================================
// RAII Guard for Guaranteed Process & Temp Directory Cleanup
// ============================================================================

struct LiveTestGuard {
    data_dir: PathBuf,
    cancel_tokens: Vec<CancellationToken>,
    profile_ids: Vec<String>,
}

impl LiveTestGuard {
    fn new(prefix: &str) -> Self {
        let data_dir =
            std::env::temp_dir().join(format!("antidebrowser_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&data_dir).expect("create isolated live e2e temp dir");
        Self {
            data_dir,
            cancel_tokens: Vec::new(),
            profile_ids: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.data_dir
    }

    fn register_cancel(&mut self, token: CancellationToken) {
        self.cancel_tokens.push(token);
    }

    fn register_profile(&mut self, profile_id: impl Into<String>) {
        self.profile_ids.push(profile_id.into());
    }
}

impl Drop for LiveTestGuard {
    fn drop(&mut self) {
        for token in &self.cancel_tokens {
            token.cancel();
        }

        // Best-effort emergency reap if a test panicked before graceful stop_profile.
        let profiles_root = self.data_dir.join("profiles");
        for profile_id in &self.profile_ids {
            if let Ok(user_data_dir) = resolve_profile_dir(&profiles_root, profile_id) {
                if let Ok(holders) = find_profile_dir_holders(&user_data_dir) {
                    for holder in holders {
                        let _ = send_sigkill(holder.pid);
                    }
                }
            }
        }

        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

// ============================================================================
// Runtime Discovery Helper (strictly excludes AliasMode / branded Chrome)
// ============================================================================

fn pick_live_cft_runtime(data_dir: &Path) -> antidebrowser_core::models::RuntimeInfo {
    let runtimes = discover_runtimes(data_dir, None);
    let chosen = runtimes
        .into_iter()
        .find(|r| {
            let p = Path::new(&r.executable_path);
            !is_forbidden_runtime_path(p)
        })
        .expect(
            "Chrome for Testing runtime is required for live_e2e tests (none discovered via discover_runtimes)",
        );

    let lower = chosen.executable_path.to_lowercase();
    assert!(
        !lower.contains("aliasmode"),
        "forbidden AliasMode runtime must never be selected: {}",
        chosen.executable_path
    );
    chosen
}

// ============================================================================
// Local Test HTTP Server (127.0.0.1:0)
// ============================================================================

async fn start_test_http_server(cancel: CancellationToken) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local test HTTP server");
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
                        let mut chunk = [0u8; 2048];
                        let read_deadline = Instant::now() + Duration::from_secs(5);
                        while Instant::now() < read_deadline {
                            let rem = read_deadline.saturating_duration_since(Instant::now());
                            match tokio::time::timeout(rem, sock.read(&mut chunk)).await {
                                Ok(Ok(0)) => break,
                                Ok(Ok(n)) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16384 {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }

                        let req = String::from_utf8_lossy(&buf);
                        let first_line = req.lines().next().unwrap_or("");
                        let path = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/");

                        let (extra_headers, body) = if path.starts_with("/set-cookie") {
                            (
                                "Set-Cookie: adb_session=secret_a; Path=/; Max-Age=3600\r\n",
                                "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>COOKIE_SET_OK</body></html>",
                            )
                        } else if path.starts_with("/whoami") {
                            (
                                "",
                                "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>WHOAMI_SOCKS5_OK_200</body></html>",
                            )
                        } else {
                            (
                                "",
                                "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>ISOLATION_PAGE_OK</body></html>",
                            )
                        };

                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
    });

    (port, handle)
}

// ============================================================================
// Strict Mock SOCKS5 Server (RFC 1928 + RFC 1929, no 0x00 downgrade)
// ============================================================================

struct MockSocks5Stats {
    auth_tunneled_requests: Arc<AtomicUsize>,
    saw_invalid_or_downgrade_greeting: Arc<AtomicBool>,
    saw_bad_credentials: Arc<AtomicBool>,
}

async fn start_strict_mock_socks5_server(
    expected_user: &'static str,
    expected_pass: &'static str,
    allowed_target_host: &'static str,
    target_http_port: u16,
    cancel: CancellationToken,
) -> (u16, MockSocks5Stats, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock SOCKS5 server");
    let port = listener.local_addr().unwrap().port();

    let auth_tunneled_requests = Arc::new(AtomicUsize::new(0));
    let saw_invalid_or_downgrade_greeting = Arc::new(AtomicBool::new(false));
    let saw_bad_credentials = Arc::new(AtomicBool::new(false));

    let stats = MockSocks5Stats {
        auth_tunneled_requests: auth_tunneled_requests.clone(),
        saw_invalid_or_downgrade_greeting: saw_invalid_or_downgrade_greeting.clone(),
        saw_bad_credentials: saw_bad_credentials.clone(),
    };

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    let auth_counter = auth_tunneled_requests.clone();
                    let downgrade_flag = saw_invalid_or_downgrade_greeting.clone();
                    let bad_creds_flag = saw_bad_credentials.clone();

                    tokio::spawn(async move {
                        // 1. Strict RFC 1928 greeting check: MUST be exactly [0x05, 0x01, 0x02]
                        let mut head = [0u8; 2];
                        if sock.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        if head[0] != 0x05 || head[1] == 0 {
                            downgrade_flag.store(true, Ordering::SeqCst);
                            let _ = sock.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        let mut methods = vec![0u8; head[1] as usize];
                        if sock.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if methods != [0x02] {
                            // Reject any downgrade (e.g., offering 0x00 alongside 0x02).
                            downgrade_flag.store(true, Ordering::SeqCst);
                            let _ = sock.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        if sock.write_all(&[0x05, 0x02]).await.is_err() {
                            return;
                        }

                        // 2. Strict RFC 1929 username/password verification
                        let mut auth_ver = [0u8; 2];
                        if sock.read_exact(&mut auth_ver).await.is_err() {
                            return;
                        }
                        if auth_ver[0] != 0x01 {
                            bad_creds_flag.store(true, Ordering::SeqCst);
                            let _ = sock.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        let ulen = auth_ver[1] as usize;
                        let mut user_buf = vec![0u8; ulen];
                        if sock.read_exact(&mut user_buf).await.is_err() {
                            return;
                        }
                        let mut plen_buf = [0u8; 1];
                        if sock.read_exact(&mut plen_buf).await.is_err() {
                            return;
                        }
                        let mut pass_buf = vec![0u8; plen_buf[0] as usize];
                        if sock.read_exact(&mut pass_buf).await.is_err() {
                            return;
                        }

                        if user_buf != expected_user.as_bytes()
                            || pass_buf != expected_pass.as_bytes()
                        {
                            bad_creds_flag.store(true, Ordering::SeqCst);
                            let _ = sock.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        if sock.write_all(&[0x01, 0x00]).await.is_err() {
                            return;
                        }

                        // 3. RFC 1928 CONNECT request
                        let mut req_head = [0u8; 4];
                        if sock.read_exact(&mut req_head).await.is_err() {
                            return;
                        }
                        if req_head[0] != 0x05 || req_head[1] != 0x01 {
                            let _ = sock
                                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        }

                        let dest_host = match req_head[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if sock.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                Ipv4Addr::from(ip).to_string()
                            }
                            0x03 => {
                                let mut len = [0u8; 1];
                                if sock.read_exact(&mut len).await.is_err() {
                                    return;
                                }
                                let mut domain = vec![0u8; len[0] as usize];
                                if sock.read_exact(&mut domain).await.is_err() {
                                    return;
                                }
                                String::from_utf8_lossy(&domain).into_owned()
                            }
                            0x04 => {
                                let mut ip6 = [0u8; 16];
                                if sock.read_exact(&mut ip6).await.is_err() {
                                    return;
                                }
                                std::net::Ipv6Addr::from(ip6).to_string()
                            }
                            _ => {
                                let _ = sock
                                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                    .await;
                                return;
                            }
                        };

                        let mut port_bytes = [0u8; 2];
                        if sock.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let dest_port = u16::from_be_bytes(port_bytes);

                        // Only tunnel traffic aimed at our local test HTTP server (never dial external internet).
                        let is_expected_target = (dest_host.eq_ignore_ascii_case(allowed_target_host)
                            || dest_host == "127.0.0.1")
                            && dest_port == target_http_port;

                        if !is_expected_target {
                            let _ = sock
                                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        }

                        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_http_port)).await else {
                            let _ = sock
                                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        };

                        auth_counter.fetch_add(1, Ordering::SeqCst);

                        let reply = [
                            0x05,
                            0x00,
                            0x00,
                            0x01,
                            127,
                            0,
                            0,
                            1,
                            (target_http_port >> 8) as u8,
                            (target_http_port & 0xFF) as u8,
                        ];
                        if sock.write_all(&reply).await.is_err() {
                            return;
                        }

                        let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                    });
                }
            }
        }
    });

    (port, stats, handle)
}

// ============================================================================
// Raw CDP Helper (Navigates an Isolated Tab & Evaluates JS Expression)
// ============================================================================

async fn cdp_navigate_and_eval(
    debug_port: u16,
    url: &str,
    expected_body_marker: &str,
    js_expression: &str,
) -> Result<Value, CdpError> {
    let ver = fetch_cdp_version(debug_port, Duration::from_secs(5)).await?;
    let (mut ws, _) = connect_async(&ver.web_socket_debugger_url)
        .await
        .map_err(|e| CdpError::WebSocket(e.to_string()))?;

    let mut next_id = 1u64;

    async fn rpc(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        next_id: &mut u64,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, CdpError> {
        let id = *next_id;
        *next_id += 1;
        let mut payload = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session_id {
            payload["sessionId"] = Value::String(s.to_owned());
        }
        ws.send(Message::Text(payload.to_string().into()))
            .await
            .map_err(|e| CdpError::WebSocket(e.to_string()))?;

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(CdpError::Timeout(method.to_owned()));
            }
            let frame = tokio::time::timeout(rem, ws.next())
                .await
                .map_err(|_| CdpError::Timeout(method.to_owned()))?;
            match frame {
                Some(Ok(Message::Text(txt))) => {
                    let v: Value = serde_json::from_str(txt.as_ref())?;
                    if v.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = v.get("error") {
                            return Err(CdpError::Protocol {
                                method: method.to_owned(),
                                message: err.to_string(),
                            });
                        }
                        return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(CdpError::WebSocket(e.to_string())),
                None => return Err(CdpError::WebSocket("CDP WebSocket closed".to_owned())),
            }
        }
    }

    let created = rpc(
        &mut ws,
        &mut next_id,
        "Target.createTarget",
        json!({ "url": "about:blank", "background": true }),
        None,
    )
    .await?;
    let target_id = created["targetId"]
        .as_str()
        .ok_or_else(|| CdpError::InvalidResponse("missing targetId".to_owned()))?
        .to_owned();

    let result: Result<Value, CdpError> = async {
        let attached = rpc(
            &mut ws,
            &mut next_id,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            None,
        )
        .await?;
        let session_id = attached["sessionId"]
            .as_str()
            .ok_or_else(|| CdpError::InvalidResponse("missing sessionId".to_owned()))?
            .to_owned();

        let _ = rpc(&mut ws, &mut next_id, "Page.enable", json!({}), Some(&session_id)).await?;
        let _ = rpc(
            &mut ws,
            &mut next_id,
            "Page.navigate",
            json!({ "url": url }),
            Some(&session_id),
        )
        .await?;

        // Wait until page finishes loading and displays our expected server marker.
        let mut loaded = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let check = rpc(
                &mut ws,
                &mut next_id,
                "Runtime.evaluate",
                json!({
                    "expression": "({ ready: document.readyState, text: document.body ? document.body.innerText : '' })",
                    "returnByValue": true
                }),
                Some(&session_id),
            )
            .await?;

            let ready = check
                .pointer("/result/value/ready")
                .and_then(Value::as_str)
                .unwrap_or("");
            let text = check
                .pointer("/result/value/text")
                .and_then(Value::as_str)
                .unwrap_or("");
            if ready == "complete" && text.contains(expected_body_marker) {
                loaded = true;
                break;
            }
        }

        if !loaded {
            return Err(CdpError::Timeout(format!(
                "page '{url}' did not render marker '{expected_body_marker}'"
            )));
        }

        let eval = rpc(
            &mut ws,
            &mut next_id,
            "Runtime.evaluate",
            json!({
                "expression": js_expression,
                "awaitPromise": true,
                "returnByValue": true
            }),
            Some(&session_id),
        )
        .await?;

        if let Some(exc) = eval.get("exceptionDetails") {
            return Err(CdpError::Protocol {
                method: "Runtime.evaluate".to_owned(),
                message: exc.to_string(),
            });
        }

        Ok(eval.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }
    .await;

    let _ = rpc(
        &mut ws,
        &mut next_id,
        "Target.closeTarget",
        json!({ "targetId": target_id }),
        None,
    )
    .await;

    result
}

/// Checks whether a string contains any private RFC 1918 IPv4 address (`10.*`, `192.168.*`, `172.16-31.*`).
fn contains_private_ipv4(text: &str) -> bool {
    for token in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            let [a, b, _, _] = ip.octets();
            if a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// Test 1: Strict Profile Isolation (cookies + localStorage) & Restart Persistence
// ============================================================================

#[tokio::test]
async fn live_e2e_profile_isolation_and_session_persistence() {
    let mut guard = LiveTestGuard::new("e2e_isolation");
    let chosen_rt = pick_live_cft_runtime(guard.path());

    let http_cancel = CancellationToken::new();
    guard.register_cancel(http_cancel.clone());
    let (http_port, http_server) = start_test_http_server(http_cancel.clone()).await;

    let store = Arc::new(Store::open(&guard.path().join("antidebrowser.sqlite")).unwrap());
    store
        .save_settings(&AppSettings {
            active_runtime_id: Some(chosen_rt.id.clone()),
            data_dir: guard.path().to_string_lossy().into_owned(),
            ..AppSettings::default()
        })
        .unwrap();
    let launcher = Launcher::new(store.clone(), guard.path().to_path_buf());

    let prof_a = store
        .create_profile(
            ProfileCreateInput {
                id: Some("p_e2e_iso_a".to_owned()),
                name: "E2E Isolation A".to_owned(),
                ..ProfileCreateInput::default()
            },
            136,
            8,
        )
        .expect("create profile A");
    let prof_b = store
        .create_profile(
            ProfileCreateInput {
                id: Some("p_e2e_iso_b".to_owned()),
                name: "E2E Isolation B".to_owned(),
                ..ProfileCreateInput::default()
            },
            136,
            8,
        )
        .expect("create profile B");

    guard.register_profile(&prof_a.id);
    guard.register_profile(&prof_b.id);

    let dir_a = resolve_profile_dir(&launcher.profiles_root(), &prof_a.id).unwrap();
    let dir_b = resolve_profile_dir(&launcher.profiles_root(), &prof_b.id).unwrap();
    assert_ne!(dir_a, dir_b, "profiles A and B must have distinct user_data_dir");

    // 1. Simultaneously start profiles A and B
    let launch_a = launcher
        .start_profile(
            &prof_a.id,
            LaunchOptions {
                headless: true,
                automation_client: true,
                sync_geoip: false,
            },
        )
        .await
        .expect("start profile A");
    let launch_b = launcher
        .start_profile(
            &prof_b.id,
            LaunchOptions {
                headless: true,
                automation_client: true,
                sync_geoip: false,
            },
        )
        .await
        .expect("start profile B");

    let port_a = launch_a.runtime.debug_port.expect("debug port A");
    let port_b = launch_b.runtime.debug_port.expect("debug port B");
    assert_ne!(port_a, port_b, "profiles A and B must get distinct debug ports");
    assert_ne!(
        launch_a.runtime.pid, launch_b.runtime.pid,
        "profiles A and B must run as distinct Chromium processes"
    );

    // 2. Profile A: set cookie via HTTP Set-Cookie + set localStorage token
    let set_url = format!("http://127.0.0.1:{http_port}/set-cookie");
    let read_url = format!("http://127.0.0.1:{http_port}/read");

    let state_a = cdp_navigate_and_eval(
        port_a,
        &set_url,
        "COOKIE_SET_OK",
        r#"(() => {
            localStorage.setItem("token", "alpha-123");
            return { cookie: document.cookie, token: localStorage.getItem("token") };
        })()"#,
    )
    .await
    .expect("set cookie and localStorage in profile A");

    assert!(
        state_a["cookie"]
            .as_str()
            .unwrap_or("")
            .contains("adb_session=secret_a"),
        "profile A must receive adb_session=secret_a cookie, got: {state_a}"
    );
    assert_eq!(
        state_a["token"].as_str(),
        Some("alpha-123"),
        "profile A must persist localStorage token"
    );

    // 3. Profile B (running concurrently): open same origin and prove 100% isolation
    let state_b = cdp_navigate_and_eval(
        port_b,
        &read_url,
        "ISOLATION_PAGE_OK",
        r#"({ cookie: document.cookie, token: localStorage.getItem("token") })"#,
    )
    .await
    .expect("read cookie and localStorage in profile B");

    assert_eq!(
        state_b["cookie"].as_str(),
        Some(""),
        "profile B document.cookie must be completely empty (strict isolation), got: {state_b}"
    );
    assert!(
        state_b["token"].is_null(),
        "profile B localStorage.getItem('token') must be null (strict isolation), got: {state_b}"
    );

    // 4. Gracefully stop profile A (Browser.close), wait for post-stop cache cleanup, then restart
    let stop_a = launcher
        .stop_profile(&prof_a.id, false)
        .await
        .expect("gracefully stop profile A");
    assert!(stop_a.closed, "profile A must close cleanly");
    launcher.wait_for_cache_clear(&prof_a.id).await;

    let relaunch_a = launcher
        .start_profile(
            &prof_a.id,
            LaunchOptions {
                headless: true,
                automation_client: true,
                sync_geoip: false,
            },
        )
        .await
        .expect("restart profile A");
    let port_a2 = relaunch_a.runtime.debug_port.expect("debug port A after restart");

    // 5. Prove cookie and localStorage survived the restart
    let state_a_after = cdp_navigate_and_eval(
        port_a2,
        &read_url,
        "ISOLATION_PAGE_OK",
        r#"({ cookie: document.cookie, token: localStorage.getItem("token") })"#,
    )
    .await
    .expect("read cookie and localStorage in restarted profile A");

    assert!(
        state_a_after["cookie"]
            .as_str()
            .unwrap_or("")
            .contains("adb_session=secret_a"),
        "profile A cookie must survive graceful restart, got: {state_a_after}"
    );
    assert_eq!(
        state_a_after["token"].as_str(),
        Some("alpha-123"),
        "profile A localStorage token must survive graceful restart, got: {state_a_after}"
    );

    // 6. Clean shutdown of both profiles and verify zero leftover Chromium processes
    launcher.stop_all_graceful().await;
    launcher.wait_for_cache_clear(&prof_a.id).await;
    launcher.wait_for_cache_clear(&prof_b.id).await;

    assert!(
        find_profile_dir_holders(&dir_a).unwrap_or_default().is_empty(),
        "no Chromium process may remain holding profile A user_data_dir"
    );
    assert!(
        find_profile_dir_holders(&dir_b).unwrap_or_default().is_empty(),
        "no Chromium process may remain holding profile B user_data_dir"
    );

    http_cancel.cancel();
    http_server.abort();
}

// ============================================================================
// Test 2: Live Chromium -> Rust Proxy Relay -> Authenticated SOCKS5 (RFC 1929)
//         + macOS argv Hygiene + WebRTC Policy & Fingerprint Attestation
// ============================================================================

#[tokio::test]
async fn live_e2e_socks5_relay_argv_hygiene_and_webrtc_attestation() {
    let mut guard = LiveTestGuard::new("e2e_socks5");
    let chosen_rt = pick_live_cft_runtime(guard.path());

    let http_cancel = CancellationToken::new();
    guard.register_cancel(http_cancel.clone());
    let (http_port, http_server) = start_test_http_server(http_cancel.clone()).await;

    let socks_cancel = CancellationToken::new();
    guard.register_cancel(socks_cancel.clone());
    let (socks_port, socks_stats, socks_server) = start_strict_mock_socks5_server(
        "socks_user",
        "s3cr3t:p@ss",
        "test.antidebrowser.local",
        http_port,
        socks_cancel.clone(),
    )
    .await;

    let store = Arc::new(Store::open(&guard.path().join("antidebrowser.sqlite")).unwrap());
    store
        .save_settings(&AppSettings {
            active_runtime_id: Some(chosen_rt.id.clone()),
            data_dir: guard.path().to_string_lossy().into_owned(),
            ..AppSettings::default()
        })
        .unwrap();
    let launcher = Launcher::new(store.clone(), guard.path().to_path_buf());

    let prof_s = store
        .create_profile(
            ProfileCreateInput {
                id: Some("p_e2e_socks5".to_owned()),
                name: "E2E SOCKS5 Relay".to_owned(),
                proxy: Some(ProxySpec {
                    scheme: ProxyScheme::Socks5,
                    host: "127.0.0.1".to_owned(),
                    port: socks_port,
                    username: "socks_user".to_owned(),
                    password: RedactedString::new("s3cr3t:p@ss"),
                }),
                ..ProfileCreateInput::default()
            },
            136,
            8,
        )
        .expect("create SOCKS5 profile");
    guard.register_profile(&prof_s.id);

    let launch_s = launcher
        .start_profile(
            &prof_s.id,
            LaunchOptions {
                headless: true,
                automation_client: true,
                sync_geoip: false,
            },
        )
        .await
        .expect("start SOCKS5 profile");

    let pid = launch_s.runtime.pid.expect("chromium pid");
    let debug_port = launch_s.runtime.debug_port.expect("debug port");
    let relay_port = launch_s.runtime.relay_port.expect("relay port");

    // 1. Inspect real macOS process argv via libSystem (no `ps` spawning)
    #[cfg(target_os = "macos")]
    {
        let pinfo = inspect_process(pid).expect("inspect_process must find live Chromium PID");
        let expected_proxy_arg = format!("--proxy-server=http://127.0.0.1:{relay_port}");
        assert!(
            pinfo.argv.iter().any(|arg| arg == &expected_proxy_arg),
            "Chromium argv must contain '{expected_proxy_arg}', got: {:?}",
            pinfo.argv
        );
        assert!(
            !pinfo
                .argv
                .iter()
                .any(|arg| arg.contains("socks_user") || arg.contains("s3cr3t:p@ss") || arg.contains("s3cr3t")),
            "SOCKS5 credentials MUST NEVER appear in Chromium argv: {:?}",
            pinfo.argv
        );
        assert!(
            pinfo
                .argv
                .iter()
                .any(|arg| arg == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"),
            "Chromium argv must enforce --force-webrtc-ip-handling-policy=disable_non_proxied_udp: {:?}",
            pinfo.argv
        );
    }

    // 2. Navigate real Chromium through Rust Relay -> authenticated SOCKS5 -> local HTTP server
    // Using a non-loopback hostname ensures Chromium routes the request through --proxy-server.
    let whoami_url = format!("http://test.antidebrowser.local:{http_port}/whoami");
    let body = cdp_navigate_and_eval(
        debug_port,
        &whoami_url,
        "WHOAMI_SOCKS5_OK_200",
        "document.body.innerText",
    )
    .await
    .expect("load /whoami through SOCKS5 relay");

    assert!(
        body.as_str().unwrap_or("").contains("WHOAMI_SOCKS5_OK_200"),
        "Chromium must receive 200 OK body from local HTTP server via SOCKS5 tunnel, got: {body}"
    );
    assert!(
        socks_stats.auth_tunneled_requests.load(Ordering::SeqCst) > 0,
        "mock SOCKS5 server must record > 0 authenticated tunneled requests"
    );
    assert!(
        !socks_stats
            .saw_invalid_or_downgrade_greeting
            .load(Ordering::SeqCst),
        "SOCKS5 client must strictly send [0x05, 0x01, 0x02] with zero 0x00 downgrade"
    );
    assert!(
        !socks_stats.saw_bad_credentials.load(Ordering::SeqCst),
        "SOCKS5 RFC 1929 credentials must match socks_user / s3cr3t:p@ss"
    );

    // 3. Verify Default/Preferences contains webrtc.ip_handling_policy == "disable_non_proxied_udp"
    let user_data_dir = resolve_profile_dir(&launcher.profiles_root(), &prof_s.id).unwrap();
    let prefs_path = user_data_dir.join("Default/Preferences");
    let prefs_raw = std::fs::read_to_string(&prefs_path)
        .expect("read Default/Preferences of SOCKS5 profile");
    let prefs_json: Value =
        serde_json::from_str(&prefs_raw).expect("parse Default/Preferences JSON");
    assert_eq!(
        prefs_json
            .pointer("/webrtc/ip_handling_policy")
            .and_then(Value::as_str),
        Some("disable_non_proxied_udp"),
        "Default/Preferences must set webrtc.ip_handling_policy = disable_non_proxied_udp"
    );

    // 4. Live CDP fingerprint attestation: webdriver == false and no private IP leak in observed.webrtc
    let (observed, verdict) = launcher
        .capture_and_attest_fingerprint(&prof_s.id)
        .await
        .expect("capture_and_attest_fingerprint");
    assert!(
        verdict.matched,
        "fingerprint attestation must match baseline: {:?}",
        verdict.mismatches
    );
    assert_eq!(
        observed.webdriver,
        Some(false),
        "navigator.webdriver must be false, got: {:?}",
        observed.webdriver
    );
    if let Some(ref webrtc_val) = observed.webrtc {
        assert!(
            !contains_private_ipv4(webrtc_val),
            "observed.webrtc must not leak a private LAN IPv4 address, got: {webrtc_val:?}"
        );
    }

    // 5. Clean shutdown and verify zero leftover Chromium processes
    let stop_s = launcher
        .stop_profile(&prof_s.id, false)
        .await
        .expect("stop SOCKS5 profile");
    assert!(stop_s.closed, "SOCKS5 profile must close cleanly");
    launcher.wait_for_cache_clear(&prof_s.id).await;

    assert!(
        find_profile_dir_holders(&user_data_dir)
            .unwrap_or_default()
            .is_empty(),
        "no Chromium process may remain holding SOCKS5 profile user_data_dir"
    );

    socks_cancel.cancel();
    socks_server.abort();
    http_cancel.cancel();
    http_server.abort();
}

// ============================================================================
// Test 3: Focus Recreates Window on 0-Tab macOS Chromium + External Cmd+Q Exit
// ============================================================================

async fn cdp_browser_rpc(
    debug_port: u16,
    method: &str,
    params: Value,
) -> Result<Value, CdpError> {
    let ver = fetch_cdp_version(debug_port, Duration::from_secs(5)).await?;
    let (mut ws, _) = connect_async(&ver.web_socket_debugger_url)
        .await
        .map_err(|e| CdpError::WebSocket(e.to_string()))?;

    let payload = json!({ "id": 1, "method": method, "params": params });
    ws.send(Message::Text(payload.to_string().into()))
        .await
        .map_err(|e| CdpError::WebSocket(e.to_string()))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(CdpError::Timeout(method.to_owned()));
        }
        let frame = tokio::time::timeout(rem, ws.next())
            .await
            .map_err(|_| CdpError::Timeout(method.to_owned()))?;
        match frame {
            Some(Ok(Message::Text(txt))) => {
                let v: Value = serde_json::from_str(txt.as_ref())?;
                if v.get("id").and_then(Value::as_u64) == Some(1) {
                    if let Some(err) = v.get("error") {
                        return Err(CdpError::Protocol {
                            method: method.to_owned(),
                            message: err.to_string(),
                        });
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(CdpError::WebSocket(e.to_string())),
            None => return Err(CdpError::WebSocket("CDP WebSocket closed".to_owned())),
        }
    }
}

fn extract_page_target_ids(targets_val: &Value) -> Vec<String> {
    targets_val
        .get("targetInfos")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                .filter_map(|t| t.get("targetId").and_then(Value::as_str).map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn live_e2e_focus_recreates_window_when_zero_pages_and_detects_external_exit() {
    use antidebrowser_core::cdp::graceful_browser_close;
    use antidebrowser_core::models::ProfileLifecycleState;

    let mut guard = LiveTestGuard::new("e2e_focus_zero_tabs");
    let chosen_rt = pick_live_cft_runtime(guard.path());

    let store = Arc::new(Store::open(&guard.path().join("antidebrowser.sqlite")).unwrap());
    store
        .save_settings(&AppSettings {
            active_runtime_id: Some(chosen_rt.id.clone()),
            data_dir: guard.path().to_string_lossy().into_owned(),
            ..AppSettings::default()
        })
        .unwrap();
    let launcher = Launcher::new(store.clone(), guard.path().to_path_buf());
    let mut status_rx = launcher.subscribe_status();

    let prof = store
        .create_profile(
            ProfileCreateInput {
                id: Some("p_e2e_focus_0tab".to_owned()),
                name: "E2E Focus Zero Tabs".to_owned(),
                ..ProfileCreateInput::default()
            },
            136,
            8,
        )
        .expect("create profile");
    guard.register_profile(&prof.id);

    let launch = launcher
        .start_profile(
            &prof.id,
            LaunchOptions {
                headless: true,
                automation_client: true,
                sync_geoip: false,
            },
        )
        .await
        .expect("start profile");
    let debug_port = launch.runtime.debug_port.expect("debug port");

    // 1. Close all open page targets via Target.closeTarget (simulating red X / Cmd+W on macOS).
    let targets_before = cdp_browser_rpc(debug_port, "Target.getTargets", json!({}))
        .await
        .expect("get initial targets");
    let page_ids = extract_page_target_ids(&targets_before);
    assert!(
        !page_ids.is_empty(),
        "newly launched Chromium must have at least one page target"
    );
    for tid in page_ids {
        let _ = cdp_browser_rpc(debug_port, "Target.closeTarget", json!({ "targetId": tid })).await;
    }

    // Wait briefly until Chromium reports 0 page targets while staying alive.
    let zero_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let targets_now = cdp_browser_rpc(debug_port, "Target.getTargets", json!({}))
            .await
            .expect("Chromium must stay alive with 0 page targets");
        if extract_page_target_ids(&targets_now).is_empty() {
            break;
        }
        assert!(
            Instant::now() < zero_deadline,
            "timed out waiting for page targets to drop to 0"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 2. Call focus_profile -> must NOT fail with `no page target found`, and must recreate a page target!
    launcher
        .focus_profile(&prof.id)
        .await
        .expect("focus_profile must succeed and recreate a window when 0 page targets exist");

    let targets_after = cdp_browser_rpc(debug_port, "Target.getTargets", json!({}))
        .await
        .expect("get targets after focus_profile");
    let pages_after = extract_page_target_ids(&targets_after);
    assert!(
        !pages_after.is_empty(),
        "focus_profile must have created a new page target, got: {targets_after}"
    );

    // 3. Simulate external Cmd+Q exit directly via CDP Browser.close (bypassing Launcher::stop_profile).
    graceful_browser_close(debug_port, Duration::from_secs(3))
        .await
        .expect("close Chromium externally via Browser.close");

    let exit_deadline = Instant::now() + Duration::from_secs(8);
    let mut saw_stopped = false;
    while Instant::now() < exit_deadline {
        let rem = exit_deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, status_rx.recv()).await {
            Ok(Ok(view))
                if view.profile_id == prof.id && view.state == ProfileLifecycleState::Stopped =>
            {
                saw_stopped = true;
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }

    assert!(
        saw_stopped,
        "background external-exit watcher must broadcast Stopped status after external browser quit"
    );
    assert!(
        launcher.runtime_view(&prof.id).await.is_none(),
        "profile must be removed from running map after external exit"
    );
    assert!(
        store.get_launch(&prof.id).unwrap().is_none(),
        "launch record must be deleted from SQLite after external exit"
    );

    launcher.wait_for_cache_clear(&prof.id).await;
    let user_data_dir = resolve_profile_dir(&launcher.profiles_root(), &prof.id).unwrap();
    assert!(
        find_profile_dir_holders(&user_data_dir)
            .unwrap_or_default()
            .is_empty(),
        "no Chromium process may remain holding user_data_dir after external exit"
    );
}
