//! Stdio entrypoint for `antidebrowser-mcp` (stdout = JSON-RPC 2.0 only, stderr = logs).

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io::BufRead;
use std::time::Duration;

use antidebrowser_mcp::protocol::McpServer;
use serde_json::Value;
use tokio::io::{self, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const STDIN_CHANNEL_CAPACITY: usize = 16;

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .try_init();

    let mut server = McpServer::from_env();
    let lines_rx = spawn_blocking_line_reader(std::io::BufReader::new(std::io::stdin()));
    run_stdio_loop_rx(&mut server, lines_rx, io::stdout(), termination_signal()).await;
    // Exit immediately so a blocked OS stdin reader thread or stalled stdout blocking task
    // cannot hold the process alive after graceful MCP shutdown has completed.
    std::process::exit(0);
}

fn spawn_blocking_line_reader<R>(mut reader: R) -> mpsc::Receiver<std::io::Result<String>>
where
    R: BufRead + Send + 'static,
{
    let (tx, rx) = mpsc::channel(STDIN_CHANNEL_CAPACITY);
    std::thread::spawn(move || {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.ends_with('\n') {
                        line.pop();
                        if line.ends_with('\r') {
                            line.pop();
                        }
                    }
                    if tx.blocking_send(Ok(std::mem::take(&mut line))).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });
    rx
}

async fn write_jsonrpc_line<W: AsyncWrite + Unpin>(stdout: &mut W, reply: &str) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(reply.len() + 1);
    buf.extend_from_slice(reply.as_bytes());
    buf.push(b'\n');
    stdout.write_all(&buf).await?;
    stdout.flush().await
}

struct IncomingRequestInfo {
    id: Option<Value>,
    is_browser_open: bool,
}

fn is_browser_open_msg(msg: &Value) -> bool {
    msg.get("method").and_then(Value::as_str) == Some("tools/call")
        && msg.pointer("/params/name").and_then(Value::as_str) == Some("antidebrowser_browser_open")
}

fn inspect_incoming_request(line: &str) -> IncomingRequestInfo {
    let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
        return IncomingRequestInfo { id: None, is_browser_open: false };
    };
    match msg {
        Value::Object(_) if msg.get("jsonrpc").and_then(Value::as_str) == Some("2.0") => {
            let id = msg
                .get("id")
                .filter(|v| matches!(v, Value::String(_) | Value::Number(_)))
                .cloned();
            IncomingRequestInfo {
                id,
                is_browser_open: is_browser_open_msg(&msg),
            }
        }
        Value::Array(ref batch) => IncomingRequestInfo {
            id: None,
            is_browser_open: batch.iter().any(is_browser_open_msg),
        },
        _ => IncomingRequestInfo { id: None, is_browser_open: false },
    }
}

fn canonical_id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn extract_cancelled_request_id(line: &str) -> Option<Value> {
    let msg = serde_json::from_str::<Value>(line.trim()).ok()?;
    if msg.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && msg.get("id").is_none()
        && msg.get("method").and_then(Value::as_str) == Some("notifications/cancelled")
    {
        msg.pointer("/params/requestId")
            .filter(|v| matches!(v, Value::String(_) | Value::Number(_)))
            .cloned()
    } else {
        None
    }
}

fn is_control_or_notification_msg(msg: &Value) -> bool {
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return false;
    };
    method == "ping" || method.starts_with("notifications/")
}

fn is_control_or_notification_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    match msg {
        Value::Object(_) => is_control_or_notification_msg(&msg),
        Value::Array(ref batch) => batch.iter().all(is_control_or_notification_msg),
        _ => false,
    }
}

fn has_non_control_pending_request(pending: &VecDeque<std::io::Result<String>>) -> bool {
    pending.iter().any(|item| match item {
        Ok(line) => !is_control_or_notification_line(line),
        Err(_) => false,
    })
}

fn cancel_pending_request(
    pending: &mut VecDeque<std::io::Result<String>>,
    cancelled_ids: &mut HashSet<String>,
    cancel_id: &Value,
) {
    let mut removed = false;
    pending.retain(|item| match item {
        Ok(line) => {
            if inspect_incoming_request(line).id.as_ref() == Some(cancel_id) {
                removed = true;
                false
            } else {
                true
            }
        }
        Err(_) => true,
    });
    if !removed {
        cancelled_ids.insert(canonical_id_key(cancel_id));
    }
}

enum LineOutcome {
    Completed(Option<String>),
    CancelledByClient,
    Interrupted,
}

async fn run_stdio_loop_rx<W, S>(
    server: &mut McpServer,
    mut lines_rx: mpsc::Receiver<std::io::Result<String>>,
    mut stdout: W,
    stop_signal: S,
) where
    W: AsyncWrite + Unpin,
    S: Future<Output = &'static str>,
{
    tokio::pin!(stop_signal);
    let mut pending_lines: VecDeque<std::io::Result<String>> = VecDeque::new();
    let mut cancelled_ids: HashSet<String> = HashSet::new();
    let mut stdin_eof = false;

    loop {
        if !stdin_eof {
            for _ in 0..STDIN_CHANNEL_CAPACITY {
                match lines_rx.try_recv() {
                    Ok(Ok(next_line)) => {
                        if let Some(cancel_id) = extract_cancelled_request_id(&next_line) {
                            cancel_pending_request(&mut pending_lines, &mut cancelled_ids, &cancel_id);
                        } else {
                            pending_lines.push_back(Ok(next_line));
                        }
                    }
                    Ok(Err(err)) => {
                        pending_lines.push_back(Err(err));
                        stdin_eof = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        stdin_eof = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }
        }

        let next = if let Some(queued) = pending_lines.pop_front() {
            Some(queued)
        } else if stdin_eof {
            None
        } else {
            tokio::select! {
                next = lines_rx.recv() => next,
                signal = &mut stop_signal => {
                    tracing::debug!(signal, "termination signal received; shutting down");
                    break;
                }
            }
        };
        match next {
            Some(Ok(line)) => {
                if let Some(cancel_id) = extract_cancelled_request_id(&line) {
                    cancel_pending_request(&mut pending_lines, &mut cancelled_ids, &cancel_id);
                    continue;
                }
                let req_info = inspect_incoming_request(&line);
                if req_info
                    .id
                    .as_ref()
                    .is_some_and(|id| cancelled_ids.remove(&canonical_id_key(id)))
                {
                    tracing::debug!("dropping queued request already cancelled by notifications/cancelled");
                    continue;
                }
                let outcome = {
                    let handle_fut = server.handle_line(&line);
                    tokio::pin!(handle_fut);
                    let mut active_cancelled = false;
                    loop {
                        tokio::select! {
                            reply = &mut handle_fut => {
                                break LineOutcome::Completed(if active_cancelled { None } else { reply });
                            }
                            signal = &mut stop_signal => {
                                tracing::debug!(signal, "termination signal received during request; cancelling and shutting down");
                                break LineOutcome::Interrupted;
                            }
                            maybe_next = lines_rx.recv(), if !stdin_eof => {
                                match maybe_next {
                                    Some(Ok(next_line)) => {
                                        if let Some(cancel_id) = extract_cancelled_request_id(&next_line) {
                                            if req_info.id.as_ref() == Some(&cancel_id) {
                                                if req_info.is_browser_open {
                                                    tracing::debug!("notifications/cancelled received; cancelling in-flight browser_open");
                                                    break LineOutcome::CancelledByClient;
                                                }
                                                tracing::debug!("notifications/cancelled received for non-open request; finishing safely and suppressing reply");
                                                active_cancelled = true;
                                            } else {
                                                cancel_pending_request(&mut pending_lines, &mut cancelled_ids, &cancel_id);
                                            }
                                            continue;
                                        }
                                        pending_lines.push_back(Ok(next_line));
                                    }
                                    Some(Err(err)) => {
                                        pending_lines.push_back(Err(err));
                                        stdin_eof = true;
                                    }
                                    None => {
                                        stdin_eof = true;
                                        if req_info.is_browser_open && !has_non_control_pending_request(&pending_lines) {
                                            tracing::debug!("stdin EOF received during browser_open with no non-control requests queued; cancelling and shutting down");
                                            break LineOutcome::Interrupted;
                                        }
                                    }
                                }
                            }
                        }
                    }
                };
                match outcome {
                    LineOutcome::Interrupted => break,
                    LineOutcome::CancelledByClient => {
                        server.cancel_in_flight_open().await;
                        continue;
                    }
                    LineOutcome::Completed(Some(reply)) => {
                        let write_ok = tokio::select! {
                            res = write_jsonrpc_line(&mut stdout, &reply) => res.is_ok(),
                            signal = &mut stop_signal => {
                                tracing::debug!(signal, "termination signal received while writing stdout; shutting down");
                                false
                            }
                        };
                        if !write_ok {
                            break;
                        }
                    }
                    LineOutcome::Completed(None) => {}
                }
            }
            None => break,
            Some(Err(err)) => {
                tracing::error!(error = %err, "stdin read error; shutting down");
                break;
            }
        }
    }

    if tokio::time::timeout(SHUTDOWN_TIMEOUT, server.shutdown()).await.is_err() {
        tracing::warn!("MCP server shutdown timed out after {}s", SHUTDOWN_TIMEOUT.as_secs());
    }
}

#[cfg(test)]
async fn run_stdio_loop<R, W, S>(server: &mut McpServer, reader: R, stdout: W, stop_signal: S)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
    S: Future<Output = &'static str>,
{
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (tx, rx) = mpsc::channel(STDIN_CHANNEL_CAPACITY);
    let reader_task = tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if tx.send(Ok(line)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });
    run_stdio_loop_rx(server, rx, stdout, stop_signal).await;
    reader_task.abort();
}

async fn termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            return tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = interrupt() => "SIGINT",
            };
        }
    }
    interrupt().await;
    "SIGINT"
}

async fn interrupt() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use antidebrowser_core::local_api::{write_runtime_descriptor, RuntimeDescriptor};
    use antidebrowser_mcp::bridge::LocalApiBridge;
    use serde_json::json;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn termination_signal_cancels_in_flight_request_and_runs_shutdown() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-sig-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let routes_bg = routes.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let routes_c = routes_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push(route.clone());
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "POST /v1/profiles/p1/open" => json!({ "profile_id": "p1", "name": "P1", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x", "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 55 }).to_string(),
                        "POST /v1/profiles/p2/open" => {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p1/close" => json!({ "profile_id": "p1", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (stdout_rx, stdout_tx) = io::duplex(4096);
        let req1 = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p1" } } });
        let req2 = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx.write_all(format!("{req1}\n{req2}\n").as_bytes()).await.unwrap();

        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<&'static str>();
        let routes_wait = routes.clone();
        tokio::spawn(async move {
            // Wait until the hanging p2/open request has arrived, then fire SIGTERM.
            for _ in 0..100 {
                if routes_wait.lock().unwrap().iter().any(|r| r == "POST /v1/profiles/p2/open") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = sig_tx.send("SIGTERM");
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        let t0 = Instant::now();
        run_stdio_loop(&mut server, stdin_rx, stdout_tx, async move { sig_rx.await.unwrap_or("SIGTERM") }).await;
        assert!(t0.elapsed() < Duration::from_secs(3), "SIGTERM during long request must cancel immediately, took {:?}", t0.elapsed());
        assert!(routes.lock().unwrap().iter().any(|r| r == "POST /v1/profiles/p1/close"), "shutdown must close owned profile p1");

        drop(stdout_rx);
        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn termination_signal_interrupts_blocked_stdout_write_and_runs_shutdown() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-stdout-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let routes_bg = routes.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let routes_c = routes_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push(route.clone());
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "POST /v1/profiles/p1/open" => json!({ "profile_id": "p1", "name": "P1", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x", "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 55 }).to_string(),
                        "POST /v1/profiles/p1/close" => json!({ "profile_id": "p1", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        // Tiny stdout buffer that is NEVER drained: tools/list reply (>4KB) blocks write_all.
        let (_stdout_rx_unread, stdout_tx) = io::duplex(64);
        let req1 = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p1" } } });
        let req2 = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} });
        stdin_tx.write_all(format!("{req1}\n{req2}\n").as_bytes()).await.unwrap();

        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<&'static str>();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = sig_tx.send("SIGTERM");
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        let t0 = Instant::now();
        let finished = tokio::time::timeout(
            Duration::from_secs(3),
            run_stdio_loop(&mut server, stdin_rx, stdout_tx, async move { sig_rx.await.unwrap_or("SIGTERM") }),
        ).await;
        assert!(finished.is_ok(), "SIGTERM must interrupt blocked stdout write instead of hanging");
        assert!(t0.elapsed() < Duration::from_secs(3));
        assert!(routes.lock().unwrap().iter().any(|r| r == "POST /v1/profiles/p1/close"), "shutdown must close owned profile p1");

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn termination_signal_during_browser_open_closes_in_flight_non_keep_open_profile() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-inflight-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    let req_body: Value = req.split_once("\r\n\r\n")
                        .and_then(|(_, b)| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push((route.clone(), req_body));
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p2/status" => {
                            json!({ "profile_id": "p2", "name": "P2", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string()
                        }
                        "POST /v1/profiles/p2/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p2/close" => json!({ "profile_id": "p2", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (_stdout_rx, stdout_tx) = io::duplex(4096);
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx.write_all(format!("{req}\n").as_bytes()).await.unwrap();

        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<&'static str>();
        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = sig_tx.send("SIGTERM");
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        run_stdio_loop(&mut server, stdin_rx, stdout_tx, async move { sig_rx.await.unwrap_or("SIGTERM") }).await;
        let recorded = routes.lock().unwrap().clone();
        let open_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/open")
            .and_then(|(_, b)| b["client_request_id"].as_str())
            .expect("open must send client_request_id");
        let close_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/close")
            .and_then(|(_, b)| b["expected_request_id"].as_str())
            .expect("shutdown must close in-flight non-keep_open profile p2 with expected_request_id");
        assert_eq!(close_req_id, open_req_id, "close expected_request_id must match open client_request_id");

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn termination_signal_during_browser_open_never_closes_keep_open_or_pre_running_profile() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-inflight-keep-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push(route.clone());
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p_already/status" => json!({ "profile_id": "p_already", "name": "Already", "state": "running", "debug_port": null, "ws_url": "ws://127.0.0.1:1/a", "keep_open": false, "pid": 55, "headless": false, "started_at": 100 }).to_string(),
                        "POST /v1/profiles/p_already/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p_already/close" => json!({ "profile_id": "p_already", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (_stdout_rx, stdout_tx) = io::duplex(4096);
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p_already" } } });
        stdin_tx.write_all(format!("{req}\n").as_bytes()).await.unwrap();

        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<&'static str>();
        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = sig_tx.send("SIGTERM");
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        run_stdio_loop(&mut server, stdin_rx, stdout_tx, async move { sig_rx.await.unwrap_or("SIGTERM") }).await;
        assert!(!routes.lock().unwrap().iter().any(|r| r == "POST /v1/profiles/p_already/close"), "shutdown must NOT close a profile that was already running before browser_open");

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn shutdown_timeout_matches_chromium_stop_budget() {
        assert!(SHUTDOWN_TIMEOUT >= Duration::from_secs(30), "SHUTDOWN_TIMEOUT must be >= 30s, got {:?}", SHUTDOWN_TIMEOUT);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocking_stdin_thread_does_not_hang_exit_on_sigterm_while_stdin_stays_open() {
        use std::os::unix::net::UnixStream;
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let lines_rx = spawn_blocking_line_reader(std::io::BufReader::new(reader));

        // Send a ping first, keep writer open (never send EOF), then fire SIGTERM.
        use std::io::Write;
        writeln!(writer, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        writer.flush().unwrap();

        let (mut stdout_rx, stdout_tx) = io::duplex(4096);
        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<&'static str>();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = stdout_rx.read(&mut buf).await;
            let _ = sig_tx.send("SIGTERM");
        });

        let mut server = McpServer::new(LocalApiBridge::new(
            std::env::temp_dir().join(format!("antidebrowser-mcp-open-stdin-{}", uuid::Uuid::new_v4())),
            true,
        ));
        let t0 = Instant::now();
        run_stdio_loop_rx(&mut server, lines_rx, stdout_tx, async move { sig_rx.await.unwrap_or("SIGTERM") }).await;
        assert!(t0.elapsed() < Duration::from_secs(2), "loop must exit promptly while stdin remains open, took {:?}", t0.elapsed());
        // Keep `writer` alive until after loop exits to prove open stdin did not block shutdown.
        drop(writer);
    }

    #[tokio::test]
    async fn stdin_eof_during_browser_open_cancels_in_flight_open_immediately() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-eof-open-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    let req_body: Value = req.split_once("\r\n\r\n")
                        .and_then(|(_, b)| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push((route.clone(), req_body));
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p2/status" => {
                            json!({ "profile_id": "p2", "name": "P2", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string()
                        }
                        "POST /v1/profiles/p2/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p2/close" => json!({ "profile_id": "p2", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (_stdout_rx, stdout_tx) = io::duplex(4096);
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx.write_all(format!("{req}\n").as_bytes()).await.unwrap();

        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Close stdin (EOF) while browser_open is still in flight; no SIGTERM is sent.
            drop(stdin_tx);
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        let t0 = Instant::now();
        let finished = tokio::time::timeout(
            Duration::from_secs(3),
            run_stdio_loop(&mut server, stdin_rx, stdout_tx, std::future::pending::<&'static str>()),
        ).await;
        assert!(finished.is_ok(), "stdin EOF during browser_open must interrupt immediately instead of hanging");
        assert!(t0.elapsed() < Duration::from_secs(3));
        let recorded = routes.lock().unwrap().clone();
        let open_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/open")
            .and_then(|(_, b)| b["client_request_id"].as_str())
            .expect("open must send client_request_id");
        let close_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/close")
            .and_then(|(_, b)| b["expected_request_id"].as_str())
            .expect("shutdown after EOF must close in-flight non-keep_open profile p2 with expected_request_id");
        assert_eq!(close_req_id, open_req_id);

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn stdin_eof_preserves_pipelined_smoke_requests_and_cancelled_notification_aborts_open() {
        // 1. Batch smoke pattern (initialize + initialized + tools/list + immediate stdin EOF) must emit both replies.
        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (mut stdout_rx, stdout_tx) = io::duplex(65536);
        let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05" } });
        let init_notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
        let tools_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} });
        stdin_tx.write_all(format!("{init_req}\n{init_notif}\n{tools_req}\n").as_bytes()).await.unwrap();
        drop(stdin_tx);

        let mut smoke_server = McpServer::new(LocalApiBridge::new(
            std::env::temp_dir().join(format!("antidebrowser-mcp-smoke-eof-{}", uuid::Uuid::new_v4())),
            true,
        ));
        run_stdio_loop(&mut smoke_server, stdin_rx, stdout_tx, std::future::pending::<&'static str>()).await;
        let mut out = String::new();
        stdout_rx.read_to_string(&mut out).await.unwrap();
        let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2, "pipelined initialize + tools/list followed by immediate EOF must emit 2 replies, got: {out}");
        let r1: Value = serde_json::from_str(lines[0]).unwrap();
        let r2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r1["id"], 1);
        assert_eq!(r2["id"], 2);
        assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 29);

        // 2. notifications/cancelled cancels in-flight browser_open, sends expected_request_id close, and keeps server alive.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-cancel-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    let req_body: Value = req.split_once("\r\n\r\n")
                        .and_then(|(_, b)| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push((route.clone(), req_body));
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p2/status" => {
                            json!({ "profile_id": "p2", "name": "P2", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string()
                        }
                        "POST /v1/profiles/p2/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p2/close" => json!({ "profile_id": "p2", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx2, stdin_rx2) = io::duplex(4096);
        let (mut stdout_rx2, stdout_tx2) = io::duplex(4096);
        let open_req = json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx2.write_all(format!("{open_req}\n").as_bytes()).await.unwrap();

        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let cancel = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 10, "reason": "user aborted" } });
            let ping = json!({ "jsonrpc": "2.0", "id": 11, "method": "ping", "params": {} });
            let _ = stdin_tx2.write_all(format!("{cancel}\n{ping}\n").as_bytes()).await;
            drop(stdin_tx2);
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        let finished = tokio::time::timeout(
            Duration::from_secs(4),
            run_stdio_loop(&mut server, stdin_rx2, stdout_tx2, std::future::pending::<&'static str>()),
        ).await;
        assert!(finished.is_ok(), "notifications/cancelled must cancel hanging browser_open promptly");

        let mut out2 = String::new();
        stdout_rx2.read_to_string(&mut out2).await.unwrap();
        let reply: Value = serde_json::from_str(out2.trim()).expect("must receive ping response after cancellation");
        assert_eq!(reply["id"], 11);

        let recorded = routes.lock().unwrap().clone();
        let open_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/open")
            .and_then(|(_, b)| b["client_request_id"].as_str())
            .expect("open must send client_request_id");
        let close_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/close")
            .and_then(|(_, b)| b["expected_request_id"].as_str())
            .expect("notifications/cancelled must cancel in-flight open with expected_request_id");
        assert_eq!(close_req_id, open_req_id);

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn queued_request_cancelled_before_execution_by_notifications_cancelled() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-qcancel-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push(route.clone());
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p2/status" => json!({ "profile_id": "p2", "name": "P2", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string(),
                        "POST /v1/profiles/p2/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            json!({ "profile_id": "p2", "name": "P2", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x", "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 55 }).to_string()
                        }
                        "GET /v1/profiles" => json!({ "profiles": [], "default_agent_profile_id": null }).to_string(),
                        "POST /v1/profiles/p2/close" => json!({ "profile_id": "p2", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (mut stdout_rx, stdout_tx) = io::duplex(65536);
        let req1 = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx.write_all(format!("{req1}\n").as_bytes()).await.unwrap();

        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Queue req2 (profiles_list) and then cancel req2 while req1 is still running,
            // followed by a real non-control request (tools/list, id=21) so stdin EOF does not abort req1.
            let req2 = json!({ "jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": { "name": "antidebrowser_profiles_list", "arguments": {} } });
            let cancel2 = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 20 } });
            let req3 = json!({ "jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": {} });
            let _ = stdin_tx.write_all(format!("{req2}\n{cancel2}\n{req3}\n").as_bytes()).await;
            drop(stdin_tx);
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        run_stdio_loop(&mut server, stdin_rx, stdout_tx, std::future::pending::<&'static str>()).await;

        let mut out = String::new();
        stdout_rx.read_to_string(&mut out).await.unwrap();
        let replies: Vec<Value> = out.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ids: Vec<i64> = replies.iter().filter_map(|v| v["id"].as_i64()).collect();
        assert_eq!(ids, vec![1, 21], "cancelled queued request id=20 must be dropped before execution, got replies: {out}");
        assert!(
            !routes.lock().unwrap().iter().any(|r| r == "GET /v1/profiles"),
            "cancelled queued profiles_list must NEVER execute against local API"
        );

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn notifications_cancelled_does_not_abort_non_open_tool_mid_flight_but_suppresses_reply() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-nonopen-cancel-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let close_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen_bg, fin_bg) = (close_seen.clone(), close_finished.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (seen_c, fin_c) = (seen_bg.clone(), fin_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p1/status" => json!({ "profile_id": "p1", "name": "P1", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string(),
                        "POST /v1/profiles/p1/open" => json!({ "profile_id": "p1", "name": "P1", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x", "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 55 }).to_string(),
                        "POST /v1/profiles/p1/close" => {
                            seen_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            fin_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            json!({ "profile_id": "p1", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string()
                        }
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (mut stdout_rx, stdout_tx) = io::duplex(65536);
        let req_open = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p1" } } });
        let req_close = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "antidebrowser_browser_close", "arguments": { "profile_id": "p1" } } });
        stdin_tx.write_all(format!("{req_open}\n{req_close}\n").as_bytes()).await.unwrap();

        let close_wait = close_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if close_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Cancel browser_close mid-flight, then query browser_status to verify MCP state stayed consistent.
            let cancel_close = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } });
            let req_status = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "antidebrowser_browser_status", "arguments": {} } });
            let _ = stdin_tx.write_all(format!("{cancel_close}\n{req_status}\n").as_bytes()).await;
            drop(stdin_tx);
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        run_stdio_loop(&mut server, stdin_rx, stdout_tx, std::future::pending::<&'static str>()).await;

        assert!(close_finished.load(std::sync::atomic::Ordering::SeqCst), "browser_close must run to completion instead of aborting mid-flight");
        let mut out = String::new();
        stdout_rx.read_to_string(&mut out).await.unwrap();
        let replies: Vec<Value> = out.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ids: Vec<i64> = replies.iter().filter_map(|v| v["id"].as_i64()).collect();
        assert_eq!(ids, vec![1, 3], "reply for cancelled non-open request id=2 must be suppressed, got: {out}");
        let status_text = replies[1]["result"]["content"][0]["text"].as_str().unwrap();
        let status_json: Value = serde_json::from_str(status_text).unwrap();
        assert_eq!(status_json["owned_profiles"].as_array().unwrap().len(), 0, "browser_close must have completed cleanly and removed p1 from owned_profiles");

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn stdin_eof_during_browser_open_with_only_ping_and_notifications_queued_cancels_immediately() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-main-eof-ping-{}", uuid::Uuid::new_v4()));
        write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
            protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
            nonce: "n".repeat(64), port, pid: std::process::id(), started_at: 0, readiness: "ready".into(),
        }).unwrap();

        let routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let open_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (routes_bg, open_bg) = (routes.clone(), open_seen.clone());
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (routes_c, open_c) = (routes_bg.clone(), open_bg.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let route = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                    let req_body: Value = req.split_once("\r\n\r\n")
                        .and_then(|(_, b)| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    if route != "GET /v1/health" {
                        routes_c.lock().unwrap().push((route.clone(), req_body));
                    }
                    let body = match route.as_str() {
                        "GET /v1/health" => json!({ "ok": true, "app_version": "test", "pid": 1, "generation": "g", "active_profiles": 0 }).to_string(),
                        "GET /v1/profiles/p2/status" => json!({ "profile_id": "p2", "name": "P2", "state": "stopped", "debug_port": null, "ws_url": null, "keep_open": false, "pid": null, "headless": null, "started_at": null }).to_string(),
                        "POST /v1/profiles/p2/open" => {
                            open_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        "POST /v1/profiles/p2/close" => json!({ "profile_id": "p2", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false }).to_string(),
                        _ => json!({ "error": "not found", "code": "not_found" }).to_string(),
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (mut stdin_tx, stdin_rx) = io::duplex(4096);
        let (_stdout_rx, stdout_tx) = io::duplex(4096);
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "antidebrowser_browser_open", "arguments": { "profile_id": "p2" } } });
        stdin_tx.write_all(format!("{req}\n").as_bytes()).await.unwrap();

        let open_wait = open_seen.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if open_wait.load(std::sync::atomic::Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Send only ping + notification, then close stdin (EOF).
            let ping = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} });
            let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
            let _ = stdin_tx.write_all(format!("{ping}\n{notif}\n").as_bytes()).await;
            drop(stdin_tx);
        });

        let mut server = McpServer::new(LocalApiBridge::new(data_dir.clone(), true));
        let t0 = Instant::now();
        let finished = tokio::time::timeout(
            Duration::from_secs(3),
            run_stdio_loop(&mut server, stdin_rx, stdout_tx, std::future::pending::<&'static str>()),
        ).await;
        assert!(finished.is_ok(), "stdin EOF during browser_open with only ping/notifications queued must interrupt immediately");
        assert!(t0.elapsed() < Duration::from_secs(3));
        let recorded = routes.lock().unwrap().clone();
        let open_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/open")
            .and_then(|(_, b)| b["client_request_id"].as_str())
            .expect("open must send client_request_id");
        let close_req_id = recorded.iter()
            .find(|(r, _)| r == "POST /v1/profiles/p2/close")
            .and_then(|(_, b)| b["expected_request_id"].as_str())
            .expect("shutdown after EOF must close in-flight non-keep_open profile p2 with expected_request_id");
        assert_eq!(close_req_id, open_req_id);

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
