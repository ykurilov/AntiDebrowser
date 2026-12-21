//! Stdio entrypoint for `antidebrowser-mcp` (stdout = JSON-RPC 2.0 only, stderr = logs).

use std::future::Future;
use std::time::Duration;

use antidebrowser_mcp::protocol::McpServer;
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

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
    run_stdio_loop(&mut server, io::stdin(), io::stdout(), termination_signal()).await;
}

async fn run_stdio_loop<R, W, S>(server: &mut McpServer, reader: R, mut stdout: W, stop_signal: S)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: Future<Output = &'static str>,
{
    let mut lines = BufReader::new(reader).lines();
    tokio::pin!(stop_signal);

    loop {
        let next = tokio::select! {
            next = lines.next_line() => next,
            signal = &mut stop_signal => {
                tracing::debug!(signal, "termination signal received; shutting down");
                break;
            }
        };
        match next {
            Ok(Some(line)) => {
                let handled = tokio::select! {
                    reply = server.handle_line(&line) => Some(reply),
                    signal = &mut stop_signal => {
                        tracing::debug!(signal, "termination signal received during request; cancelling and shutting down");
                        None
                    }
                };
                let Some(reply) = handled else { break };
                if let Some(reply) = reply {
                    if stdout.write_all(reply.as_bytes()).await.is_err()
                        || stdout.write_all(b"\n").await.is_err()
                        || stdout.flush().await.is_err()
                    {
                        break;
                    }
                }
            }
            Ok(None) => break,
            Err(err) => {
                tracing::error!(error = %err, "stdin read error; shutting down");
                break;
            }
        }
    }

    if tokio::time::timeout(SHUTDOWN_TIMEOUT, server.shutdown()).await.is_err() {
        tracing::warn!("MCP server shutdown timed out after {}s", SHUTDOWN_TIMEOUT.as_secs());
    }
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
}
