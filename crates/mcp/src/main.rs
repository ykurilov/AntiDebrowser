//! Stdio entrypoint for the `antidebrowser-mcp` pure-Rust MCP server.
//!
//! Strict stdio discipline:
//! - stdout is reserved EXCLUSIVELY for newline-delimited JSON-RPC 2.0 responses.
//! - All tracing/diagnostic logs go strictly to stderr.
//! - On stdin EOF, SIGTERM or SIGINT, shuts down cleanly:
//!   - Closes ONLY profiles owned by this MCP connection (never closing `keep_open`, user-opened,
//!     or since-relaunched profiles).
//!   - For profiles that remain open (`keep_open` or opened externally), closes ONLY the tabs
//!     created by this MCP session (`owned_tab_ids`) via `Target.closeTarget`, leaving user and
//!     other-agent tabs untouched.

use antidebrowser_mcp::protocol::McpServer;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    init_stderr_logging();

    let mut server = McpServer::from_env();
    let stdin = io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = io::stdout();
    let stop_signal = termination_signal();
    tokio::pin!(stop_signal);

    loop {
        // `next_line` is cancel-safe, so a signal never loses a partially read request.
        let next = tokio::select! {
            next = lines.next_line() => next,
            signal = &mut stop_signal => {
                tracing::debug!(signal, "termination signal received; shutting down antidebrowser-mcp");
                break;
            }
        };
        match next {
            Ok(Some(line)) => {
                if let Some(reply) = server.handle_line(&line).await {
                    if let Err(err) = stdout.write_all(reply.as_bytes()).await {
                        tracing::error!(error = %err, "failed writing JSON-RPC response to stdout");
                        break;
                    }
                    if let Err(err) = stdout.write_all(b"\n").await {
                        tracing::error!(error = %err, "failed writing newline to stdout");
                        break;
                    }
                    if let Err(err) = stdout.flush().await {
                        tracing::error!(error = %err, "failed flushing stdout");
                        break;
                    }
                }
            }
            Ok(None) => {
                tracing::debug!("stdin EOF received; shutting down antidebrowser-mcp");
                break;
            }
            Err(err) => {
                tracing::error!(error = %err, "stdin read error; shutting down antidebrowser-mcp");
                break;
            }
        }
    }

    server.shutdown().await;
}

/// Resolves with the signal name on SIGTERM or SIGINT (Ctrl+C).
async fn termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => tokio::select! {
                _ = terminate.recv() => "SIGTERM",
                _ = interrupt() => "SIGINT",
            },
            Err(err) => {
                tracing::warn!(error = %err, "cannot listen for SIGTERM; only SIGINT will stop the server");
                interrupt().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        interrupt().await;
        "SIGINT"
    }
}

/// Waits for Ctrl+C; if the handler cannot be installed, never resolves (stdin EOF still works).
async fn interrupt() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %err, "cannot listen for SIGINT");
        std::future::pending::<()>().await;
    }
}

fn init_stderr_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .try_init();
}
