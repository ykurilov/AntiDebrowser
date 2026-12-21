//! Stdio entrypoint for `antidebrowser-mcp` (stdout = JSON-RPC 2.0 only, stderr = logs).

use antidebrowser_mcp::protocol::McpServer;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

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
    let mut lines = BufReader::new(io::stdin()).lines();
    let mut stdout = io::stdout();
    let stop_signal = termination_signal();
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
                if let Some(reply) = server.handle_line(&line).await {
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

    server.shutdown().await;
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
