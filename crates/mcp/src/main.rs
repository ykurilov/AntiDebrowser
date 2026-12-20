//! Stdio entrypoint for the `antidebrowser-mcp` pure-Rust MCP server.
//!
//! Strict stdio discipline:
//! - stdout is reserved EXCLUSIVELY for newline-delimited JSON-RPC 2.0 responses.
//! - All tracing/diagnostic logs go strictly to stderr.
//! - On stdin EOF, shuts down cleanly and closes ONLY profiles owned by this MCP connection
//!   (never closing `keep_open` or user-opened profiles).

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

    loop {
        match lines.next_line().await {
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

fn init_stderr_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .try_init();
}
