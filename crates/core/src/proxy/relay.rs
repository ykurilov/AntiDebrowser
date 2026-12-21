//! Local loopback HTTP proxy relay (`127.0.0.1:<port>`) supporting HTTP, HTTPS (rustls),
//! and SOCKS5 (RFC 1928/1929) upstreams with structured failure telemetry and instant kill-switch.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::Utc;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::models::{ProxyFailureReason, ProxyScheme, ProxySpec};
use crate::proxy::socks5::{connect_tcp_classified, open_socks5_tunnel};

/// Maximum allowed HTTP header block size (64 KiB) from client or upstream.
pub const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Default timeout for upstream TCP/TLS/SOCKS5 connect and proxy handshake.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Structured telemetry snapshot for the most recent upstream failure observed by the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFailureSnapshot {
    pub reason: ProxyFailureReason,
    pub http_status: Option<u16>,
    pub detail: String,
    pub at_ms: i64,
}

/// Errors returned when starting the loopback relay listener.
#[derive(Debug, thiserror::Error)]
pub enum RelayStartError {
    #[error("failed to bind loopback relay on 127.0.0.1:{port}: {source}")]
    BindFailed {
        port: u16,
        #[source]
        source: io::Error,
    },

    #[error("failed to initialize rustls client config: {0}")]
    TlsConfig(String),
}

/// Running loopback proxy relay handle.
///
/// Dropping or calling `close()` / `shutdown()` cancels the internal `CancellationToken`,
/// immediately tearing down the accept loop and all active bidirectional tunnels.
pub struct ProxyRelayHandle {
    port: u16,
    cancel: CancellationToken,
    last_failure: Arc<Mutex<Option<RelayFailureSnapshot>>>,
    _accept_task: JoinHandle<()>,
}

impl ProxyRelayHandle {
    /// Starts a loopback relay on `127.0.0.1:<bind_port>` (`0` for an ephemeral port).
    pub async fn start(proxy: ProxySpec, bind_port: u16) -> Result<Self, RelayStartError> {
        Self::start_with_timeout(proxy, bind_port, DEFAULT_UPSTREAM_TIMEOUT).await
    }

    /// Starts a loopback relay with a custom upstream connect/handshake timeout.
    pub async fn start_with_timeout(
        proxy: ProxySpec,
        bind_port: u16,
        upstream_timeout: Duration,
    ) -> Result<Self, RelayStartError> {
        let tls_connector = if proxy.scheme == ProxyScheme::Https {
            Some(Arc::new(build_default_tls_connector()?))
        } else {
            None
        };
        Self::start_internal(proxy, bind_port, upstream_timeout, tls_connector).await
    }

    async fn start_internal(
        proxy: ProxySpec,
        bind_port: u16,
        upstream_timeout: Duration,
        tls_connector: Option<Arc<TlsConnector>>,
    ) -> Result<Self, RelayStartError> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], bind_port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|source| RelayStartError::BindFailed {
                port: bind_port,
                source,
            })?;
        let actual_port = listener
            .local_addr()
            .map_err(|source| RelayStartError::BindFailed {
                port: bind_port,
                source,
            })?
            .port();

        let cancel = CancellationToken::new();
        let last_failure = Arc::new(Mutex::new(None));

        let ctx = Arc::new(RelayContext {
            proxy,
            upstream_timeout,
            tls_connector,
            cancel: cancel.clone(),
            last_failure: last_failure.clone(),
        });

        let accept_cancel = cancel.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_cancel.cancelled() => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_ctx = ctx.clone();
                                tokio::spawn(async move {
                                    handle_client_connection(stream, conn_ctx).await;
                                });
                            }
                            Err(err) => {
                                tracing::debug!("relay accept error: {err}");
                                if accept_cancel.is_cancelled() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            port: actual_port,
            cancel,
            last_failure,
            _accept_task: accept_task,
        })
    }

    /// Returns the bound loopback port on `127.0.0.1`.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the local HTTP proxy URL (`http://127.0.0.1:<port>`).
    pub fn local_proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Returns and clears the most recent upstream failure snapshot.
    pub fn take_last_failure(&self) -> Option<RelayFailureSnapshot> {
        self.last_failure
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// Clones the most recent upstream failure snapshot without clearing it.
    pub fn last_failure(&self) -> Option<RelayFailureSnapshot> {
        self.last_failure
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Immediately cancels all active relay tunnels and stops accepting new connections.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Consumes the handle and immediately terminates all active tunnels and the listener.
    pub fn close(self) {
        self.shutdown();
    }
}

impl Drop for ProxyRelayHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct RelayContext {
    proxy: ProxySpec,
    upstream_timeout: Duration,
    tls_connector: Option<Arc<TlsConnector>>,
    cancel: CancellationToken,
    last_failure: Arc<Mutex<Option<RelayFailureSnapshot>>>,
}

impl RelayContext {
    fn record_failure(
        &self,
        reason: ProxyFailureReason,
        http_status: Option<u16>,
        detail: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.last_failure.lock() {
            *guard = Some(RelayFailureSnapshot {
                reason,
                http_status,
                detail: detail.into(),
                at_ms: Utc::now().timestamp_millis(),
            });
        }
    }

    fn proxy_auth_header_value(&self) -> Option<String> {
        if !self.proxy.has_auth() {
            return None;
        }
        let creds = format!("{}:{}", self.proxy.username, self.proxy.password.expose());
        Some(format!("Basic {}", BASE64_STANDARD.encode(creds.as_bytes())))
    }
}

fn build_default_tls_connector() -> Result<TlsConnector, RelayStartError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RelayStartError::TlsConfig(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(config)))
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

async fn handle_client_connection(mut client: TcpStream, ctx: Arc<RelayContext>) {
    let head_result = read_http_head(&mut client, MAX_HEAD_BYTES, &ctx.cancel).await;
    let (head_bytes, rest) = match head_result {
        Ok(Some(pair)) => pair,
        Ok(None) => return,
        Err(_) => {
            let _ = write_error_response(&mut client, 400, "Bad Request").await;
            return;
        }
    };

    let req = match parse_http_request(&head_bytes) {
        Some(r) => r,
        None => {
            let _ = write_error_response(&mut client, 400, "Bad Request").await;
            return;
        }
    };

    match ctx.proxy.scheme {
        ProxyScheme::Http => handle_http_or_https_proxy(client, req, rest, ctx, false).await,
        ProxyScheme::Https => handle_http_or_https_proxy(client, req, rest, ctx, true).await,
        ProxyScheme::Socks5 => handle_socks5_proxy(client, req, rest, ctx).await,
    }
}

async fn handle_http_or_https_proxy(
    mut client: TcpStream,
    req: ParsedHttpRequest,
    rest: Vec<u8>,
    ctx: Arc<RelayContext>,
    use_tls: bool,
) {
    let upstream_tcp = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        _ = wait_for_client_eof(&client) => return,
        res = tokio::time::timeout(
            ctx.upstream_timeout,
            connect_tcp_classified(&ctx.proxy.host, ctx.proxy.port),
        ) => {
            match res {
                Ok(Ok(stream)) => stream,
                Ok(Err((reason, detail))) => {
                    ctx.record_failure(reason, None, detail);
                    let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                    return;
                }
                Err(_) => {
                    ctx.record_failure(
                        ProxyFailureReason::Timeout,
                        None,
                        "upstream proxy TCP connect timed out",
                    );
                    let _ = write_error_response(&mut client, 504, "Gateway Timeout").await;
                    return;
                }
            }
        }
    };

    if use_tls {
        let Some(connector) = ctx.tls_connector.as_ref() else {
            ctx.record_failure(
                ProxyFailureReason::TlsError,
                None,
                "TLS connector not initialized",
            );
            let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
            return;
        };

        let host_clean = ctx
            .proxy
            .host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(ctx.proxy.host.trim())
            .to_string();

        let server_name = match ServerName::try_from(host_clean) {
            Ok(name) => name,
            Err(err) => {
                ctx.record_failure(
                    ProxyFailureReason::TlsError,
                    None,
                    format!("invalid TLS server name: {err}"),
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                return;
            }
        };

        let tls_stream = tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            _ = wait_for_client_eof(&client) => return,
            res = tokio::time::timeout(
                ctx.upstream_timeout,
                connector.connect(server_name, upstream_tcp),
            ) => {
                match res {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        ctx.record_failure(
                            ProxyFailureReason::TlsError,
                            None,
                            format!("HTTPS proxy TLS handshake failed: {err}"),
                        );
                        let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                        return;
                    }
                    Err(_) => {
                        ctx.record_failure(
                            ProxyFailureReason::Timeout,
                            None,
                            "HTTPS proxy TLS handshake timed out",
                        );
                        let _ = write_error_response(&mut client, 504, "Gateway Timeout").await;
                        return;
                    }
                }
            }
        };

        handle_http_upstream(client, tls_stream, req, rest, ctx).await;
    } else {
        handle_http_upstream(client, upstream_tcp, req, rest, ctx).await;
    }
}

async fn handle_http_upstream<U>(
    mut client: TcpStream,
    mut upstream: U,
    req: ParsedHttpRequest,
    rest: Vec<u8>,
    ctx: Arc<RelayContext>,
) where
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let auth_header = ctx.proxy_auth_header_value();

    if req.method.eq_ignore_ascii_case("CONNECT") {
        let mut connect_buf = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
            req.target, req.target
        );
        if let Some(auth) = auth_header {
            connect_buf.push_str("Proxy-Authorization: ");
            connect_buf.push_str(&auth);
            connect_buf.push_str("\r\n");
        }
        connect_buf.push_str("\r\n");

        let write_ok = tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            res = tokio::time::timeout(ctx.upstream_timeout, upstream.write_all(connect_buf.as_bytes())) => res,
        };
        match write_ok {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                ctx.record_failure(
                    ProxyFailureReason::ConnectionFailed,
                    None,
                    format!("failed writing CONNECT to upstream: {err}"),
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                return;
            }
            Err(_) => {
                ctx.record_failure(
                    ProxyFailureReason::Timeout,
                    None,
                    "timed out writing CONNECT to upstream",
                );
                let _ = write_error_response(&mut client, 504, "Gateway Timeout").await;
                return;
            }
        }

        let resp_res = tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            _ = wait_for_client_eof(&client) => return,
            res = tokio::time::timeout(
                ctx.upstream_timeout,
                read_http_head(&mut upstream, MAX_HEAD_BYTES, &ctx.cancel),
            ) => res,
        };

        let (resp_head, extra) = match resp_res {
            Ok(Ok(Some(pair))) => pair,
            Ok(Ok(None)) => {
                ctx.record_failure(
                    ProxyFailureReason::ConnectionFailed,
                    None,
                    "upstream proxy closed connection before CONNECT response",
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                return;
            }
            Ok(Err(err)) => {
                ctx.record_failure(
                    ProxyFailureReason::ConnectionFailed,
                    None,
                    format!("failed reading CONNECT response: {err}"),
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                return;
            }
            Err(_) => {
                ctx.record_failure(
                    ProxyFailureReason::Timeout,
                    None,
                    "upstream proxy timed out on CONNECT",
                );
                let _ = write_error_response(&mut client, 504, "Gateway Timeout").await;
                return;
            }
        };

        let status = match parse_http_status_code(&resp_head) {
            Some(code) => code,
            None => {
                ctx.record_failure(
                    ProxyFailureReason::ConnectionFailed,
                    None,
                    "malformed HTTP status line from upstream proxy on CONNECT",
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                return;
            }
        };

        match status {
            200..=299 => {
                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if !extra.is_empty() && client.write_all(&extra).await.is_err() {
                    return;
                }
                if !rest.is_empty() && upstream.write_all(&rest).await.is_err() {
                    return;
                }
                tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
            }
            407 => {
                ctx.record_failure(
                    ProxyFailureReason::AuthenticationFailed,
                    Some(407),
                    "upstream proxy returned HTTP 407 Proxy Authentication Required on CONNECT",
                );
                // CRITICAL: NEVER forward 407 to Chromium (prevents native auth popup).
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
            }
            402 => {
                ctx.record_failure(
                    ProxyFailureReason::PaymentRequired,
                    Some(402),
                    "upstream proxy returned HTTP 402 Payment Required on CONNECT",
                );
                let _ = write_error_response(&mut client, 402, "Payment Required").await;
            }
            403 => {
                ctx.record_failure(
                    ProxyFailureReason::ForbiddenByProxy,
                    Some(403),
                    "upstream proxy returned HTTP 403 Forbidden on CONNECT",
                );
                let _ = write_error_response(&mut client, 403, "Forbidden").await;
            }
            code => {
                ctx.record_failure(
                    ProxyFailureReason::ConnectionFailed,
                    Some(code),
                    format!("upstream proxy rejected CONNECT with HTTP {code}"),
                );
                let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
            }
        }
        return;
    }

    // Plain HTTP request through HTTP/HTTPS upstream proxy.
    let mut out = format!("{} {} {}\r\n", req.method, req.target, req.version);
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if let Some(auth) = auth_header {
        out.push_str("Proxy-Authorization: ");
        out.push_str(&auth);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let write_res = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        res = tokio::time::timeout(ctx.upstream_timeout, async {
            up_w.write_all(out.as_bytes()).await?;
            if !rest.is_empty() {
                up_w.write_all(&rest).await?;
            }
            Ok::<(), io::Error>(())
        }) => res,
    };

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            ctx.record_failure(
                ProxyFailureReason::ConnectionFailed,
                None,
                format!("failed sending HTTP request to upstream proxy: {err}"),
            );
            let _ = write_error_response(&mut client_w, 502, "Bad Gateway").await;
            return;
        }
        Err(_) => {
            ctx.record_failure(
                ProxyFailureReason::Timeout,
                None,
                "timed out sending HTTP request to upstream proxy",
            );
            let _ = write_error_response(&mut client_w, 504, "Gateway Timeout").await;
            return;
        }
    }

    // Forward any remaining client request body concurrently while reading upstream's response head.
    let stop_c2u = ctx.cancel.child_token();
    let c2u_cancel = stop_c2u.clone();
    let c2u_task = tokio::spawn(async move {
        tokio::select! {
            _ = c2u_cancel.cancelled() => {}
            _ = tokio::io::copy(&mut client_r, &mut up_w) => {}
        }
    });

    let resp_res = tokio::select! {
        _ = ctx.cancel.cancelled() => {
            stop_c2u.cancel();
            c2u_task.abort();
            return;
        }
        res = tokio::time::timeout(
            ctx.upstream_timeout,
            read_http_head(&mut up_r, MAX_HEAD_BYTES, &ctx.cancel),
        ) => res,
    };

    let (resp_head, extra) = match resp_res {
        Ok(Ok(Some(pair))) => pair,
        Ok(Ok(None)) => {
            stop_c2u.cancel();
            ctx.record_failure(
                ProxyFailureReason::ConnectionFailed,
                None,
                "upstream proxy closed connection before HTTP response",
            );
            let _ = write_error_response(&mut client_w, 502, "Bad Gateway").await;
            return;
        }
        Ok(Err(err)) => {
            stop_c2u.cancel();
            ctx.record_failure(
                ProxyFailureReason::ConnectionFailed,
                None,
                format!("failed reading HTTP response from upstream proxy: {err}"),
            );
            let _ = write_error_response(&mut client_w, 502, "Bad Gateway").await;
            return;
        }
        Err(_) => {
            stop_c2u.cancel();
            ctx.record_failure(
                ProxyFailureReason::Timeout,
                None,
                "upstream proxy timed out on HTTP request",
            );
            let _ = write_error_response(&mut client_w, 504, "Gateway Timeout").await;
            return;
        }
    };

    if let Some(status) = parse_http_status_code(&resp_head) {
        match status {
            407 => {
                stop_c2u.cancel();
                ctx.record_failure(
                    ProxyFailureReason::AuthenticationFailed,
                    Some(407),
                    "upstream proxy returned HTTP 407 Proxy Authentication Required",
                );
                // CRITICAL: NEVER forward 407 to Chromium.
                let _ = write_error_response(&mut client_w, 502, "Bad Gateway").await;
                return;
            }
            402 => {
                ctx.record_failure(
                    ProxyFailureReason::PaymentRequired,
                    Some(402),
                    "upstream proxy returned HTTP 402 Payment Required",
                );
            }
            // A plain HTTP 403 usually comes from the target site itself, not from the proxy:
            // only CONNECT 403 is attributed to the proxy (see the CONNECT handler).
            _ => {}
        }
    }

    if client_w.write_all(&resp_head).await.is_err() {
        stop_c2u.cancel();
        return;
    }
    if !extra.is_empty() && client_w.write_all(&extra).await.is_err() {
        stop_c2u.cancel();
        return;
    }

    tokio::select! {
        _ = ctx.cancel.cancelled() => {}
        _ = tokio::io::copy(&mut up_r, &mut client_w) => {}
    }

    stop_c2u.cancel();
    let _ = client_w.shutdown().await;
    c2u_task.abort();
}

async fn handle_socks5_proxy(
    mut client: TcpStream,
    req: ParsedHttpRequest,
    rest: Vec<u8>,
    ctx: Arc<RelayContext>,
) {
    if req.method.eq_ignore_ascii_case("CONNECT") {
        let Some((target_host, target_port)) = parse_authority_host_port(&req.target, 443) else {
            let _ = write_error_response(&mut client, 400, "Bad Request").await;
            return;
        };

        let upstream = tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            _ = wait_for_client_eof(&client) => return,
            res = open_socks5_tunnel(&ctx.proxy, &target_host, target_port, ctx.upstream_timeout) => {
                match res {
                    Ok(stream) => stream,
                    Err(err) => {
                        ctx.record_failure(err.to_failure_reason(), None, err.to_string());
                        let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                        return;
                    }
                }
            }
        };

        if client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let mut upstream = upstream;
        if !rest.is_empty() && upstream.write_all(&rest).await.is_err() {
            return;
        }
        tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
        return;
    }

    // Plain HTTP request over SOCKS5: extract (host, port) and rewrite target to origin-form.
    let Some((target_host, target_port, origin_target)) = extract_http_target(&req) else {
        let _ = write_error_response(&mut client, 400, "Bad Request").await;
        return;
    };

    let mut upstream = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        _ = wait_for_client_eof(&client) => return,
        res = open_socks5_tunnel(&ctx.proxy, &target_host, target_port, ctx.upstream_timeout) => {
            match res {
                Ok(stream) => stream,
                Err(err) => {
                    ctx.record_failure(err.to_failure_reason(), None, err.to_string());
                    let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
                    return;
                }
            }
        }
    };

    let mut out = format!("{} {} {}\r\n", req.method, origin_target, req.version);
    let mut has_host_header = false;
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host_header = true;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if !has_host_header {
        let formatted_host = if target_host.contains(':') {
            format!("[{target_host}]")
        } else {
            target_host.clone()
        };
        if target_port == 80 {
            out.push_str(&format!("Host: {formatted_host}\r\n"));
        } else {
            out.push_str(&format!("Host: {formatted_host}:{target_port}\r\n"));
        }
    }
    out.push_str("Connection: close\r\n\r\n");

    let write_res = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        res = tokio::time::timeout(ctx.upstream_timeout, async {
            upstream.write_all(out.as_bytes()).await?;
            if !rest.is_empty() {
                upstream.write_all(&rest).await?;
            }
            Ok::<(), io::Error>(())
        }) => res,
    };

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            ctx.record_failure(
                ProxyFailureReason::ConnectionFailed,
                None,
                format!("failed sending HTTP request over SOCKS5 tunnel: {err}"),
            );
            let _ = write_error_response(&mut client, 502, "Bad Gateway").await;
            return;
        }
        Err(_) => {
            ctx.record_failure(
                ProxyFailureReason::Timeout,
                None,
                "timed out writing HTTP request over SOCKS5 tunnel",
            );
            let _ = write_error_response(&mut client, 504, "Gateway Timeout").await;
            return;
        }
    }

    tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
}

async fn tunnel_bidirectional<A, B>(mut a: A, mut b: B, cancel: CancellationToken)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        _ = cancel.cancelled() => {
            // Drop both streams immediately to tear down active tunnels on kill-switch.
        }
        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
    }
}

/// Completes when the client closes its write half (EOF) without consuming any pipelined bytes.
async fn wait_for_client_eof(stream: &TcpStream) {
    let mut byte = [0u8; 1];
    match stream.peek(&mut byte).await {
        Ok(0) | Err(_) => {}
        Ok(_) => std::future::pending::<()>().await,
    }
}

async fn write_error_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
) -> io::Result<()> {
    let body = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    writer.write_all(body.as_bytes()).await?;
    writer.flush().await
}

/// Reads an HTTP header block terminated by `\r\n\r\n` up to `max_bytes`.
/// Returns `Ok(None)` if EOF occurs cleanly before any bytes are read.
async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    loop {
        let n = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "relay cancelled"));
            }
            res = reader.read(&mut tmp) => res?,
        };

        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before end of HTTP headers",
            ));
        }

        buf.extend_from_slice(&tmp[..n]);

        if let Some(pos) = find_header_end(&buf) {
            let head_end = pos + 4;
            if head_end > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header exceeds MAX_HEAD_BYTES",
                ));
            }
            let rest = buf.split_off(head_end);
            return Ok(Some((buf, rest)));
        }

        if buf.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header exceeds MAX_HEAD_BYTES",
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_request(head: &[u8]) -> Option<ParsedHttpRequest> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next()?.to_string();
    if parts.next().is_some() {
        return None;
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    Some(ParsedHttpRequest {
        method,
        target,
        version,
        headers,
    })
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let first_line_end = head.windows(2).position(|w| w == b"\r\n").unwrap_or(head.len());
    let first_line = std::str::from_utf8(&head[..first_line_end]).ok()?;
    let mut parts = first_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn parse_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let s = authority.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let (host, after_close) = after_open.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if let Some(port_str) = after_close.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else if after_close.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_string(), port));
    }

    match s.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let port = port_str.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            Some((host.to_string(), port))
        }
        Some(_) => None,
        None => Some((s.to_string(), default_port)),
    }
}

fn extract_http_target(req: &ParsedHttpRequest) -> Option<(String, u16, String)> {
    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        let parsed = url::Url::parse(&req.target).ok()?;
        let host = parsed.host_str()?.to_string();
        let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
        let port = parsed.port().unwrap_or(default_port);
        let mut origin = parsed.path().to_string();
        if origin.is_empty() {
            origin.push('/');
        }
        if let Some(q) = parsed.query() {
            origin.push('?');
            origin.push_str(q);
        }
        return Some((host, port, origin));
    }

    // Already origin-form: resolve host/port from Host header.
    let host_header = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())?;
    let (host, port) = parse_authority_host_port(host_header, 80)?;
    let origin = if req.target.is_empty() {
        "/".to_string()
    } else {
        req.target.clone()
    };
    Some((host, port, origin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RedactedString;

    async fn read_response_line(stream: &mut TcpStream) -> String {
        let mut buf = vec![0u8; 4096];
        let mut total = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total.extend_from_slice(&buf[..n]);
            if find_header_end(&total).is_some() {
                break;
            }
        }
        String::from_utf8_lossy(&total).to_string()
    }

    #[tokio::test]
    async fn http_upstream_connect_injects_auth_and_tunnels_data() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();

        let expected_auth = format!(
            "Basic {}",
            BASE64_STANDARD.encode(b"alice:sec:ret")
        );
        let expected_auth_clone = expected_auth.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let (head, _) = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel)
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(
                text.contains(&format!("Proxy-Authorization: {expected_auth_clone}\r\n")),
                "missing auth header: {text}"
            );
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();

            let mut msg = [0u8; 5];
            sock.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"HELLO");
            sock.write_all(b"WORLD").await.unwrap();
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: "alice".to_string(),
            password: RedactedString::new("sec:ret"),
        };

        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();

        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "resp: {resp}");

        client.write_all(b"HELLO").await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"WORLD");

        assert!(relay.last_failure().is_none());
        relay.close();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_upstream_407_never_reaches_client_and_records_telemetry() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let _ = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n",
                )
                .await;
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: "bad".to_string(),
            password: RedactedString::new("creds"),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();

        let resp = read_response_line(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 502 "),
            "client must receive 502 instead of 407, got: {resp}"
        );
        assert!(!resp.contains("407"));

        let snap = relay.take_last_failure().expect("recorded 407 telemetry");
        assert_eq!(snap.reason, ProxyFailureReason::AuthenticationFailed);
        assert_eq!(snap.http_status, Some(407));
        assert!(relay.take_last_failure().is_none());
        relay.close();
    }

    #[tokio::test]
    async fn http_upstream_402_and_403_record_telemetry_and_return_status() {
        for (status_line, expected_code, expected_reason) in [
            (
                "HTTP/1.1 402 Payment Required\r\n\r\n",
                402u16,
                ProxyFailureReason::PaymentRequired,
            ),
            (
                "HTTP/1.1 403 Forbidden\r\n\r\n",
                403u16,
                ProxyFailureReason::ForbiddenByProxy,
            ),
        ] {
            let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_port = up_listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = up_listener.accept().await.unwrap();
                let cancel = CancellationToken::new();
                let _ = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel).await;
                let _ = sock.write_all(status_line.as_bytes()).await;
            });

            let spec = ProxySpec {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".to_string(),
                port: up_port,
                username: String::new(),
                password: RedactedString::default(),
            };
            let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
            client
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();

            let resp = read_response_line(&mut client).await;
            assert!(
                resp.starts_with(&format!("HTTP/1.1 {expected_code} ")),
                "expected {expected_code}, got: {resp}"
            );
            let snap = relay.take_last_failure().expect("recorded failure");
            assert_eq!(snap.reason, expected_reason);
            assert_eq!(snap.http_status, Some(expected_code));
            relay.close();
        }
    }

    #[tokio::test]
    async fn plain_http_403_from_target_site_is_not_blamed_on_proxy() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let _ = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel).await;
            let _ = sock
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: String::new(),
            password: RedactedString::default(),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();

        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 403 "), "target 403 must pass through, got: {resp}");
        assert!(
            relay.take_last_failure().is_none(),
            "plain HTTP 403 from a site must not be recorded as ForbiddenByProxy"
        );
        relay.close();
    }

    #[tokio::test]
    async fn https_upstream_tls_error_records_tls_failure() {
        // Plain TCP server responding with non-TLS bytes to trigger rustls handshake error.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Https,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: String::new(),
            password: RedactedString::default(),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();

        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 502 "));
        let snap = relay.take_last_failure().expect("recorded TLS error");
        assert_eq!(snap.reason, ProxyFailureReason::TlsError);
        relay.close();
    }

    #[tokio::test]
    async fn relay_close_immediately_tears_down_active_tunnel() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let _ = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel).await;
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            // Hold tunnel open until killed.
            let mut buf = [0u8; 16];
            let _ = sock.read(&mut buf).await;
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: String::new(),
            password: RedactedString::default(),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200 "));

        // Close relay while tunnel is idle/active; client read must immediately get EOF/error.
        let start = std::time::Instant::now();
        relay.close();

        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("client read must not hang after relay.close()");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "expected EOF or reset after relay.close(), got {read_res:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        let _ = tokio::time::timeout(Duration::from_secs(2), upstream_task).await;
    }

    #[tokio::test]
    async fn socks5_plain_http_rewrites_to_origin_form_and_relays() {
        // Real local target HTTP server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let (head, _) = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel)
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&head);
            assert!(
                text.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
                "expected origin-form request line, got: {text}"
            );
            assert!(text.contains("Connection: close\r\n"));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        // Mock SOCKS5 server forwarding to target_port
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req_head = [0u8; 4];
            sock.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head[0..3], [0x05, 0x01, 0x00]);
            // Read IPv4 (4) + port (2)
            assert_eq!(req_head[3], 0x01);
            let mut addr = [0u8; 6];
            sock.read_exact(&mut addr).await.unwrap();
            let dest_port = u16::from_be_bytes([addr[4], addr[5]]);
            assert_eq!(dest_port, target_port);
            let mut dest = TcpStream::connect(("127.0.0.1", dest_port)).await.unwrap();
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut dest).await;
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".to_string(),
            port: socks_port,
            username: String::new(),
            password: RedactedString::default(),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();

        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(relay.local_proxy_url()).unwrap())
            .build()
            .unwrap();
        let body = client
            .get(format!("http://127.0.0.1:{target_port}/hello?x=1"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "OK");
        relay.close();
    }

    #[tokio::test]
    async fn http_plain_get_strips_client_proxy_auth_injects_upstream_and_hides_407() {
        // Test 1: Plain HTTP GET strips incoming Proxy-Authorization and injects configured auth.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode(b"real:secret"));
        let expected_auth_clone = expected_auth.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let (head, _) = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel)
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("GET http://example.com/test HTTP/1.1\r\n"));
            assert!(!text.contains("stale-token"), "stale Proxy-Authorization must be stripped");
            assert!(
                text.contains(&format!("Proxy-Authorization: {expected_auth_clone}\r\n")),
                "missing injected Proxy-Authorization: {text}"
            );
            assert!(text.contains("Connection: close\r\n"));
            assert!(text.contains("Proxy-Connection: close\r\n"));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nGOOD")
                .await
                .unwrap();
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: "real".to_string(),
            password: RedactedString::new("secret"),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(
                b"GET http://example.com/test HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic stale-token\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("GOOD"));
        relay.close();
        server.await.unwrap();

        // Test 2: Plain HTTP GET receiving 407 from upstream must return 502 to client.
        let up_407 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_407_port = up_407.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = up_407.accept().await.unwrap();
            let cancel = CancellationToken::new();
            let _ = read_http_head(&mut sock, MAX_HEAD_BYTES, &cancel).await;
            let _ = sock
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let spec_407 = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port: up_407_port,
            username: "bad".to_string(),
            password: RedactedString::new("pass"),
        };
        let relay_407 = ProxyRelayHandle::start(spec_407, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay_407.port())).await.unwrap();
        client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 502 "), "plain HTTP 407 must map to 502: {resp}");
        let snap = relay_407.take_last_failure().expect("407 telemetry");
        assert_eq!(snap.reason, ProxyFailureReason::AuthenticationFailed);
        assert_eq!(snap.http_status, Some(407));
        relay_407.close();
    }

    #[tokio::test]
    async fn socks5_connect_through_relay_sends_domain_atyp_and_maps_rep_0x05() {
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x02]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth = [0u8; 64];
            let _ = sock.read(&mut auth).await;
            sock.write_all(&[0x01, 0x00]).await.unwrap();
            let mut req_head = [0u8; 4];
            sock.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head, [0x05, 0x01, 0x00, 0x03]); // DOMAINNAME
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            sock.read_exact(&mut rest).await.unwrap();
            // Return REP = 0x05 Connection refused
            sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".to_string(),
            port: socks_port,
            username: "u".to_string(),
            password: RedactedString::new("p"),
        };
        let relay = ProxyRelayHandle::start(spec, 0).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        client
            .write_all(b"CONNECT target.example.invalid:443 HTTP/1.1\r\nHost: target.example.invalid:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response_line(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 502 "));
        let snap = relay.take_last_failure().expect("socks5 REP=0x05 telemetry");
        assert_eq!(snap.reason, ProxyFailureReason::ConnectionRefused);
        relay.close();
    }
}
