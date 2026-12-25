//! Local loopback proxy relay (`127.0.0.1:<port>`) supporting HTTP, HTTPS (rustls),
//! and native SOCKS5 (RFC 1928/1929 TCP `CONNECT` + `UDP ASSOCIATE` for HTTP/3 QUIC and WebRTC)
//! upstreams with SSRF protection, structured failure telemetry, and instant kill-switch.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::Utc;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::models::{ProxyFailureReason, ProxyScheme, ProxySpec};
use crate::proxy::ip::{parse_ipv4_lenient, strip_brackets};
use crate::proxy::socks5::{
    connect_tcp_classified, open_socks5_tunnel, open_socks5_udp_associate, Socks5Error,
};

pub const MAX_HEAD_BYTES: usize = 64 * 1024;
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFailureSnapshot {
    pub reason: ProxyFailureReason,
    pub http_status: Option<u16>,
    pub detail: String,
    pub at_ms: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum RelayStartError {
    #[error("failed to bind loopback relay on 127.0.0.1:{port}: {source}")]
    BindFailed { port: u16, #[source] source: io::Error },
    #[error("failed to initialize rustls client config: {0}")]
    TlsConfig(String),
}

pub struct ProxyRelayHandle {
    port: u16,
    scheme: ProxyScheme,
    cancel: CancellationToken,
    last_failure: Arc<Mutex<Option<RelayFailureSnapshot>>>,
    _accept_task: JoinHandle<()>,
}

impl ProxyRelayHandle {
    pub async fn start(proxy: ProxySpec, bind_port: u16) -> Result<Self, RelayStartError> {
        Self::start_with_timeout(proxy, bind_port, DEFAULT_UPSTREAM_TIMEOUT).await
    }

    pub async fn start_with_timeout(proxy: ProxySpec, bind_port: u16, upstream_timeout: Duration) -> Result<Self, RelayStartError> {
        Self::start_inner(proxy, bind_port, upstream_timeout, false).await
    }

    #[cfg(test)]
    pub(crate) async fn start_for_test_allowing_loopback(
        proxy: ProxySpec,
        bind_port: u16,
        upstream_timeout: Duration,
    ) -> Result<Self, RelayStartError> {
        Self::start_inner(proxy, bind_port, upstream_timeout, true).await
    }

    async fn start_inner(
        proxy: ProxySpec,
        bind_port: u16,
        upstream_timeout: Duration,
        #[allow(unused_variables)] allow_loopback_targets_for_test: bool,
    ) -> Result<Self, RelayStartError> {
        let scheme = proxy.scheme;
        let tls_connector = if scheme == ProxyScheme::Https {
            Some(Arc::new(build_default_tls_connector()?))
        } else {
            None
        };
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], bind_port)))
            .await
            .map_err(|source| RelayStartError::BindFailed { port: bind_port, source })?;
        let port = listener
            .local_addr()
            .map_err(|source| RelayStartError::BindFailed { port: bind_port, source })?
            .port();

        let cancel = CancellationToken::new();
        let last_failure = Arc::new(Mutex::new(None));
        let ctx = Arc::new(RelayContext {
            proxy,
            upstream_timeout,
            tls_connector,
            cancel: cancel.clone(),
            last_failure: last_failure.clone(),
            #[cfg(test)]
            allow_loopback_targets_for_test,
        });

        let accept_cancel = cancel.clone();
        let _accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_cancel.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                tracing::warn!(%peer, "relay rejected non-loopback client connection");
                                continue;
                            }
                            let _ = stream.set_nodelay(true);
                            tokio::spawn(handle_client_connection(stream, ctx.clone()));
                        }
                        Err(err) => {
                            tracing::debug!("relay accept error: {err}");
                            if accept_cancel.is_cancelled() { break; }
                        }
                    }
                }
            }
        });
        Ok(Self { port, scheme, cancel, last_failure, _accept_task })
    }

    pub fn port(&self) -> u16 { self.port }
    /// Local HTTP proxy URL for internal `reqwest` clients (health checks, GeoIP).
    pub fn local_proxy_url(&self) -> String { format!("http://127.0.0.1:{}", self.port) }
    /// Browser `--proxy-server=` URL: native `socks5://` for SOCKS5 upstreams (enables UDP ASSOCIATE
    /// for HTTP/3 QUIC and WebRTC), `http://` for HTTP/HTTPS upstreams.
    pub fn browser_proxy_url(&self) -> String {
        match self.scheme {
            ProxyScheme::Socks5 => format!("socks5://127.0.0.1:{}", self.port),
            ProxyScheme::Http | ProxyScheme::Https => format!("http://127.0.0.1:{}", self.port),
        }
    }
    pub fn supports_udp(&self) -> bool { self.scheme == ProxyScheme::Socks5 }
    pub fn take_last_failure(&self) -> Option<RelayFailureSnapshot> { self.last_failure.lock().ok().and_then(|mut g| g.take()) }
    pub fn last_failure(&self) -> Option<RelayFailureSnapshot> { self.last_failure.lock().ok().and_then(|g| g.clone()) }
    pub fn shutdown(&self) { self.cancel.cancel(); }
    pub fn close(self) { self.shutdown(); }
}

impl Drop for ProxyRelayHandle {
    fn drop(&mut self) { self.cancel.cancel(); }
}

struct RelayContext {
    proxy: ProxySpec,
    upstream_timeout: Duration,
    tls_connector: Option<Arc<TlsConnector>>,
    cancel: CancellationToken,
    last_failure: Arc<Mutex<Option<RelayFailureSnapshot>>>,
    #[cfg(test)]
    allow_loopback_targets_for_test: bool,
}

impl RelayContext {
    fn record_failure(&self, reason: ProxyFailureReason, http_status: Option<u16>, detail: impl Into<String>) {
        if let Ok(mut g) = self.last_failure.lock() {
            *g = Some(RelayFailureSnapshot { reason, http_status, detail: detail.into(), at_ms: Utc::now().timestamp_millis() });
        }
    }

    fn proxy_auth_header_value(&self) -> Option<String> {
        self.proxy.has_auth().then(|| {
            let creds = format!("{}:{}", self.proxy.username, self.proxy.password.expose());
            format!("Basic {}", BASE64_STANDARD.encode(creds.as_bytes()))
        })
    }
}

fn build_default_tls_connector() -> Result<TlsConnector, RelayStartError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RelayStartError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

async fn fail_client<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ctx: &RelayContext,
    reason: ProxyFailureReason,
    upstream_status: Option<u16>,
    detail: impl Into<String>,
    resp_status: u16,
    resp_reason: &str,
) {
    ctx.record_failure(reason, upstream_status, detail);
    let _ = write_error_response(writer, resp_status, resp_reason).await;
}

async fn write_head_and_rest<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    upstream: &mut W,
    client: &mut C,
    head: &[u8],
    rest: &[u8],
    ctx: &RelayContext,
    label: &str,
) -> bool {
    let res = tokio::select! {
        _ = ctx.cancel.cancelled() => return false,
        r = tokio::time::timeout(ctx.upstream_timeout, async {
            upstream.write_all(head).await?;
            if !rest.is_empty() { upstream.write_all(rest).await?; }
            Ok::<(), io::Error>(())
        }) => r,
    };
    match res {
        Ok(Ok(())) => true,
        Ok(Err(err)) => { fail_client(client, ctx, ProxyFailureReason::ConnectionFailed, None, format!("failed {label}: {err}"), 502, "Bad Gateway").await; false }
        Err(_) => { fail_client(client, ctx, ProxyFailureReason::Timeout, None, format!("timed out {label}"), 504, "Gateway Timeout").await; false }
    }
}

async fn read_upstream_head<R: AsyncRead + Unpin>(
    upstream: &mut R,
    ctx: &RelayContext,
    label: &str,
) -> Result<(Vec<u8>, Vec<u8>), Option<(ProxyFailureReason, String, u16, &'static str)>> {
    let res = tokio::select! {
        _ = ctx.cancel.cancelled() => return Err(None),
        r = tokio::time::timeout(ctx.upstream_timeout, read_http_head(upstream, MAX_HEAD_BYTES, &ctx.cancel)) => r,
    };
    match res {
        Ok(Ok(Some(pair))) => Ok(pair),
        Ok(Ok(None)) => Err(Some((ProxyFailureReason::ConnectionFailed, format!("upstream closed before {label}"), 502, "Bad Gateway"))),
        Ok(Err(err)) => Err(Some((ProxyFailureReason::ConnectionFailed, format!("failed reading {label}: {err}"), 502, "Bad Gateway"))),
        Err(_) => Err(Some((ProxyFailureReason::Timeout, format!("upstream timed out on {label}"), 504, "Gateway Timeout"))),
    }
}

async fn handle_client_connection(mut client: TcpStream, ctx: Arc<RelayContext>) {
    if ctx.proxy.scheme == ProxyScheme::Socks5 {
        let mut first = [0u8; 1];
        let peeked = tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            res = client.peek(&mut first) => res,
        };
        match peeked {
            Ok(0) | Err(_) => return,
            Ok(_) if first[0] == 0x05 => {
                handle_local_socks5_client(client, ctx).await;
                return;
            }
            Ok(_) => {}
        }
    }

    let (head_bytes, rest) = match read_http_head(&mut client, MAX_HEAD_BYTES, &ctx.cancel).await {
        Ok(Some(pair)) => pair,
        Ok(None) => return,
        Err(_) => { let _ = write_error_response(&mut client, 400, "Bad Request").await; return; }
    };
    let Some(req) = parse_http_request(&head_bytes) else {
        let _ = write_error_response(&mut client, 400, "Bad Request").await;
        return;
    };
    let allow_loopback_targets = {
        #[cfg(test)]
        { ctx.allow_loopback_targets_for_test }
        #[cfg(not(test))]
        { false }
    };
    if !allow_loopback_targets {
        let target_host = if req.method.eq_ignore_ascii_case("CONNECT") {
            parse_authority_host_port(&req.target, 443).map(|(h, _)| h)
        } else {
            extract_http_target(&req).map(|(h, _, _)| h)
        };
        if target_host.as_deref().is_some_and(is_forbidden_relay_target) {
            tracing::warn!(target = ?target_host, "relay blocked SSRF target toward loopback/private/link-local/metadata");
            let _ = write_error_response(&mut client, 403, "Forbidden").await;
            return;
        }
    }
    match ctx.proxy.scheme {
        ProxyScheme::Http => handle_http_or_https_proxy(client, req, rest, ctx, false).await,
        ProxyScheme::Https => handle_http_or_https_proxy(client, req, rest, ctx, true).await,
        ProxyScheme::Socks5 => handle_socks5_proxy(client, req, rest, ctx).await,
    }
}

async fn read_exact_cancel<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    cancel: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "relay cancelled")),
        res = reader.read_exact(buf) => res.map(|_| ()),
    }
}

async fn write_socks5_reply(client: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> io::Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, rep, 0x00]);
    match bind_addr {
        SocketAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    client.write_all(&reply).await?;
    client.flush().await
}

fn socks5_error_to_rep(err: &Socks5Error) -> u8 {
    match err {
        Socks5Error::ReplyError { code, .. } => *code,
        Socks5Error::ConnectionRefused(_) => 0x05,
        Socks5Error::NetworkUnreachable(_) => 0x03,
        Socks5Error::DnsFailed(_) => 0x04,
        Socks5Error::Timeout => 0x06,
        _ => 0x01,
    }
}

/// Parses a SOCKS5 UDP datagram header (RFC 1928 section 7), rejecting non-zero `RSV` or `FRAG`.
/// Returns `(dst_host, dst_port)` on success.
fn parse_socks5_udp_dst(packet: &[u8]) -> Option<(String, u16)> {
    if packet.len() < 4 || packet[0] != 0x00 || packet[1] != 0x00 || packet[2] != 0x00 {
        return None;
    }
    match packet[3] {
        0x01 => {
            if packet.len() < 10 { return None; }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some((ip.to_string(), port))
        }
        0x03 => {
            if packet.len() < 5 { return None; }
            let len = packet[4] as usize;
            if len == 0 || packet.len() < 5 + len + 2 { return None; }
            let domain = std::str::from_utf8(&packet[5..5 + len]).ok()?;
            let port = u16::from_be_bytes([packet[5 + len], packet[6 + len]]);
            Some((domain.to_owned(), port))
        }
        0x04 => {
            if packet.len() < 22 { return None; }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some((ip.to_string(), port))
        }
        _ => None,
    }
}

async fn handle_local_socks5_client(mut client: TcpStream, ctx: Arc<RelayContext>) {
    // 1. Method negotiation: only NO AUTH (0x00) on loopback.
    let mut greeting = [0u8; 2];
    if read_exact_cancel(&mut client, &mut greeting, &ctx.cancel).await.is_err() || greeting[0] != 0x05 {
        return;
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if read_exact_cancel(&mut client, &mut methods, &ctx.cancel).await.is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    // 2. Request header: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
    let mut req_head = [0u8; 4];
    if read_exact_cancel(&mut client, &mut req_head, &ctx.cancel).await.is_err() {
        return;
    }
    if req_head[0] != 0x05 || req_head[2] != 0x00 {
        let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    }
    let cmd = req_head[1];
    let (target_host, target_port) = match req_head[3] {
        0x01 => {
            let mut raw = [0u8; 6];
            if read_exact_cancel(&mut client, &mut raw, &ctx.cancel).await.is_err() { return; }
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            (ip.to_string(), u16::from_be_bytes([raw[4], raw[5]]))
        }
        0x03 => {
            let mut len = [0u8; 1];
            if read_exact_cancel(&mut client, &mut len, &ctx.cancel).await.is_err() { return; }
            let mut body = vec![0u8; len[0] as usize + 2];
            if read_exact_cancel(&mut client, &mut body, &ctx.cancel).await.is_err() { return; }
            let Ok(domain) = std::str::from_utf8(&body[..body.len() - 2]) else {
                let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
                return;
            };
            let port = u16::from_be_bytes([body[body.len() - 2], body[body.len() - 1]]);
            (domain.to_owned(), port)
        }
        0x04 => {
            let mut raw = [0u8; 18];
            if read_exact_cancel(&mut client, &mut raw, &ctx.cancel).await.is_err() { return; }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let ip = Ipv6Addr::from(octets);
            (ip.to_string(), u16::from_be_bytes([raw[16], raw[17]]))
        }
        _ => {
            let _ = write_socks5_reply(&mut client, 0x08, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return;
        }
    };

    match cmd {
        0x01 => {
            if is_forbidden_relay_target(&target_host) {
                tracing::warn!(target = %target_host, "SOCKS5 relay blocked SSRF CONNECT target");
                let _ = write_socks5_reply(&mut client, 0x02, SocketAddr::from(([0, 0, 0, 0], 0))).await;
                return;
            }
            let upstream = tokio::select! {
                _ = ctx.cancel.cancelled() => return,
                _ = wait_for_client_eof(&client) => return,
                res = open_socks5_tunnel(&ctx.proxy, &target_host, target_port, ctx.upstream_timeout) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        ctx.record_failure(err.to_failure_reason(), None, err.to_string());
                        let _ = write_socks5_reply(&mut client, socks5_error_to_rep(&err), SocketAddr::from(([0, 0, 0, 0], 0))).await;
                        return;
                    }
                }
            };
            if write_socks5_reply(&mut client, 0x00, SocketAddr::from(([127, 0, 0, 1], 0))).await.is_err() {
                return;
            }
            tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
        }
        0x03 => {
            handle_local_socks5_udp_associate(client, target_port, ctx).await;
        }
        _ => {
            let _ = write_socks5_reply(&mut client, 0x07, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        }
    }
}

async fn handle_local_socks5_udp_associate(
    mut client: TcpStream,
    requested_client_port: u16,
    ctx: Arc<RelayContext>,
) {
    let (mut upstream_tcp, upstream_udp_addr) = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        _ = wait_for_client_eof(&client) => return,
        res = open_socks5_udp_associate(&ctx.proxy, ctx.upstream_timeout) => match res {
            Ok(pair) => pair,
            Err(err) => {
                if !matches!(err, Socks5Error::ReplyError { code: 0x07, .. }) {
                    ctx.record_failure(err.to_failure_reason(), None, err.to_string());
                }
                tracing::debug!(error = %err, "upstream SOCKS5 UDP ASSOCIATE rejected/failed; returning REP=0x07");
                let _ = write_socks5_reply(&mut client, 0x07, SocketAddr::from(([0, 0, 0, 0], 0))).await;
                return;
            }
        }
    };

    if !is_loopback_host(&ctx.proxy.host) && is_forbidden_relay_target(&upstream_udp_addr.ip().to_string()) {
        tracing::warn!(addr = %upstream_udp_addr, "SOCKS5 UDP relay blocked forbidden upstream BND.ADDR");
        let _ = write_socks5_reply(&mut client, 0x02, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    }

    let Ok(client_udp) = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await else {
        let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    };
    let Ok(client_udp_addr) = client_udp.local_addr() else {
        let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    };

    let upstream_bind = if upstream_udp_addr.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let Ok(upstream_udp) = UdpSocket::bind(upstream_bind).await else {
        let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    };
    if upstream_udp.connect(upstream_udp_addr).await.is_err() {
        let _ = write_socks5_reply(&mut client, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        return;
    }

    if write_socks5_reply(&mut client, 0x00, client_udp_addr).await.is_err() {
        return;
    }

    let mut client_peer: Option<SocketAddr> = (requested_client_port != 0)
        .then(|| SocketAddr::from(([127, 0, 0, 1], requested_client_port)));
    let mut client_buf = vec![0u8; 65_535];
    let mut upstream_buf = vec![0u8; 65_535];
    let mut client_tcp_buf = [0u8; 16];
    let mut upstream_tcp_buf = [0u8; 16];

    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => break,
            res = client.read(&mut client_tcp_buf) => {
                if matches!(res, Ok(0) | Err(_)) { break; }
            }
            res = upstream_tcp.read(&mut upstream_tcp_buf) => {
                if matches!(res, Ok(0) | Err(_)) { break; }
            }
            res = client_udp.recv_from(&mut client_buf) => {
                let (n, src) = match res {
                    Ok(pair) => pair,
                    Err(ref err) if is_transient_udp_error(err) => continue,
                    Err(_) => break,
                };
                if !src.ip().is_loopback() {
                    continue;
                }
                if let Some(expected) = client_peer {
                    if src != expected {
                        continue;
                    }
                }
                let packet = &client_buf[..n];
                let Some((dst_host, _dst_port)) = parse_socks5_udp_dst(packet) else {
                    continue;
                };
                if is_forbidden_relay_target(&dst_host) {
                    tracing::warn!(target = %dst_host, "SOCKS5 UDP relay blocked SSRF datagram target");
                    continue;
                }
                if client_peer.is_none() {
                    client_peer = Some(src);
                }
                let _ = upstream_udp.send(packet).await;
            }
            res = upstream_udp.recv(&mut upstream_buf) => {
                let n = match res {
                    Ok(n) => n,
                    Err(ref err) if is_transient_udp_error(err) => continue,
                    Err(_) => break,
                };
                let packet = &upstream_buf[..n];
                if !is_valid_socks5_udp_packet_header(packet) {
                    continue;
                }
                if let Some(peer) = client_peer {
                    let _ = client_udp.send_to(packet, peer).await;
                }
            }
        }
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
        res = tokio::time::timeout(ctx.upstream_timeout, connect_tcp_classified(&ctx.proxy.host, ctx.proxy.port)) => match res {
            Ok(Ok(s)) => s,
            Ok(Err((r, d))) => { fail_client(&mut client, &ctx, r, None, d, 502, "Bad Gateway").await; return; }
            Err(_) => { fail_client(&mut client, &ctx, ProxyFailureReason::Timeout, None, "upstream TCP connect timed out", 504, "Gateway Timeout").await; return; }
        }
    };
    if !use_tls {
        handle_http_upstream(client, upstream_tcp, req, rest, ctx).await;
        return;
    }

    let Some(connector) = ctx.tls_connector.as_ref() else {
        fail_client(&mut client, &ctx, ProxyFailureReason::TlsError, None, "TLS connector not initialized", 502, "Bad Gateway").await;
        return;
    };
    let server_name = match ServerName::try_from(strip_brackets(&ctx.proxy.host).to_owned()) {
        Ok(n) => n,
        Err(e) => { fail_client(&mut client, &ctx, ProxyFailureReason::TlsError, None, format!("invalid TLS server name: {e}"), 502, "Bad Gateway").await; return; }
    };
    let tls_stream = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        _ = wait_for_client_eof(&client) => return,
        res = tokio::time::timeout(ctx.upstream_timeout, connector.connect(server_name, upstream_tcp)) => match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => { fail_client(&mut client, &ctx, ProxyFailureReason::TlsError, None, format!("HTTPS proxy TLS handshake failed: {e}"), 502, "Bad Gateway").await; return; }
            Err(_) => { fail_client(&mut client, &ctx, ProxyFailureReason::Timeout, None, "HTTPS proxy TLS handshake timed out", 504, "Gateway Timeout").await; return; }
        }
    };
    handle_http_upstream(client, tls_stream, req, rest, ctx).await;
}

async fn handle_http_upstream<U: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut client: TcpStream,
    mut upstream: U,
    req: ParsedHttpRequest,
    rest: Vec<u8>,
    ctx: Arc<RelayContext>,
) {
    let auth_header = ctx.proxy_auth_header_value();

    if req.method.eq_ignore_ascii_case("CONNECT") {
        let mut connect_buf = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", req.target, req.target);
        if let Some(auth) = auth_header {
            connect_buf.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        connect_buf.push_str("\r\n");

        if !write_head_and_rest(&mut upstream, &mut client, connect_buf.as_bytes(), &[], &ctx, "writing CONNECT").await {
            return;
        }
        let head_res = tokio::select! {
            _ = wait_for_client_eof(&client) => return,
            res = read_upstream_head(&mut upstream, &ctx, "CONNECT response") => res,
        };
        let (resp_head, extra) = match head_res {
            Ok(pair) => pair,
            Err(Some((r, d, sc, sr))) => { fail_client(&mut client, &ctx, r, None, d, sc, sr).await; return; }
            Err(None) => return,
        };
        let Some(status) = parse_http_status_code(&resp_head) else {
            fail_client(&mut client, &ctx, ProxyFailureReason::ConnectionFailed, None, "malformed CONNECT status line", 502, "Bad Gateway").await;
            return;
        };
        match status {
            200..=299 => {
                if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_ok()
                    && (extra.is_empty() || client.write_all(&extra).await.is_ok())
                    && (rest.is_empty() || upstream.write_all(&rest).await.is_ok())
                {
                    tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
                }
            }
            // CRITICAL: NEVER forward 407 to Chromium (prevents native auth popup).
            407 => fail_client(&mut client, &ctx, ProxyFailureReason::AuthenticationFailed, Some(407), "upstream returned HTTP 407 on CONNECT", 502, "Bad Gateway").await,
            402 => fail_client(&mut client, &ctx, ProxyFailureReason::PaymentRequired, Some(402), "upstream returned HTTP 402 on CONNECT", 402, "Payment Required").await,
            403 => fail_client(&mut client, &ctx, ProxyFailureReason::ForbiddenByProxy, Some(403), "upstream returned HTTP 403 on CONNECT", 403, "Forbidden").await,
            code => fail_client(&mut client, &ctx, ProxyFailureReason::ConnectionFailed, Some(code), format!("upstream rejected CONNECT with HTTP {code}"), 502, "Bad Gateway").await,
        }
        return;
    }

    let mut out = format!("{} {} {}\r\n", req.method, req.target, req.version);
    append_filtered_headers(&mut out, &req.headers);
    if let Some(auth) = auth_header {
        out.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    out.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);
    if !write_head_and_rest(&mut up_w, &mut client_w, out.as_bytes(), &rest, &ctx, "sending HTTP request").await {
        return;
    }

    let stop_c2u = ctx.cancel.child_token();
    let c2u_cancel = stop_c2u.clone();
    let c2u_task = tokio::spawn(async move {
        tokio::select! { _ = c2u_cancel.cancelled() => {}, _ = tokio::io::copy(&mut client_r, &mut up_w) => {} }
    });

    let (resp_head, extra) = match read_upstream_head(&mut up_r, &ctx, "HTTP response").await {
        Ok(pair) => pair,
        Err(err) => {
            stop_c2u.cancel();
            c2u_task.abort();
            if let Some((r, d, sc, sr)) = err {
                fail_client(&mut client_w, &ctx, r, None, d, sc, sr).await;
            }
            return;
        }
    };

    if let Some(status) = parse_http_status_code(&resp_head) {
        if status == 407 {
            stop_c2u.cancel();
            c2u_task.abort();
            // CRITICAL: NEVER forward 407 to Chromium.
            fail_client(&mut client_w, &ctx, ProxyFailureReason::AuthenticationFailed, Some(407), "upstream returned HTTP 407", 502, "Bad Gateway").await;
            return;
        }
        if status == 402 {
            ctx.record_failure(ProxyFailureReason::PaymentRequired, Some(402), "upstream returned HTTP 402");
        }
    }

    if client_w.write_all(&resp_head).await.is_ok() && (extra.is_empty() || client_w.write_all(&extra).await.is_ok()) {
        tokio::select! { _ = ctx.cancel.cancelled() => {}, _ = tokio::io::copy(&mut up_r, &mut client_w) => {} }
    }
    stop_c2u.cancel();
    let _ = client_w.shutdown().await;
    c2u_task.abort();
}

async fn handle_socks5_proxy(mut client: TcpStream, req: ParsedHttpRequest, rest: Vec<u8>, ctx: Arc<RelayContext>) {
    let is_connect = req.method.eq_ignore_ascii_case("CONNECT");
    let (target_host, target_port, origin_target) = if is_connect {
        let Some((h, p)) = parse_authority_host_port(&req.target, 443) else {
            let _ = write_error_response(&mut client, 400, "Bad Request").await;
            return;
        };
        (h, p, None)
    } else {
        let Some((h, p, o)) = extract_http_target(&req) else {
            let _ = write_error_response(&mut client, 400, "Bad Request").await;
            return;
        };
        (h, p, Some(o))
    };

    let mut upstream = tokio::select! {
        _ = ctx.cancel.cancelled() => return,
        _ = wait_for_client_eof(&client) => return,
        res = open_socks5_tunnel(&ctx.proxy, &target_host, target_port, ctx.upstream_timeout) => match res {
            Ok(s) => s,
            Err(err) => { fail_client(&mut client, &ctx, err.to_failure_reason(), None, err.to_string(), 502, "Bad Gateway").await; return; }
        }
    };

    if is_connect {
        if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err()
            || (!rest.is_empty() && upstream.write_all(&rest).await.is_err())
        {
            return;
        }
    } else {
        let mut out = format!("{} {} {}\r\n", req.method, origin_target.unwrap(), req.version);
        if !append_filtered_headers(&mut out, &req.headers) {
            let h = if target_host.contains(':') { format!("[{target_host}]") } else { target_host };
            if target_port == 80 { out.push_str(&format!("Host: {h}\r\n")); } else { out.push_str(&format!("Host: {h}:{target_port}\r\n")); }
        }
        out.push_str("Connection: close\r\n\r\n");
        if !write_head_and_rest(&mut upstream, &mut client, out.as_bytes(), &rest, &ctx, "sending HTTP over SOCKS5").await {
            return;
        }
    }
    tunnel_bidirectional(client, upstream, ctx.cancel.clone()).await;
}

fn append_filtered_headers(out: &mut String, headers: &[(String, String)]) -> bool {
    let mut has_host = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    has_host
}

async fn tunnel_bidirectional<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(mut a: A, mut b: B, cancel: CancellationToken) {
    tokio::select! { _ = cancel.cancelled() => {}, _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {} }
}

async fn wait_for_client_eof(stream: &TcpStream) {
    if matches!(stream.peek(&mut [0u8; 1]).await, Ok(n) if n > 0) {
        std::future::pending::<()>().await;
    }
}

async fn write_error_response<W: AsyncWrite + Unpin>(writer: &mut W, status: u16, reason: &str) -> io::Result<()> {
    let body = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    writer.write_all(body.as_bytes()).await?;
    writer.flush().await
}

async fn read_http_head<R: AsyncRead + Unpin>(reader: &mut R, max_bytes: usize, cancel: &CancellationToken) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let (mut buf, mut tmp) = (Vec::with_capacity(1024), [0u8; 4096]);
    loop {
        let n = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "relay cancelled")),
            res = reader.read(&mut tmp) => res?,
        };
        if n == 0 {
            return if buf.is_empty() { Ok(None) } else { Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF before end of HTTP headers")) };
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            if pos + 4 > max_bytes {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP header exceeds MAX_HEAD_BYTES"));
            }
            let rest = buf.split_off(pos + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > max_bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP header exceeds MAX_HEAD_BYTES"));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_request(head: &[u8]) -> Option<ParsedHttpRequest> {
    let mut lines = std::str::from_utf8(head).ok()?.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let (method, target, version) = (parts.next()?.to_owned(), parts.next()?.to_owned(), parts.next()?.to_owned());
    if parts.next().is_some() {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines.take_while(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_owned(), v.trim().to_owned()));
    }
    Some(ParsedHttpRequest { method, target, version, headers })
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let end = head.windows(2).position(|w| w == b"\r\n").unwrap_or(head.len());
    let mut parts = std::str::from_utf8(&head[..end]).ok()?.split_whitespace();
    parts.next()?.starts_with("HTTP/").then_some(())?;
    parts.next()?.parse().ok()
}

fn parse_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let s = authority.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let (host, after) = after_open.split_once(']')?;
        let port = if after.is_empty() { default_port } else { after.strip_prefix(':')?.parse().ok()? };
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let port = p.parse::<u16>().ok()?;
            (!h.is_empty() && port != 0).then(|| (h.to_owned(), port))
        }
        Some(_) => None,
        None => Some((s.to_owned(), default_port)),
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
    ) || err.raw_os_error() == Some(10054)
}

fn is_valid_socks5_udp_packet_header(packet: &[u8]) -> bool {
    packet.len() >= 10 && packet[0] == 0 && packet[1] == 0 && packet[2] == 0
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = strip_brackets(host.trim()).trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        };
    }
    parse_ipv4_lenient(trimmed).is_some_and(|v4| v4.is_loopback())
}

pub(crate) fn is_forbidden_relay_target(host: &str) -> bool {
    let trimmed = strip_brackets(host.trim()).trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
    {
        return true;
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
        let is_unique_local = (v6.segments()[0] & 0xfe00) == 0xfc00;
        let mapped_forbidden = v6.to_ipv4_mapped().is_some_and(|v4| {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast()
        });
        return v6.is_loopback() || v6.is_unspecified() || is_link_local || is_unique_local || mapped_forbidden;
    }
    if let Some(v4) = parse_ipv4_lenient(trimmed) {
        return v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast();
    }
    false
}

fn extract_http_target(req: &ParsedHttpRequest) -> Option<(String, u16, String)> {
    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        let parsed = url::Url::parse(&req.target).ok()?;
        let port = parsed.port().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let mut origin = if parsed.path().is_empty() { "/".to_owned() } else { parsed.path().to_owned() };
        if let Some(q) = parsed.query() {
            origin.push('?');
            origin.push_str(q);
        }
        return Some((parsed.host_str()?.to_owned(), port, origin));
    }
    let host_hdr = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_str())?;
    let (host, port) = parse_authority_host_port(host_hdr, 80)?;
    Some((host, port, if req.target.is_empty() { "/".to_owned() } else { req.target.clone() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RedactedString;

    fn local_spec(scheme: ProxyScheme, port: u16, user: &str, pass: &str) -> ProxySpec {
        ProxySpec { scheme, host: "127.0.0.1".into(), port, username: user.into(), password: RedactedString::new(pass), has_password: !pass.is_empty() }
    }

    async fn read_head_str(stream: &mut TcpStream) -> String {
        let (mut buf, mut total) = (vec![0u8; 4096], Vec::new());
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 { break; }
            total.extend_from_slice(&buf[..n]);
            if find_header_end(&total).is_some() { break; }
        }
        String::from_utf8_lossy(&total).into_owned()
    }

    async fn spawn_http_reply(reply: &'static [u8]) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = read_http_head(&mut s, MAX_HEAD_BYTES, &CancellationToken::new()).await;
            let _ = s.write_all(reply).await;
        });
        port
    }

    async fn send_connect_and_read(relay: &ProxyRelayHandle, target: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
        let resp = read_head_str(&mut c).await;
        (c, resp)
    }

    #[tokio::test]
    async fn http_connect_auth_407_402_403_plain_403_tls_and_kill_switch() {
        // 1. CONNECT auth injection + bidirectional data
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        let exp_auth = format!("Basic {}", BASE64_STANDARD.encode(b"alice:sec:ret"));
        let srv = tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let (head, _) = read_http_head(&mut s, MAX_HEAD_BYTES, &CancellationToken::new()).await.unwrap().unwrap();
            let t = String::from_utf8_lossy(&head);
            assert!(t.starts_with("CONNECT example.com:443 HTTP/1.1\r\n") && t.contains(&format!("Proxy-Authorization: {exp_auth}\r\n")));
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let mut m = [0u8; 5]; s.read_exact(&mut m).await.unwrap();
            assert_eq!(&m, b"HELLO");
            s.write_all(b"WORLD").await.unwrap();
        });
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, up_port, "alice", "sec:ret"), 0).await.unwrap();
        let (mut c, resp) = send_connect_and_read(&relay, "example.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200 "));
        c.write_all(b"HELLO").await.unwrap();
        let mut r = [0u8; 5]; c.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"WORLD");
        assert!(relay.last_failure().is_none());
        relay.close();
        srv.await.unwrap();

        // 2. CONNECT 407 -> 502 (never 407 to client) + 402/403 + plain HTTP 403 passthrough
        for (reply, client_code, exp_reason, exp_status) in [
            (&b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..], 502u16, ProxyFailureReason::AuthenticationFailed, 407u16),
            (&b"HTTP/1.1 402 Payment Required\r\n\r\n"[..], 402, ProxyFailureReason::PaymentRequired, 402),
            (&b"HTTP/1.1 403 Forbidden\r\n\r\n"[..], 403, ProxyFailureReason::ForbiddenByProxy, 403),
        ] {
            let p = spawn_http_reply(reply).await;
            let rl = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, p, "bad", "creds"), 0).await.unwrap();
            let (_, resp) = send_connect_and_read(&rl, "example.com:443").await;
            assert!(resp.starts_with(&format!("HTTP/1.1 {client_code} ")));
            if exp_status == 407 { assert!(!resp.contains("407")); }
            let snap = rl.take_last_failure().unwrap();
            assert_eq!((snap.reason, snap.http_status), (exp_reason, Some(exp_status)));
            rl.close();
        }
        let p403 = spawn_http_reply(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let r403 = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, p403, "", ""), 0).await.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", r403.port())).await.unwrap();
        c.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await.unwrap();
        assert!(read_head_str(&mut c).await.starts_with("HTTP/1.1 403 ") && r403.take_last_failure().is_none());
        r403.close();

        // 3. HTTPS TLS error + kill-switch close
        let tls_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = tls_up.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = tls_up.accept().await.unwrap();
            let _ = s.read(&mut [0u8; 64]).await;
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        let tls_rl = ProxyRelayHandle::start(local_spec(ProxyScheme::Https, tls_port, "", ""), 0).await.unwrap();
        assert!(send_connect_and_read(&tls_rl, "example.com:443").await.1.starts_with("HTTP/1.1 502 "));
        assert_eq!(tls_rl.take_last_failure().unwrap().reason, ProxyFailureReason::TlsError);
        tls_rl.close();

        let hold = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hold_port = hold.local_addr().unwrap().port();
        let hold_task = tokio::spawn(async move {
            let (mut s, _) = hold.accept().await.unwrap();
            let _ = read_http_head(&mut s, MAX_HEAD_BYTES, &CancellationToken::new()).await;
            let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
            let _ = s.read(&mut [0u8; 16]).await;
        });
        let rl = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, hold_port, "", ""), 0).await.unwrap();
        let (mut c, resp) = send_connect_and_read(&rl, "example.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200 "));
        let t0 = std::time::Instant::now();
        rl.close();
        let res = tokio::time::timeout(Duration::from_secs(2), c.read(&mut [0u8; 16])).await.unwrap();
        assert!(matches!(res, Ok(0) | Err(_)) && t0.elapsed() < Duration::from_secs(1));
        let _ = tokio::time::timeout(Duration::from_secs(2), hold_task).await;
    }

    #[tokio::test]
    async fn socks5_origin_rewrite_rep_and_plain_http_auth_407() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let (head, _) = read_http_head(&mut s, MAX_HEAD_BYTES, &CancellationToken::new()).await.unwrap().unwrap();
            let t = String::from_utf8_lossy(&head);
            assert!(t.starts_with("GET /hello?x=1 HTTP/1.1\r\n") && t.contains("Connection: close\r\n"));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await.unwrap();
        });
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = socks.accept().await.unwrap();
            s.read_exact(&mut [0u8; 3]).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut rh = [0u8; 4]; s.read_exact(&mut rh).await.unwrap();
            assert_eq!(rh, [0x05, 0x01, 0x00, 0x01]);
            let mut addr = [0u8; 6]; s.read_exact(&mut addr).await.unwrap();
            let dp = u16::from_be_bytes([addr[4], addr[5]]);
            assert_eq!(dp, target_port);
            let mut dest = TcpStream::connect(("127.0.0.1", dp)).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut dest).await;
        });
        let relay = ProxyRelayHandle::start_for_test_allowing_loopback(local_spec(ProxyScheme::Socks5, socks_port, "", ""), 0, DEFAULT_UPSTREAM_TIMEOUT).await.unwrap();
        let client = reqwest::Client::builder().proxy(reqwest::Proxy::all(relay.local_proxy_url()).unwrap()).build().unwrap();
        assert_eq!(client.get(format!("http://127.0.0.1:{target_port}/hello?x=1")).send().await.unwrap().text().await.unwrap(), "OK");
        relay.close();

        // SOCKS5 CONNECT domain ATYP=0x03 + REP=0x05
        let s2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s2_port = s2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = s2.accept().await.unwrap();
            let mut g = [0u8; 3]; s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();
            let _ = s.read(&mut [0u8; 64]).await;
            s.write_all(&[0x01, 0x00]).await.unwrap();
            let mut rh = [0u8; 4]; s.read_exact(&mut rh).await.unwrap();
            assert_eq!(rh, [0x05, 0x01, 0x00, 0x03]);
            let mut dl = [0u8; 1]; s.read_exact(&mut dl).await.unwrap();
            s.read_exact(&mut vec![0u8; dl[0] as usize + 2]).await.unwrap();
            s.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let r2 = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, s2_port, "u", "p"), 0).await.unwrap();
        assert!(send_connect_and_read(&r2, "target.example.invalid:443").await.1.starts_with("HTTP/1.1 502 "));
        assert_eq!(r2.take_last_failure().unwrap().reason, ProxyFailureReason::ConnectionRefused);
        r2.close();

        // Plain HTTP GET strips stale Proxy-Authorization, injects upstream auth, hides 407
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        let exp = format!("Basic {}", BASE64_STANDARD.encode(b"real:secret"));
        let srv = tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let (head, _) = read_http_head(&mut s, MAX_HEAD_BYTES, &CancellationToken::new()).await.unwrap().unwrap();
            let t = String::from_utf8_lossy(&head);
            assert!(t.starts_with("GET http://example.com/test HTTP/1.1\r\n") && !t.contains("stale-token"));
            assert!(t.contains(&format!("Proxy-Authorization: {exp}\r\n")) && t.contains("Proxy-Connection: close\r\n"));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nGOOD").await.unwrap();
        });
        let rl = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, up_port, "real", "secret"), 0).await.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", rl.port())).await.unwrap();
        c.write_all(b"GET http://example.com/test HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic stale-token\r\nProxy-Connection: keep-alive\r\n\r\n").await.unwrap();
        let mut resp = String::new(); c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("GOOD"));
        rl.close();
        srv.await.unwrap();

        let p407 = spawn_http_reply(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
        let r407 = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, p407, "bad", "pass"), 0).await.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", r407.port())).await.unwrap();
        c.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await.unwrap();
        assert!(read_head_str(&mut c).await.starts_with("HTTP/1.1 502 "));
        assert_eq!(r407.take_last_failure().unwrap().http_status, Some(407));
        r407.close();
    }

    #[tokio::test]
    async fn blocks_ssrf_targets_when_upstream_is_not_loopback() {
        // Non-loopback upstream (unreachable TEST-NET-2 IP); SSRF check must reject with 403 immediately
        // without waiting for an upstream TCP connect timeout.
        let remote_spec = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "198.51.100.10".into(),
            port: 8080,
            username: "u".into(),
            password: RedactedString::new("p"),
            has_password: true,
        };
        let relay = ProxyRelayHandle::start_with_timeout(remote_spec, 0, Duration::from_secs(5)).await.unwrap();

        for connect_target in [
            "127.0.0.1:9333",
            "127.1.2.3:80",
            "[::1]:9333",
            "[::ffff:127.0.0.1]:80",
            "localhost:8080",
            "sub.localhost:8080",
            "169.254.169.254:80",
            "metadata.google.internal:80",
            "0.0.0.0:80",
            "[fe80::1]:80",
        ] {
            let (_, resp) = send_connect_and_read(&relay, connect_target).await;
            assert!(resp.starts_with("HTTP/1.1 403 "), "CONNECT {connect_target} must be blocked with 403, got: {resp}");
        }

        for http_url in [
            "http://127.0.0.1:12345/v1/health",
            "http://localhost:8080/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:9333/json/version",
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
            c.write_all(format!("GET {http_url} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).await.unwrap();
            let resp = read_head_str(&mut c).await;
            assert!(resp.starts_with("HTTP/1.1 403 "), "GET {http_url} must be blocked with 403, got: {resp}");
        }

        assert!(relay.last_failure().is_none());
        relay.close();
    }

    struct MockSocks5Server {
        port: u16,
        udp_received_count: Arc<std::sync::atomic::AtomicUsize>,
        active_udp_sessions: Arc<std::sync::atomic::AtomicUsize>,
        cancel: CancellationToken,
    }

    impl Drop for MockSocks5Server {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    #[derive(Clone, Copy)]
    enum MockUdpMode {
        Echo { return_unspecified_ip: bool },
        RejectUnsupported,
        CloseImmediately,
    }

    async fn spawn_mock_socks5_upstream(
        expected_user: &'static str,
        expected_pass: &'static str,
        udp_mode: MockUdpMode,
    ) -> MockSocks5Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_received_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let active_udp_sessions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancel = CancellationToken::new();

        let srv_cancel = cancel.clone();
        let srv_udp_cnt = udp_received_count.clone();
        let srv_active = active_udp_sessions.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = srv_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut s, _)) = res else { break; };
                        let udp_cnt = srv_udp_cnt.clone();
                        let active = srv_active.clone();
                        let conn_cancel = srv_cancel.clone();
                        tokio::spawn(async move {
                            let mut g = [0u8; 2];
                            if s.read_exact(&mut g).await.is_err() || g[0] != 0x05 { return; }
                            let mut methods = vec![0u8; g[1] as usize];
                            if s.read_exact(&mut methods).await.is_err() { return; }
                            if !expected_user.is_empty() {
                                assert_eq!(methods, vec![0x02], "upstream expects RFC 1929 auth");
                                if s.write_all(&[0x05, 0x02]).await.is_err() { return; }
                                let mut ah = [0u8; 2];
                                if s.read_exact(&mut ah).await.is_err() { return; }
                                let mut u = vec![0u8; ah[1] as usize];
                                if s.read_exact(&mut u).await.is_err() { return; }
                                let mut pl = [0u8; 1];
                                if s.read_exact(&mut pl).await.is_err() { return; }
                                let mut p = vec![0u8; pl[0] as usize];
                                if s.read_exact(&mut p).await.is_err() { return; }
                                let ok = u == expected_user.as_bytes() && p == expected_pass.as_bytes();
                                let _ = s.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await;
                                if !ok { return; }
                            } else {
                                if s.write_all(&[0x05, 0x00]).await.is_err() { return; }
                            }

                            let mut rh = [0u8; 4];
                            if s.read_exact(&mut rh).await.is_err() { return; }
                            let target_desc = match rh[3] {
                                0x01 => {
                                    let mut raw = [0u8; 6];
                                    if s.read_exact(&mut raw).await.is_err() { return; }
                                    format!("ipv4:{}.{}.{}.{}:{}", raw[0], raw[1], raw[2], raw[3], u16::from_be_bytes([raw[4], raw[5]]))
                                }
                                0x03 => {
                                    let mut l = [0u8; 1];
                                    if s.read_exact(&mut l).await.is_err() { return; }
                                    let mut raw = vec![0u8; l[0] as usize + 2];
                                    if s.read_exact(&mut raw).await.is_err() { return; }
                                    let dom = String::from_utf8_lossy(&raw[..raw.len() - 2]);
                                    let port = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]);
                                    format!("domain:{dom}:{port}")
                                }
                                0x04 => {
                                    let mut raw = [0u8; 18];
                                    if s.read_exact(&mut raw).await.is_err() { return; }
                                    format!("ipv6:{}", u16::from_be_bytes([raw[16], raw[17]]))
                                }
                                _ => return,
                            };

                            match rh[1] {
                                0x01 => {
                                    let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                                    let _ = s.write_all(target_desc.as_bytes()).await;
                                    let mut buf = [0u8; 64];
                                    if let Ok(n) = s.read(&mut buf).await {
                                        if n > 0 {
                                            let _ = s.write_all(&buf[..n]).await;
                                        }
                                    }
                                }
                                0x03 => match udp_mode {
                                    MockUdpMode::RejectUnsupported => {
                                        let _ = s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                                    }
                                    MockUdpMode::CloseImmediately => {
                                        drop(s);
                                    }
                                    MockUdpMode::Echo { return_unspecified_ip } => {
                                        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                        let udp_port = udp.local_addr().unwrap().port();
                                        let bnd_ip = if return_unspecified_ip { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
                                        let mut rep = vec![0x05, 0x00, 0x00, 0x01];
                                        rep.extend_from_slice(&bnd_ip);
                                        rep.extend_from_slice(&udp_port.to_be_bytes());
                                        if s.write_all(&rep).await.is_err() { return; }

                                        active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        let mut tcp_buf = [0u8; 16];
                                        let mut udp_buf = vec![0u8; 4096];
                                        loop {
                                            tokio::select! {
                                                _ = conn_cancel.cancelled() => break,
                                                r = s.read(&mut tcp_buf) => {
                                                    if matches!(r, Ok(0) | Err(_)) { break; }
                                                }
                                                r = udp.recv_from(&mut udp_buf) => {
                                                    let Ok((n, from)) = r else { break; };
                                                    udp_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                                    let _ = udp.send_to(&udp_buf[..n], from).await;
                                                }
                                            }
                                        }
                                        active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                    }
                                },
                                _ => {
                                    let _ = s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        MockSocks5Server { port, udp_received_count, active_udp_sessions, cancel }
    }

    fn build_socks5_udp_packet(frag: u8, atyp: u8, addr: &[u8], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0x00, 0x00, frag, atyp];
        pkt.extend_from_slice(addr);
        pkt.extend_from_slice(&port.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    async fn socks5_client_handshake(stream: &mut TcpStream) {
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        stream.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn socks5_relay_tcp_connect_ipv4_domain_and_auth() {
        let up = spawn_mock_socks5_upstream("alice", "s3cr3t", MockUdpMode::RejectUnsupported).await;
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, up.port, "alice", "s3cr3t"), 0).await.unwrap();
        assert_eq!(relay.browser_proxy_url(), format!("socks5://127.0.0.1:{}", relay.port()));
        assert!(relay.supports_udp());

        let http_relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, up.port, "", ""), 0).await.unwrap();
        assert_eq!(http_relay.browser_proxy_url(), format!("http://127.0.0.1:{}", http_relay.port()));
        assert!(!http_relay.supports_udp());
        http_relay.close();

        // 1. CONNECT IPv4 (93.184.216.34:443)
        let mut c1 = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut c1).await;
        c1.write_all(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb]).await.unwrap();
        let mut r1 = [0u8; 10];
        c1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1[..2], &[0x05, 0x00]);
        let mut banner = [0u8; 22];
        c1.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"ipv4:93.184.216.34:443");
        c1.write_all(b"PING").await.unwrap();
        let mut echo = [0u8; 4];
        c1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"PING");
        drop(c1);

        // 2. CONNECT DOMAINNAME (quic.example.com:443) — must arrive as ATYP=0x03 at upstream
        let mut c2 = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut c2).await;
        let dom = b"quic.example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&443u16.to_be_bytes());
        c2.write_all(&req).await.unwrap();
        let mut r2 = [0u8; 10];
        c2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2[..2], &[0x05, 0x00]);
        let mut banner2 = [0u8; 27];
        c2.read_exact(&mut banner2).await.unwrap();
        assert_eq!(&banner2, b"domain:quic.example.com:443");

        relay.close();
    }

    #[tokio::test]
    async fn socks5_relay_udp_associate_roundtrip_unspecified_bnd_and_isolation() {
        let up = spawn_mock_socks5_upstream(
            "udpuser",
            "udppass",
            MockUdpMode::Echo { return_unspecified_ip: true },
        ).await;
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, up.port, "udpuser", "udppass"), 0).await.unwrap();

        let mut ctrl = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut ctrl).await;
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();

        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01]);
        assert_eq!(&rep[4..8], &[127, 0, 0, 1]);
        let relay_udp_port = u16::from_be_bytes([rep[8], rep[9]]);
        assert_ne!(relay_udp_port, 0);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = build_socks5_udp_packet(0x00, 0x01, &[93, 184, 216, 34], 443, b"QUIC_INITIAL");
        client_udp.send_to(&pkt, ("127.0.0.1", relay_udp_port)).await.unwrap();

        let mut recv_buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
            .await
            .expect("UDP echo timed out")
            .unwrap();
        assert_eq!(&recv_buf[..n], pkt.as_slice());

        // Fragmented datagram (FRAG != 0) must be silently dropped.
        let frag_pkt = build_socks5_udp_packet(0x01, 0x01, &[93, 184, 216, 34], 443, b"FRAGMENT");
        client_udp.send_to(&frag_pkt, ("127.0.0.1", relay_udp_port)).await.unwrap();

        // Packet from a different local UDP port must be ignored once client_peer is bound.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger_pkt = build_socks5_udp_packet(0x00, 0x01, &[93, 184, 216, 34], 443, b"INTRUDER");
        stranger.send_to(&stranger_pkt, ("127.0.0.1", relay_udp_port)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(up.udp_received_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        drop(ctrl);
        relay.close();
    }

    #[tokio::test]
    async fn socks5_relay_udp_associate_fail_closed() {
        for mode in [MockUdpMode::RejectUnsupported, MockUdpMode::CloseImmediately] {
            let up = spawn_mock_socks5_upstream("", "", mode).await;
            let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, up.port, "", ""), 0).await.unwrap();

            let mut ctrl = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
            socks5_client_handshake(&mut ctrl).await;
            ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();

            let mut rep = [0u8; 10];
            ctrl.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], 0x07, "fail-closed must return REP=0x07 (Command not supported)");
            relay.close();
        }
    }

    #[tokio::test]
    async fn socks5_relay_ssrf_blocks_tcp_connect_and_udp_datagrams() {
        let up = spawn_mock_socks5_upstream("", "", MockUdpMode::Echo { return_unspecified_ip: false }).await;
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, up.port, "", ""), 0).await.unwrap();

        // 1. TCP CONNECT SSRF targets must be rejected with REP=0x02 without contacting upstream.
        for (atyp, addr_bytes) in [
            (0x01u8, vec![127, 0, 0, 1]),
            (0x01, vec![10, 0, 0, 1]),
            (0x01, vec![169, 254, 169, 254]),
            (0x03, {
                let mut v = vec![9u8];
                v.extend_from_slice(b"localhost");
                v
            }),
            (0x04, Ipv6Addr::LOCALHOST.octets().to_vec()),
            (0x04, "fc00::1".parse::<Ipv6Addr>().unwrap().octets().to_vec()),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
            socks5_client_handshake(&mut c).await;
            let mut req = vec![0x05, 0x01, 0x00, atyp];
            req.extend_from_slice(&addr_bytes);
            req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x02, "TCP CONNECT SSRF target (atyp={atyp}) must return REP=0x02");
        }

        // 2. UDP ASSOCIATE SSRF datagrams must be dropped before reaching upstream.
        let mut ctrl = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut ctrl).await;
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let udp_port = u16::from_be_bytes([rep[8], rep[9]]);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let localhost_addr = {
            let mut v = vec![9u8];
            v.extend_from_slice(b"localhost");
            v
        };
        for pkt in [
            build_socks5_udp_packet(0x00, 0x01, &[127, 0, 0, 1], 9333, b"SSRF_LOOPBACK"),
            build_socks5_udp_packet(0x00, 0x01, &[10, 0, 0, 1], 53, b"SSRF_RFC1918"),
            build_socks5_udp_packet(0x00, 0x01, &[169, 254, 169, 254], 80, b"SSRF_METADATA"),
            build_socks5_udp_packet(0x00, 0x03, &localhost_addr, 8080, b"SSRF_LOCALHOST"),
        ] {
            client_udp.send_to(&pkt, ("127.0.0.1", udp_port)).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            up.udp_received_count.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "zero SSRF UDP datagrams may reach upstream"
        );

        // Sanity check: a public target still passes through the same association.
        let ok_pkt = build_socks5_udp_packet(0x00, 0x01, &[8, 8, 8, 8], 443, b"PUBLIC_OK");
        client_udp.send_to(&ok_pkt, ("127.0.0.1", udp_port)).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], ok_pkt.as_slice());
        assert_eq!(up.udp_received_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        drop(ctrl);
        relay.close();
    }

    #[tokio::test]
    async fn socks5_relay_udp_associate_clean_shutdown_on_tcp_close_and_drop() {
        let up = spawn_mock_socks5_upstream("", "", MockUdpMode::Echo { return_unspecified_ip: false }).await;
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Socks5, up.port, "", ""), 0).await.unwrap();

        // 1. Closing client TCP control connection immediately tears down upstream UDP session.
        let mut ctrl1 = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut ctrl1).await;
        ctrl1.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep1 = [0u8; 10];
        ctrl1.read_exact(&mut rep1).await.unwrap();
        assert_eq!(rep1[1], 0x00);
        assert_eq!(up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst), 1);

        drop(ctrl1);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst), 0, "UDP session leaked after TCP close");

        // 2. Dropping ProxyRelayHandle immediately tears down active UDP session and closes client TCP control socket.
        let mut ctrl2 = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        socks5_client_handshake(&mut ctrl2).await;
        ctrl2.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep2 = [0u8; 10];
        ctrl2.read_exact(&mut rep2).await.unwrap();
        assert_eq!(rep2[1], 0x00);
        assert_eq!(up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst), 1);

        drop(relay);
        let res = tokio::time::timeout(Duration::from_secs(2), ctrl2.read(&mut [0u8; 16])).await.unwrap();
        assert!(matches!(res, Ok(0) | Err(_)), "client TCP control socket must close on relay drop");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(up.active_udp_sessions.load(std::sync::atomic::Ordering::SeqCst), 0, "UDP session leaked after relay drop");
    }

    #[tokio::test]
    async fn audit9_udp_transient_errors_header_check_and_local_upstream_ssrf() {
        // #9: transient UDP error classification and RSV/FRAG/length header validation
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Interrupted,
        ] {
            assert!(is_transient_udp_error(&io::Error::new(kind, "transient")));
        }
        assert!(is_transient_udp_error(&io::Error::from_raw_os_error(10054)));
        assert!(!is_transient_udp_error(&io::Error::new(io::ErrorKind::BrokenPipe, "fatal")));

        assert!(is_valid_socks5_udp_packet_header(&[0, 0, 0, 1, 1, 1, 1, 1, 0, 53]));
        assert!(!is_valid_socks5_udp_packet_header(&[0, 0, 0, 1, 1, 1, 1, 1, 0])); // too short (<10)
        assert!(!is_valid_socks5_udp_packet_header(&[1, 0, 0, 1, 1, 1, 1, 1, 0, 53])); // non-zero RSV
        assert!(!is_valid_socks5_udp_packet_header(&[0, 0, 1, 1, 1, 1, 1, 1, 0, 53])); // non-zero FRAG

        // #38: SSRF check on DST.ADDR is enforced even when upstream proxy is on 127.0.0.1!
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        let relay = ProxyRelayHandle::start(local_spec(ProxyScheme::Http, up_port, "", ""), 0)
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port())).await.unwrap();
        c.write_all(b"CONNECT 127.0.0.1:9333 HTTP/1.1\r\nHost: 127.0.0.1:9333\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(
            text.starts_with("HTTP/1.1 403"),
            "loopback DST.ADDR must be blocked even with local upstream proxy, got: {text}"
        );
        relay.close();
    }
}
