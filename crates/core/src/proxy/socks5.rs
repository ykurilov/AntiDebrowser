//! Strict SOCKS5 client (RFC 1928 + RFC 1929).
//!
//! Security invariants:
//! - When `proxy.username` is non-empty, ONLY method `0x02` (username/password) is offered —
//!   never `0x00` (NO AUTH), preventing silent auth/geolocation downgrade.
//! - Domain names ALWAYS use `ATYP = 0x03` (DOMAINNAME) so DNS resolves strictly on the proxy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::{ProxyFailureReason, ProxySpec};

/// Typed errors returned during a SOCKS5 handshake or connect.
#[derive(Debug, thiserror::Error)]
pub enum Socks5Error {
    #[error("invalid SOCKS5 username length: {0} bytes (must be 1..=255)")]
    InvalidUsernameLength(usize),

    #[error("invalid SOCKS5 password length: {0} bytes (must be 0..=255)")]
    InvalidPasswordLength(usize),

    #[error("invalid SOCKS5 target host length: {0} bytes (must be 1..=255)")]
    InvalidTargetHostLength(usize),

    #[error("SOCKS5 connection or handshake timed out")]
    Timeout,

    #[error("failed to resolve SOCKS5 proxy host: {0}")]
    DnsFailed(String),

    #[error("SOCKS5 proxy refused connection: {0}")]
    ConnectionRefused(String),

    #[error("SOCKS5 proxy network unreachable: {0}")]
    NetworkUnreachable(String),

    #[error("SOCKS5 proxy closed connection unexpectedly during {0}")]
    UnexpectedEof(&'static str),

    #[error("SOCKS5 protocol error: {0}")]
    ProtocolError(String),

    #[error("SOCKS5 proxy rejected authentication method (selected 0x{0:02x})")]
    AuthMethodRejected(u8),

    #[error("SOCKS5 username/password authentication failed (status 0x{0:02x})")]
    AuthFailed(u8),

    #[error("SOCKS5 CONNECT failed with REP 0x{code:02x} ({message})")]
    ReplyError { code: u8, message: &'static str },

    #[error("SOCKS5 I/O error: {0}")]
    Io(#[from] io::Error),
}

impl Socks5Error {
    /// Maps a SOCKS5 error to a canonical `ProxyFailureReason`.
    pub fn to_failure_reason(&self) -> ProxyFailureReason {
        match self {
            Self::Timeout => ProxyFailureReason::Timeout,
            Self::DnsFailed(_) => ProxyFailureReason::DnsFailed,
            Self::ConnectionRefused(_) => ProxyFailureReason::ConnectionRefused,
            Self::NetworkUnreachable(_) => ProxyFailureReason::NetworkUnreachable,
            Self::AuthMethodRejected(_)
            | Self::AuthFailed(_)
            | Self::InvalidUsernameLength(_)
            | Self::InvalidPasswordLength(_) => ProxyFailureReason::AuthenticationFailed,
            Self::ReplyError { code, .. } => match *code {
                0x02 => ProxyFailureReason::ForbiddenByProxy,
                0x03 => ProxyFailureReason::NetworkUnreachable,
                0x04 => ProxyFailureReason::DnsFailed,
                0x05 => ProxyFailureReason::ConnectionRefused,
                0x06 => ProxyFailureReason::Timeout,
                _ => ProxyFailureReason::ConnectionFailed,
            },
            Self::Io(err) => classify_io_error(err),
            Self::UnexpectedEof(_)
            | Self::ProtocolError(_)
            | Self::InvalidTargetHostLength(_) => ProxyFailureReason::ConnectionFailed,
        }
    }
}

/// Classifies a low-level `std::io::Error` into a `ProxyFailureReason`.
pub(crate) fn classify_io_error(err: &io::Error) -> ProxyFailureReason {
    match err.kind() {
        io::ErrorKind::TimedOut => return ProxyFailureReason::Timeout,
        io::ErrorKind::ConnectionRefused => return ProxyFailureReason::ConnectionRefused,
        _ => {}
    }

    if let Some(code) = err.raw_os_error() {
        if code == libc::ECONNREFUSED {
            return ProxyFailureReason::ConnectionRefused;
        }
        if code == libc::EHOSTUNREACH || code == libc::ENETUNREACH {
            return ProxyFailureReason::NetworkUnreachable;
        }
        if code == libc::ETIMEDOUT {
            return ProxyFailureReason::Timeout;
        }
    }

    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("failed to lookup")
        || msg.contains("nodename nor servname")
        || msg.contains("name or service not known")
        || msg.contains("temporary failure in name resolution")
    {
        return ProxyFailureReason::DnsFailed;
    }

    ProxyFailureReason::ConnectionFailed
}

/// Connects to an upstream TCP host:port with distinct DNS / Refused / Unreachable classification.
pub(crate) async fn connect_tcp_classified(
    host: &str,
    port: u16,
) -> Result<TcpStream, (ProxyFailureReason, String)> {
    let clean_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| (classify_io_error(&e), e.to_string()))?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|e| (ProxyFailureReason::DnsFailed, e.to_string()))?
        .collect();

    if addrs.is_empty() {
        return Err((
            ProxyFailureReason::DnsFailed,
            format!("no addresses resolved for {clean_host}"),
        ));
    }

    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }

    let err = last_err.unwrap_or_else(|| io::Error::other("connection failed"));
    Err((classify_io_error(&err), err.to_string()))
}

/// Opens a SOCKS5 TCP tunnel to `(target_host, target_port)` through `proxy`.
pub async fn open_socks5_tunnel(
    proxy: &ProxySpec,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, Socks5Error> {
    let clean_target = target_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target_host.trim());

    if clean_target.is_empty() {
        return Err(Socks5Error::InvalidTargetHostLength(0));
    }

    let has_user = !proxy.username.is_empty();
    if !has_user && !proxy.password.is_empty() {
        return Err(Socks5Error::InvalidUsernameLength(0));
    }
    if has_user {
        let ulen = proxy.username.len();
        let plen = proxy.password.expose().len();
        if ulen == 0 || ulen > 255 {
            return Err(Socks5Error::InvalidUsernameLength(ulen));
        }
        if plen > 255 {
            return Err(Socks5Error::InvalidPasswordLength(plen));
        }
    }

    // Validate domain length before initiating a network connection.
    let target_ip = clean_target.parse::<IpAddr>().ok();
    if target_ip.is_none() && clean_target.len() > 255 {
        return Err(Socks5Error::InvalidTargetHostLength(clean_target.len()));
    }

    tokio::time::timeout(timeout, async {
        let mut stream = connect_tcp_classified(&proxy.host, proxy.port)
            .await
            .map_err(|(reason, detail)| match reason {
                ProxyFailureReason::DnsFailed => Socks5Error::DnsFailed(detail),
                ProxyFailureReason::ConnectionRefused => Socks5Error::ConnectionRefused(detail),
                ProxyFailureReason::NetworkUnreachable => Socks5Error::NetworkUnreachable(detail),
                ProxyFailureReason::Timeout => Socks5Error::Timeout,
                _ => Socks5Error::Io(io::Error::other(detail)),
            })?;

        // Step 1: RFC 1928 Greeting.
        // CRITICAL INVARIANT: Offer ONLY 0x02 when username is present (never downgrade to 0x00).
        let (greeting, expected_method): ([u8; 3], u8) = if has_user {
            ([0x05, 0x01, 0x02], 0x02)
        } else {
            ([0x05, 0x01, 0x00], 0x00)
        };
        stream.write_all(&greeting).await?;

        let mut method_reply = [0u8; 2];
        read_exact_or_eof(&mut stream, &mut method_reply, "method negotiation").await?;
        if method_reply[0] != 0x05 {
            return Err(Socks5Error::ProtocolError(format!(
                "invalid SOCKS version 0x{:02x}",
                method_reply[0]
            )));
        }
        if method_reply[1] != expected_method {
            return Err(Socks5Error::AuthMethodRejected(method_reply[1]));
        }

        // Step 2: RFC 1929 Username/Password subnegotiation.
        if expected_method == 0x02 {
            let user_bytes = proxy.username.as_bytes();
            let pass_bytes = proxy.password.expose().as_bytes();
            let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_req.push(0x01); // subnegotiation version
            auth_req.push(user_bytes.len() as u8);
            auth_req.extend_from_slice(user_bytes);
            auth_req.push(pass_bytes.len() as u8);
            auth_req.extend_from_slice(pass_bytes);
            stream.write_all(&auth_req).await?;

            let mut auth_reply = [0u8; 2];
            read_exact_or_eof(&mut stream, &mut auth_reply, "RFC 1929 authentication").await?;
            if auth_reply[0] != 0x01 {
                return Err(Socks5Error::ProtocolError(format!(
                    "invalid RFC 1929 auth version 0x{:02x}",
                    auth_reply[0]
                )));
            }
            if auth_reply[1] != 0x00 {
                return Err(Socks5Error::AuthFailed(auth_reply[1]));
            }
        }

        // Step 3: RFC 1928 CONNECT request.
        // CRITICAL INVARIANT: Domain names ALWAYS use ATYP = 0x03 (never resolve DNS locally).
        let mut connect_req = Vec::with_capacity(7 + clean_target.len());
        connect_req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        match target_ip {
            Some(IpAddr::V4(v4)) => {
                connect_req.push(0x01);
                connect_req.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                connect_req.push(0x04);
                connect_req.extend_from_slice(&v6.octets());
            }
            None => {
                connect_req.push(0x03);
                connect_req.push(clean_target.len() as u8);
                connect_req.extend_from_slice(clean_target.as_bytes());
            }
        }
        connect_req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&connect_req).await?;

        // Step 4: Read CONNECT response `[VER, REP, RSV, ATYP]` + `BND.ADDR` + `BND.PORT`.
        let mut head = [0u8; 4];
        read_exact_or_eof(&mut stream, &mut head, "CONNECT reply header").await?;
        if head[0] != 0x05 {
            return Err(Socks5Error::ProtocolError(format!(
                "invalid SOCKS5 reply version 0x{:02x}",
                head[0]
            )));
        }

        let rep = head[1];
        if rep != 0x00 {
            return Err(Socks5Error::ReplyError {
                code: rep,
                message: socks5_reply_message(rep),
            });
        }

        match head[3] {
            0x01 => {
                // IPv4 (4) + port (2)
                let mut rest = [0u8; 6];
                read_exact_or_eof(&mut stream, &mut rest, "CONNECT IPv4 bind address").await?;
            }
            0x04 => {
                // IPv6 (16) + port (2)
                let mut rest = [0u8; 18];
                read_exact_or_eof(&mut stream, &mut rest, "CONNECT IPv6 bind address").await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                read_exact_or_eof(&mut stream, &mut len_buf, "CONNECT domain bind length").await?;
                let mut rest = vec![0u8; len_buf[0] as usize + 2];
                read_exact_or_eof(&mut stream, &mut rest, "CONNECT domain bind address").await?;
            }
            other => {
                return Err(Socks5Error::ProtocolError(format!(
                    "unsupported SOCKS5 reply ATYP 0x{other:02x}"
                )));
            }
        }

        Ok(stream)
    })
    .await
    .map_err(|_| Socks5Error::Timeout)?
}

async fn read_exact_or_eof(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stage: &'static str,
) -> Result<(), Socks5Error> {
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            Err(Socks5Error::UnexpectedEof(stage))
        }
        Err(err) => Err(Socks5Error::Io(err)),
    }
}

fn socks5_reply_message(code: u8) -> &'static str {
    match code {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned SOCKS5 error",
    }
}

// Keep unused imports check clean if only IpAddr is needed directly.
#[allow(dead_code)]
fn _ipv_types(_: Option<Ipv4Addr>, _: Option<Ipv6Addr>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProxyScheme, RedactedString};
    use tokio::net::TcpListener;

    fn make_socks5_spec(port: u16, user: &str, pass: &str) -> ProxySpec {
        ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: user.to_string(),
            password: RedactedString::new(pass),
        }
    }

    #[tokio::test]
    async fn socks5_auth_offers_only_method_0x02_and_sends_atyp_0x03_for_domains() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            // CRITICAL: strictly [0x05, 0x01, 0x02], never 0x00!
            assert_eq!(greeting, [0x05, 0x01, 0x02]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();

            // RFC 1929 auth
            let mut auth_head = [0u8; 2];
            sock.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head[0], 0x01);
            let mut user = vec![0u8; auth_head[1] as usize];
            sock.read_exact(&mut user).await.unwrap();
            assert_eq!(user, b"alice");
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut pass).await.unwrap();
            assert_eq!(pass, b"sec:ret");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            // CONNECT request
            let mut req_head = [0u8; 4];
            sock.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head, [0x05, 0x01, 0x00, 0x03]); // ATYP = 0x03 DOMAINNAME!
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut domain = vec![0u8; dlen[0] as usize];
            sock.read_exact(&mut domain).await.unwrap();
            assert_eq!(domain, b"nonexistent.example.invalid");
            let mut dport = [0u8; 2];
            sock.read_exact(&mut dport).await.unwrap();
            assert_eq!(u16::from_be_bytes(dport), 443);

            // Reply with IPv4 bind address
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                .await
                .unwrap();

            // Echo one byte to prove tunnel works
            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            sock.write_all(b"PONG").await.unwrap();
        });

        let spec = make_socks5_spec(port, "alice", "sec:ret");
        let mut tunnel = open_socks5_tunnel(
            &spec,
            "nonexistent.example.invalid",
            443,
            Duration::from_secs(3),
        )
        .await
        .expect("socks5 tunnel");

        tunnel.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tunnel.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_maps_auth_failure_and_rep_codes() {
        // Test 1: Auth failure
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            sock.write_all(&[0x05, 0x02]).await.unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            sock.write_all(&[0x01, 0x01]).await.unwrap(); // auth failed
        });
        let err = open_socks5_tunnel(
            &make_socks5_spec(port, "u", "wrong"),
            "example.com",
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_failure_reason(), ProxyFailureReason::AuthenticationFailed);

        // Test 2: REP codes (0x02, 0x03, 0x04, 0x05, 0x06)
        for (rep, expected) in [
            (0x02u8, ProxyFailureReason::ForbiddenByProxy),
            (0x03, ProxyFailureReason::NetworkUnreachable),
            (0x04, ProxyFailureReason::DnsFailed),
            (0x05, ProxyFailureReason::ConnectionRefused),
            (0x06, ProxyFailureReason::Timeout),
            (0x01, ProxyFailureReason::ConnectionFailed),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                sock.read_exact(&mut g).await.unwrap();
                assert_eq!(g, [0x05, 0x01, 0x00]); // no auth
                sock.write_all(&[0x05, 0x00]).await.unwrap();
                let mut buf = [0u8; 128];
                let _ = sock.read(&mut buf).await;
                sock.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            });
            let err = open_socks5_tunnel(
                &make_socks5_spec(port, "", ""),
                "example.com",
                443,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert_eq!(err.to_failure_reason(), expected, "REP 0x{rep:02x}");
        }
    }

    #[tokio::test]
    async fn socks5_fails_fast_on_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            drop(sock); // immediate EOF
        });

        let start = std::time::Instant::now();
        let err = open_socks5_tunnel(
            &make_socks5_spec(port, "", ""),
            "example.com",
            80,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(err, Socks5Error::UnexpectedEof(_) | Socks5Error::Io(_)));
    }
}
