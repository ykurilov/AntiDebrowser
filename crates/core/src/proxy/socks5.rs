//! Strict SOCKS5 client (RFC 1928 + RFC 1929).
//! When `proxy.username` is non-empty, ONLY method `0x02` is offered (never `0x00` downgrade).
//! Domain names ALWAYS use `ATYP = 0x03` so DNS resolves strictly on the proxy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::{ProxyFailureReason, ProxySpec};
use crate::proxy::ip::strip_brackets;
use crate::proxy::relay::{is_forbidden_relay_target, is_loopback_host};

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
    pub fn to_failure_reason(&self) -> ProxyFailureReason {
        match self {
            Self::Timeout => ProxyFailureReason::Timeout,
            Self::DnsFailed(_) => ProxyFailureReason::DnsFailed,
            Self::ConnectionRefused(_) => ProxyFailureReason::ConnectionRefused,
            Self::NetworkUnreachable(_) => ProxyFailureReason::NetworkUnreachable,
            Self::AuthMethodRejected(_) | Self::AuthFailed(_) | Self::InvalidUsernameLength(_) | Self::InvalidPasswordLength(_) => {
                ProxyFailureReason::AuthenticationFailed
            }
            Self::ReplyError { code, .. } => match *code {
                0x02 => ProxyFailureReason::ForbiddenByProxy,
                0x03 => ProxyFailureReason::NetworkUnreachable,
                0x04 => ProxyFailureReason::DnsFailed,
                0x05 => ProxyFailureReason::ConnectionRefused,
                0x06 => ProxyFailureReason::Timeout,
                _ => ProxyFailureReason::ConnectionFailed,
            },
            Self::Io(err) => classify_io_error(err),
            Self::UnexpectedEof(_) | Self::ProtocolError(_) | Self::InvalidTargetHostLength(_) => ProxyFailureReason::ConnectionFailed,
        }
    }
}

pub(crate) fn classify_io_error(err: &io::Error) -> ProxyFailureReason {
    match err.kind() {
        io::ErrorKind::TimedOut => return ProxyFailureReason::Timeout,
        io::ErrorKind::ConnectionRefused => return ProxyFailureReason::ConnectionRefused,
        _ => {}
    }
    #[cfg(unix)]
    match err.raw_os_error() {
        Some(c) if c == libc::ECONNREFUSED => return ProxyFailureReason::ConnectionRefused,
        Some(c) if c == libc::EHOSTUNREACH || c == libc::ENETUNREACH => return ProxyFailureReason::NetworkUnreachable,
        Some(c) if c == libc::ETIMEDOUT => return ProxyFailureReason::Timeout,
        _ => {}
    }
    #[cfg(windows)]
    match err.raw_os_error() {
        Some(10061) => return ProxyFailureReason::ConnectionRefused, // WSAECONNREFUSED
        Some(10051 | 10065) => return ProxyFailureReason::NetworkUnreachable, // WSAENETUNREACH | WSAEHOSTUNREACH
        Some(10060) => return ProxyFailureReason::Timeout, // WSAETIMEDOUT
        Some(11001 | 11004) => return ProxyFailureReason::DnsFailed, // WSAHOST_NOT_FOUND | WSANO_DATA
        _ => {}
    }
    let msg = err.to_string().to_ascii_lowercase();
    if [
        "failed to lookup",
        "nodename nor servname",
        "name or service not known",
        "temporary failure in name resolution",
        "no such host is known",
    ]
        .iter()
        .any(|n| msg.contains(n))
    {
        ProxyFailureReason::DnsFailed
    } else {
        ProxyFailureReason::ConnectionFailed
    }
}

pub(crate) async fn connect_tcp_classified(host: &str, port: u16) -> Result<TcpStream, (ProxyFailureReason, String)> {
    let clean = strip_brackets(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        let s = TcpStream::connect(SocketAddr::new(ip, port)).await.map_err(|e| (classify_io_error(&e), e.to_string()))?;
        let _ = s.set_nodelay(true);
        return Ok(s);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean, port))
        .await
        .map_err(|e| (ProxyFailureReason::DnsFailed, e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err((ProxyFailureReason::DnsFailed, format!("no addresses resolved for {clean}")));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last_err = Some(e),
        }
    }
    let err = last_err.unwrap_or_else(|| io::Error::other("connection failed"));
    Err((classify_io_error(&err), err.to_string()))
}

async fn connect_and_auth_socks5(proxy: &ProxySpec) -> Result<TcpStream, Socks5Error> {
    let has_user = !proxy.username.is_empty();
    if !has_user && !proxy.password.is_empty() {
        return Err(Socks5Error::InvalidUsernameLength(0));
    }
    if has_user {
        if proxy.username.len() > 255 {
            return Err(Socks5Error::InvalidUsernameLength(proxy.username.len()));
        }
        if proxy.password.expose().len() > 255 {
            return Err(Socks5Error::InvalidPasswordLength(proxy.password.expose().len()));
        }
    }

    let mut stream = connect_tcp_classified(&proxy.host, proxy.port).await.map_err(|(r, d)| match r {
        ProxyFailureReason::DnsFailed => Socks5Error::DnsFailed(d),
        ProxyFailureReason::ConnectionRefused => Socks5Error::ConnectionRefused(d),
        ProxyFailureReason::NetworkUnreachable => Socks5Error::NetworkUnreachable(d),
        ProxyFailureReason::Timeout => Socks5Error::Timeout,
        _ => Socks5Error::Io(io::Error::other(d)),
    })?;

    // 1. Greeting: strictly [0x05, 0x01, 0x02] when username is set (never offer 0x00).
    let expected_method = if has_user { 0x02 } else { 0x00 };
    stream.write_all(&[0x05, 0x01, expected_method]).await?;
    let mut reply = [0u8; 2];
    read_exact_or_eof(&mut stream, &mut reply, "method negotiation").await?;
    if reply[0] != 0x05 {
        return Err(Socks5Error::ProtocolError(format!("invalid SOCKS version 0x{:02x}", reply[0])));
    }
    if reply[1] != expected_method {
        return Err(Socks5Error::AuthMethodRejected(reply[1]));
    }

    // 2. RFC 1929 username/password subnegotiation.
    if expected_method == 0x02 {
        let (ub, pb) = (proxy.username.as_bytes(), proxy.password.expose().as_bytes());
        let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
        auth.extend_from_slice(&[0x01, ub.len() as u8]);
        auth.extend_from_slice(ub);
        auth.push(pb.len() as u8);
        auth.extend_from_slice(pb);
        stream.write_all(&auth).await?;

        read_exact_or_eof(&mut stream, &mut reply, "RFC 1929 authentication").await?;
        if reply[0] != 0x01 {
            return Err(Socks5Error::ProtocolError(format!("invalid RFC 1929 auth version 0x{:02x}", reply[0])));
        }
        if reply[1] != 0x00 {
            return Err(Socks5Error::AuthFailed(reply[1]));
        }
    }

    Ok(stream)
}

/// Opens a SOCKS5 TCP tunnel to `(target_host, target_port)` through `proxy`.
pub async fn open_socks5_tunnel(
    proxy: &ProxySpec,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, Socks5Error> {
    let clean_target = strip_brackets(target_host);
    if clean_target.is_empty() {
        return Err(Socks5Error::InvalidTargetHostLength(0));
    }
    let target_ip = clean_target.parse::<IpAddr>().ok();
    if target_ip.is_none() && clean_target.len() > 255 {
        return Err(Socks5Error::InvalidTargetHostLength(clean_target.len()));
    }

    tokio::time::timeout(timeout, async {
        let mut stream = connect_and_auth_socks5(proxy).await?;

        // 3. RFC 1928 CONNECT (domains strictly use ATYP = 0x03).
        let mut req = Vec::with_capacity(7 + clean_target.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match target_ip {
            Some(IpAddr::V4(v4)) => { req.push(0x01); req.extend_from_slice(&v4.octets()); }
            Some(IpAddr::V6(v6)) => { req.push(0x04); req.extend_from_slice(&v6.octets()); }
            None => { req.extend_from_slice(&[0x03, clean_target.len() as u8]); req.extend_from_slice(clean_target.as_bytes()); }
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;

        // 4. Read reply header + BND.ADDR + BND.PORT.
        let mut head = [0u8; 4];
        read_exact_or_eof(&mut stream, &mut head, "CONNECT reply header").await?;
        if head[0] != 0x05 {
            return Err(Socks5Error::ProtocolError(format!("invalid SOCKS5 reply version 0x{:02x}", head[0])));
        }
        if head[1] != 0x00 {
            return Err(Socks5Error::ReplyError { code: head[1], message: socks5_reply_message(head[1]) });
        }
        let skip = match head[3] {
            0x01 => 6usize,
            0x04 => 18,
            0x03 => {
                let mut l = [0u8; 1];
                read_exact_or_eof(&mut stream, &mut l, "CONNECT domain bind length").await?;
                l[0] as usize + 2
            }
            other => return Err(Socks5Error::ProtocolError(format!("unsupported SOCKS5 reply ATYP 0x{other:02x}"))),
        };
        read_exact_or_eof(&mut stream, &mut vec![0u8; skip], "CONNECT bind address").await?;
        Ok(stream)
    })
    .await
    .map_err(|_| Socks5Error::Timeout)?
}

/// Opens a SOCKS5 `UDP ASSOCIATE` (RFC 1928 CMD = `0x03`) control channel to `proxy`
/// and returns `(control_tcp_stream, resolved_upstream_udp_relay_addr)`.
pub async fn open_socks5_udp_associate(
    proxy: &ProxySpec,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), Socks5Error> {
    tokio::time::timeout(timeout, async {
        let mut stream = connect_and_auth_socks5(proxy).await?;

        // RFC 1928 UDP ASSOCIATE for 0.0.0.0:0.
        stream.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

        let mut head = [0u8; 4];
        read_exact_or_eof(&mut stream, &mut head, "UDP ASSOCIATE reply header").await?;
        if head[0] != 0x05 {
            return Err(Socks5Error::ProtocolError(format!("invalid SOCKS5 reply version 0x{:02x}", head[0])));
        }
        if head[1] != 0x00 {
            return Err(Socks5Error::ReplyError { code: head[1], message: socks5_reply_message(head[1]) });
        }

        let (bnd_ip, bnd_port) = match head[3] {
            0x01 => {
                let mut raw = [0u8; 6];
                read_exact_or_eof(&mut stream, &mut raw, "UDP ASSOCIATE IPv4 bind address").await?;
                let ip = IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                (ip, port)
            }
            0x04 => {
                let mut raw = [0u8; 18];
                read_exact_or_eof(&mut stream, &mut raw, "UDP ASSOCIATE IPv6 bind address").await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[..16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                (ip, port)
            }
            0x03 => {
                let mut len = [0u8; 1];
                read_exact_or_eof(&mut stream, &mut len, "UDP ASSOCIATE domain bind length").await?;
                let mut body = vec![0u8; len[0] as usize + 2];
                read_exact_or_eof(&mut stream, &mut body, "UDP ASSOCIATE domain bind address").await?;
                let port = u16::from_be_bytes([body[body.len() - 2], body[body.len() - 1]]);
                let domain = std::str::from_utf8(&body[..body.len() - 2])
                    .map_err(|_| Socks5Error::ProtocolError("invalid UTF-8 in UDP ASSOCIATE bind domain".into()))?;
                let ip = if let Ok(parsed) = strip_brackets(domain).parse::<IpAddr>() {
                    parsed
                } else if !is_loopback_host(&proxy.host) {
                    return Err(Socks5Error::ProtocolError(
                        "remote SOCKS5 UDP ASSOCIATE returned domain BND.ADDR (refusing local DNS resolution)".into(),
                    ));
                } else {
                    tokio::net::lookup_host((domain, port))
                        .await
                        .map_err(|e| Socks5Error::DnsFailed(e.to_string()))?
                        .next()
                        .map(|a| a.ip())
                        .ok_or_else(|| Socks5Error::DnsFailed(format!("no addresses resolved for {domain}")))?
                };
                (ip, port)
            }
            other => return Err(Socks5Error::ProtocolError(format!("unsupported SOCKS5 reply ATYP 0x{other:02x}"))),
        };

        if bnd_port == 0 {
            return Err(Socks5Error::ProtocolError("upstream UDP ASSOCIATE returned port 0".into()));
        }

        // If upstream returned unspecified (0.0.0.0 / ::) OR a remote proxy returned a private/loopback/link-local
        // BND.ADDR (common behind NAT SOCKS5 servers), substitute the established TCP peer IP,
        // and still validate the resulting IP against forbidden relay targets (closing both NAT #31 and SSRF #32).
        let effective_ip = resolve_udp_associate_effective_ip(&proxy.host, bnd_ip, stream.peer_addr()?.ip())?;

        Ok((stream, SocketAddr::new(effective_ip, bnd_port)))
    })
    .await
    .map_err(|_| Socks5Error::Timeout)?
}

fn resolve_udp_associate_effective_ip(
    proxy_host: &str,
    bnd_ip: IpAddr,
    peer_ip: IpAddr,
) -> Result<IpAddr, Socks5Error> {
    let remote_proxy = !is_loopback_host(proxy_host);
    let effective_ip = if bnd_ip.is_unspecified()
        || (remote_proxy && is_forbidden_relay_target(&bnd_ip.to_string()))
    {
        peer_ip
    } else {
        bnd_ip
    };

    if remote_proxy && is_forbidden_relay_target(&effective_ip.to_string()) {
        return Err(Socks5Error::ProtocolError(format!(
            "upstream SOCKS5 UDP ASSOCIATE returned forbidden BND.ADDR ({effective_ip})"
        )));
    }

    Ok(effective_ip)
}

async fn read_exact_or_eof(stream: &mut TcpStream, buf: &mut [u8], stage: &'static str) -> Result<(), Socks5Error> {
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(Socks5Error::UnexpectedEof(stage)),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProxyScheme, RedactedString};
    use tokio::net::TcpListener;

    fn make_spec(port: u16, user: &str, pass: &str) -> ProxySpec {
        ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port, username: user.into(), password: RedactedString::new(pass), has_password: !pass.is_empty() }
    }

    #[tokio::test]
    async fn socks5_auth_atyp_0x03_rep_mapping_and_fast_eof() {
        // 1. Strict [0x05, 0x01, 0x02] + RFC 1929 + ATYP=0x03 + bidirectional echo
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3]; s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ah = [0u8; 2]; s.read_exact(&mut ah).await.unwrap();
            let mut u = vec![0u8; ah[1] as usize]; s.read_exact(&mut u).await.unwrap();
            let mut pl = [0u8; 1]; s.read_exact(&mut pl).await.unwrap();
            let mut p = vec![0u8; pl[0] as usize]; s.read_exact(&mut p).await.unwrap();
            assert_eq!((ah[0], u.as_slice(), p.as_slice()), (0x01, &b"alice"[..], &b"sec:ret"[..]));
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut rh = [0u8; 4]; s.read_exact(&mut rh).await.unwrap();
            assert_eq!(rh, [0x05, 0x01, 0x00, 0x03]);
            let mut dl = [0u8; 1]; s.read_exact(&mut dl).await.unwrap();
            let mut dom = vec![0u8; dl[0] as usize]; s.read_exact(&mut dom).await.unwrap();
            let mut dp = [0u8; 2]; s.read_exact(&mut dp).await.unwrap();
            assert_eq!((dom.as_slice(), u16::from_be_bytes(dp)), (&b"nonexistent.example.invalid"[..], 443));

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38]).await.unwrap();
            let mut ping = [0u8; 4]; s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });
        let mut t = open_socks5_tunnel(&make_spec(port, "alice", "sec:ret"), "nonexistent.example.invalid", 443, Duration::from_secs(3)).await.unwrap();
        t.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4]; t.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        srv.await.unwrap();

        // 2. Auth failure + REP codes + fast EOF
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.read_exact(&mut [0u8; 3]).await;
            let _ = s.write_all(&[0x05, 0x02]).await;
            let _ = s.read(&mut [0u8; 64]).await;
            let _ = s.write_all(&[0x01, 0x01]).await;
        });
        assert_eq!(open_socks5_tunnel(&make_spec(p, "u", "wrong"), "example.com", 443, Duration::from_secs(2)).await.unwrap_err().to_failure_reason(), ProxyFailureReason::AuthenticationFailed);

        for (rep, expected) in [
            (0x02u8, ProxyFailureReason::ForbiddenByProxy),
            (0x03, ProxyFailureReason::NetworkUnreachable),
            (0x04, ProxyFailureReason::DnsFailed),
            (0x05, ProxyFailureReason::ConnectionRefused),
            (0x06, ProxyFailureReason::Timeout),
            (0x01, ProxyFailureReason::ConnectionFailed),
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut g = [0u8; 3]; s.read_exact(&mut g).await.unwrap();
                assert_eq!(g, [0x05, 0x01, 0x00]);
                let _ = s.write_all(&[0x05, 0x00]).await;
                let _ = s.read(&mut [0u8; 128]).await;
                let _ = s.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            });
            let err = open_socks5_tunnel(&make_spec(p, "", ""), "example.com", 443, Duration::from_secs(2)).await.unwrap_err();
            assert_eq!(err.to_failure_reason(), expected, "REP 0x{rep:02x}");
        }

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        tokio::spawn(async move { let _ = l.accept().await; });
        let start = std::time::Instant::now();
        let err = open_socks5_tunnel(&make_spec(p, "", ""), "example.com", 80, Duration::from_secs(5)).await.unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1) && matches!(err, Socks5Error::UnexpectedEof(_) | Socks5Error::Io(_)));
    }

    #[test]
    fn audit10_udp_associate_substitutes_nat_bnd_addr_and_blocks_ssrf() {
        let public_peer: IpAddr = "198.51.100.42".parse().unwrap();
        let lan_bnd: IpAddr = "10.0.0.15".parse().unwrap();
        let loopback_bnd: IpAddr = "127.0.0.1".parse().unwrap();
        let link_local_bnd: IpAddr = "169.254.169.254".parse().unwrap();

        // #31: NAT remote SOCKS5 returning private/loopback/link-local BND.ADDR falls back to TCP peer IP
        assert_eq!(
            resolve_udp_associate_effective_ip("198.51.100.42", lan_bnd, public_peer).unwrap(),
            public_peer
        );
        assert_eq!(
            resolve_udp_associate_effective_ip("proxy.example.com", loopback_bnd, public_peer).unwrap(),
            public_peer
        );
        assert_eq!(
            resolve_udp_associate_effective_ip("proxy.example.com", link_local_bnd, public_peer).unwrap(),
            public_peer
        );

        // #32: If TCP peer IP itself is forbidden for a remote proxy host -> ProtocolError (SSRF blocked)
        let private_peer: IpAddr = "192.168.1.50".parse().unwrap();
        assert!(matches!(
            resolve_udp_associate_effective_ip("proxy.example.com", lan_bnd, private_peer),
            Err(Socks5Error::ProtocolError(_))
        ));
        assert!(matches!(
            resolve_udp_associate_effective_ip("proxy.example.com", loopback_bnd, loopback_bnd),
            Err(Socks5Error::ProtocolError(_))
        ));

        // Loopback proxy host still permits loopback BND.ADDR for local tests/relays
        assert_eq!(
            resolve_udp_associate_effective_ip("127.0.0.1", loopback_bnd, loopback_bnd).unwrap(),
            loopback_bnd
        );
    }
}
