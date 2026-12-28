//! Multi-attempt proxy health checker with direct-IP baseline, bypass detection,
//! IP rotation tracking, relay failure telemetry attribution, and GeoIP enrichment.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::models::{ProxyCheckAttempt, ProxyCheckResult, ProxyFailureReason, ProxyScheme, ProxySpec, ProxyStatus};
use crate::proxy::geoip::{geoip_cache_key, lookup_exit_geoip, GeoIpCache, GeoIpEndpoints};
use crate::proxy::ip::{canonical_ip, same_ip};
use crate::proxy::relay::{ProxyRelayHandle, RelayFailureSnapshot};
use crate::proxy::socks5::open_socks5_udp_associate;
use crate::proxy::spec::proxy_identity_key;
use crate::store::redact_proxy_host_in_check;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressInfo {
    pub ip: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProxyCheckOptions {
    pub attempt_count: usize,
    pub timeout: Duration,
    pub egress_urls: Vec<String>,
    pub geoip_endpoints: GeoIpEndpoints,
    pub skip_geoip: bool,
    /// Optional direct baseline override for tests: `None` = live fetch, `Some(val)` = mocked IP/offline.
    pub direct_override: Option<Option<String>>,
    /// Optional UDP probe target for SOCKS5 UDP health checks (defaults to `1.1.1.1:53`).
    pub udp_probe_target: Option<SocketAddr>,
}

impl Default for ProxyCheckOptions {
    fn default() -> Self {
        Self {
            attempt_count: 3,
            timeout: Duration::from_secs(12),
            egress_urls: vec!["https://ipinfo.io/json".into(), "https://api64.ipify.org?format=json".into()],
            geoip_endpoints: GeoIpEndpoints::default(),
            skip_geoip: false,
            direct_override: None,
            udp_probe_target: None,
        }
    }
}

/// Parses an egress response body in JSON (`ip`/`query` + optional metadata) or plain-text IP form.
pub fn parse_egress_body(body: &str) -> Option<EgressInfo> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let obj = val.as_object()?;
        let raw_ip = obj.get("ip").or_else(|| obj.get("query"))?.as_str()?;
        let pick = |keys: &[&str]| {
            keys.iter().find_map(|k| {
                let s = obj.get(*k)?.as_str()?.trim();
                (!s.is_empty()).then(|| s.to_owned())
            })
        };
        return Some(EgressInfo {
            ip: canonical_ip(raw_ip)?,
            country: pick(&["country", "countryCode", "country_code"]),
            region: pick(&["region", "regionName"]),
            city: pick(&["city"]),
            org: pick(&["org", "isp"]),
        });
    }
    let ip = canonical_ip(trimmed.lines().find(|l| !l.trim().is_empty())?)?;
    Some(EgressInfo { ip, country: None, region: None, city: None, org: None })
}

fn check_result(
    status: ProxyStatus,
    failure_reason: Option<ProxyFailureReason>,
    diagnostic_message: String,
    exit_ip: Option<String>,
    direct_ip: Option<String>,
    rotating: bool,
    latency_ms: Option<u64>,
    attempts: Vec<ProxyCheckAttempt>,
) -> ProxyCheckResult {
    ProxyCheckResult {
        status,
        failure_reason,
        diagnostic_message,
        exit_ip,
        direct_ip,
        rotating,
        latency_ms,
        geo: None,
        attempts,
        checked_at: Utc::now().timestamp_millis(),
        udp_supported: None,
        region_changed_from: None,
        last_known_country_code: None,
    }
}

fn simple_error_result(status: ProxyStatus, reason: ProxyFailureReason, direct_ip: Option<String>, attempts: Vec<ProxyCheckAttempt>) -> ProxyCheckResult {
    check_result(status, Some(reason), reason.user_message_ru().to_owned(), None, direct_ip, false, None, attempts)
}

fn failed_attempt(latency_ms: Option<u64>, reason: ProxyFailureReason, http_status: Option<u16>, detail: impl Into<String>) -> ProxyCheckAttempt {
    ProxyCheckAttempt { ok: false, exit_ip: None, latency_ms, failure_reason: Some(reason), http_status, error_detail: Some(detail.into()) }
}

/// Runs an honest multi-attempt health check through our loopback relay and always closes it.
pub async fn check_proxy(proxy: &ProxySpec, options: &ProxyCheckOptions, geo_cache: Option<&GeoIpCache>) -> ProxyCheckResult {
    let relay = match ProxyRelayHandle::start_with_timeout(proxy.clone(), 0, options.timeout).await {
        Ok(h) => h,
        Err(err) => {
            let r = ProxyFailureReason::ConnectionFailed;
            let mut res = check_result(ProxyStatus::Failed, Some(r), format!("{}: {err}", r.user_message_ru()), None, None, false, None, Vec::new());
            redact_proxy_host_in_check(&mut res, &proxy.host);
            return res;
        }
    };
    let mut result = run_check_with_relay(proxy, &relay, options, geo_cache).await;
    relay.close();
    redact_proxy_host_in_check(&mut result, &proxy.host);
    result
}

/// Validates that `buf` is a SOCKS5 UDP reply (`RSV == 0`, `FRAG == 0`) containing a DNS response
/// matching transaction ID `0x1234` with the `QR` response bit set (`(flags & 0x80) != 0`),
/// preventing raw echo servers from falsely passing the UDP probe.
fn is_valid_socks5_dns_reply(buf: &[u8]) -> bool {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
        return false;
    }
    let header_len = match buf[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            if buf.len() < 5 {
                return false;
            }
            4 + 1 + buf[4] as usize + 2
        }
        _ => return false,
    };
    if buf.len() < header_len + 12 {
        return false;
    }
    let dns = &buf[header_len..];
    dns[0] == 0x12 && dns[1] == 0x34 && (dns[2] & 0x80) != 0
}

/// Probes real SOCKS5 UDP forwarding by sending a minimal DNS A query for `one.one.one.one`
/// over the negotiated UDP ASSOCIATE channel (up to 2 attempts) and verifying a valid DNS response
/// (`RSV == 0`, `FRAG == 0`, txid `0x1234`, `QR == 1`) arrives.
async fn probe_socks5_udp(proxy: &ProxySpec, target: SocketAddr, timeout: Duration) -> bool {
    let Ok((_ctrl_tcp, upstream_udp_addr)) = open_socks5_udp_associate(proxy, timeout).await else {
        return false;
    };
    let bind_addr = if upstream_udp_addr.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return false;
    };
    if sock.connect(upstream_udp_addr).await.is_err() {
        return false;
    }

    // Minimal DNS standard query: A record for one.one.one.one
    const DNS_QUERY_ONE: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, b'o', b'n', b'e', 0x03, b'o', b'n', b'e', 0x03, b'o', b'n', b'e', 0x03, b'o', b'n', b'e', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];

    let mut packet = Vec::with_capacity(22 + DNS_QUERY_ONE.len());
    packet.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
    match target.ip() {
        IpAddr::V4(v4) => {
            packet.push(0x01);
            packet.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            packet.push(0x04);
            packet.extend_from_slice(&v6.octets());
        }
    }
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(DNS_QUERY_ONE);

    let per_attempt = (timeout / 2).max(Duration::from_millis(150));
    let mut recv_buf = [0u8; 2048];
    for _attempt in 0..2 {
        if tokio::time::timeout(per_attempt, sock.send(&packet)).await.is_err() {
            continue;
        }
        if let Ok(Ok(n)) = tokio::time::timeout(per_attempt, sock.recv(&mut recv_buf)).await {
            if is_valid_socks5_dns_reply(&recv_buf[..n]) {
                return true;
            }
        }
    }
    false
}

async fn run_check_with_relay(
    proxy: &ProxySpec,
    relay: &ProxyRelayHandle,
    options: &ProxyCheckOptions,
    geo_cache: Option<&GeoIpCache>,
) -> ProxyCheckResult {
    let proxied_client = match reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(relay.local_proxy_url()).expect("loopback relay URL valid"))
        .pool_max_idle_per_host(0)
        .timeout(options.timeout)
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            let r = ProxyFailureReason::ConnectionFailed;
            return check_result(ProxyStatus::Failed, Some(r), format!("{}: {err}", r.user_message_ru()), None, None, false, None, Vec::new());
        }
    };

    // Never issue a simultaneous direct (non-proxied) request to the egress analytics server:
    // correlating real IP and proxy IP on the same endpoint defeats proxy privacy.
    let direct_ip = options
        .direct_override
        .as_ref()
        .and_then(|ov| ov.as_deref())
        .and_then(canonical_ip);

    let mut attempts = Vec::with_capacity(options.attempt_count.max(1));
    for _ in 0..options.attempt_count.max(1) {
        attempts.push(run_proxied_attempt(&proxied_client, relay, &options.egress_urls, options.timeout).await);
    }

    let mut result = classify_attempts(direct_ip, attempts);
    if matches!(result.status, ProxyStatus::Working | ProxyStatus::Unstable) {
        if !options.skip_geoip {
            let base_key = proxy_identity_key(proxy);
            let cache_key = geoip_cache_key(&base_key, result.exit_ip.as_deref());
            result.geo = lookup_exit_geoip(Some(&relay.local_proxy_url()), Some(&cache_key), geo_cache, &options.geoip_endpoints).await;
        }
        if proxy.scheme == ProxyScheme::Socks5 {
            let udp_timeout = options.timeout.min(Duration::from_secs(2));
            let probe_target = options
                .udp_probe_target
                .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
            result.udp_supported = Some(probe_socks5_udp(proxy, probe_target, udp_timeout).await);
        }
    }
    result
}

async fn run_proxied_attempt(
    client: &reqwest::Client,
    relay: &ProxyRelayHandle,
    egress_urls: &[String],
    timeout: Duration,
) -> ProxyCheckAttempt {
    if egress_urls.is_empty() {
        return failed_attempt(None, ProxyFailureReason::CheckUnavailable, None, "no egress URLs configured");
    }
    let mut last_failure = failed_attempt(None, ProxyFailureReason::CheckUnavailable, None, "egress check failed");

    for url in egress_urls {
        let _ = relay.take_last_failure();
        let started = Instant::now();
        let send_res = tokio::time::timeout(timeout, client.get(url).header("Connection", "close").send()).await;
        let lat = started.elapsed().as_millis() as u64;

        let failure = match send_res {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                let snap = relay.take_last_failure();
                if resp.status().is_success() {
                    match tokio::time::timeout(timeout, resp.text()).await {
                        Ok(Ok(body)) => {
                            if let Some(info) = parse_egress_body(&body) {
                                return ProxyCheckAttempt { ok: true, exit_ip: Some(info.ip), latency_ms: Some(lat), failure_reason: None, http_status: Some(status), error_detail: None };
                            }
                            failed_attempt(Some(lat), ProxyFailureReason::CheckUnavailable, Some(status), "egress endpoint returned unparseable body")
                        }
                        Ok(Err(err)) => {
                            let (r, st, d) = attribute_transport_error(&err, relay.take_last_failure().or(snap));
                            failed_attempt(Some(lat), r, st, d)
                        }
                        Err(_) => failed_attempt(Some(lat), ProxyFailureReason::Timeout, Some(status), "timed out reading egress response body"),
                    }
                } else if let Some(s) = snap {
                    failed_attempt(Some(lat), s.reason, s.http_status.or(Some(status)), s.detail)
                } else {
                    let reason = match status {
                        407 => ProxyFailureReason::AuthenticationFailed,
                        402 => ProxyFailureReason::PaymentRequired,
                        403 => ProxyFailureReason::ForbiddenByProxy,
                        504 => ProxyFailureReason::Timeout,
                        _ => ProxyFailureReason::CheckUnavailable,
                    };
                    failed_attempt(Some(lat), reason, Some(status), format!("HTTP {status} from {url}"))
                }
            }
            Ok(Err(err)) => {
                let (r, st, d) = attribute_transport_error(&err, relay.take_last_failure());
                failed_attempt(Some(lat), r, st, d)
            }
            Err(_) => match relay.take_last_failure() {
                Some(s) => failed_attempt(Some(lat), s.reason, s.http_status, s.detail),
                None => failed_attempt(Some(lat), ProxyFailureReason::Timeout, None, format!("request timed out after {}ms", timeout.as_millis())),
            },
        };
        if failure.failure_reason.is_some_and(is_definitive_proxy_error) {
            return failure;
        }
        last_failure = failure;
    }
    last_failure
}

fn attribute_transport_error(err: &reqwest::Error, relay_snap: Option<RelayFailureSnapshot>) -> (ProxyFailureReason, Option<u16>, String) {
    if let Some(snap) = relay_snap {
        return (snap.reason, snap.http_status, snap.detail);
    }
    if err.is_timeout() {
        return (ProxyFailureReason::Timeout, None, err.to_string());
    }
    let msg = err.to_string().to_ascii_lowercase();
    let (reason, status) = if msg.contains("407") || msg.contains("proxy authentication") {
        (ProxyFailureReason::AuthenticationFailed, Some(407))
    } else if msg.contains("402") || msg.contains("payment required") {
        (ProxyFailureReason::PaymentRequired, Some(402))
    } else if msg.contains("403") {
        (ProxyFailureReason::ForbiddenByProxy, Some(403))
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("handshake") {
        (ProxyFailureReason::TlsError, None)
    } else if msg.contains("dns") || msg.contains("resolve") {
        (ProxyFailureReason::DnsFailed, None)
    } else if msg.contains("connection refused") {
        (ProxyFailureReason::ConnectionRefused, None)
    } else {
        (ProxyFailureReason::ConnectionFailed, None)
    };
    (reason, status, err.to_string())
}

fn is_definitive_proxy_error(reason: ProxyFailureReason) -> bool {
    matches!(
        reason,
        ProxyFailureReason::PaymentRequired
            | ProxyFailureReason::AuthenticationFailed
            | ProxyFailureReason::ForbiddenByProxy
            | ProxyFailureReason::TlsError
            | ProxyFailureReason::DnsFailed
            | ProxyFailureReason::ConnectionRefused
            | ProxyFailureReason::NetworkUnreachable
    )
}

fn classify_attempts(direct_ip: Option<String>, attempts: Vec<ProxyCheckAttempt>) -> ProxyCheckResult {
    let (mut unique_ips, mut ok_latencies, mut failed_reasons) = (Vec::<String>::new(), Vec::<u64>::new(), Vec::new());
    for a in &attempts {
        if a.ok {
            if let Some(ip) = &a.exit_ip {
                if !unique_ips.iter().any(|e| same_ip(e, ip)) {
                    unique_ips.push(ip.clone());
                }
            }
            if let Some(ms) = a.latency_ms {
                ok_latencies.push(ms);
            }
        } else if let Some(r) = a.failure_reason {
            failed_reasons.push(r);
        }
    }

    let ok_count = attempts.iter().filter(|a| a.ok).count();
    let avg_latency = (!ok_latencies.is_empty()).then(|| ok_latencies.iter().sum::<u64>() / ok_latencies.len() as u64);
    let rotating = unique_ips.len() > 1;
    let first_exit_ip = unique_ips.first().cloned();

    // Priority 1: Bypass / real IP leak check.
    if let Some(ref d_ip) = direct_ip {
        if let Some(leaked) = unique_ips.iter().find(|e| same_ip(e, d_ip)) {
            let r = ProxyFailureReason::ProxyBypassed;
            return check_result(ProxyStatus::Failed, Some(r), r.user_message_ru().into(), Some(leaked.clone()), direct_ip, rotating, avg_latency, attempts);
        }
    }

    // Priority 2: At least one successful attempt.
    if ok_count > 0 {
        if failed_reasons.iter().any(|r| *r != ProxyFailureReason::CheckUnavailable) {
            let r = ProxyFailureReason::Intermittent;
            let msg = format!("{} ({ok_count} из {} успешны)", r.user_message_ru(), attempts.len());
            return check_result(ProxyStatus::Unstable, Some(r), msg, first_exit_ip, direct_ip, rotating, avg_latency, attempts);
        }
        let msg = if rotating {
            format!("Прокси работает (ротация IP: {} уникальных адресов)", unique_ips.len())
        } else {
            "Прокси работает исправно".into()
        };
        return check_result(ProxyStatus::Working, None, msg, first_exit_ip, direct_ip, rotating, avg_latency, attempts);
    }

    // Priority 3: All attempts failed — pick highest-priority objective proxy error.
    for cand in [
        ProxyFailureReason::PaymentRequired,
        ProxyFailureReason::AuthenticationFailed,
        ProxyFailureReason::ForbiddenByProxy,
        ProxyFailureReason::TlsError,
        ProxyFailureReason::DnsFailed,
        ProxyFailureReason::ConnectionRefused,
        ProxyFailureReason::NetworkUnreachable,
    ] {
        if failed_reasons.contains(&cand) {
            return simple_error_result(ProxyStatus::Failed, cand, direct_ip, attempts);
        }
    }

    if !failed_reasons.is_empty() && failed_reasons.iter().all(|r| *r == ProxyFailureReason::CheckUnavailable) {
        simple_error_result(ProxyStatus::Unavailable, ProxyFailureReason::CheckUnavailable, direct_ip, attempts)
    } else if failed_reasons.contains(&ProxyFailureReason::Timeout) {
        simple_error_result(ProxyStatus::Failed, ProxyFailureReason::Timeout, direct_ip, attempts)
    } else if !failed_reasons.is_empty() {
        simple_error_result(ProxyStatus::Failed, ProxyFailureReason::ConnectionFailed, direct_ip, attempts)
    } else {
        simple_error_result(ProxyStatus::Unavailable, ProxyFailureReason::CheckUnavailable, direct_ip, attempts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProxyScheme, RedactedString};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http_proxy<F: Fn(usize, String) -> (String, Duration) + Send + Sync + 'static>(handler: F) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (counter, handler) = (Arc::new(AtomicUsize::new(0)), Arc::new(handler));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (idx, h) = (counter.fetch_add(1, Ordering::SeqCst), handler.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let (resp, delay) = h(idx, String::from_utf8_lossy(&buf[..n]).into_owned());
                    if !delay.is_zero() { tokio::time::sleep(delay).await; }
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    fn http_json(status: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    fn http_spec(port: u16) -> ProxySpec {
        ProxySpec { scheme: ProxyScheme::Http, host: "127.0.0.1".into(), port, username: "user1".into(), password: RedactedString::new("pass1"), has_password: true }
    }

    fn base_opts(direct: Option<&str>) -> ProxyCheckOptions {
        ProxyCheckOptions {
            attempt_count: 3, timeout: Duration::from_millis(500),
            egress_urls: vec!["http://egress.test.invalid/json".into()],
            geoip_endpoints: GeoIpEndpoints::default(), skip_geoip: true,
            direct_override: Some(direct.map(str::to_owned)),
            udp_probe_target: None,
        }
    }

    #[test]
    fn parse_egress_body_supports_json_and_plain_text() {
        let j1 = parse_egress_body(r#"{"ip":"010.0.0.5","country":"DE","region":"Hesse","city":"Frankfurt","org":"AS123"}"#).unwrap();
        assert_eq!((j1.ip.as_str(), j1.country.as_deref(), j1.city.as_deref()), ("10.0.0.5", Some("DE"), Some("Frankfurt")));
        assert_eq!(parse_egress_body(r#"{"query":"::ffff:192.0.2.9"}"#).unwrap().ip, "192.0.2.9");
        assert_eq!(parse_egress_body("  2001:0DB8::1 \n").unwrap().ip, "2001:db8::1");
        assert!(parse_egress_body("<html>error</html>").is_none() && parse_egress_body("").is_none());
    }

    #[tokio::test]
    async fn check_proxy_working_geoip_rotation_and_bypass() {
        let port = spawn_mock_http_proxy(|_, req| {
            let b = if req.contains("/geo") { r#"{"ip":"198.51.100.7","country_code":"DE","country":"Germany","city":"Berlin","timezone":"Europe/Berlin"}"# } else { r#"{"ip":"198.51.100.7"}"# };
            (http_json("200 OK", b), Duration::ZERO)
        }).await;
        let mut opts = base_opts(Some("203.0.113.5"));
        opts.skip_geoip = false;
        opts.geoip_endpoints = GeoIpEndpoints { primary_url: "http://geo.test.invalid/geo".into(), primary_timeout: Duration::from_millis(400), secondary_url: String::new(), secondary_timeout: Duration::from_millis(400), ipv6_fallback_url: String::new(), ipv6_fallback_timeout: Duration::from_millis(400) };
        let res = check_proxy(&http_spec(port), &opts, Some(&GeoIpCache::new())).await;
        assert_eq!((res.status, res.failure_reason, res.rotating, res.attempts.len()), (ProxyStatus::Working, None, false, 3));
        assert_eq!((res.exit_ip.as_deref(), res.direct_ip.as_deref()), (Some("198.51.100.7"), Some("203.0.113.5")));
        let geo = res.geo.unwrap();
        assert_eq!((geo.country_code.as_deref(), geo.timezone.as_deref(), geo.locale.as_deref()), (Some("DE"), Some("Europe/Berlin"), Some("de-DE")));

        let rot_port = spawn_mock_http_proxy(|idx, _| (http_json("200 OK", &format!(r#"{{"ip":"198.51.100.{}"}}"#, idx.min(2) + 1)), Duration::ZERO)).await;
        let rot = check_proxy(&http_spec(rot_port), &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((rot.status, rot.rotating, rot.exit_ip.as_deref()), (ProxyStatus::Working, true, Some("198.51.100.1")));

        let bp_port = spawn_mock_http_proxy(|_, _| (http_json("200 OK", r#"{"ip":"::ffff:203.0.113.5"}"#), Duration::ZERO)).await;
        let bp = check_proxy(&http_spec(bp_port), &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((bp.status, bp.failure_reason), (ProxyStatus::Failed, Some(ProxyFailureReason::ProxyBypassed)));
    }

    #[tokio::test]
    async fn check_proxy_errors_intermittent_socks5_and_direct_baseline() {
        for (st, exp) in [
            ("402 Payment Required", ProxyFailureReason::PaymentRequired),
            ("407 Proxy Authentication Required", ProxyFailureReason::AuthenticationFailed),
            ("403 Forbidden", ProxyFailureReason::ForbiddenByProxy),
        ] {
            let p = spawn_mock_http_proxy(move |_, _| (http_json(st, ""), Duration::ZERO)).await;
            let r = check_proxy(&http_spec(p), &base_opts(Some("203.0.113.5")), None).await;
            assert_eq!((r.status, r.failure_reason), (ProxyStatus::Failed, Some(exp)), "{st}");
        }

        let flaky_p = spawn_mock_http_proxy(|i, _| if i == 0 { (http_json("200 OK", r#"{"ip":"198.51.100.42"}"#), Duration::ZERO) } else { (http_json("403 Forbidden", ""), Duration::ZERO) }).await;
        let fl = check_proxy(&http_spec(flaky_p), &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((fl.status, fl.failure_reason, fl.exit_ip.as_deref()), (ProxyStatus::Unstable, Some(ProxyFailureReason::Intermittent), Some("198.51.100.42")));

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let mut opts_refused = base_opts(Some("203.0.113.5"));
        // Windows loopback TCP SYN retransmits take ~1-2s before returning WSAECONNREFUSED.
        opts_refused.timeout = Duration::from_secs(5);
        assert_eq!(check_proxy(&http_spec(closed_port), &opts_refused, None).await.failure_reason, Some(ProxyFailureReason::ConnectionRefused));

        let hang_p = spawn_mock_http_proxy(|_, _| (http_json("200 OK", r#"{"ip":"198.51.100.1"}"#), Duration::from_secs(2))).await;
        let mut opts_to = base_opts(Some("203.0.113.5"));
        (opts_to.attempt_count, opts_to.timeout) = (2, Duration::from_millis(120));
        assert_eq!(check_proxy(&http_spec(hang_p), &opts_to, None).await.failure_reason, Some(ProxyFailureReason::Timeout));
        opts_to.direct_override = None;
        assert_eq!(check_proxy(&http_spec(hang_p), &opts_to, None).await.failure_reason, Some(ProxyFailureReason::Timeout));

        let p503 = spawn_mock_http_proxy(|_, _| (http_json("503 Service Unavailable", "x"), Duration::ZERO)).await;
        assert_eq!(check_proxy(&http_spec(p503), &base_opts(Some("203.0.113.5")), None).await.status, ProxyStatus::Unavailable);

        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = socks.accept().await {
                tokio::spawn(async move {
                    if s.read_exact(&mut [0u8; 3]).await.is_ok() {
                        let _ = s.write_all(&[0x05, 0x00]).await;
                        let _ = s.read(&mut [0u8; 128]).await;
                        let _ = s.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    }
                });
            }
        });
        let sspec = ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: socks_port, username: String::new(), password: RedactedString::default(), has_password: false };
        assert_eq!(check_proxy(&sspec, &base_opts(Some("203.0.113.5")), None).await.failure_reason, Some(ProxyFailureReason::ForbiddenByProxy));

        // Direct egress probe MUST NOT run when direct_override is None (never correlate real IP with proxy IP)
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let dh = direct_hits.clone();
        let dp = spawn_mock_http_proxy(move |_, _| {
            dh.fetch_add(1, Ordering::SeqCst);
            (http_json("200 OK", r#"{"ip":"203.0.113.99"}"#), Duration::ZERO)
        }).await;
        let pp = spawn_mock_http_proxy(|_, _| (http_json("200 OK", r#"{"ip":"198.51.100.77"}"#), Duration::ZERO)).await;
        let opts = ProxyCheckOptions { attempt_count: 3, timeout: Duration::from_secs(2), egress_urls: vec![format!("http://127.0.0.1:{dp}/ip")], geoip_endpoints: GeoIpEndpoints::default(), skip_geoip: true, direct_override: None, udp_probe_target: None };
        let relay_allow = ProxyRelayHandle::start_for_test_allowing_loopback(http_spec(pp), 0, opts.timeout).await.unwrap();
        let real = run_check_with_relay(&http_spec(pp), &relay_allow, &opts, None).await;
        relay_allow.close();
        assert_eq!((real.status, real.direct_ip.as_deref(), real.exit_ip.as_deref(), real.rotating, real.udp_supported), (ProxyStatus::Working, None, Some("198.51.100.77"), false, None));
        assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "check_proxy must never issue a direct non-proxied request");
    }

    async fn spawn_mock_socks5_with_udp(udp_associate_ok: bool, udp_reply_mode: u8) -> u16 {
        // udp_reply_mode: 0 = blackhole, 1 = valid DNS response (QR=1), 2 = raw echo (QR=0)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    if s.read_exact(&mut greeting).await.is_err() { return; }
                    if s.write_all(&[0x05, 0x00]).await.is_err() { return; }
                    let mut req_head = [0u8; 4];
                    if s.read_exact(&mut req_head).await.is_err() { return; }
                    let skip = match req_head[3] {
                        0x01 => 6usize,
                        0x04 => 18,
                        0x03 => {
                            let mut l = [0u8; 1];
                            if s.read_exact(&mut l).await.is_err() { return; }
                            l[0] as usize + 2
                        }
                        _ => return,
                    };
                    if s.read_exact(&mut vec![0u8; skip]).await.is_err() { return; }
                    match req_head[1] {
                        0x01 => {
                            let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                            let mut buf = [0u8; 1024];
                            let _ = s.read(&mut buf).await;
                            let resp = http_json("200 OK", r#"{"ip":"198.51.100.88"}"#);
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        0x03 => {
                            if udp_associate_ok {
                                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                let udp_port = udp.local_addr().unwrap().port();
                                let p_bytes = udp_port.to_be_bytes();
                                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, p_bytes[0], p_bytes[1]]).await;
                                if udp_reply_mode > 0 {
                                    let mut buf = [0u8; 2048];
                                    for _ in 0..2 {
                                        if let Ok(Ok((n, src))) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf)).await {
                                            if udp_reply_mode == 1 && n >= 13 {
                                                buf[12] |= 0x80; // Set DNS QR=1 response bit
                                            }
                                            let _ = udp.send_to(&buf[..n], src).await;
                                        }
                                    }
                                } else {
                                    // Blackhole UDP packets while keeping TCP control open briefly
                                    tokio::time::sleep(Duration::from_millis(600)).await;
                                }
                            } else {
                                let _ = s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                            }
                        }
                        _ => {
                            let _ = s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn check_proxy_probes_socks5_udp_associate_support() {
        let udp_ok_port = spawn_mock_socks5_with_udp(true, 1).await;
        let ok_spec = ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: udp_ok_port, username: String::new(), password: RedactedString::default(), has_password: false };
        let res_ok = check_proxy(&ok_spec, &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((res_ok.status, res_ok.udp_supported), (ProxyStatus::Working, Some(true)));

        // #30: Raw echo (QR == 0) MUST NOT pass as a valid DNS response -> udp_supported == Some(false)
        let echo_port = spawn_mock_socks5_with_udp(true, 2).await;
        let echo_spec = ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: echo_port, username: String::new(), password: RedactedString::default(), has_password: false };
        let res_echo = check_proxy(&echo_spec, &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((res_echo.status, res_echo.udp_supported), (ProxyStatus::Working, Some(false)));

        // UDP ASSOCIATE returns REP=0x00, but blackholes actual UDP datagrams -> udp_supported MUST be Some(false)!
        let blackhole_port = spawn_mock_socks5_with_udp(true, 0).await;
        let bh_spec = ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: blackhole_port, username: String::new(), password: RedactedString::default(), has_password: false };
        let res_bh = check_proxy(&bh_spec, &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((res_bh.status, res_bh.udp_supported), (ProxyStatus::Working, Some(false)));

        let tcp_only_port = spawn_mock_socks5_with_udp(false, 0).await;
        let tcp_spec = ProxySpec { scheme: ProxyScheme::Socks5, host: "127.0.0.1".into(), port: tcp_only_port, username: String::new(), password: RedactedString::default(), has_password: false };
        let res_tcp = check_proxy(&tcp_spec, &base_opts(Some("203.0.113.5")), None).await;
        assert_eq!((res_tcp.status, res_tcp.udp_supported), (ProxyStatus::Working, Some(false)));
    }

    #[tokio::test]
    async fn geoip_cache_key_includes_exit_ip_so_rotation_invalidates_stale_country() {
        let seq = Arc::new(AtomicUsize::new(0));
        let s_bg = seq.clone();
        let port = spawn_mock_http_proxy(move |_, req| {
            let n = s_bg.load(Ordering::SeqCst);
            let b = if req.contains("/geo") {
                if n == 0 {
                    r#"{"ip":"198.51.100.1","country_code":"DE","country":"Germany","timezone":"Europe/Berlin"}"#
                } else {
                    r#"{"ip":"198.51.100.2","country_code":"NL","country":"Netherlands","timezone":"Europe/Amsterdam"}"#
                }
            } else if n == 0 {
                r#"{"ip":"198.51.100.1"}"#
            } else {
                r#"{"ip":"198.51.100.2"}"#
            };
            (http_json("200 OK", b), Duration::ZERO)
        }).await;
        let cache = GeoIpCache::new();
        let mut opts = base_opts(Some("203.0.113.5"));
        opts.attempt_count = 1;
        opts.skip_geoip = false;
        opts.geoip_endpoints = GeoIpEndpoints {
            primary_url: "http://geo.test.invalid/geo".into(),
            primary_timeout: Duration::from_millis(400),
            secondary_url: String::new(),
            secondary_timeout: Duration::from_millis(400),
            ipv6_fallback_url: String::new(),
            ipv6_fallback_timeout: Duration::from_millis(400),
        };

        let r1 = check_proxy(&http_spec(port), &opts, Some(&cache)).await;
        assert_eq!(r1.geo.as_ref().and_then(|g| g.country_code.as_deref()), Some("DE"));

        // Rotate exit IP within 60s TTL -> MUST NOT return cached DE!
        seq.store(1, Ordering::SeqCst);
        let r2 = check_proxy(&http_spec(port), &opts, Some(&cache)).await;
        assert_eq!(r2.exit_ip.as_deref(), Some("198.51.100.2"));
        assert_eq!(r2.geo.as_ref().and_then(|g| g.country_code.as_deref()), Some("NL"));
    }
}
