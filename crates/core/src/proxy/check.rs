//! Honest multi-attempt proxy health checker with direct-IP baseline, bypass detection,
//! IP rotation tracking, relay failure telemetry attribution, and GeoIP enrichment.

use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::models::{
    ProxyCheckAttempt, ProxyCheckResult, ProxyFailureReason, ProxySpec, ProxyStatus,
};
use crate::proxy::geoip::{lookup_exit_geoip, GeoIpCache, GeoIpEndpoints};
use crate::proxy::ip::{canonical_ip, same_ip};
use crate::proxy::relay::{ProxyRelayHandle, RelayFailureSnapshot};
use crate::proxy::spec::proxy_identity_key;

/// Parsed egress IP check response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressInfo {
    pub ip: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
}

/// Configuration for `check_proxy` (defaults match production; overridable for local tests).
#[derive(Debug, Clone)]
pub struct ProxyCheckOptions {
    pub attempt_count: usize,
    pub timeout: Duration,
    pub egress_urls: Vec<String>,
    pub geoip_endpoints: GeoIpEndpoints,
    pub skip_geoip: bool,
    /// Optional override for the direct baseline IP (avoids real internet calls in tests):
    /// - `None`: fetch direct baseline normally via `egress_urls`.
    /// - `Some(Some(ip))`: pretend direct egress returned `ip`.
    /// - `Some(None)`: pretend direct egress is unavailable.
    pub direct_override: Option<Option<String>>,
}

impl Default for ProxyCheckOptions {
    fn default() -> Self {
        Self {
            attempt_count: 3,
            timeout: Duration::from_secs(12),
            egress_urls: vec![
                "https://ipinfo.io/json".to_string(),
                "https://api64.ipify.org?format=json".to_string(),
            ],
            geoip_endpoints: GeoIpEndpoints::default(),
            skip_geoip: false,
            direct_override: None,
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
        let raw_ip = obj
            .get("ip")
            .or_else(|| obj.get("query"))
            .and_then(|v| v.as_str())?;
        let ip = canonical_ip(raw_ip)?;

        let pick = |keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            None
        };

        return Some(EgressInfo {
            ip,
            country: pick(&["country", "countryCode", "country_code"]),
            region: pick(&["region", "regionName"]),
            city: pick(&["city"]),
            org: pick(&["org", "isp"]),
        });
    }

    // Plain-text IP (first non-empty line).
    let first_line = trimmed.lines().find(|l| !l.trim().is_empty())?;
    let ip = canonical_ip(first_line)?;
    Some(EgressInfo {
        ip,
        country: None,
        region: None,
        city: None,
        org: None,
    })
}

/// Runs an honest multi-attempt health check through our own loopback relay.
///
/// Always tears down the temporary relay handle before returning.
pub async fn check_proxy(
    proxy: &ProxySpec,
    options: &ProxyCheckOptions,
    geo_cache: Option<&GeoIpCache>,
) -> ProxyCheckResult {
    let relay = match ProxyRelayHandle::start_with_timeout(proxy.clone(), 0, options.timeout).await {
        Ok(handle) => handle,
        Err(err) => {
            let reason = ProxyFailureReason::ConnectionFailed;
            return ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(reason),
                diagnostic_message: format!("{}: {err}", reason.user_message_ru()),
                exit_ip: None,
                direct_ip: None,
                rotating: false,
                latency_ms: None,
                geo: None,
                attempts: Vec::new(),
                checked_at: Utc::now().timestamp_millis(),
            };
        }
    };

    let result = run_check_with_relay(proxy, &relay, options, geo_cache).await;
    relay.close();
    result
}

async fn run_check_with_relay(
    proxy: &ProxySpec,
    relay: &ProxyRelayHandle,
    options: &ProxyCheckOptions,
    geo_cache: Option<&GeoIpCache>,
) -> ProxyCheckResult {
    let attempt_count = options.attempt_count.max(1);

    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(options.timeout)
        .build();

    let proxied_client = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(relay.local_proxy_url())
                .expect("loopback relay URL must be valid"),
        )
        .pool_max_idle_per_host(0)
        .timeout(options.timeout)
        .build();

    let proxied_client = match proxied_client {
        Ok(c) => c,
        Err(err) => {
            let reason = ProxyFailureReason::ConnectionFailed;
            return ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(reason),
                diagnostic_message: format!("{}: {err}", reason.user_message_ru()),
                exit_ip: None,
                direct_ip: None,
                rotating: false,
                latency_ms: None,
                geo: None,
                attempts: Vec::new(),
                checked_at: Utc::now().timestamp_millis(),
            };
        }
    };

    let direct_fut = async {
        match &options.direct_override {
            Some(override_val) => override_val.as_deref().and_then(canonical_ip),
            None => match direct_client {
                Ok(ref client) => fetch_direct_ip(client, &options.egress_urls, options.timeout).await,
                Err(_) => None,
            },
        }
    };

    let attempts_fut = async {
        let mut attempts = Vec::with_capacity(attempt_count);
        for _ in 0..attempt_count {
            let attempt =
                run_proxied_attempt(&proxied_client, relay, &options.egress_urls, options.timeout)
                    .await;
            attempts.push(attempt);
        }
        attempts
    };

    let (direct_ip, attempts) = tokio::join!(direct_fut, attempts_fut);

    let mut result = classify_attempts(direct_ip, attempts);

    if matches!(result.status, ProxyStatus::Working | ProxyStatus::Unstable) && !options.skip_geoip
    {
        let cache_key = proxy_identity_key(proxy);
        result.geo = lookup_exit_geoip(
            Some(&relay.local_proxy_url()),
            Some(&cache_key),
            geo_cache,
            &options.geoip_endpoints,
        )
        .await;
    }

    result
}

async fn fetch_direct_ip(
    client: &reqwest::Client,
    egress_urls: &[String],
    timeout: Duration,
) -> Option<String> {
    for url in egress_urls {
        let resp = match tokio::time::timeout(timeout, client.get(url).send()).await {
            Ok(Ok(r)) if r.status().is_success() => r,
            _ => continue,
        };
        let body = match tokio::time::timeout(timeout, resp.text()).await {
            Ok(Ok(t)) => t,
            _ => continue,
        };
        if let Some(info) = parse_egress_body(&body) {
            return Some(info.ip);
        }
    }
    None
}

async fn run_proxied_attempt(
    client: &reqwest::Client,
    relay: &ProxyRelayHandle,
    egress_urls: &[String],
    timeout: Duration,
) -> ProxyCheckAttempt {
    if egress_urls.is_empty() {
        return ProxyCheckAttempt {
            ok: false,
            exit_ip: None,
            latency_ms: None,
            failure_reason: Some(ProxyFailureReason::CheckUnavailable),
            http_status: None,
            error_detail: Some("no egress URLs configured".to_string()),
        };
    }

    let mut last_failure = ProxyCheckAttempt {
        ok: false,
        exit_ip: None,
        latency_ms: None,
        failure_reason: Some(ProxyFailureReason::CheckUnavailable),
        http_status: None,
        error_detail: Some("egress check failed".to_string()),
    };

    for url in egress_urls {
        // Clear stale relay failure telemetry before starting this request.
        let _ = relay.take_last_failure();
        let started = Instant::now();

        let send_res = tokio::time::timeout(
            timeout,
            client.get(url).header("Connection", "close").send(),
        )
        .await;

        let latency = started.elapsed().as_millis() as u64;

        match send_res {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                let relay_snap = relay.take_last_failure();

                if resp.status().is_success() {
                    let body_res = tokio::time::timeout(timeout, resp.text()).await;
                    match body_res {
                        Ok(Ok(body)) => {
                            if let Some(info) = parse_egress_body(&body) {
                                return ProxyCheckAttempt {
                                    ok: true,
                                    exit_ip: Some(info.ip),
                                    latency_ms: Some(latency),
                                    failure_reason: None,
                                    http_status: Some(status),
                                    error_detail: None,
                                };
                            }
                            last_failure = ProxyCheckAttempt {
                                ok: false,
                                exit_ip: None,
                                latency_ms: Some(latency),
                                failure_reason: Some(ProxyFailureReason::CheckUnavailable),
                                http_status: Some(status),
                                error_detail: Some("egress endpoint returned unparseable body".to_string()),
                            };
                            continue;
                        }
                        Ok(Err(err)) => {
                            let (reason, http_status, detail) =
                                attribute_transport_error(&err, relay.take_last_failure().or(relay_snap));
                            last_failure = ProxyCheckAttempt {
                                ok: false,
                                exit_ip: None,
                                latency_ms: Some(latency),
                                failure_reason: Some(reason),
                                http_status,
                                error_detail: Some(detail),
                            };
                            if is_definitive_proxy_error(reason) {
                                return last_failure;
                            }
                            continue;
                        }
                        Err(_) => {
                            last_failure = ProxyCheckAttempt {
                                ok: false,
                                exit_ip: None,
                                latency_ms: Some(latency),
                                failure_reason: Some(ProxyFailureReason::Timeout),
                                http_status: Some(status),
                                error_detail: Some("timed out reading egress response body".to_string()),
                            };
                            continue;
                        }
                    }
                }

                // Non-2xx HTTP status: prefer structured relay telemetry first.
                if let Some(snap) = relay_snap {
                    let attempt = ProxyCheckAttempt {
                        ok: false,
                        exit_ip: None,
                        latency_ms: Some(latency),
                        failure_reason: Some(snap.reason),
                        http_status: snap.http_status.or(Some(status)),
                        error_detail: Some(snap.detail),
                    };
                    if is_definitive_proxy_error(snap.reason) {
                        return attempt;
                    }
                    last_failure = attempt;
                    continue;
                }

                // No relay failure recorded — classify HTTP status directly.
                let reason = match status {
                    407 => ProxyFailureReason::AuthenticationFailed,
                    402 => ProxyFailureReason::PaymentRequired,
                    403 => ProxyFailureReason::ForbiddenByProxy,
                    504 => ProxyFailureReason::Timeout,
                    429 | 500..=599 => ProxyFailureReason::CheckUnavailable,
                    _ => ProxyFailureReason::CheckUnavailable,
                };
                last_failure = ProxyCheckAttempt {
                    ok: false,
                    exit_ip: None,
                    latency_ms: Some(latency),
                    failure_reason: Some(reason),
                    http_status: Some(status),
                    error_detail: Some(format!("HTTP {status} from {url}")),
                };
                if is_definitive_proxy_error(reason) {
                    return last_failure;
                }
            }
            Ok(Err(err)) => {
                // Relay records failure BEFORE closing / sending 502, so take_last_failure()
                // captures 407, 402, 403, TLS, DNS, ConnectionRefused, SOCKS5 REP, etc.
                let snap = relay.take_last_failure();
                let (reason, http_status, detail) = attribute_transport_error(&err, snap);
                last_failure = ProxyCheckAttempt {
                    ok: false,
                    exit_ip: None,
                    latency_ms: Some(latency),
                    failure_reason: Some(reason),
                    http_status,
                    error_detail: Some(detail),
                };
                if is_definitive_proxy_error(reason) {
                    return last_failure;
                }
            }
            Err(_) => {
                let snap = relay.take_last_failure();
                let (reason, http_status, detail) = match snap {
                    Some(s) => (s.reason, s.http_status, s.detail),
                    None => (
                        ProxyFailureReason::Timeout,
                        None,
                        format!("request timed out after {}ms", timeout.as_millis()),
                    ),
                };
                last_failure = ProxyCheckAttempt {
                    ok: false,
                    exit_ip: None,
                    latency_ms: Some(latency),
                    failure_reason: Some(reason),
                    http_status,
                    error_detail: Some(detail),
                };
                if is_definitive_proxy_error(reason) {
                    return last_failure;
                }
            }
        }
    }

    last_failure
}

fn attribute_transport_error(
    err: &reqwest::Error,
    relay_snap: Option<RelayFailureSnapshot>,
) -> (ProxyFailureReason, Option<u16>, String) {
    if let Some(snap) = relay_snap {
        return (snap.reason, snap.http_status, snap.detail);
    }

    if err.is_timeout() {
        return (ProxyFailureReason::Timeout, None, err.to_string());
    }

    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("407") || msg.contains("proxy authentication") {
        return (
            ProxyFailureReason::AuthenticationFailed,
            Some(407),
            err.to_string(),
        );
    }
    if msg.contains("402") || msg.contains("payment required") {
        return (
            ProxyFailureReason::PaymentRequired,
            Some(402),
            err.to_string(),
        );
    }
    if msg.contains("403") {
        return (
            ProxyFailureReason::ForbiddenByProxy,
            Some(403),
            err.to_string(),
        );
    }
    if msg.contains("tls") || msg.contains("certificate") || msg.contains("handshake") {
        return (ProxyFailureReason::TlsError, None, err.to_string());
    }
    if msg.contains("dns") || msg.contains("resolve") {
        return (ProxyFailureReason::DnsFailed, None, err.to_string());
    }
    if msg.contains("connection refused") {
        return (ProxyFailureReason::ConnectionRefused, None, err.to_string());
    }

    (ProxyFailureReason::ConnectionFailed, None, err.to_string())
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

fn classify_attempts(
    direct_ip: Option<String>,
    attempts: Vec<ProxyCheckAttempt>,
) -> ProxyCheckResult {
    let checked_at = Utc::now().timestamp_millis();

    // Collect unique exit IPs across successful attempts (preserving order).
    let mut unique_ips: Vec<String> = Vec::new();
    let mut ok_latencies: Vec<u64> = Vec::new();
    let mut failed_reasons: Vec<ProxyFailureReason> = Vec::new();

    for attempt in &attempts {
        if attempt.ok {
            if let Some(ip) = &attempt.exit_ip {
                if !unique_ips.iter().any(|existing| same_ip(existing, ip)) {
                    unique_ips.push(ip.clone());
                }
            }
            if let Some(ms) = attempt.latency_ms {
                ok_latencies.push(ms);
            }
        } else if let Some(reason) = attempt.failure_reason {
            failed_reasons.push(reason);
        }
    }

    let ok_count = attempts.iter().filter(|a| a.ok).count();
    let avg_latency = if ok_latencies.is_empty() {
        None
    } else {
        Some(ok_latencies.iter().sum::<u64>() / ok_latencies.len() as u64)
    };
    let rotating = unique_ips.len() > 1;
    let first_exit_ip = unique_ips.first().cloned();

    // Priority 1: Bypass / real IP leak check.
    if let Some(ref d_ip) = direct_ip {
        if let Some(leaked) = unique_ips.iter().find(|e_ip| same_ip(e_ip, d_ip)) {
            let reason = ProxyFailureReason::ProxyBypassed;
            return ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(reason),
                diagnostic_message: reason.user_message_ru().to_string(),
                exit_ip: Some(leaked.clone()),
                direct_ip,
                rotating,
                latency_ms: avg_latency,
                geo: None,
                attempts,
                checked_at,
            };
        }
    }

    // Priority 2: At least one successful attempt.
    if ok_count > 0 {
        let has_real_failure = failed_reasons
            .iter()
            .any(|r| *r != ProxyFailureReason::CheckUnavailable);

        if has_real_failure {
            let reason = ProxyFailureReason::Intermittent;
            let total = attempts.len();
            return ProxyCheckResult {
                status: ProxyStatus::Unstable,
                failure_reason: Some(reason),
                diagnostic_message: format!(
                    "{} ({ok_count} из {total} успешны)",
                    reason.user_message_ru()
                ),
                exit_ip: first_exit_ip,
                direct_ip,
                rotating,
                latency_ms: avg_latency,
                geo: None,
                attempts,
                checked_at,
            };
        }

        let diagnostic_message = if rotating {
            format!(
                "Прокси работает (ротация IP: {} уникальных адресов)",
                unique_ips.len()
            )
        } else {
            "Прокси работает исправно".to_string()
        };

        return ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message,
            exit_ip: first_exit_ip,
            direct_ip,
            rotating,
            latency_ms: avg_latency,
            geo: None,
            attempts,
            checked_at,
        };
    }

    // Priority 3: All attempts failed — pick highest-priority objective proxy error first.
    let objective_priority = [
        ProxyFailureReason::PaymentRequired,
        ProxyFailureReason::AuthenticationFailed,
        ProxyFailureReason::ForbiddenByProxy,
        ProxyFailureReason::TlsError,
        ProxyFailureReason::DnsFailed,
        ProxyFailureReason::ConnectionRefused,
        ProxyFailureReason::NetworkUnreachable,
    ];

    for candidate in objective_priority {
        if failed_reasons.contains(&candidate) {
            return ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(candidate),
                diagnostic_message: candidate.user_message_ru().to_string(),
                exit_ip: None,
                direct_ip,
                rotating: false,
                latency_ms: None,
                geo: None,
                attempts,
                checked_at,
            };
        }
    }

    // All attempts failed due to egress check service unavailability.
    if !failed_reasons.is_empty()
        && failed_reasons
            .iter()
            .all(|r| *r == ProxyFailureReason::CheckUnavailable)
    {
        let reason = ProxyFailureReason::CheckUnavailable;
        return ProxyCheckResult {
            status: ProxyStatus::Unavailable,
            failure_reason: Some(reason),
            diagnostic_message: reason.user_message_ru().to_string(),
            exit_ip: None,
            direct_ip,
            rotating: false,
            latency_ms: None,
            geo: None,
            attempts,
            checked_at,
        };
    }

    // Generic timeout / connection errors: distinguish broken proxy vs host offline.
    if direct_ip.is_some() {
        let reason = if failed_reasons.contains(&ProxyFailureReason::Timeout) {
            ProxyFailureReason::Timeout
        } else {
            ProxyFailureReason::ConnectionFailed
        };
        ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(reason),
            diagnostic_message: reason.user_message_ru().to_string(),
            exit_ip: None,
            direct_ip,
            rotating: false,
            latency_ms: None,
            geo: None,
            attempts,
            checked_at,
        }
    } else {
        let reason = ProxyFailureReason::CheckUnavailable;
        ProxyCheckResult {
            status: ProxyStatus::Unavailable,
            failure_reason: Some(reason),
            diagnostic_message: reason.user_message_ru().to_string(),
            exit_ip: None,
            direct_ip,
            rotating: false,
            latency_ms: None,
            geo: None,
            attempts,
            checked_at,
        }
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

    async fn spawn_mock_http_proxy<F>(handler: F) -> u16
    where
        F: Fn(usize, String) -> (String, Duration) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counter = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = counter.fetch_add(1, Ordering::SeqCst);
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (resp, delay) = h(idx, req);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        port
    }

    fn http_json_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn test_http_proxy(port: u16) -> ProxySpec {
        ProxySpec {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_string(),
            port,
            username: "user1".to_string(),
            password: RedactedString::new("pass1"),
        }
    }

    fn base_options(direct: Option<String>) -> ProxyCheckOptions {
        ProxyCheckOptions {
            attempt_count: 3,
            timeout: Duration::from_millis(500),
            egress_urls: vec!["http://egress.test.invalid/json".to_string()],
            geoip_endpoints: GeoIpEndpoints::default(),
            skip_geoip: true,
            direct_override: Some(direct),
        }
    }

    #[test]
    fn parse_egress_body_supports_json_and_plain_text() {
        let j1 = parse_egress_body(
            r#"{"ip":"010.0.0.5","country":"DE","region":"Hesse","city":"Frankfurt","org":"AS123"}"#,
        )
        .unwrap();
        assert_eq!(j1.ip, "10.0.0.5");
        assert_eq!(j1.country.as_deref(), Some("DE"));
        assert_eq!(j1.city.as_deref(), Some("Frankfurt"));

        let j2 = parse_egress_body(r#"{"query":"::ffff:192.0.2.9"}"#).unwrap();
        assert_eq!(j2.ip, "192.0.2.9");

        let plain = parse_egress_body("  2001:0DB8::1 \n").unwrap();
        assert_eq!(plain.ip, "2001:db8::1");

        assert!(parse_egress_body("<html>error</html>").is_none());
        assert!(parse_egress_body("").is_none());
    }

    #[tokio::test]
    async fn check_proxy_working_and_geoip_enrichment() {
        let port = spawn_mock_http_proxy(|_, req| {
            if req.contains("/geo") {
                (
                    http_json_response(
                        "200 OK",
                        r#"{"ip":"198.51.100.7","country_code":"DE","country":"Germany","city":"Berlin","timezone":"Europe/Berlin"}"#,
                    ),
                    Duration::ZERO,
                )
            } else {
                (
                    http_json_response("200 OK", r#"{"ip":"198.51.100.7"}"#),
                    Duration::ZERO,
                )
            }
        })
        .await;

        let mut opts = base_options(Some("203.0.113.5".to_string()));
        opts.skip_geoip = false;
        opts.geoip_endpoints = GeoIpEndpoints {
            primary_url: "http://geo.test.invalid/geo".to_string(),
            primary_timeout: Duration::from_millis(400),
            secondary_url: String::new(),
            secondary_timeout: Duration::from_millis(400),
            ipv6_fallback_url: String::new(),
            ipv6_fallback_timeout: Duration::from_millis(400),
        };

        let cache = GeoIpCache::new();
        let res = check_proxy(&test_http_proxy(port), &opts, Some(&cache)).await;
        assert_eq!(res.status, ProxyStatus::Working);
        assert_eq!(res.failure_reason, None);
        assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(res.direct_ip.as_deref(), Some("203.0.113.5"));
        assert!(!res.rotating);
        assert_eq!(res.attempts.len(), 3);
        let geo = res.geo.expect("geoip populated via relay");
        assert_eq!(geo.country_code.as_deref(), Some("DE"));
        assert_eq!(geo.timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(geo.locale.as_deref(), Some("de-DE"));
    }

    #[tokio::test]
    async fn check_proxy_detects_rotating_ips() {
        let port = spawn_mock_http_proxy(|idx, _| {
            let ip = match idx {
                0 => "198.51.100.1",
                1 => "198.51.100.2",
                _ => "198.51.100.3",
            };
            (
                http_json_response("200 OK", &format!(r#"{{"ip":"{ip}"}}"#)),
                Duration::ZERO,
            )
        })
        .await;

        let opts = base_options(Some("203.0.113.5".to_string()));
        let res = check_proxy(&test_http_proxy(port), &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Working);
        assert!(res.rotating);
        assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.1"));
    }

    #[tokio::test]
    async fn check_proxy_detects_bypass_even_with_ipv4_mapped_ipv6() {
        let port = spawn_mock_http_proxy(|_, _| {
            (
                http_json_response("200 OK", r#"{"ip":"::ffff:203.0.113.5"}"#),
                Duration::ZERO,
            )
        })
        .await;

        let opts = base_options(Some("203.0.113.5".to_string()));
        let res = check_proxy(&test_http_proxy(port), &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Failed);
        assert_eq!(res.failure_reason, Some(ProxyFailureReason::ProxyBypassed));
    }

    #[tokio::test]
    async fn check_proxy_detects_402_407_403_accurately() {
        for (status_line, expected_reason) in [
            ("402 Payment Required", ProxyFailureReason::PaymentRequired),
            (
                "407 Proxy Authentication Required",
                ProxyFailureReason::AuthenticationFailed,
            ),
            ("403 Forbidden", ProxyFailureReason::ForbiddenByProxy),
        ] {
            let port = spawn_mock_http_proxy(move |_, _| {
                (http_json_response(status_line, ""), Duration::ZERO)
            })
            .await;

            let opts = base_options(Some("203.0.113.5".to_string()));
            let res = check_proxy(&test_http_proxy(port), &opts, None).await;
            assert_eq!(res.status, ProxyStatus::Failed, "for {status_line}");
            assert_eq!(res.failure_reason, Some(expected_reason), "for {status_line}");
        }
    }

    #[tokio::test]
    async fn check_proxy_detects_intermittent_unstable() {
        let port = spawn_mock_http_proxy(|idx, _| {
            if idx == 0 {
                (
                    http_json_response("200 OK", r#"{"ip":"198.51.100.42"}"#),
                    Duration::ZERO,
                )
            } else {
                (http_json_response("403 Forbidden", ""), Duration::ZERO)
            }
        })
        .await;

        let opts = base_options(Some("203.0.113.5".to_string()));
        let res = check_proxy(&test_http_proxy(port), &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Unstable);
        assert_eq!(res.failure_reason, Some(ProxyFailureReason::Intermittent));
        assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.42"));
    }

    #[tokio::test]
    async fn check_proxy_detects_connection_refused() {
        // Bind then drop to obtain an unused port on loopback.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let opts = base_options(Some("203.0.113.5".to_string()));
        let res = check_proxy(&test_http_proxy(closed_port), &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Failed);
        assert_eq!(
            res.failure_reason,
            Some(ProxyFailureReason::ConnectionRefused)
        );
    }

    #[tokio::test]
    async fn check_proxy_detects_timeout_and_check_unavailable() {
        let hanging_port = spawn_mock_http_proxy(|_, _| {
            (
                http_json_response("200 OK", r#"{"ip":"198.51.100.1"}"#),
                Duration::from_secs(2),
            )
        })
        .await;

        // Direct works -> proxy timeout -> Failed(Timeout)
        let mut opts_timeout = base_options(Some("203.0.113.5".to_string()));
        opts_timeout.attempt_count = 2;
        opts_timeout.timeout = Duration::from_millis(120);
        let res_timeout = check_proxy(&test_http_proxy(hanging_port), &opts_timeout, None).await;
        assert_eq!(res_timeout.status, ProxyStatus::Failed);
        assert_eq!(res_timeout.failure_reason, Some(ProxyFailureReason::Timeout));

        // Direct also failed (host offline) -> Unavailable(CheckUnavailable)
        let mut opts_offline = base_options(None);
        opts_offline.attempt_count = 2;
        opts_offline.timeout = Duration::from_millis(120);
        let res_offline = check_proxy(&test_http_proxy(hanging_port), &opts_offline, None).await;
        assert_eq!(res_offline.status, ProxyStatus::Unavailable);
        assert_eq!(
            res_offline.failure_reason,
            Some(ProxyFailureReason::CheckUnavailable)
        );

        // Egress service returns 503 while proxy itself worked -> Unavailable(CheckUnavailable)
        let service_503_port = spawn_mock_http_proxy(|_, _| {
            (
                http_json_response("503 Service Unavailable", "overloaded"),
                Duration::ZERO,
            )
        })
        .await;
        let opts_503 = base_options(Some("203.0.113.5".to_string()));
        let res_503 = check_proxy(&test_http_proxy(service_503_port), &opts_503, None).await;
        assert_eq!(res_503.status, ProxyStatus::Unavailable);
        assert_eq!(
            res_503.failure_reason,
            Some(ProxyFailureReason::CheckUnavailable)
        );
    }

    #[tokio::test]
    async fn check_proxy_works_with_socks5_upstream_and_reports_rep_errors() {
        // SOCKS5 server returning REP=0x02 (ForbiddenByProxy)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if sock.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = sock.write_all(&[0x05, 0x00]).await;
                    let mut buf = [0u8; 128];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                });
            }
        });

        let spec = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".to_string(),
            port: socks_port,
            username: String::new(),
            password: RedactedString::default(),
        };
        let opts = base_options(Some("203.0.113.5".to_string()));
        let res = check_proxy(&spec, &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Failed);
        assert_eq!(res.failure_reason, Some(ProxyFailureReason::ForbiddenByProxy));
    }

    #[tokio::test]
    async fn check_proxy_runs_parallel_real_direct_baseline_without_override() {
        // Local mock direct egress server returning host direct IP.
        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = direct_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = http_json_response("200 OK", r#"{"ip":"203.0.113.99"}"#);
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Local mock proxy returning a different exit IP.
        let proxy_port = spawn_mock_http_proxy(|_, _| {
            (
                http_json_response("200 OK", r#"{"ip":"198.51.100.77"}"#),
                Duration::ZERO,
            )
        })
        .await;

        let opts = ProxyCheckOptions {
            attempt_count: 3,
            timeout: Duration::from_secs(2),
            egress_urls: vec![format!("http://127.0.0.1:{direct_port}/ip")],
            geoip_endpoints: GeoIpEndpoints::default(),
            skip_geoip: true,
            direct_override: None,
        };

        let res = check_proxy(&test_http_proxy(proxy_port), &opts, None).await;
        assert_eq!(res.status, ProxyStatus::Working);
        assert_eq!(res.direct_ip.as_deref(), Some("203.0.113.99"));
        assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.77"));
        assert!(!res.rotating);
    }
}
