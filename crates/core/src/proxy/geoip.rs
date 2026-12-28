//! Parallel HTTPS-only GeoIP resolution (MaxMind GeoJS priority vs ipinfo + IPv6 fallback) with 60s TTL cache.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::models::GeoIpInfo;
use crate::proxy::ip::canonical_ip;

pub const DEFAULT_GEOIP_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct GeoIpEndpoints {
    pub primary_url: String,
    pub primary_timeout: Duration,
    pub secondary_url: String,
    pub secondary_timeout: Duration,
    pub ipv6_fallback_url: String,
    pub ipv6_fallback_timeout: Duration,
}

impl Default for GeoIpEndpoints {
    fn default() -> Self {
        Self {
            primary_url: "https://get.geojs.io/v1/ip/geo.json".into(),
            primary_timeout: Duration::from_secs(4),
            secondary_url: "https://ipinfo.io/json".into(),
            secondary_timeout: Duration::from_secs(10),
            ipv6_fallback_url: "https://v6.ipinfo.io/json".into(),
            ipv6_fallback_timeout: Duration::from_secs(10),
        }
    }
}

/// Builds a `GeoIpCache` key combining proxy identity and the measured `exit_ip`
/// so an IP rotation within the 60s TTL never returns stale GeoIP for the previous IP.
pub fn geoip_cache_key(proxy_key: &str, exit_ip: Option<&str>) -> String {
    match exit_ip.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ip) => format!("{proxy_key}|{ip}"),
        None => proxy_key.to_owned(),
    }
}

/// Thread-safe TTL cache keyed by `proxy_identity_key|exit_ip`. Negative results (`None`) are never cached.
#[derive(Debug)]
pub struct GeoIpCache {
    ttl: Duration,
    entries: Mutex<HashMap<String, (Instant, GeoIpInfo)>>,
}

impl Default for GeoIpCache {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoIpCache {
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_GEOIP_CACHE_TTL)
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self { ttl, entries: Mutex::new(HashMap::new()) }
    }

    pub fn get(&self, key: &str) -> Option<GeoIpInfo> {
        let mut guard = self.entries.lock().ok()?;
        if let Some((inserted_at, info)) = guard.get(key) {
            if inserted_at.elapsed() < self.ttl {
                return Some(info.clone());
            }
            guard.remove(key);
        }
        None
    }

    pub fn insert(&self, key: String, info: GeoIpInfo) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(key, (Instant::now(), info));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }
}

/// Races GeoJS (primary, MaxMind priority) with ipinfo (secondary, HTTPS), then falls back to `v6.ipinfo`.
pub async fn lookup_exit_geoip(
    local_proxy_url: Option<&str>,
    cache_key: Option<&str>,
    cache: Option<&GeoIpCache>,
    endpoints: &GeoIpEndpoints,
) -> Option<GeoIpInfo> {
    if let (Some(key), Some(c)) = (cache_key, cache) {
        if let Some(hit) = c.get(key) {
            return Some(hit);
        }
    }

    let mut builder = reqwest::Client::builder().pool_max_idle_per_host(0);
    builder = match local_proxy_url {
        Some(url) => builder.proxy(reqwest::Proxy::all(url).ok()?),
        None => builder.no_proxy(),
    };
    let client = builder.build().ok()?;

    let primary = fetch_geojs(&client, &endpoints.primary_url, endpoints.primary_timeout);
    let secondary = fetch_ipinfo(&client, &endpoints.secondary_url, endpoints.secondary_timeout, "ipinfo");
    tokio::pin!(primary);
    tokio::pin!(secondary);

    let mut secondary_done: Option<Option<GeoIpInfo>> = None;
    let mut resolved = loop {
        tokio::select! {
            p = &mut primary => {
                if p.is_some() { break p; }
                break match secondary_done { Some(s) => s, None => secondary.await };
            }
            s = &mut secondary, if secondary_done.is_none() => { secondary_done = Some(s); }
        }
    };

    if resolved.is_none() && !endpoints.ipv6_fallback_url.is_empty() {
        resolved = fetch_ipinfo(&client, &endpoints.ipv6_fallback_url, endpoints.ipv6_fallback_timeout, "v6.ipinfo").await;
    }
    if let (Some(info), Some(key), Some(c)) = (&resolved, cache_key, cache) {
        c.insert(key.to_owned(), info.clone());
    }
    resolved
}

fn is_allowed_geoip_url(url: &str, allow_test_http: bool) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("https://") {
        return true;
    }
    allow_test_http && trimmed.starts_with("http://")
}

async fn fetch_json_obj(client: &reqwest::Client, url: &str, timeout: Duration) -> Option<serde_json::Map<String, Value>> {
    if !is_allowed_geoip_url(url, cfg!(test)) {
        return None;
    }
    let resp = tokio::time::timeout(timeout, client.get(url).send()).await.ok()?.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    match tokio::time::timeout(timeout, resp.json::<Value>()).await.ok()?.ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn j_str(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let s = obj.get(key)?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn j_f64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<f64> {
    match obj.get(key)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn build_geo_info(
    ip: String,
    country_code: Option<String>,
    country_name: Option<String>,
    region: Option<String>,
    city: Option<String>,
    timezone: Option<String>,
    isp: Option<String>,
    coords: (Option<f64>, Option<f64>),
    source: &str,
) -> GeoIpInfo {
    let country_code = country_code.map(|c| c.to_ascii_uppercase());
    let locale = country_code.as_deref().and_then(fallback_locale_for_country).map(str::to_owned);
    GeoIpInfo { ip, country_code, country_name, region, city, timezone, locale, isp, latitude: coords.0, longitude: coords.1, source: source.into() }
}

async fn fetch_geojs(client: &reqwest::Client, url: &str, timeout: Duration) -> Option<GeoIpInfo> {
    let o = fetch_json_obj(client, url, timeout).await?;
    let ip = canonical_ip(o.get("ip")?.as_str()?)?;
    let (cc, tz) = (j_str(&o, "country_code"), j_str(&o, "timezone"));
    if cc.is_none() && tz.is_none() {
        return None;
    }
    Some(build_geo_info(
        ip, cc, j_str(&o, "country"), j_str(&o, "region"), j_str(&o, "city"), tz,
        j_str(&o, "organization_name").or_else(|| j_str(&o, "organization")),
        (j_f64(&o, "latitude"), j_f64(&o, "longitude")), "geojs",
    ))
}

async fn fetch_ipinfo(client: &reqwest::Client, url: &str, timeout: Duration, source: &str) -> Option<GeoIpInfo> {
    let o = fetch_json_obj(client, url, timeout).await?;
    let coords = o
        .get("loc")
        .and_then(Value::as_str)
        .and_then(|s| s.split_once(','))
        .map(|(a, b)| (a.trim().parse().ok(), b.trim().parse().ok()))
        .unwrap_or((None, None));
    Some(build_geo_info(
        canonical_ip(o.get("ip")?.as_str()?)?, j_str(&o, "country"), None,
        j_str(&o, "region"), j_str(&o, "city"), j_str(&o, "timezone"), j_str(&o, "org"),
        coords, source,
    ))
}

/// Offline ISO-3166-1 alpha-2 -> Chromium-consistent BCP-47 locale fallback mapping.
pub fn fallback_locale_for_country(iso2: &str) -> Option<&'static str> {
    let t = iso2.trim();
    crate::locale::locale_for_country(if t.eq_ignore_ascii_case("UK") { "GB" } else { t })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_json(body: &'static str, delay: Duration, status: &'static str) -> (String, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h_bg = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                h_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = s.read(&mut [0u8; 2048]).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}/geo"), hits)
    }

    fn ep(p: String, p_ms: u64, s: String, v6: String) -> GeoIpEndpoints {
        GeoIpEndpoints { primary_url: p, primary_timeout: Duration::from_millis(p_ms), secondary_url: s, secondary_timeout: Duration::from_secs(2), ipv6_fallback_url: v6, ipv6_fallback_timeout: Duration::from_millis(500) }
    }

    #[tokio::test]
    async fn race_priority_fallback_ipv6_and_negative_cache() {
        let defaults = GeoIpEndpoints::default();
        for url in [&defaults.primary_url, &defaults.secondary_url, &defaults.ipv6_fallback_url] {
            assert!(url.starts_with("https://"), "GeoIP default endpoint must use HTTPS: {url}");
            assert!(!url.contains("ip-api.com"), "insecure ip-api.com endpoint must be removed: {url}");
        }
        assert!(is_allowed_geoip_url("https://get.geojs.io/v1/ip/geo.json", false));
        assert!(!is_allowed_geoip_url("http://ip-api.com/json/", false));

        let (p, _) = spawn_mock_json(r#"{"ip":"198.51.100.10","country_code":"DE","country":"Germany","city":"Frankfurt","timezone":"Europe/Berlin","latitude":"50.1109","longitude":"8.6821","organization_name":"Hetzner"}"#, Duration::from_millis(80), "200 OK").await;
        let (s, _) = spawn_mock_json(r#"{"ip":"198.51.100.10","country":"US","region":"California","city":"Los Angeles","timezone":"America/Los_Angeles","loc":"34.05,-118.24","org":"FastNet"}"#, Duration::from_millis(10), "200 OK").await;

        let primary_win = lookup_exit_geoip(None, None, None, &ep(p, 500, s.clone(), String::new())).await.unwrap();
        assert_eq!((primary_win.source.as_str(), primary_win.city.as_deref(), primary_win.locale.as_deref(), primary_win.latitude), ("geojs", Some("Frankfurt"), Some("de-DE"), Some(50.1109)));

        let (p_slow, _) = spawn_mock_json(r#"{"ip":"198.51.100.10","country_code":"DE","timezone":"Europe/Berlin"}"#, Duration::from_millis(600), "200 OK").await;
        let sec_win = lookup_exit_geoip(None, None, None, &ep(p_slow, 100, s, String::new())).await.unwrap();
        assert_eq!((sec_win.source.as_str(), sec_win.country_code.as_deref(), sec_win.locale.as_deref()), ("ipinfo", Some("US"), Some("en-US")));

        let (p_err, p_hits) = spawn_mock_json("err", Duration::ZERO, "500 Internal Server Error").await;
        let (s_err, _) = spawn_mock_json(r#"{"error":"rate_limit"}"#, Duration::ZERO, "200 OK").await;
        let (v6, v6_hits) = spawn_mock_json(r#"{"ip":"2001:0DB8::1","country":"NL","region":"North Holland","city":"Amsterdam","timezone":"Europe/Amsterdam","loc":"52.3676,4.9041","org":"AS12345"}"#, Duration::ZERO, "200 OK").await;
        let cache = GeoIpCache::new();
        assert!(lookup_exit_geoip(None, Some("k"), Some(&cache), &ep(p_err.clone(), 200, s_err.clone(), String::new())).await.is_none());
        assert_eq!(p_hits.load(Ordering::SeqCst), 1);

        let ok_ep = ep(p_err, 200, s_err, v6);
        let info = lookup_exit_geoip(None, Some("k"), Some(&cache), &ok_ep).await.unwrap();
        assert_eq!((info.source.as_str(), info.ip.as_str(), info.country_code.as_deref(), info.locale.as_deref()), ("v6.ipinfo", "2001:db8::1", Some("NL"), Some("nl-NL")));
        assert_eq!((info.latitude, info.longitude, v6_hits.load(Ordering::SeqCst)), (Some(52.3676), Some(4.9041), 1));
        assert_eq!(lookup_exit_geoip(None, Some("k"), Some(&cache), &ok_ep).await.unwrap(), info);
        assert_eq!(v6_hits.load(Ordering::SeqCst), 1);
    }
}
