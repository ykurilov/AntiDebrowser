//! Parallel GeoIP resolution (MaxMind GeoJS priority vs ip-api + IPv6 fallback)
//! with thread-safe 60-second caching (never caching `None`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::models::GeoIpInfo;
use crate::proxy::ip::canonical_ip;

/// Default TTL for cached GeoIP lookups (60 seconds).
pub const DEFAULT_GEOIP_CACHE_TTL: Duration = Duration::from_secs(60);

/// Configurable GeoIP endpoints and per-source timeouts (supports local test mocks).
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
            primary_url: "https://get.geojs.io/v1/ip/geo.json".to_string(),
            primary_timeout: Duration::from_secs(4),
            secondary_url: "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,timezone,lat,lon,isp,query".to_string(),
            secondary_timeout: Duration::from_secs(10),
            ipv6_fallback_url: "https://v6.ipinfo.io/json".to_string(),
            ipv6_fallback_timeout: Duration::from_secs(10),
        }
    }
}

/// Thread-safe TTL cache keyed by `proxy_identity_key`.
/// Negative results (`None`) are never cached.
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
    /// Creates a cache with the default 60-second TTL.
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_GEOIP_CACHE_TTL)
    }

    /// Creates a cache with a custom TTL.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a cached `GeoIpInfo` if present and not expired.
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

    /// Inserts a valid `GeoIpInfo` into the cache.
    pub fn insert(&self, key: String, info: GeoIpInfo) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(key, (Instant::now(), info));
        }
    }

    /// Clears all cached entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }
}

/// Resolves exit GeoIP information through an optional local proxy relay.
///
/// Racing strategy:
/// - Primary (GeoJS / MaxMind, 4s timeout) and Secondary (ip-api, 10s timeout) run in parallel.
/// - If Primary succeeds within its timeout, Primary wins (MaxMind priority).
/// - If Primary fails or times out, Secondary's result is used immediately if ready, or awaited.
/// - If both fail, IPv6 fallback (`v6.ipinfo.io`, 10s timeout) is attempted.
/// - Valid results are cached under `cache_key` for 60s; `None` is never cached.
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
        Some(proxy_url) => {
            let proxy = reqwest::Proxy::all(proxy_url).ok()?;
            builder.proxy(proxy)
        }
        None => builder.no_proxy(),
    };
    let client = builder.build().ok()?;

    let primary_fut = fetch_geojs(&client, &endpoints.primary_url, endpoints.primary_timeout);
    let secondary_fut = fetch_ip_api(&client, &endpoints.secondary_url, endpoints.secondary_timeout);
    tokio::pin!(primary_fut);
    tokio::pin!(secondary_fut);

    let mut secondary_done: Option<Option<GeoIpInfo>> = None;
    let mut resolved = loop {
        tokio::select! {
            p = &mut primary_fut => {
                if let Some(info) = p {
                    break Some(info);
                }
                if let Some(s) = secondary_done {
                    break s;
                }
                break secondary_fut.await;
            }
            s = &mut secondary_fut, if secondary_done.is_none() => {
                secondary_done = Some(s);
            }
        }
    };

    if resolved.is_none() && !endpoints.ipv6_fallback_url.is_empty() {
        resolved = fetch_v6_ipinfo(
            &client,
            &endpoints.ipv6_fallback_url,
            endpoints.ipv6_fallback_timeout,
        )
        .await;
    }

    if let (Some(info), Some(key), Some(c)) = (&resolved, cache_key, cache) {
        c.insert(key.to_string(), info.clone());
    }

    resolved
}

#[derive(Debug, Deserialize)]
struct GeoJsResponse {
    ip: Option<String>,
    country_code: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    timezone: Option<String>,
    #[serde(default, deserialize_with = "de_opt_f64_from_any")]
    latitude: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64_from_any")]
    longitude: Option<f64>,
    organization_name: Option<String>,
    organization: Option<String>,
}

async fn fetch_geojs(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Option<GeoIpInfo> {
    if url.is_empty() {
        return None;
    }
    let resp = tokio::time::timeout(timeout, client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let data: GeoJsResponse = tokio::time::timeout(timeout, resp.json())
        .await
        .ok()?
        .ok()?;
    let ip = canonical_ip(data.ip.as_deref()?)?;
    let country_code = non_empty_upper(data.country_code);
    let timezone = non_empty(data.timezone);
    if country_code.is_none() && timezone.is_none() {
        return None;
    }
    let locale = country_code
        .as_deref()
        .and_then(fallback_locale_for_country)
        .map(str::to_string);

    Some(GeoIpInfo {
        ip,
        country_code,
        country_name: non_empty(data.country),
        region: non_empty(data.region),
        city: non_empty(data.city),
        timezone,
        locale,
        isp: non_empty(data.organization_name).or_else(|| non_empty(data.organization)),
        latitude: data.latitude,
        longitude: data.longitude,
        source: "geojs".to_string(),
    })
}

#[derive(Debug, Deserialize)]
struct IpApiResponse {
    status: Option<String>,
    query: Option<String>,
    country: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    #[serde(rename = "regionName")]
    region_name: Option<String>,
    city: Option<String>,
    timezone: Option<String>,
    #[serde(default, deserialize_with = "de_opt_f64_from_any")]
    lat: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64_from_any")]
    lon: Option<f64>,
    isp: Option<String>,
}

async fn fetch_ip_api(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Option<GeoIpInfo> {
    if url.is_empty() {
        return None;
    }
    let resp = tokio::time::timeout(timeout, client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let data: IpApiResponse = tokio::time::timeout(timeout, resp.json())
        .await
        .ok()?
        .ok()?;
    if data.status.as_deref() != Some("success") {
        return None;
    }
    let ip = canonical_ip(data.query.as_deref()?)?;
    let country_code = non_empty_upper(data.country_code);
    let timezone = non_empty(data.timezone);
    let locale = country_code
        .as_deref()
        .and_then(fallback_locale_for_country)
        .map(str::to_string);

    Some(GeoIpInfo {
        ip,
        country_code,
        country_name: non_empty(data.country),
        region: non_empty(data.region_name),
        city: non_empty(data.city),
        timezone,
        locale,
        isp: non_empty(data.isp),
        latitude: data.lat,
        longitude: data.lon,
        source: "ip-api".to_string(),
    })
}

#[derive(Debug, Deserialize)]
struct IpInfoResponse {
    ip: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    timezone: Option<String>,
    loc: Option<String>,
    org: Option<String>,
}

async fn fetch_v6_ipinfo(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Option<GeoIpInfo> {
    if url.is_empty() {
        return None;
    }
    let resp = tokio::time::timeout(timeout, client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let data: IpInfoResponse = tokio::time::timeout(timeout, resp.json())
        .await
        .ok()?
        .ok()?;
    let ip = canonical_ip(data.ip.as_deref()?)?;
    let country_code = non_empty_upper(data.country);
    let timezone = non_empty(data.timezone);
    let (latitude, longitude) = parse_loc(data.loc.as_deref());
    let locale = country_code
        .as_deref()
        .and_then(fallback_locale_for_country)
        .map(str::to_string);

    Some(GeoIpInfo {
        ip,
        country_code,
        country_name: None,
        region: non_empty(data.region),
        city: non_empty(data.city),
        timezone,
        locale,
        isp: non_empty(data.org),
        latitude,
        longitude,
        source: "v6.ipinfo".to_string(),
    })
}

fn parse_loc(loc: Option<&str>) -> (Option<f64>, Option<f64>) {
    let Some(raw) = loc else {
        return (None, None);
    };
    let Some((lat_s, lon_s)) = raw.split_once(',') else {
        return (None, None);
    };
    let lat = lat_s.trim().parse::<f64>().ok();
    let lon = lon_s.trim().parse::<f64>().ok();
    (lat, lon)
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn non_empty_upper(val: Option<String>) -> Option<String> {
    non_empty(val).map(|s| s.to_ascii_uppercase())
}

fn de_opt_f64_from_any<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => Ok(n.as_f64()),
        Some(serde_json::Value::String(s)) => Ok(s.trim().parse::<f64>().ok()),
        _ => Ok(None),
    }
}

/// Compact offline ISO-3166-1 alpha-2 -> BCP-47 locale fallback mapping.
/// Higher layers may further enrich this using `crate::locale`.
pub fn fallback_locale_for_country(iso2: &str) -> Option<&'static str> {
    match iso2.trim().to_ascii_uppercase().as_str() {
        "US" => Some("en-US"),
        "GB" | "UK" => Some("en-GB"),
        "CA" => Some("en-CA"),
        "AU" => Some("en-AU"),
        "NZ" => Some("en-NZ"),
        "IE" => Some("en-IE"),
        "SG" => Some("en-SG"),
        "ZA" => Some("en-ZA"),
        "IN" => Some("en-IN"),
        "PH" => Some("en-PH"),
        "DE" => Some("de-DE"),
        "AT" => Some("de-AT"),
        "CH" => Some("de-CH"),
        "FR" => Some("fr-FR"),
        "BE" => Some("nl-BE"),
        "NL" => Some("nl-NL"),
        "ES" => Some("es-ES"),
        "MX" => Some("es-MX"),
        "AR" => Some("es-AR"),
        "CL" => Some("es-CL"),
        "CO" => Some("es-CO"),
        "IT" => Some("it-IT"),
        "PT" => Some("pt-PT"),
        "BR" => Some("pt-BR"),
        "RU" => Some("ru-RU"),
        "KZ" => Some("ru-KZ"),
        "BY" => Some("ru-BY"),
        "UA" => Some("uk-UA"),
        "PL" => Some("pl-PL"),
        "CZ" => Some("cs-CZ"),
        "SK" => Some("sk-SK"),
        "HU" => Some("hu-HU"),
        "RO" => Some("ro-RO"),
        "BG" => Some("bg-BG"),
        "HR" => Some("hr-HR"),
        "SI" => Some("sl-SI"),
        "RS" => Some("sr-RS"),
        "GR" => Some("el-GR"),
        "CY" => Some("el-CY"),
        "SE" => Some("sv-SE"),
        "NO" => Some("nb-NO"),
        "FI" => Some("fi-FI"),
        "DK" => Some("da-DK"),
        "EE" => Some("et-EE"),
        "LV" => Some("lv-LV"),
        "LT" => Some("lt-LT"),
        "TR" => Some("tr-TR"),
        "IL" => Some("he-IL"),
        "AE" => Some("ar-AE"),
        "SA" => Some("ar-SA"),
        "JP" => Some("ja-JP"),
        "KR" => Some("ko-KR"),
        "CN" => Some("zh-CN"),
        "TW" => Some("zh-TW"),
        "HK" => Some("zh-HK"),
        "ID" => Some("id-ID"),
        "TH" => Some("th-TH"),
        "VN" => Some("vi-VN"),
        "MY" => Some("ms-MY"),
        "GE" => Some("ka-GE"),
        "AM" => Some("hy-AM"),
        "UZ" => Some("uz-UZ"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http_json(
        body: &'static str,
        delay: Duration,
        status: &'static str,
    ) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        (format!("http://127.0.0.1:{port}/geo"), hits)
    }

    #[tokio::test]
    async fn race_prefers_primary_maxmind_even_when_secondary_is_faster() {
        let (primary_url, _) = spawn_mock_http_json(
            r#"{"ip":"198.51.100.10","country_code":"DE","country":"Germany","city":"Frankfurt","timezone":"Europe/Berlin","latitude":"50.1109","longitude":"8.6821","organization_name":"Hetzner"}"#,
            Duration::from_millis(80),
            "200 OK",
        )
        .await;
        let (secondary_url, _) = spawn_mock_http_json(
            r#"{"status":"success","query":"198.51.100.10","country":"Germany","countryCode":"DE","city":"Munich","timezone":"Europe/Berlin","lat":48.13,"lon":11.58,"isp":"Other"}"#,
            Duration::from_millis(10),
            "200 OK",
        )
        .await;

        let endpoints = GeoIpEndpoints {
            primary_url,
            primary_timeout: Duration::from_millis(500),
            secondary_url,
            secondary_timeout: Duration::from_secs(2),
            ipv6_fallback_url: String::new(),
            ipv6_fallback_timeout: Duration::from_secs(1),
        };

        let info = lookup_exit_geoip(None, None, None, &endpoints)
            .await
            .expect("geoip result");
        assert_eq!(info.source, "geojs");
        assert_eq!(info.city.as_deref(), Some("Frankfurt"));
        assert_eq!(info.country_code.as_deref(), Some("DE"));
        assert_eq!(info.locale.as_deref(), Some("de-DE"));
        assert_eq!(info.latitude, Some(50.1109));
    }

    #[tokio::test]
    async fn race_falls_back_to_secondary_when_primary_times_out() {
        let (primary_url, _) = spawn_mock_http_json(
            r#"{"ip":"198.51.100.10","country_code":"DE","timezone":"Europe/Berlin"}"#,
            Duration::from_millis(600),
            "200 OK",
        )
        .await;
        let (secondary_url, _) = spawn_mock_http_json(
            r#"{"status":"success","query":"198.51.100.10","country":"United States","countryCode":"US","regionName":"California","city":"Los Angeles","timezone":"America/Los_Angeles","lat":34.05,"lon":-118.24,"isp":"FastNet"}"#,
            Duration::from_millis(10),
            "200 OK",
        )
        .await;

        let endpoints = GeoIpEndpoints {
            primary_url,
            primary_timeout: Duration::from_millis(100),
            secondary_url,
            secondary_timeout: Duration::from_secs(2),
            ipv6_fallback_url: String::new(),
            ipv6_fallback_timeout: Duration::from_secs(1),
        };

        let info = lookup_exit_geoip(None, None, None, &endpoints)
            .await
            .expect("secondary fallback");
        assert_eq!(info.source, "ip-api");
        assert_eq!(info.country_code.as_deref(), Some("US"));
        assert_eq!(info.city.as_deref(), Some("Los Angeles"));
        assert_eq!(info.locale.as_deref(), Some("en-US"));
    }

    #[tokio::test]
    async fn uses_ipv6_fallback_and_cache_does_not_cache_none() {
        let (primary_url, primary_hits) =
            spawn_mock_http_json("error", Duration::ZERO, "500 Internal Server Error").await;
        let (secondary_url, _) =
            spawn_mock_http_json(r#"{"status":"fail"}"#, Duration::ZERO, "200 OK").await;
        let (v6_url, v6_hits) = spawn_mock_http_json(
            r#"{"ip":"2001:0DB8::1","country":"NL","region":"North Holland","city":"Amsterdam","timezone":"Europe/Amsterdam","loc":"52.3676,4.9041","org":"AS12345 Example"}"#,
            Duration::ZERO,
            "200 OK",
        )
        .await;

        let cache = GeoIpCache::new();

        // First call with empty v6 fallback returns None and MUST NOT cache None.
        let failing_endpoints = GeoIpEndpoints {
            primary_url: primary_url.clone(),
            primary_timeout: Duration::from_millis(200),
            secondary_url: secondary_url.clone(),
            secondary_timeout: Duration::from_millis(200),
            ipv6_fallback_url: String::new(),
            ipv6_fallback_timeout: Duration::from_millis(200),
        };
        assert!(
            lookup_exit_geoip(None, Some("proxy-key"), Some(&cache), &failing_endpoints)
                .await
                .is_none()
        );
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

        // Second call with working v6 fallback succeeds and caches result.
        let ok_endpoints = GeoIpEndpoints {
            primary_url,
            primary_timeout: Duration::from_millis(200),
            secondary_url,
            secondary_timeout: Duration::from_millis(200),
            ipv6_fallback_url: v6_url,
            ipv6_fallback_timeout: Duration::from_millis(500),
        };
        let info = lookup_exit_geoip(None, Some("proxy-key"), Some(&cache), &ok_endpoints)
            .await
            .expect("v6 fallback");
        assert_eq!(info.source, "v6.ipinfo");
        assert_eq!(info.ip, "2001:db8::1");
        assert_eq!(info.country_code.as_deref(), Some("NL"));
        assert_eq!(info.locale.as_deref(), Some("nl-NL"));
        assert_eq!(info.latitude, Some(52.3676));
        assert_eq!(info.longitude, Some(4.9041));
        assert_eq!(v6_hits.load(Ordering::SeqCst), 1);

        // Third call hits cache without issuing another network request.
        let cached = lookup_exit_geoip(None, Some("proxy-key"), Some(&cache), &ok_endpoints)
            .await
            .expect("cached result");
        assert_eq!(cached, info);
        assert_eq!(v6_hits.load(Ordering::SeqCst), 1);
    }
}
