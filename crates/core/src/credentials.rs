//! Origin pattern validation and safe URL matching for profile credentials.

use std::net::IpAddr;

use serde::Serialize;
use url::Url;

const FORBIDDEN_SUFFIXES: &[&str] = &[
    // Multi-label public suffixes (ccTLD)
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "org.br", "net.br", "gov.br",
    "co.id", "or.id", "web.id", "go.id",
    "com.sg", "org.sg", "net.sg", "gov.sg",
    "co.nz", "co.za", "co.in", "co.kr",
    "com.ru", "org.ru", "net.ru", "pp.ru",
    "com.ua", "com.tr", "com.mx", "com.ar", "com.tw", "com.hk", "com.cn",
    // Shared multi-tenant hosting & DDNS suffixes
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
    "herokuapp.com", "appspot.com", "blogspot.com", "wordpress.com",
    "s3.amazonaws.com", "cloudfront.net", "firebaseapp.com", "web.app",
    "workers.dev", "fly.dev", "onrender.com", "railway.app", "up.railway.app",
    "azurewebsites.net", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "supabase.co", "myshopify.com", "replit.app", "repl.co",
    "duckdns.org", "deno.dev", "glitch.me", "loca.lt",
    "storage.googleapis.com", "r2.dev", "koyeb.app",
    "surge.sh", "gitbook.io", "notion.site", "my.salesforce.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ParsedOriginPattern {
    pub host: String,
    pub is_ip: bool,
    pub required_scheme: Option<String>,
    pub required_port: Option<u16>,
}

/// Parses and validates `origin_pattern` into its canonical structured matcher.
pub(crate) fn parse_origin_pattern_spec(raw: &str) -> Result<ParsedOriginPattern, String> {
    parse_origin_pattern(raw)
}

/// Validates that `origin_pattern` is a safe, non-empty host/origin pattern.
pub fn validate_origin_pattern(origin_pattern: &str) -> Result<(), String> {
    parse_origin_pattern(origin_pattern).map(|_| ())
}

/// Validates a domain/origin pattern and returns its canonical lowercase host.
pub fn normalize_domain_pattern(raw: &str) -> Result<String, String> {
    Ok(parse_origin_pattern(raw)?.host)
}

/// Checks whether a live `http`/`https` page URL is permitted for `origin_pattern`.
pub fn origin_matches_pattern(page_url: &str, origin_pattern: &str) -> bool {
    let Ok(pattern) = parse_origin_pattern(origin_pattern) else { return false };
    let trimmed = page_url.trim();
    let Ok(page) = Url::parse(trimmed) else { return false };
    let scheme = page.scheme();
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let Some(raw_host) = page.host_str() else { return false };
    let page_host = normalize_host(raw_host);
    if page_host.is_empty()
        || pattern.required_scheme.as_deref().is_some_and(|s| s != scheme)
        || pattern.required_port.is_some_and(|p| page.port_or_known_default() != Some(p))
    {
        return false;
    }
    if pattern.is_ip {
        page_host == pattern.host
    } else {
        page_host == pattern.host || page_host.ends_with(&format!(".{}", pattern.host))
    }
}

fn parse_origin_pattern(raw: &str) -> Result<ParsedOriginPattern, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("origin_pattern must not be empty".to_owned());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("origin_pattern must not contain whitespace".to_owned());
    }

    let (has_explicit_scheme, had_wildcard_prefix, candidate_url) =
        if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
            let scheme = raw_scheme.to_ascii_lowercase();
            if !matches!(scheme.as_str(), "http" | "https") {
                return Err(format!("origin_pattern scheme '{scheme}' is not allowed (use http or https)"));
            }
            let (wc, stripped) = rest.strip_prefix("*.").map_or((false, rest), |s| (true, s));
            (true, wc, format!("{scheme}://{stripped}"))
        } else {
            if let Some((before, after)) = trimmed.split_once(':') {
                let is_ipv6 = trimmed.starts_with('[');
                let is_port = after.split('/').next().is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
                if !is_ipv6 && !is_port {
                    return Err(format!("origin_pattern '{before}:...' is not a valid http/https origin"));
                }
            }
            let (wc, stripped) = trimmed.strip_prefix("*.").map_or((false, trimmed), |s| (true, s));
            (false, wc, format!("https://{stripped}"))
        };

    let authority = candidate_url
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(rest))
        .unwrap_or("");
    if authority.is_empty() || authority.contains('*') || authority.contains('@') {
        return Err("origin_pattern contains unsupported wildcard or userinfo syntax".to_owned());
    }

    let parsed = Url::parse(&candidate_url).map_err(|e| format!("invalid origin_pattern '{trimmed}': {e}"))?;
    let raw_host = parsed.host_str().ok_or_else(|| format!("origin_pattern '{trimmed}' is missing a host"))?;
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return Err("origin_pattern host must not be empty".to_owned());
    }

    let is_ip = strip_brackets(&host).parse::<IpAddr>().is_ok();
    if is_ip {
        if had_wildcard_prefix {
            return Err("origin_pattern must not use wildcard prefixes with IP addresses".to_owned());
        }
        let raw_auth_host = extract_raw_authority_host(authority);
        if strip_brackets(raw_auth_host).parse::<IpAddr>().is_err() {
            return Err(format!("origin_pattern '{raw_auth_host}' is not a valid full IP address"));
        }
        if !has_explicit_scheme {
            if let Some(prefix) = parsed.path().strip_prefix('/') {
                if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_digit()) {
                    return Err("origin_pattern must not be an IP CIDR mask".to_owned());
                }
            }
        }
    } else {
        if host.contains('*') || host.starts_with('.') {
            return Err(format!("invalid host '{host}' in origin_pattern"));
        }
        if host != "localhost" {
            if !host.contains('.') {
                return Err(format!("origin_pattern '{host}' is too broad; specify a full domain (or 'localhost')"));
            }
            let labels: Vec<&str> = host.split('.').collect();
            if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
                return Err(format!("invalid domain '{host}' in origin_pattern"));
            }
            if labels.last().is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit())) {
                return Err(format!("origin_pattern '{host}' looks like an incomplete IP address"));
            }
            if FORBIDDEN_SUFFIXES.contains(&host.as_str()) {
                return Err(format!("origin_pattern '{host}' is a public or shared multi-tenant suffix and is too broad"));
            }
        }
    }

    let explicit_port = parsed.port().or_else(|| extract_explicit_authority_port(authority));
    let required_scheme = has_explicit_scheme.then(|| parsed.scheme().to_owned());
    Ok(ParsedOriginPattern { host, is_ip, required_scheme, required_port: explicit_port })
}

fn extract_explicit_authority_port(authority: &str) -> Option<u16> {
    let port_part = if let Some(end) = authority.find(']') {
        authority[end + 1..].strip_prefix(':')?
    } else {
        authority.rsplit_once(':')?.1
    };
    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_part.parse::<u16>().ok()
}

fn strip_brackets(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn extract_raw_authority_host(authority: &str) -> &str {
    if let Some(end) = authority.find(']') {
        &authority[..=end]
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    }
}

fn normalize_host(raw_host: &str) -> String {
    strip_brackets(raw_host.trim()).trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_matching_and_pattern_validation() {
        for (url, pat, exp) in [
            ("https://suno.com/login", "suno.com", true),
            ("https://app.suno.com/login", "suno.com", true),
            ("https://auth.app.suno.com/callback", "suno.com", true),
            ("https://SUNO.COM/sign-in", "  *.Suno.Com  ", true),
            ("https://app.suno.com/dashboard", "https://app.suno.com/login", true),
            ("https://sub.app.suno.com/", "https://app.suno.com/login", true),
            ("https://suno.com/", "https://app.suno.com/login", false),
            ("https://evil-suno.com/login", "suno.com", false),
            ("https://suno.com.evil.com/login", "suno.com", false),
            ("https://notsuno.com/login", "suno.com", false),
            ("https://suno.com.attacker.org/", "https://suno.com/login", false),
            ("http://127.0.0.1:8080/login", "http://127.0.0.1:8080", true),
            ("http://127.0.0.1:9090/login", "http://127.0.0.1:8080", false),
            ("http://127.0.0.1/login", "http://127.0.0.1:8080", false),
            ("https://127.0.0.1:8080/login", "http://127.0.0.1:8080", false),
            ("http://suno.com/login", "https://suno.com/login", false),
            ("http://localhost:3000/login", "localhost", true),
            ("http://localhost:3000/login", "localhost:3000", true),
            ("http://localhost:4000/login", "localhost:3000", false),
            ("http://evil.127.0.0.1/login", "127.0.0.1", false),
        ] {
            assert_eq!(origin_matches_pattern(url, pat), exp, "url={url} pat={pat}");
        }

        for bad_url in [
            "", "   ", "javascript:alert(1)", "javascript://suno.com/%0aalert(1)",
            "data:text/html,<h1>suno.com</h1>", "file:///Users/test/suno.com/login.html",
            "chrome://settings", "chrome-extension://abcdef/popup.html", "about:blank", "ftp://suno.com/login",
        ] {
            assert!(!origin_matches_pattern(bad_url, "suno.com"), "bad_url={bad_url}");
        }

        for bad_pat in [
            "", "   ", "com", "ru", "*.com", "*", "192.168.1.*", "192.168.1.0/24",
            "10.0.0.0/8", "*.127.0.0.1", "192.168.1", "javascript:alert(1)",
            "file:///etc/passwd", "suno .com", ".suno.com",
        ] {
            assert!(validate_origin_pattern(bad_pat).is_err() && !origin_matches_pattern("https://suno.com/login", bad_pat));
        }
    }

    #[test]
    fn audit2_public_and_shared_suffixes_rejected_while_tenants_allowed() {
        for forbidden in [
            "co.uk", "*.co.uk", "https://co.uk", "https://*.co.uk",
            "com.au", "*.com.au", "*.org.uk", "*.net.au", "*.co.jp",
            "*.com.br", "*.co.id", "*.com.sg",
            "github.io", "*.github.io", "https://github.io",
            "vercel.app", "*.vercel.app", "netlify.app", "*.netlify.app",
            "pages.dev", "*.pages.dev", "herokuapp.com", "*.herokuapp.com",
            "appspot.com", "*.appspot.com", "blogspot.com", "*.blogspot.com",
            "wordpress.com", "*.wordpress.com", "s3.amazonaws.com", "*.s3.amazonaws.com",
            "cloudfront.net", "*.cloudfront.net", "firebaseapp.com", "*.firebaseapp.com",
            "web.app", "*.web.app", "workers.dev", "*.workers.dev",
            "fly.dev", "*.fly.dev", "onrender.com", "*.onrender.com",
            "railway.app", "*.railway.app",
        ] {
            assert!(validate_origin_pattern(forbidden).is_err(), "expected error for {forbidden}");
            assert!(!origin_matches_pattern("https://attacker.github.io/login", forbidden), "must not match {forbidden}");
            assert!(!origin_matches_pattern("https://attacker.vercel.app/login", forbidden), "must not match {forbidden}");
            assert!(!origin_matches_pattern("https://shop.co.uk/login", forbidden), "must not match {forbidden}");
        }
        for allowed in ["my-app.vercel.app", "https://my-app.vercel.app/login", "*.myorg.github.io", "shop.co.uk", "*.shop.co.uk"] {
            assert!(validate_origin_pattern(allowed).is_ok(), "expected ok for {allowed}");
        }
        assert!(origin_matches_pattern("https://my-app.vercel.app/login", "my-app.vercel.app"));
        assert!(!origin_matches_pattern("https://other-app.vercel.app/login", "my-app.vercel.app"));
        assert!(origin_matches_pattern("https://docs.myorg.github.io/auth", "*.myorg.github.io"));
        assert!(!origin_matches_pattern("https://evil.github.io/auth", "*.myorg.github.io"));
    }

    #[test]
    fn audit3_explicit_http_pins_scheme_ipv6_normalizes_and_new_suffixes_rejected() {
        // Explicit http:// must pin scheme to http (must not match https://)
        assert!(origin_matches_pattern("http://internal.example/login", "http://internal.example"));
        assert!(!origin_matches_pattern("https://internal.example/login", "http://internal.example"));
        assert!(origin_matches_pattern("https://internal.example/login", "https://internal.example"));
        assert!(!origin_matches_pattern("http://internal.example/login", "https://internal.example"));
        // Without explicit scheme, both http and https match
        assert!(origin_matches_pattern("http://internal.example/login", "internal.example"));
        assert!(origin_matches_pattern("https://internal.example/login", "internal.example"));

        // IPv6 host normalized without brackets
        let ipv6_spec = parse_origin_pattern_spec("http://[::1]:8080/login").unwrap();
        assert_eq!(ipv6_spec.host, "::1");
        assert!(ipv6_spec.is_ip);
        assert_eq!(ipv6_spec.required_scheme.as_deref(), Some("http"));
        assert_eq!(ipv6_spec.required_port, Some(8080));
        assert!(origin_matches_pattern("http://[::1]:8080/login", "http://[::1]:8080"));
        assert!(!origin_matches_pattern("https://[::1]:8080/login", "http://[::1]:8080"));
        assert!(!origin_matches_pattern("http://[::1]:9090/login", "http://[::1]:8080"));

        // Newly added public / multi-tenant / DDNS suffixes must be rejected
        for forbidden in [
            "com.ru", "*.com.ru", "org.ru", "net.ru", "pp.ru",
            "trycloudflare.com", "*.trycloudflare.com", "supabase.co", "myshopify.com",
            "replit.app", "repl.co", "duckdns.org", "deno.dev", "glitch.me",
            "loca.lt", "storage.googleapis.com", "r2.dev", "koyeb.app",
            "up.railway.app", "surge.sh", "gitbook.io", "notion.site", "my.salesforce.com",
        ] {
            assert!(validate_origin_pattern(forbidden).is_err(), "expected error for {forbidden}");
        }
        for allowed in ["my-app.trycloudflare.com", "shop.myshopify.com", "project.com.ru", "demo.deno.dev"] {
            assert!(validate_origin_pattern(allowed).is_ok(), "expected ok for {allowed}");
        }
    }

    #[test]
    fn audit4_explicit_standard_ports_pin_port_matching() {
        assert_eq!(parse_origin_pattern_spec("http://localhost:80").unwrap().required_port, Some(80));
        assert_eq!(parse_origin_pattern_spec("https://suno.com:443").unwrap().required_port, Some(443));
        assert_eq!(parse_origin_pattern_spec("suno.com:443").unwrap().required_port, Some(443));
        assert_eq!(parse_origin_pattern_spec("http://[::1]:80/login").unwrap().required_port, Some(80));
        assert_eq!(parse_origin_pattern_spec("http://localhost").unwrap().required_port, None);
        assert_eq!(parse_origin_pattern_spec("https://suno.com").unwrap().required_port, None);

        assert!(!origin_matches_pattern("http://localhost:3000", "http://localhost:80"));
        assert!(origin_matches_pattern("http://localhost/", "http://localhost:80"));
        assert!(origin_matches_pattern("http://localhost:80/login", "http://localhost:80"));
        assert!(!origin_matches_pattern("https://suno.com:8443/login", "https://suno.com:443"));
        assert!(origin_matches_pattern("https://suno.com/login", "https://suno.com:443"));
        assert!(!origin_matches_pattern("http://[::1]:3000/login", "http://[::1]:80"));
        assert!(origin_matches_pattern("http://[::1]/login", "http://[::1]:80"));
    }
}
