//! Origin pattern validation and safe URL matching for profile credentials.
//!
//! Ensures saved passwords are only ever filled into matching `http`/`https` pages
//! and never into lookalike domains (`evil-suno.com`), non-HTTP schemes (`javascript:`,
//! `data:`, `file:`, `chrome:`), or overly broad suffixes (`com`).

use std::net::IpAddr;

use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOriginPattern {
    host: String,
    is_ip: bool,
    required_scheme: Option<String>,
    required_port: Option<u16>,
}

/// Validates that `origin_pattern` is a safe, non-empty host/origin pattern suitable for
/// saving on a credential record.
pub fn validate_origin_pattern(origin_pattern: &str) -> Result<(), String> {
    parse_origin_pattern(origin_pattern).map(|_| ())
}

/// Validates a domain/origin pattern using the exact same strict rules as
/// [`validate_origin_pattern`] and returns its canonical lowercase host
/// (extracting the host if a full URL was supplied and stripping any leading `*.`
/// or trailing dot).
pub fn normalize_domain_pattern(raw: &str) -> Result<String, String> {
    let parsed = parse_origin_pattern(raw)?;
    Ok(parsed.host)
}

/// Checks whether a live page URL is permitted to receive credentials scoped to `origin_pattern`.
///
/// Rules:
/// - `page_url` must be a valid `http://` or `https://` URL with a non-empty host.
///   Schemes such as `javascript:`, `data:`, `file:`, `chrome:`, and empty strings are rejected.
/// - `origin_pattern` is normalized (case-insensitive, trimmed, optional leading `*.` stripped,
///   full URLs like `https://app.suno.com/login` reduced to their host/origin constraints).
///   Empty values, IP masks/CIDR ranges, and bare TLDs like `"com"` (except `"localhost"`) are rejected.
/// - Domain matching allows exact host equality (`page_host == pattern_host`) OR a proper subdomain
///   (`page_host.ends_with(&format!(".{pattern_host}"))`), strictly rejecting lookalike domains
///   such as `evil-suno.com` for `suno.com`.
/// - IP address patterns require an exact IP match (never subdomain matching).
/// - When `origin_pattern` explicitly specifies a port (or `https://` scheme), it is also enforced.
pub fn origin_matches_pattern(page_url: &str, origin_pattern: &str) -> bool {
    let Ok(pattern) = parse_origin_pattern(origin_pattern) else {
        return false;
    };

    let trimmed_url = page_url.trim();
    if trimmed_url.is_empty() {
        return false;
    }

    let Ok(parsed_page) = Url::parse(trimmed_url) else {
        return false;
    };

    let page_scheme = parsed_page.scheme();
    if page_scheme != "http" && page_scheme != "https" {
        return false;
    }

    let Some(raw_page_host) = parsed_page.host_str() else {
        return false;
    };
    let page_host = normalize_host(raw_page_host);
    if page_host.is_empty() {
        return false;
    }

    if let Some(ref req_scheme) = pattern.required_scheme {
        if page_scheme != req_scheme {
            return false;
        }
    }

    if let Some(req_port) = pattern.required_port {
        let Some(page_port) = parsed_page.port_or_known_default() else {
            return false;
        };
        if page_port != req_port {
            return false;
        }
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
        if let Some(idx) = trimmed.find("://") {
            let scheme = trimmed[..idx].to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(format!(
                    "origin_pattern scheme '{scheme}' is not allowed (use http or https)"
                ));
            }
            let rest = &trimmed[idx + 3..];
            let (wildcard, stripped_rest) = if let Some(after) = rest.strip_prefix("*.") {
                (true, after)
            } else {
                (false, rest)
            };
            (true, wildcard, format!("{scheme}://{stripped_rest}"))
        } else {
            // Reject non-http schemes written without `//`, such as `javascript:alert(1)` or `data:...`
            if let Some(colon_pos) = trimmed.find(':') {
                let before_colon = &trimmed[..colon_pos];
                let after_colon = &trimmed[colon_pos + 1..];
                // Allow host:port (where after_colon starts with digits) or bracketed IPv6 ([::1])
                let looks_like_ipv6 = trimmed.starts_with('[');
                let looks_like_port = !after_colon.is_empty()
                    && after_colon
                        .split('/')
                        .next()
                        .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
                if !looks_like_ipv6 && !looks_like_port {
                    return Err(format!(
                        "origin_pattern '{before_colon}:...' is not a valid http/https origin"
                    ));
                }
            }

            let (wildcard, stripped) = if let Some(after) = trimmed.strip_prefix("*.") {
                (true, after)
            } else {
                (false, trimmed)
            };
            (false, wildcard, format!("https://{stripped}"))
        };

    // Reject any remaining wildcard character anywhere in the host/authority portion.
    let authority_part = candidate_url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .unwrap_or("");
    if authority_part.is_empty() || authority_part.contains('*') || authority_part.contains('@') {
        return Err("origin_pattern contains unsupported wildcard or userinfo syntax".to_owned());
    }

    let parsed = Url::parse(&candidate_url)
        .map_err(|err| format!("invalid origin_pattern '{trimmed}': {err}"))?;

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| format!("origin_pattern '{trimmed}' is missing a host"))?;
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return Err("origin_pattern host must not be empty".to_owned());
    }

    let ip_candidate = host.trim_start_matches('[').trim_end_matches(']');
    let is_ip = ip_candidate.parse::<IpAddr>().is_ok();

    if is_ip {
        if had_wildcard_prefix {
            return Err("origin_pattern must not use wildcard prefixes with IP addresses".to_owned());
        }
        // Reject shorthand/numeric IPv4 forms (e.g. `192.168.1` or `2130706433`) that WHATWG URL
        // expands to full IPv4 addresses: require an explicit canonical IP literal in the input.
        let raw_authority_host = extract_raw_authority_host(authority_part);
        let raw_ip_candidate = raw_authority_host
            .trim_start_matches('[')
            .trim_end_matches(']');
        if raw_ip_candidate.parse::<IpAddr>().is_err() {
            return Err(format!(
                "origin_pattern '{raw_authority_host}' is not a valid full IP address"
            ));
        }
        // Reject CIDR / IP-mask patterns like `192.168.1.0/24` or `10.0.0.0/8`.
        if !has_explicit_scheme {
            let path = parsed.path();
            if let Some(prefix) = path.strip_prefix('/') {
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
                return Err(format!(
                    "origin_pattern '{host}' is too broad; specify a full domain (or 'localhost')"
                ));
            }
            let labels: Vec<&str> = host.split('.').collect();
            if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
                return Err(format!("invalid domain '{host}' in origin_pattern"));
            }
            // Reject partial numeric IPs like `192.168.1` or `127.0`.
            if labels
                .last()
                .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()))
            {
                return Err(format!(
                    "origin_pattern '{host}' looks like an incomplete IP address"
                ));
            }
        }
    }

    let explicit_port = parsed.port();
    let required_scheme = if has_explicit_scheme {
        let scheme = parsed.scheme();
        if scheme == "https" || explicit_port.is_some() {
            Some(scheme.to_owned())
        } else {
            None
        }
    } else {
        None
    };

    Ok(ParsedOriginPattern {
        host,
        is_ip,
        required_scheme,
        required_port: explicit_port,
    })
}

fn extract_raw_authority_host(authority: &str) -> &str {
    if let Some(end_bracket) = authority.find(']') {
        &authority[..=end_bracket]
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        host
    } else {
        authority
    }
}

fn normalize_host(raw_host: &str) -> String {
    raw_host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_domain_and_subdomain_matching() {
        assert!(origin_matches_pattern("https://suno.com/login", "suno.com"));
        assert!(origin_matches_pattern(
            "https://app.suno.com/login",
            "suno.com"
        ));
        assert!(origin_matches_pattern(
            "https://auth.app.suno.com/callback",
            "suno.com"
        ));
        assert!(origin_matches_pattern(
            "https://SUNO.COM/sign-in",
            "  *.Suno.Com  "
        ));
        assert!(origin_matches_pattern(
            "https://app.suno.com/dashboard",
            "https://app.suno.com/login"
        ));
        assert!(origin_matches_pattern(
            "https://sub.app.suno.com/",
            "https://app.suno.com/login"
        ));
        assert!(!origin_matches_pattern(
            "https://suno.com/",
            "https://app.suno.com/login"
        ));
    }

    #[test]
    fn rejects_lookalike_domains_and_evil_prefixes() {
        assert!(!origin_matches_pattern(
            "https://evil-suno.com/login",
            "suno.com"
        ));
        assert!(!origin_matches_pattern(
            "https://suno.com.evil.com/login",
            "suno.com"
        ));
        assert!(!origin_matches_pattern(
            "https://notsuno.com/login",
            "suno.com"
        ));
        assert!(!origin_matches_pattern(
            "https://suno.com.attacker.org/",
            "https://suno.com/login"
        ));
    }

    #[test]
    fn rejects_non_http_schemes_and_empty_urls() {
        for bad_url in [
            "",
            "   ",
            "javascript:alert(1)",
            "javascript://suno.com/%0aalert(1)",
            "data:text/html,<h1>suno.com</h1>",
            "file:///Users/test/suno.com/login.html",
            "chrome://settings",
            "chrome-extension://abcdef/popup.html",
            "about:blank",
            "ftp://suno.com/login",
        ] {
            assert!(
                !origin_matches_pattern(bad_url, "suno.com"),
                "must reject page URL '{bad_url}'"
            );
        }
    }

    #[test]
    fn enforces_port_and_scheme_when_explicit() {
        assert!(origin_matches_pattern(
            "http://127.0.0.1:8080/login",
            "http://127.0.0.1:8080"
        ));
        assert!(!origin_matches_pattern(
            "http://127.0.0.1:9090/login",
            "http://127.0.0.1:8080"
        ));
        assert!(!origin_matches_pattern(
            "http://127.0.0.1/login",
            "http://127.0.0.1:8080"
        ));
        assert!(!origin_matches_pattern(
            "https://127.0.0.1:8080/login",
            "http://127.0.0.1:8080"
        ));
        assert!(!origin_matches_pattern(
            "http://suno.com/login",
            "https://suno.com/login"
        ));
        assert!(origin_matches_pattern(
            "http://localhost:3000/login",
            "localhost"
        ));
        assert!(origin_matches_pattern(
            "http://localhost:3000/login",
            "localhost:3000"
        ));
        assert!(!origin_matches_pattern(
            "http://localhost:4000/login",
            "localhost:3000"
        ));
    }

    #[test]
    fn rejects_broad_suffixes_ip_masks_and_invalid_patterns() {
        for bad_pattern in [
            "",
            "   ",
            "com",
            "ru",
            "*.com",
            "*",
            "192.168.1.*",
            "192.168.1.0/24",
            "10.0.0.0/8",
            "*.127.0.0.1",
            "192.168.1",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "suno .com",
            ".suno.com",
        ] {
            assert!(
                validate_origin_pattern(bad_pattern).is_err(),
                "must reject invalid pattern '{bad_pattern}'"
            );
            assert!(
                !origin_matches_pattern("https://suno.com/login", bad_pattern),
                "must not match invalid pattern '{bad_pattern}'"
            );
        }

        // IP addresses must never match via subdomain suffix trick.
        assert!(!origin_matches_pattern(
            "http://evil.127.0.0.1/login",
            "127.0.0.1"
        ));
    }
}
