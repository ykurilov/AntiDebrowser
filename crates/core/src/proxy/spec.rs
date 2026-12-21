//! Proxy specification parsing, normalization, deduplication keys, and formatting.

use std::net::Ipv6Addr;

use sha2::{Digest, Sha256};

use crate::models::{ProxyScheme, ProxySpec, RedactedString};
use crate::proxy::ip::parse_ipv4_lenient;

/// Typed errors returned when parsing or validating a proxy specification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyParseError {
    #[error("empty proxy input")]
    EmptyInput,

    #[error("unsupported proxy scheme: {0}")]
    UnsupportedScheme(String),

    #[error("disallowed URL component in proxy: {0}")]
    DisallowedUrlComponent(&'static str),

    /// Carries only a neutral description: the raw credentials must never reach logs or UI.
    #[error("invalid percent-encoding in proxy credentials: {0}")]
    InvalidPercentEncoding(&'static str),

    #[error("invalid proxy host: {0}")]
    InvalidHost(String),

    #[error("invalid proxy port: {0}")]
    InvalidPort(String),

    #[error("invalid proxy format: {0}")]
    InvalidFormat(String),

    #[error("proxy password requires a non-empty username")]
    PasswordWithoutUsername,
}

/// Parses a proxy string in URL or legacy format into a canonical `ProxySpec`.
///
/// Supported formats:
/// - URL: `http://`, `https://`, `socks5://`, `socks://` (mapped to `Socks5`), with optional
///   percent-encoded `user:pass@`. Scheme in URL overrides `default_scheme`.
/// - Legacy: `host:port`, `host:port:user`, `host:port:user:pass` (colons in password preserved).
/// - Bracketed IPv6 legacy: `[2001:db8::1]:1080[:user[:pass]]`.
/// - Unbracketed IPv6 legacy: `2001:db8::1:1080[:user[:pass]]`.
pub fn parse_proxy(
    input: &str,
    default_scheme: Option<ProxyScheme>,
) -> Result<ProxySpec, ProxyParseError> {
    if input.trim().is_empty() {
        return Err(ProxyParseError::EmptyInput);
    }

    let trimmed_start = input.trim_start();
    if let Some((scheme_raw, rest)) = split_url_scheme(trimmed_start) {
        return parse_url_proxy(scheme_raw, rest);
    }

    let scheme = default_scheme.unwrap_or(ProxyScheme::Http);
    parse_legacy_proxy(trimmed_start, scheme)
}

/// Checks for a `scheme://` prefix matching `^[A-Za-z][A-Za-z0-9+.-]*://`.
fn split_url_scheme(input: &str) -> Option<(&str, &str)> {
    let idx = input.find("://")?;
    let scheme = &input[..idx];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some((scheme, &input[idx + 3..]))
}

fn parse_scheme(raw: &str) -> Result<ProxyScheme, ProxyParseError> {
    match raw.to_ascii_lowercase().as_str() {
        "http" => Ok(ProxyScheme::Http),
        "https" => Ok(ProxyScheme::Https),
        "socks5" | "socks" => Ok(ProxyScheme::Socks5),
        other => Err(ProxyParseError::UnsupportedScheme(other.to_string())),
    }
}

fn parse_url_proxy(scheme_raw: &str, rest: &str) -> Result<ProxySpec, ProxyParseError> {
    let scheme = parse_scheme(scheme_raw)?;
    let rest = rest.trim_end();
    if rest.is_empty() {
        return Err(ProxyParseError::InvalidFormat("missing proxy host and port".into()));
    }

    // Separate authority from path / query / fragment according to RFC 3986.
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    if !suffix.is_empty() {
        if suffix.starts_with('?') {
            return Err(ProxyParseError::DisallowedUrlComponent("query"));
        }
        if suffix.starts_with('#') {
            return Err(ProxyParseError::DisallowedUrlComponent("fragment"));
        }
        // Only a bare trailing "/" is permitted.
        if suffix != "/" {
            if let Some(after_slash) = suffix.strip_prefix('/') {
                if after_slash.starts_with('?') {
                    return Err(ProxyParseError::DisallowedUrlComponent("query"));
                }
                if after_slash.starts_with('#') {
                    return Err(ProxyParseError::DisallowedUrlComponent("fragment"));
                }
            }
            return Err(ProxyParseError::DisallowedUrlComponent("path"));
        }
    }

    if authority.is_empty() {
        return Err(ProxyParseError::InvalidFormat("empty URL authority".into()));
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (username, password) = match userinfo {
        Some(raw_userinfo) => {
            let (raw_user, raw_pass) = match raw_userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (raw_userinfo, ""),
            };
            let decoded_user = percent_decode_strict(raw_user)?;
            let decoded_pass = percent_decode_strict(raw_pass)?;
            let trimmed_user = decoded_user.trim().to_string();
            // Password is intentionally NOT trimmed.
            if trimmed_user.is_empty() && !decoded_pass.is_empty() {
                return Err(ProxyParseError::PasswordWithoutUsername);
            }
            (trimmed_user, decoded_pass)
        }
        None => (String::new(), String::new()),
    };

    let (host, port) = parse_url_hostport(hostport)?;

    Ok(ProxySpec {
        scheme,
        host,
        port,
        username,
        password: RedactedString::new(password),
    })
}

fn parse_url_hostport(hostport: &str) -> Result<(String, u16), ProxyParseError> {
    if let Some(after_open) = hostport.strip_prefix('[') {
        let (inside, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| ProxyParseError::InvalidHost("unclosed '[' in IPv6 host".into()))?;
        let v6: Ipv6Addr = inside
            .parse()
            .map_err(|_| ProxyParseError::InvalidHost(format!("brackets only allowed around valid IPv6: [{inside}]")))?;
        let port_raw = after_close
            .strip_prefix(':')
            .ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
        let port = parse_port(port_raw)?;
        return Ok((v6.to_string().to_ascii_lowercase(), port));
    }

    if hostport.contains('[') || hostport.contains(']') {
        return Err(ProxyParseError::InvalidHost(hostport.to_string()));
    }

    let (host_raw, port_raw) = hostport
        .split_once(':')
        .ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;

    if port_raw.contains(':') {
        return Err(ProxyParseError::InvalidHost(
            "IPv6 host in URL must be enclosed in brackets".into(),
        ));
    }

    let host = validate_and_normalize_host(host_raw, false)?;
    let port = parse_port(port_raw)?;
    Ok((host, port))
}

fn parse_legacy_proxy(input: &str, scheme: ProxyScheme) -> Result<ProxySpec, ProxyParseError> {
    // Strip trailing line endings only so trailing spaces in a legacy password are preserved.
    let s = input.trim_end_matches(['\r', '\n']);

    // Reject bare unsupported scheme keywords early with a clear error if needed.
    if matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "direct" | "pac" | "socks4" | "socks5h"
    ) {
        return Err(ProxyParseError::UnsupportedScheme(
            s.trim().to_ascii_lowercase(),
        ));
    }

    // Case 1: Bracketed IPv6 legacy `[2001:db8::1]:1080[:user[:pass]]`
    if let Some(after_open) = s.strip_prefix('[') {
        let (inside, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| ProxyParseError::InvalidHost("unclosed '[' in IPv6 host".into()))?;
        let v6: Ipv6Addr = inside.parse().map_err(|_| {
            ProxyParseError::InvalidHost(format!(
                "brackets only allowed around valid IPv6: [{inside}]"
            ))
        })?;
        let rest = after_close
            .strip_prefix(':')
            .ok_or_else(|| ProxyParseError::InvalidFormat("expected ':' after ']'".into()))?;
        let (port, username, password) = parse_legacy_port_and_auth(rest)?;
        return Ok(ProxySpec {
            scheme,
            host: v6.to_string().to_ascii_lowercase(),
            port,
            username,
            password: RedactedString::new(password),
        });
    }

    if s.contains('[') || s.contains(']') {
        return Err(ProxyParseError::InvalidHost(s.to_string()));
    }

    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return Err(ProxyParseError::InvalidFormat(
            "expected host:port[:user[:pass]]".into(),
        ));
    }

    // Case 2: Unbracketed IPv6 legacy `2001:db8::1:1080[:user[:pass]]`
    // A valid IPv6 address has at least 2 colons (>= 3 parts before port).
    if parts.len() >= 4 {
        if let Some((host, port, username, password)) = try_parse_unbracketed_ipv6(&parts)? {
            return Ok(ProxySpec {
                scheme,
                host,
                port,
                username,
                password: RedactedString::new(password),
            });
        }
    }

    // Case 3: Standard legacy `host:port[:user[:pass]]`
    let host = validate_and_normalize_host(parts[0], false)?;
    let (port_raw, user_raw, pass_raw) = match parts.len() {
        2 => (parts[1].trim_end(), "", ""),
        3 => (parts[1], parts[2], ""),
        _ => (parts[1], parts[2], &s[byte_offset_after_nth_colon(s, 3)..]),
    };

    let port = parse_port(port_raw)?;
    let username = user_raw.trim().to_string();
    let password = pass_raw.to_string();
    if username.is_empty() && !password.is_empty() {
        return Err(ProxyParseError::PasswordWithoutUsername);
    }

    Ok(ProxySpec {
        scheme,
        host,
        port,
        username,
        password: RedactedString::new(password),
    })
}

fn parse_legacy_port_and_auth(rest: &str) -> Result<(u16, String, String), ProxyParseError> {
    let mut split = rest.splitn(3, ':');
    let port_part = split
        .next()
        .ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
    let user_part = split.next();
    let pass_part = split.next();

    let port = match (user_part, pass_part) {
        (None, None) => parse_port(port_part.trim_end())?,
        _ => parse_port(port_part)?,
    };

    let username = user_part.unwrap_or("").trim().to_string();
    let password = pass_part.unwrap_or("").to_string();
    if username.is_empty() && !password.is_empty() {
        return Err(ProxyParseError::PasswordWithoutUsername);
    }

    Ok((port, username, password))
}

fn try_parse_unbracketed_ipv6(
    parts: &[&str],
) -> Result<Option<(String, u16, String, String)>, ProxyParseError> {
    let len = parts.len();
    // Candidate port positions: prefer `len - 3` (user:pass), `len - 1` (host:port),
    // `len - 2` (host:port:user), then earlier positions >= 3 (for passwords containing ':').
    let mut candidates = Vec::with_capacity(len);
    for idx in [len.saturating_sub(3), len - 1, len - 2] {
        if idx >= 3 && idx < len && !candidates.contains(&idx) {
            candidates.push(idx);
        }
    }
    for idx in (3..len).rev() {
        if !candidates.contains(&idx) {
            candidates.push(idx);
        }
    }

    for idx in candidates {
        let port_str = if idx == len - 1 {
            parts[idx].trim_end()
        } else {
            parts[idx]
        };
        let Ok(port) = parse_port(port_str) else {
            continue;
        };
        let candidate_host = parts[..idx].join(":");
        if let Ok(v6) = candidate_host.parse::<Ipv6Addr>() {
            let username = if idx + 1 < len {
                parts[idx + 1].trim().to_string()
            } else {
                String::new()
            };
            let password = if idx + 2 < len {
                parts[idx + 2..].join(":")
            } else {
                String::new()
            };
            if username.is_empty() && !password.is_empty() {
                return Err(ProxyParseError::PasswordWithoutUsername);
            }
            return Ok(Some((v6.to_string().to_ascii_lowercase(), port, username, password)));
        }
    }

    Ok(None)
}

fn byte_offset_after_nth_colon(s: &str, n: usize) -> usize {
    let mut count = 0;
    for (idx, b) in s.bytes().enumerate() {
        if b == b':' {
            count += 1;
            if count == n {
                return idx + 1;
            }
        }
    }
    s.len()
}

fn parse_port(raw: &str) -> Result<u16, ProxyParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyParseError::InvalidPort(raw.to_string()));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| ProxyParseError::InvalidPort(raw.to_string()))?;
    if port == 0 {
        return Err(ProxyParseError::InvalidPort("port must be in 1..=65535".into()));
    }
    Ok(port)
}

fn validate_and_normalize_host(raw: &str, allow_ipv6: bool) -> Result<String, ProxyParseError> {
    if raw.is_empty() {
        return Err(ProxyParseError::InvalidHost("empty host".into()));
    }

    for ch in raw.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, '[' | ']' | '\\' | '/' | '@' | '?' | '#' | '%')
        {
            return Err(ProxyParseError::InvalidHost(format!(
                "forbidden character in host: {raw}"
            )));
        }
    }

    if raw.contains(':') {
        if !allow_ipv6 {
            return Err(ProxyParseError::InvalidHost(raw.to_string()));
        }
        let v6: Ipv6Addr = raw
            .parse()
            .map_err(|_| ProxyParseError::InvalidHost(raw.to_string()))?;
        return Ok(v6.to_string().to_ascii_lowercase());
    }

    if raw.starts_with('.') || raw.contains("..") {
        return Err(ProxyParseError::InvalidHost(raw.to_string()));
    }

    // If all characters are ASCII digits and dots, it must be a valid IPv4 address.
    if raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let v4 = parse_ipv4_lenient(raw)
            .ok_or_else(|| ProxyParseError::InvalidHost(raw.to_string()))?;
        return Ok(v4.to_string());
    }

    Ok(raw.to_string())
}

const INVALID_PERCENT_SEQUENCE: &str = "invalid percent-encoding sequence";

fn percent_decode_strict(input: &str) -> Result<String, ProxyParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProxyParseError::InvalidPercentEncoding(INVALID_PERCENT_SEQUENCE));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| ProxyParseError::InvalidPercentEncoding(INVALID_PERCENT_SEQUENCE))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| ProxyParseError::InvalidPercentEncoding(INVALID_PERCENT_SEQUENCE))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ProxyParseError::InvalidPercentEncoding(INVALID_PERCENT_SEQUENCE))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Computes a deterministic SHA-256 deduplication key for a proxy specification.
///
/// Normalizes host case (and strips IPv6 brackets / canonicalizes IP literals) while
/// incorporating scheme, port, username, and password without exposing plaintext secrets.
pub fn proxy_identity_key(proxy: &ProxySpec) -> String {
    let trimmed_host = proxy.host.trim();
    let unbracketed = trimmed_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed_host);

    let normalized_host = if let Ok(v6) = unbracketed.parse::<Ipv6Addr>() {
        v6.to_string().to_ascii_lowercase()
    } else if let Some(v4) = parse_ipv4_lenient(unbracketed) {
        v4.to_string()
    } else {
        unbracketed.to_ascii_lowercase()
    };

    let tuple = serde_json::json!([
        proxy.scheme.as_str(),
        normalized_host,
        proxy.port,
        proxy.username,
        proxy.password.expose(),
    ]);
    let payload = tuple.to_string();
    let digest = Sha256::digest(payload.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Formats a `ProxySpec` as a legacy string (`host:port` or `host:port:user:pass`)
/// strictly for edit forms or explicit export.
pub fn proxy_legacy_string(proxy: &ProxySpec) -> String {
    let hp = proxy.host_port();
    if !proxy.has_auth() {
        hp
    } else if proxy.password.is_empty() {
        format!("{hp}:{}", proxy.username)
    } else {
        format!("{hp}:{}:{}", proxy.username, proxy.password.expose())
    }
}

/// Formats a `ProxySpec` as a full URL with percent-encoded credentials
/// strictly for internal client use (never for UI lists, logs, or Chromium argv).
pub fn proxy_url(proxy: &ProxySpec) -> String {
    let hp = proxy.host_port();
    if !proxy.has_auth() {
        format!("{}://{hp}", proxy.scheme)
    } else if proxy.password.is_empty() {
        format!(
            "{}://{}@{hp}",
            proxy.scheme,
            percent_encode_userinfo(&proxy.username)
        )
    } else {
        format!(
            "{}://{}:{}@{hp}",
            proxy.scheme,
            percent_encode_userinfo(&proxy.username),
            percent_encode_userinfo(proxy.password.expose())
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_url_schemes_and_percent_decoding() {
        let p = parse_proxy("socks://alice:p%40ss%3Aw0rd%20@203.0.113.10:1080/", Some(ProxyScheme::Http))
            .expect("parse socks url");
        assert_eq!(p.scheme, ProxyScheme::Socks5);
        assert_eq!(p.host, "203.0.113.10");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username, "alice");
        assert_eq!(p.password.expose(), "p@ss:w0rd ");

        let p_http = parse_proxy("HTTP://proxy.example.com:80", Some(ProxyScheme::Socks5))
            .expect("parse http:80 url");
        assert_eq!(p_http.scheme, ProxyScheme::Http);
        assert_eq!(p_http.host, "proxy.example.com");
        assert_eq!(p_http.port, 80);

        let p_https = parse_proxy("https://user@proxy.example.com:443", None)
            .expect("parse https url with user only");
        assert_eq!(p_https.scheme, ProxyScheme::Https);
        assert_eq!(p_https.port, 443);
        assert_eq!(p_https.username, "user");
        assert!(p_https.password.is_empty());

        let p_v6 = parse_proxy("socks5://u:p@[2001:0DB8::1]:1080", None).expect("parse ipv6 url");
        assert_eq!(p_v6.host, "2001:db8::1");
        assert_eq!(p_v6.port, 1080);
    }

    #[test]
    fn rejects_unsupported_schemes_and_url_components() {
        for bad in [
            "socks4://1.2.3.4:1080",
            "socks5h://1.2.3.4:1080",
            "pac://1.2.3.4:8080",
            "direct://1.2.3.4:8080",
            "ftp://1.2.3.4:21",
        ] {
            assert!(
                matches!(parse_proxy(bad, None), Err(ProxyParseError::UnsupportedScheme(_))),
                "expected UnsupportedScheme for {bad}"
            );
        }

        assert!(matches!(
            parse_proxy("http://1.2.3.4:8080/path", None),
            Err(ProxyParseError::DisallowedUrlComponent("path"))
        ));
        assert!(matches!(
            parse_proxy("http://1.2.3.4:8080?a=1", None),
            Err(ProxyParseError::DisallowedUrlComponent("query"))
        ));
        assert!(matches!(
            parse_proxy("http://1.2.3.4:8080/?a=1", None),
            Err(ProxyParseError::DisallowedUrlComponent("query"))
        ));
        assert!(matches!(
            parse_proxy("http://1.2.3.4:8080#frag", None),
            Err(ProxyParseError::DisallowedUrlComponent("fragment"))
        ));
        assert!(matches!(
            parse_proxy("http://user:bad%zz@1.2.3.4:8080", None),
            Err(ProxyParseError::InvalidPercentEncoding(_))
        ));
        let leaked = parse_proxy("http://user:s3cr3tpass%zz@1.2.3.4:8080", None)
            .unwrap_err()
            .to_string();
        assert!(
            !leaked.contains("s3cr3tpass"),
            "percent-encoding error must not echo credentials: {leaked}"
        );
    }

    #[test]
    fn parses_legacy_formats_preserving_colons_and_spaces_in_password() {
        let p1 = parse_proxy("1.2.3.4:8080", None).expect("legacy host:port");
        assert_eq!(p1.scheme, ProxyScheme::Http);
        assert_eq!(p1.host, "1.2.3.4");
        assert_eq!(p1.port, 8080);
        assert!(!p1.has_auth());

        let p2 = parse_proxy(
            "proxy.io:8080:  usr  : p:a:s:s ",
            Some(ProxyScheme::Socks5),
        )
        .expect("legacy with colons and spaces in password");
        assert_eq!(p2.scheme, ProxyScheme::Socks5);
        assert_eq!(p2.host, "proxy.io");
        assert_eq!(p2.port, 8080);
        assert_eq!(p2.username, "usr");
        assert_eq!(p2.password.expose(), " p:a:s:s ");

        let p3 = parse_proxy("[2001:db8::1]:1080:bob:sec:ret:1", Some(ProxyScheme::Socks5))
            .expect("bracketed ipv6 legacy");
        assert_eq!(p3.host, "2001:db8::1");
        assert_eq!(p3.port, 1080);
        assert_eq!(p3.username, "bob");
        assert_eq!(p3.password.expose(), "sec:ret:1");

        let p4 = parse_proxy("2001:db8::1:1080", Some(ProxyScheme::Socks5))
            .expect("unbracketed ipv6 legacy no auth");
        assert_eq!(p4.host, "2001:db8::1");
        assert_eq!(p4.port, 1080);
        assert!(!p4.has_auth());

        let p5 = parse_proxy("2001:db8::1:1080:alice:pa:ss", Some(ProxyScheme::Socks5))
            .expect("unbracketed ipv6 legacy with auth and colons");
        assert_eq!(p5.host, "2001:db8::1");
        assert_eq!(p5.port, 1080);
        assert_eq!(p5.username, "alice");
        assert_eq!(p5.password.expose(), "pa:ss");

        let p6 = parse_proxy("::1:1080", None).expect("unbracketed ::1");
        assert_eq!(p6.host, "::1");
        assert_eq!(p6.port, 1080);
    }

    #[test]
    fn validates_ports_credentials_and_host_characters() {
        assert!(matches!(
            parse_proxy("1.2.3.4:0", None),
            Err(ProxyParseError::InvalidPort(_))
        ));
        assert!(matches!(
            parse_proxy("1.2.3.4:65536", None),
            Err(ProxyParseError::InvalidPort(_))
        ));
        assert!(matches!(
            parse_proxy("1.2.3.4:8080::secret", None),
            Err(ProxyParseError::PasswordWithoutUsername)
        ));
        assert!(matches!(
            parse_proxy("http://:secret@1.2.3.4:8080", None),
            Err(ProxyParseError::PasswordWithoutUsername)
        ));
        assert!(matches!(
            parse_proxy("http://%20:secret@1.2.3.4:8080", None),
            Err(ProxyParseError::PasswordWithoutUsername)
        ));
        assert!(matches!(
            parse_proxy("[not-ipv6]:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad/host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad@host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad?host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad#host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad%host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("bad\x07host:8080", None),
            Err(ProxyParseError::InvalidHost(_))
        ));
        assert!(matches!(
            parse_proxy("http://1.2.3.4", None),
            Err(ProxyParseError::InvalidPort(_))
        ));
    }

    #[test]
    fn identity_key_legacy_url_and_redacted_debug() {
        let a = parse_proxy("http://alice:p%40ss:1@PROXY.EXAMPLE.COM:8080", None).unwrap();
        let b = parse_proxy("proxy.example.com:8080:alice:p@ss:1", Some(ProxyScheme::Http)).unwrap();
        assert_eq!(proxy_identity_key(&a), proxy_identity_key(&b));
        assert_eq!(proxy_identity_key(&a).len(), 64);
        assert!(!proxy_identity_key(&a).contains("p@ss:1"));

        let c = parse_proxy("socks5://alice:p%40ss:1@proxy.example.com:8080", None).unwrap();
        assert_ne!(proxy_identity_key(&a), proxy_identity_key(&c));

        assert_eq!(proxy_legacy_string(&b), "proxy.example.com:8080:alice:p@ss:1");
        let url = proxy_url(&b);
        assert_eq!(url, "http://alice:p%40ss%3A1@proxy.example.com:8080");
        assert_eq!(parse_proxy(&url, None).unwrap(), b);

        // Ensure Debug never leaks the password.
        let dbg = format!("{a:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("p@ss"));
    }
}
