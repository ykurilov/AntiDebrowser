//! Proxy specification parsing, normalization, deduplication keys, and formatting.

use std::fmt::Write as _;
use std::net::Ipv6Addr;

use sha2::{Digest, Sha256};

use crate::models::{ProxyScheme, ProxySpec, RedactedString};
use crate::proxy::ip::{parse_ipv4_lenient, strip_brackets};

const INVALID_PERCENT_SEQUENCE: &str = "invalid percent-encoding sequence";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyParseError {
    #[error("empty proxy input")]
    EmptyInput,
    #[error("unsupported proxy scheme: {0}")]
    UnsupportedScheme(String),
    #[error("disallowed URL component in proxy: {0}")]
    DisallowedUrlComponent(&'static str),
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

/// Parses a proxy string in URL or legacy (`host:port[:user[:pass]]`, bracketed/unbracketed IPv6) form.
pub fn parse_proxy(input: &str, default_scheme: Option<ProxyScheme>) -> Result<ProxySpec, ProxyParseError> {
    if input.trim().is_empty() {
        return Err(ProxyParseError::EmptyInput);
    }
    let trimmed = input.trim_start();
    if let Some((scheme_raw, rest)) = split_url_scheme(trimmed) {
        return parse_url_proxy(scheme_raw, rest);
    }
    parse_legacy_proxy(trimmed, default_scheme.unwrap_or(ProxyScheme::Http))
}

fn split_url_scheme(input: &str) -> Option<(&str, &str)> {
    let idx = input.find("://")?;
    let scheme = &input[..idx];
    let mut chars = scheme.chars();
    let valid = chars.next()?.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid.then_some((scheme, &input[idx + 3..]))
}

fn build_spec(scheme: ProxyScheme, host: String, port: u16, user_raw: &str, pass_raw: &str) -> Result<ProxySpec, ProxyParseError> {
    let username = user_raw.trim().to_owned();
    let password = pass_raw.to_owned(); // intentionally NOT trimmed
    if username.is_empty() && !password.is_empty() {
        return Err(ProxyParseError::PasswordWithoutUsername);
    }
    let has_password = !password.is_empty();
    Ok(ProxySpec { scheme, host, port, username, password: RedactedString::new(password), has_password })
}

fn parse_bracketed_ipv6(s: &str) -> Result<(String, &str), ProxyParseError> {
    let after_open = s.strip_prefix('[').ok_or_else(|| ProxyParseError::InvalidHost(s.to_owned()))?;
    let (inside, after_close) = after_open
        .split_once(']')
        .ok_or_else(|| ProxyParseError::InvalidHost("unclosed '[' in IPv6 host".into()))?;
    let v6: Ipv6Addr = inside
        .parse()
        .map_err(|_| ProxyParseError::InvalidHost(format!("brackets only allowed around valid IPv6: [{inside}]")))?;
    Ok((v6.to_string().to_ascii_lowercase(), after_close))
}

fn parse_url_proxy(scheme_raw: &str, rest: &str) -> Result<ProxySpec, ProxyParseError> {
    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "http" => ProxyScheme::Http,
        "https" => ProxyScheme::Https,
        "socks5" | "socks" => ProxyScheme::Socks5,
        other => return Err(ProxyParseError::UnsupportedScheme(other.to_owned())),
    };
    let rest = rest.trim_end();
    if rest.is_empty() {
        return Err(ProxyParseError::InvalidFormat("missing proxy host and port".into()));
    }
    let (authority, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    match suffix {
        "" | "/" => {}
        s if s.starts_with('?') || s.starts_with("/?") => return Err(ProxyParseError::DisallowedUrlComponent("query")),
        s if s.starts_with('#') || s.starts_with("/#") => return Err(ProxyParseError::DisallowedUrlComponent("fragment")),
        _ => return Err(ProxyParseError::DisallowedUrlComponent("path")),
    }
    if authority.is_empty() {
        return Err(ProxyParseError::InvalidFormat("empty URL authority".into()));
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (user, pass) = match userinfo {
        Some(raw) => {
            let (u, p) = raw.split_once(':').unwrap_or((raw, ""));
            (percent_decode_strict(u)?, percent_decode_strict(p)?)
        }
        None => (String::new(), String::new()),
    };

    let (host, port) = if hostport.starts_with('[') {
        let (h, after) = parse_bracketed_ipv6(hostport)?;
        let port_raw = after.strip_prefix(':').ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
        (h, parse_port(port_raw)?)
    } else if hostport.contains(['[', ']']) {
        return Err(ProxyParseError::InvalidHost(hostport.to_owned()));
    } else {
        let (h_raw, p_raw) = hostport.split_once(':').ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
        if p_raw.contains(':') {
            return Err(ProxyParseError::InvalidHost("IPv6 host in URL must be enclosed in brackets".into()));
        }
        (validate_and_normalize_host(h_raw)?, parse_port(p_raw)?)
    };
    build_spec(scheme, host, port, &user, &pass)
}

fn parse_legacy_proxy(input: &str, scheme: ProxyScheme) -> Result<ProxySpec, ProxyParseError> {
    let s = input.trim_end_matches(['\r', '\n']);
    let lowered = s.trim().to_ascii_lowercase();
    if matches!(lowered.as_str(), "direct" | "pac" | "socks4" | "socks5h") {
        return Err(ProxyParseError::UnsupportedScheme(lowered));
    }
    if s.starts_with('[') {
        let (host, after) = parse_bracketed_ipv6(s)?;
        let rest = after.strip_prefix(':').ok_or_else(|| ProxyParseError::InvalidFormat("expected ':' after ']'".into()))?;
        if let Some((port_part, auth_part)) = rest.split_once('@') {
            if !port_part.contains(':') {
                let port = parse_port(port_part.trim())?;
                if auth_part.trim().is_empty() {
                    return Err(ProxyParseError::InvalidFormat("missing proxy credentials after '@'".into()));
                }
                let (user, pass) = auth_part.split_once(':').unwrap_or((auth_part, ""));
                return build_spec(scheme, host, port, user, pass);
            }
        }
        let (port, user, pass) = parse_legacy_port_and_auth(rest)?;
        return build_spec(scheme, host, port, user, pass);
    }

    if s.contains('@') {
        // Priority 1: existing `host:port:user[:pass]` where password (or user) contains `@`.
        let mut colon_split = s.splitn(3, ':');
        if let (Some(first), Some(second), Some(_)) = (colon_split.next(), colon_split.next(), colon_split.next()) {
            if !first.contains('@')
                && !second.contains('@')
                && validate_and_normalize_host(first).is_ok()
                && parse_port(second).is_ok()
            {
                let host = validate_and_normalize_host(first)?;
                let (port, user, pass) = parse_legacy_port_and_auth(&s[first.len() + 1..])?;
                return build_spec(scheme, host, port, user, pass);
            }
        }
        if !s.contains(['[', ']']) {
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() >= 4 {
                if let Some((host, port, user, pass)) = try_parse_unbracketed_ipv6(&parts) {
                    return build_spec(scheme, host, port, &user, &pass);
                }
            }
        }

        // Priority 2: `user[:pass]@host:port` (or `user[:pass]@[ipv6]:port`), allowing `@` and `:` in password.
        if let Some((left, right)) = s.rsplit_once('@') {
            if let Ok((host, port)) = parse_host_port_strict(right, true) {
                if left.trim().is_empty() {
                    return Err(ProxyParseError::InvalidFormat("missing proxy credentials before '@'".into()));
                }
                let (user, pass) = left.split_once(':').unwrap_or((left, ""));
                return build_spec(scheme, host, port, user, pass);
            }
        }

        // Priority 3: reverse `host:port@user[:pass]`.
        if let Some((left, right)) = s.split_once('@') {
            if let Ok((host, port)) = parse_host_port_strict(left, false) {
                if right.trim().is_empty() {
                    return Err(ProxyParseError::InvalidFormat("missing proxy credentials after '@'".into()));
                }
                let (user, pass) = right.split_once(':').unwrap_or((right, ""));
                return build_spec(scheme, host, port, user, pass);
            }
        }

        // Sanitized error — never include raw input or credentials in the error message.
        if let Some((_, right)) = s.rsplit_once('@') {
            if matches!(parse_host_port_strict(right, true), Err(ProxyParseError::InvalidPort(_))) {
                return Err(ProxyParseError::InvalidPort("invalid port".into()));
            }
        }
        if let Some((left, _)) = s.split_once('@') {
            if matches!(parse_host_port_strict(left, false), Err(ProxyParseError::InvalidPort(_))) {
                return Err(ProxyParseError::InvalidPort("invalid port".into()));
            }
        }
        return Err(ProxyParseError::InvalidFormat("expected host:port[:user[:pass]] or user[:pass]@host:port".into()));
    }

    if s.contains(['[', ']']) {
        return Err(ProxyParseError::InvalidHost("unexpected brackets in proxy host".into()));
    }

    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return Err(ProxyParseError::InvalidFormat("expected host:port[:user[:pass]]".into()));
    }
    if parts.len() >= 4 {
        if let Some((host, port, user, pass)) = try_parse_unbracketed_ipv6(&parts) {
            return build_spec(scheme, host, port, &user, &pass);
        }
    }
    let host = validate_and_normalize_host(parts[0])?;
    let (port, user, pass) = parse_legacy_port_and_auth(&s[parts[0].len() + 1..])?;
    build_spec(scheme, host, port, user, pass)
}

fn parse_host_port_strict(raw: &str, allow_trailing_slash: bool) -> Result<(String, u16), ProxyParseError> {
    let mut hp = raw.trim();
    if allow_trailing_slash {
        hp = hp.strip_suffix('/').unwrap_or(hp);
    }
    if hp.starts_with('[') {
        let (host, after) = parse_bracketed_ipv6(hp)?;
        let port_raw = after.strip_prefix(':').ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
        Ok((host, parse_port(port_raw)?))
    } else if hp.contains(['[', ']']) {
        Err(ProxyParseError::InvalidHost("unexpected brackets in proxy host".into()))
    } else {
        let (h_raw, p_raw) = hp.split_once(':').ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
        if p_raw.contains(':') {
            return Err(ProxyParseError::InvalidHost("IPv6 host must be enclosed in brackets".into()));
        }
        Ok((validate_and_normalize_host(h_raw)?, parse_port(p_raw)?))
    }
}

fn parse_legacy_port_and_auth(rest: &str) -> Result<(u16, &str, &str), ProxyParseError> {
    let mut split = rest.splitn(3, ':');
    let port_part = split.next().ok_or_else(|| ProxyParseError::InvalidPort("missing port".into()))?;
    let (user_part, pass_part) = (split.next(), split.next());
    let port_clean = if user_part.is_none() && pass_part.is_none() {
        let t = port_part.trim_end();
        t.strip_suffix('/').unwrap_or(t)
    } else {
        port_part
    };
    let port = parse_port(port_clean)?;
    Ok((port, user_part.unwrap_or(""), pass_part.unwrap_or("")))
}

fn try_parse_unbracketed_ipv6(parts: &[&str]) -> Option<(String, u16, String, String)> {
    let len = parts.len();
    let mut cands = Vec::with_capacity(len);
    for idx in [len.saturating_sub(3), len - 1, len - 2].into_iter().chain((3..len).rev()) {
        if idx >= 3 && idx < len && !cands.contains(&idx) {
            cands.push(idx);
        }
    }
    for idx in cands {
        let port_str = if idx == len - 1 { parts[idx].trim_end() } else { parts[idx] };
        let Ok(port) = parse_port(port_str) else { continue };
        if let Ok(v6) = parts[..idx].join(":").parse::<Ipv6Addr>() {
            let user = parts.get(idx + 1).copied().unwrap_or("").to_owned();
            let pass = if idx + 2 < len { parts[idx + 2..].join(":") } else { String::new() };
            return Some((v6.to_string().to_ascii_lowercase(), port, user, pass));
        }
    }
    None
}

fn parse_port(raw: &str) -> Result<u16, ProxyParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyParseError::InvalidPort(raw.to_owned()));
    }
    let port: u16 = raw.parse().map_err(|_| ProxyParseError::InvalidPort(raw.to_owned()))?;
    (port != 0).then_some(port).ok_or_else(|| ProxyParseError::InvalidPort("port must be in 1..=65535".into()))
}

fn validate_and_normalize_host(raw: &str) -> Result<String, ProxyParseError> {
    if raw.is_empty() {
        return Err(ProxyParseError::InvalidHost("empty host".into()));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '[' | ']' | '\\' | '/' | '@' | '?' | '#' | '%')) {
        return Err(ProxyParseError::InvalidHost(format!("forbidden character in host: {raw}")));
    }
    if raw.contains(':') || raw.starts_with('.') || raw.contains("..") {
        return Err(ProxyParseError::InvalidHost(raw.to_owned()));
    }
    if raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return parse_ipv4_lenient(raw)
            .map(|v4| v4.to_string())
            .ok_or_else(|| ProxyParseError::InvalidHost(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

fn percent_decode_strict(input: &str) -> Result<String, ProxyParseError> {
    let err = || ProxyParseError::InvalidPercentEncoding(INVALID_PERCENT_SEQUENCE);
    let b = input.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(err());
            }
            let hi = (b[i + 1] as char).to_digit(16).ok_or_else(err)? as u8;
            let lo = (b[i + 2] as char).to_digit(16).ok_or_else(err)? as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| err())
}

fn percent_encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Computes a deterministic SHA-256 deduplication key for a proxy specification.
pub fn proxy_identity_key(proxy: &ProxySpec) -> String {
    let host = strip_brackets(&proxy.host);
    let normalized = if let Ok(v6) = host.parse::<Ipv6Addr>() {
        v6.to_string().to_ascii_lowercase()
    } else if let Some(v4) = parse_ipv4_lenient(host) {
        v4.to_string()
    } else {
        host.to_ascii_lowercase()
    };
    let payload = serde_json::json!([proxy.scheme.as_str(), normalized, proxy.port, proxy.username, proxy.password.expose()]).to_string();
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(payload.as_bytes()) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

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

pub fn proxy_url(proxy: &ProxySpec) -> String {
    let hp = proxy.host_port();
    if !proxy.has_auth() {
        format!("{}://{hp}", proxy.scheme)
    } else if proxy.password.is_empty() {
        format!("{}://{}@{hp}", proxy.scheme, percent_encode_userinfo(&proxy.username))
    } else {
        format!("{}://{}:{}@{hp}", proxy.scheme, percent_encode_userinfo(&proxy.username), percent_encode_userinfo(proxy.password.expose()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_legacy_ipv6_and_identity() {
        let p = parse_proxy("socks://alice:p%40ss%3Aw0rd%20@203.0.113.10:1080/", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((p.scheme, p.host.as_str(), p.port, p.username.as_str(), p.password.expose()), (ProxyScheme::Socks5, "203.0.113.10", 1080, "alice", "p@ss:w0rd "));
        let p_http = parse_proxy("HTTP://proxy.example.com:80", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((p_http.scheme, p_http.host.as_str(), p_http.port), (ProxyScheme::Http, "proxy.example.com", 80));
        let p_https = parse_proxy("https://user@proxy.example.com:443", None).unwrap();
        assert_eq!((p_https.scheme, p_https.port, p_https.username.as_str(), p_https.password.is_empty()), (ProxyScheme::Https, 443, "user", true));
        assert_eq!(parse_proxy("socks5://u:p@[2001:0DB8::1]:1080", None).unwrap().host, "2001:db8::1");

        let l1 = parse_proxy("1.2.3.4:8080", None).unwrap();
        assert_eq!((l1.scheme, l1.host.as_str(), l1.port, l1.has_auth()), (ProxyScheme::Http, "1.2.3.4", 8080, false));
        let l2 = parse_proxy("proxy.io:8080:  usr  : p:a:s:s ", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((l2.scheme, l2.username.as_str(), l2.password.expose()), (ProxyScheme::Socks5, "usr", " p:a:s:s "));
        let l3 = parse_proxy("[2001:db8::1]:1080:bob:sec:ret:1", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((l3.host.as_str(), l3.port, l3.username.as_str(), l3.password.expose()), ("2001:db8::1", 1080, "bob", "sec:ret:1"));
        assert_eq!(parse_proxy("2001:db8::1:1080", Some(ProxyScheme::Socks5)).unwrap().host, "2001:db8::1");
        let l5 = parse_proxy("2001:db8::1:1080:alice:pa:ss", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((l5.host.as_str(), l5.username.as_str(), l5.password.expose()), ("2001:db8::1", "alice", "pa:ss"));
        assert_eq!(parse_proxy("::1:1080", None).unwrap().host, "::1");

        let a = parse_proxy("http://alice:p%40ss:1@PROXY.EXAMPLE.COM:8080", None).unwrap();
        let b = parse_proxy("proxy.example.com:8080:alice:p@ss:1", Some(ProxyScheme::Http)).unwrap();
        let c = parse_proxy("socks5://alice:p%40ss:1@proxy.example.com:8080", None).unwrap();
        assert_eq!(proxy_identity_key(&a), proxy_identity_key(&b));
        assert!(proxy_identity_key(&a).len() == 64 && !proxy_identity_key(&a).contains("p@ss:1"));
        assert_ne!(proxy_identity_key(&a), proxy_identity_key(&c));
        assert_eq!(proxy_legacy_string(&b), "proxy.example.com:8080:alice:p@ss:1");
        let url = proxy_url(&b);
        assert_eq!(url, "http://alice:p%40ss%3A1@proxy.example.com:8080");
        assert_eq!(parse_proxy(&url, None).unwrap(), b);
        let dbg = format!("{a:?}");
        assert!(dbg.contains("[REDACTED]") && !dbg.contains("p@ss"));
    }

    #[test]
    fn rejects_invalid_schemes_components_ports_auth_and_hosts() {
        for bad in ["socks4://1.2.3.4:1080", "socks5h://1.2.3.4:1080", "pac://1.2.3.4:8080", "direct://1.2.3.4:8080", "ftp://1.2.3.4:21"] {
            assert!(matches!(parse_proxy(bad, None), Err(ProxyParseError::UnsupportedScheme(_))), "{bad}");
        }
        for (url, comp) in [("http://1.2.3.4:8080/path", "path"), ("http://1.2.3.4:8080?a=1", "query"), ("http://1.2.3.4:8080/?a=1", "query"), ("http://1.2.3.4:8080#frag", "fragment")] {
            assert!(matches!(parse_proxy(url, None), Err(ProxyParseError::DisallowedUrlComponent(c)) if c == comp));
        }
        let leaked = parse_proxy("http://user:s3cr3tpass%zz@1.2.3.4:8080", None).unwrap_err();
        assert!(matches!(leaked, ProxyParseError::InvalidPercentEncoding(_)) && !leaked.to_string().contains("s3cr3tpass"));
        for bad in ["1.2.3.4:0", "1.2.3.4:65536", "http://1.2.3.4"] {
            assert!(matches!(parse_proxy(bad, None), Err(ProxyParseError::InvalidPort(_))), "{bad}");
        }
        for bad in ["1.2.3.4:8080::secret", "http://:secret@1.2.3.4:8080", "http://%20:secret@1.2.3.4:8080"] {
            assert!(matches!(parse_proxy(bad, None), Err(ProxyParseError::PasswordWithoutUsername)), "{bad}");
        }
        for bad in ["[not-ipv6]:8080", "bad host:8080", "bad/host:8080", "bad\\host:8080", "bad?host:8080", "bad#host:8080", "bad%host:8080", "bad\x07host:8080"] {
            assert!(matches!(parse_proxy(bad, None), Err(ProxyParseError::InvalidHost(_))), "{bad}");
        }
    }

    #[test]
    fn parses_schemeless_at_formats_without_breaking_legacy_auth() {
        // user:pass@host:port with default scheme
        let p1 = parse_proxy("alice:secret@203.0.113.10:10000", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((p1.scheme, p1.host.as_str(), p1.port, p1.username.as_str(), p1.password.expose()), (ProxyScheme::Http, "203.0.113.10", 10000, "alice", "secret"));

        // user:pass@host:port with trailing slash, spaces, and socks5 default
        let p2 = parse_proxy("  alice:secret@203.0.113.10:10000/  \r\n", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((p2.scheme, p2.host.as_str(), p2.port, p2.username.as_str(), p2.password.expose()), (ProxyScheme::Socks5, "203.0.113.10", 10000, "alice", "secret"));

        // user@host:port (no password)
        let p3 = parse_proxy("alice@203.0.113.10:10000", Some(ProxyScheme::Https)).unwrap();
        assert_eq!((p3.scheme, p3.host.as_str(), p3.port, p3.username.as_str(), p3.password.is_empty()), (ProxyScheme::Https, "203.0.113.10", 10000, "alice", true));

        // user:pass@[ipv6]:port and user@[ipv6]:port
        let p4 = parse_proxy("alice:secret@[2001:0DB8::1]:1080", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((p4.host.as_str(), p4.port, p4.username.as_str(), p4.password.expose()), ("2001:db8::1", 1080, "alice", "secret"));
        let p5 = parse_proxy("bob@[2001:db8::1]:1080/", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((p5.host.as_str(), p5.port, p5.username.as_str(), p5.password.is_empty()), ("2001:db8::1", 1080, "bob", true));

        // password containing '@' and ':'
        let p6 = parse_proxy("alice:p@ss:1@203.0.113.10:10000", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((p6.host.as_str(), p6.port, p6.username.as_str(), p6.password.expose()), ("203.0.113.10", 10000, "alice", "p@ss:1"));

        // numeric user:pass@host:port
        let p7 = parse_proxy("12345:6789@203.0.113.10:10000", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((p7.host.as_str(), p7.port, p7.username.as_str(), p7.password.expose()), ("203.0.113.10", 10000, "12345", "6789"));

        // reverse format: host:port@user:pass and [ipv6]:port@user:pass
        let r1 = parse_proxy("198.51.100.5:8080@bob:sec:ret", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((r1.host.as_str(), r1.port, r1.username.as_str(), r1.password.expose()), ("198.51.100.5", 8080, "bob", "sec:ret"));
        let r2 = parse_proxy("198.51.100.5:8080@bob", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((r2.host.as_str(), r2.port, r2.username.as_str(), r2.password.is_empty()), ("198.51.100.5", 8080, "bob", true));
        let r3 = parse_proxy("[2001:0DB8::1]:1080@alice:sec:ret", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((r3.host.as_str(), r3.port, r3.username.as_str(), r3.password.expose()), ("2001:db8::1", 1080, "alice", "sec:ret"));

        // password preserves spaces
        let ps = parse_proxy("alice: p@ss @203.0.113.10:10000", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((ps.username.as_str(), ps.password.expose()), ("alice", " p@ss "));

        // legacy host:port:user:pass with '@' in password MUST remain intact
        let legacy = parse_proxy("proxy.example.com:8080:alice:p@ss:1", Some(ProxyScheme::Http)).unwrap();
        assert_eq!((legacy.host.as_str(), legacy.port, legacy.username.as_str(), legacy.password.expose()), ("proxy.example.com", 8080, "alice", "p@ss:1"));
        let legacy_v6 = parse_proxy("[2001:db8::1]:1080:bob:p@ss:1", Some(ProxyScheme::Socks5)).unwrap();
        assert_eq!((legacy_v6.host.as_str(), legacy_v6.port, legacy_v6.username.as_str(), legacy_v6.password.expose()), ("2001:db8::1", 1080, "bob", "p@ss:1"));

        // PasswordWithoutUsername
        assert!(matches!(parse_proxy(":secret@203.0.113.10:10000", None), Err(ProxyParseError::PasswordWithoutUsername)));
        assert!(matches!(parse_proxy("203.0.113.10:10000@:secret", None), Err(ProxyParseError::PasswordWithoutUsername)));
        assert!(matches!(parse_proxy("[2001:db8::1]:1080@:secret", None), Err(ProxyParseError::PasswordWithoutUsername)));

        // Errors must never leak password
        for bad in [
            "alice:topsecretpw@203.0.113.10:0",
            "alice:topsecretpw@203.0.113.10:99999",
            "alice:topsecretpw@bad host:8080",
            "alice:topsecretpw@[not-ipv6]:8080",
            "203.0.113.10:99999@alice:topsecretpw",
            "203.0.113.10:0@alice:topsecretpw",
            "@203.0.113.10:10000",
            "203.0.113.10:10000@",
        ] {
            let err = parse_proxy(bad, None).unwrap_err();
            assert!(!err.to_string().contains("topsecretpw"), "leaked password for {bad}: {err}");
        }
    }
}
