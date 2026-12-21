//! IP address canonicalization and equality helpers for bypass detection and IP rotation tracking.

use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) fn strip_brackets(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).map(str::trim).unwrap_or(t)
}

/// Canonicalizes an IPv4 (accepting decimal leading zeros) or IPv6 (RFC 5952 lowercase,
/// collapsing IPv4-mapped `::ffff:a.b.c.d` to IPv4) address string.
pub fn canonical_ip(raw: &str) -> Option<String> {
    let inner = strip_brackets(raw);
    if inner.is_empty() || inner.contains(['[', ']']) {
        return None;
    }
    if let Some(v4) = parse_ipv4_lenient(inner) {
        return Some(v4.to_string());
    }
    let v6 = inner.parse::<Ipv6Addr>().ok()?;
    Some(v6.to_ipv4_mapped().map(|v4| v4.to_string()).unwrap_or_else(|| v6.to_string().to_ascii_lowercase()))
}

pub(crate) fn parse_ipv4_lenient(input: &str) -> Option<Ipv4Addr> {
    let mut parts = input.split('.');
    let oct = |s: &str| -> Option<u8> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let trimmed = s.trim_start_matches('0');
        if trimmed.is_empty() { Some(0) } else { trimmed.parse().ok() }
    };
    let octets = [oct(parts.next()?)?, oct(parts.next()?)?, oct(parts.next()?)?, oct(parts.next()?)?];
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

pub fn same_ip(a: &str, b: &str) -> bool {
    matches!((canonical_ip(a), canonical_ip(b)), (Some(ca), Some(cb)) if ca == cb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ipv4_ipv6_and_checks_equality() {
        for (raw, expected) in [
            ("010.0.0.1", Some("10.0.0.1")),
            ("000.001.002.003", Some("0.1.2.3")),
            ("  192.168.001.050 \n", Some("192.168.1.50")),
            ("[203.0.113.5]", Some("203.0.113.5")),
            ("2001:0DB8:0000:0000:0000:0000:0000:0001", Some("2001:db8::1")),
            ("[2001:DB8::1]", Some("2001:db8::1")),
            ("::ffff:192.0.2.1", Some("192.0.2.1")),
            ("[::FFFF:192.0.2.1]", Some("192.0.2.1")),
            ("::ffff:c000:0201", Some("192.0.2.1")),
            ("", None), ("   ", None), ("256.0.0.1", None), ("1.2.3", None),
            ("1.2.3.4.5", None), ("example.com", None), ("[[::1]]", None), ("1.2.3.+4", None),
        ] {
            assert_eq!(canonical_ip(raw).as_deref(), expected, "input: {raw:?}");
        }
        assert!(same_ip("010.0.0.1", "10.0.0.1") && same_ip("::ffff:192.0.2.1", "192.0.2.1"));
        assert!(same_ip("[2001:0DB8::1]", "2001:db8::1"));
        assert!(!same_ip("192.0.2.1", "192.0.2.2") && !same_ip("not-an-ip", "not-an-ip"));
    }
}
