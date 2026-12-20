//! IP address canonicalization and equality helpers.
//!
//! Used for proxy bypass detection (`exit_ip == direct_ip`) and IP rotation tracking.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Canonicalizes an IPv4 or IPv6 address string.
///
/// - Strips surrounding whitespace and one pair of outer `[...]` brackets.
/// - Normalizes leading zeros in IPv4 octets (`010.0.0.1` -> `10.0.0.1`) as decimal.
/// - Compresses IPv6 addresses to lowercase RFC 5952 form.
/// - Collapses IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1` -> `192.0.2.1`).
///
/// Returns `None` if the input is not a valid IPv4 or IPv6 literal.
pub fn canonical_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let inner = if let Some(stripped) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        stripped.trim()
    } else {
        trimmed
    };

    if inner.is_empty() || inner.contains('[') || inner.contains(']') {
        return None;
    }

    if let Some(v4) = parse_ipv4_lenient(inner) {
        return Some(v4.to_string());
    }

    if let Ok(v6) = inner.parse::<Ipv6Addr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return Some(v4.to_string());
        }
        return Some(v6.to_string().to_ascii_lowercase());
    }

    None
}

/// Parses an IPv4 address accepting decimal leading zeros in octets (`010.0.0.1` -> `10.0.0.1`).
pub(crate) fn parse_ipv4_lenient(input: &str) -> Option<Ipv4Addr> {
    let mut parts = input.split('.');
    let a = parse_decimal_octet(parts.next()?)?;
    let b = parse_decimal_octet(parts.next()?)?;
    let c = parse_decimal_octet(parts.next()?)?;
    let d = parse_decimal_octet(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

fn parse_decimal_octet(octet: &str) -> Option<u8> {
    if octet.is_empty() || !octet.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stripped = octet.trim_start_matches('0');
    if stripped.is_empty() {
        return Some(0);
    }
    stripped.parse::<u8>().ok()
}

/// Returns `true` when both inputs represent the same canonical IP address.
pub fn same_ip(a: &str, b: &str) -> bool {
    matches!((canonical_ip(a), canonical_ip(b)), (Some(ca), Some(cb)) if ca == cb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ipv4_with_leading_zeros_and_brackets() {
        assert_eq!(canonical_ip("010.0.0.1").as_deref(), Some("10.0.0.1"));
        assert_eq!(canonical_ip("000.001.002.003").as_deref(), Some("0.1.2.3"));
        assert_eq!(canonical_ip("  192.168.001.050 \n").as_deref(), Some("192.168.1.50"));
        assert_eq!(canonical_ip("[203.0.113.5]").as_deref(), Some("203.0.113.5"));
    }

    #[test]
    fn canonicalizes_ipv6_rfc5952_and_ipv4_mapped() {
        assert_eq!(
            canonical_ip("2001:0DB8:0000:0000:0000:0000:0000:0001").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(canonical_ip("[2001:DB8::1]").as_deref(), Some("2001:db8::1"));
        assert_eq!(canonical_ip("::ffff:192.0.2.1").as_deref(), Some("192.0.2.1"));
        assert_eq!(canonical_ip("[::FFFF:192.0.2.1]").as_deref(), Some("192.0.2.1"));
        assert_eq!(canonical_ip("::ffff:c000:0201").as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn rejects_invalid_ips() {
        assert_eq!(canonical_ip(""), None);
        assert_eq!(canonical_ip("   "), None);
        assert_eq!(canonical_ip("256.0.0.1"), None);
        assert_eq!(canonical_ip("1.2.3"), None);
        assert_eq!(canonical_ip("1.2.3.4.5"), None);
        assert_eq!(canonical_ip("example.com"), None);
        assert_eq!(canonical_ip("[[::1]]"), None);
        assert_eq!(canonical_ip("1.2.3.+4"), None);
    }

    #[test]
    fn same_ip_handles_equivalent_representations() {
        assert!(same_ip("010.0.0.1", "10.0.0.1"));
        assert!(same_ip("::ffff:192.0.2.1", "192.0.2.1"));
        assert!(same_ip("[2001:0DB8::1]", "2001:db8::1"));
        assert!(!same_ip("192.0.2.1", "192.0.2.2"));
        assert!(!same_ip("not-an-ip", "not-an-ip"));
    }
}
