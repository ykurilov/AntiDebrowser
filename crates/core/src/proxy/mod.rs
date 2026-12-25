//! Proxy parser, IP canonicalization, strict SOCKS5 client, tokio+rustls loopback relay,
//! honest multi-attempt health checker, and parallel GeoIP resolver.

pub mod check;
pub mod geoip;
pub mod ip;
pub mod relay;
pub mod socks5;
pub mod spec;

pub use check::{check_proxy, parse_egress_body, EgressInfo, ProxyCheckOptions};
pub use geoip::{
    fallback_locale_for_country, lookup_exit_geoip, GeoIpCache, GeoIpEndpoints,
    DEFAULT_GEOIP_CACHE_TTL,
};
pub use ip::{canonical_ip, same_ip};
pub use relay::{
    ProxyRelayHandle, RelayFailureSnapshot, RelayStartError, DEFAULT_UPSTREAM_TIMEOUT,
    MAX_HEAD_BYTES,
};
pub use socks5::{open_socks5_tunnel, open_socks5_udp_associate, Socks5Error};
pub use spec::{
    parse_proxy, proxy_identity_key, proxy_legacy_string, proxy_url, ProxyParseError,
};
