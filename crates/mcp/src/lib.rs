//! Pure-Rust Model Context Protocol (MCP) server for AntiDebrowser.
//! Focus-safe raw CDP automation over stdio JSON-RPC 2.0 (logs strictly to stderr).

pub mod bridge;
pub mod cdp_session;
pub mod protocol;

#[cfg(test)]
pub(crate) mod test_support;
