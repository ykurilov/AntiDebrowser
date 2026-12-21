//! Pure-Rust Model Context Protocol (MCP) server for AntiDebrowser.
//!
//! Design invariants:
//! - Communicates over newline-delimited JSON-RPC 2.0 on stdin/stdout (logs strictly to stderr).
//! - Connects to the running `AntiDebrowser.app` loopback control API via `agent-runtime.json`
//!   with `Authorization: Bearer <nonce>` (and soft-launches `--background` when needed).
//! - Drives Chromium directly over raw CDP (`tokio-tungstenite`) with:
//!   - ZERO calls to `Page.bringToFront` or `Target.activateTarget`,
//!   - ZERO persistent `Emulation.setFocusEmulationEnabled(true)` on idle tabs,
//!   - Scoped, nestable focus emulation strictly around input actions (`click`, `type`, `press_key`),
//!   - Background tab creation (`Target.createTarget { background: true }`),
//!   - Strict ownership tracking so EOF closes ONLY profiles owned by this MCP connection
//!     and NEVER closes `keep_open` or user-opened profiles.

pub mod bridge;
pub mod cdp_session;
pub mod protocol;

#[cfg(test)]
pub(crate) mod test_support;
