//! AntiDebrowser core library (pure Rust, Chromium-only).

pub mod backup;
pub mod cdp;
pub mod credentials;
pub use credentials::origin_matches_pattern;
pub mod device_catalog;
pub mod extensions;
pub mod fingerprint;
pub mod launcher;
pub mod local_api;
pub mod locale;
pub mod models;
pub use models::*;
pub mod prefs;
pub mod process_macos;
pub mod profile_id;
pub mod proxy;
pub mod runtime;
pub mod session_restore;
pub mod store;
pub mod vault;

/// Application bundle identifier used for macOS App Support directory layout.
pub const APP_IDENTIFIER: &str = "com.antidebrowser.desktop";

/// Crate version string.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lightweight core error type extended by submodules.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Basic health status exposed to the Tauri shell.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CoreHealth {
    pub app_id: String,
    pub version: String,
    pub engine: String,
}

/// Returns basic core metadata to verify linkage between Tauri and `crates/core`.
pub fn health_check() -> CoreHealth {
    CoreHealth {
        app_id: APP_IDENTIFIER.to_string(),
        version: CORE_VERSION.to_string(),
        engine: "chromium".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_reports_chromium_engine() {
        let health = health_check();
        assert_eq!(health.app_id, "com.antidebrowser.desktop");
        assert_eq!(health.engine, "chromium");
        assert!(!health.version.is_empty());
    }
}
