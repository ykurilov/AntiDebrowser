use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use antidebrowser_core::launcher::Launcher;
use antidebrowser_core::runtime::{extract_chromium_major, resolve_active_runtime};
use antidebrowser_core::store::{Store, StoreError};
use antidebrowser_core::APP_IDENTIFIER;
use tokio_util::sync::CancellationToken;

/// Fallback Chromium major version used when no runtime is installed or version probing fails.
pub const DEFAULT_CHROMIUM_MAJOR: u32 = 136;

/// Shared application state managed by Tauri and passed to IPC commands and lifecycle hooks.
pub struct AppState {
    pub store: Arc<Store>,
    pub launcher: Arc<Launcher>,
    pub data_dir: PathBuf,
    pub cancel_bg: CancellationToken,
    pub closing: AtomicBool,
}

impl AppState {
    /// Initializes SQLite storage and the Chromium profile launcher under `data_dir`.
    pub fn open(data_dir: PathBuf) -> Result<Self, StoreError> {
        std::fs::create_dir_all(&data_dir)?;
        let db_path = data_dir.join("antidebrowser.sqlite");
        let store = Arc::new(Store::open(&db_path)?);
        let launcher = Arc::new(Launcher::new(Arc::clone(&store), data_dir.clone()));

        Ok(Self {
            store,
            launcher,
            data_dir,
            cancel_bg: CancellationToken::new(),
            closing: AtomicBool::new(false),
        })
    }

    /// Returns `data_dir` as a UTF-8 string (lossy fallback for non-UTF-8 OS paths).
    pub fn data_dir_str(&self) -> String {
        self.data_dir.to_string_lossy().into_owned()
    }

    /// Returns `<data_dir>/profiles`.
    pub fn profiles_root(&self) -> PathBuf {
        self.launcher.profiles_root()
    }

    /// Returns `<data_dir>/extensions`.
    pub fn extensions_root(&self) -> PathBuf {
        self.data_dir.join("extensions")
    }

    /// Returns the major version of the currently active Chromium runtime, or [`DEFAULT_CHROMIUM_MAJOR`].
    pub fn active_chromium_major(&self) -> u32 {
        let data_dir_str = self.data_dir_str();
        let settings = match self.store.get_settings(&data_dir_str) {
            Ok(s) => s,
            Err(_) => return DEFAULT_CHROMIUM_MAJOR,
        };
        resolve_active_runtime(&self.data_dir, &settings)
            .ok()
            .and_then(|rt| extract_chromium_major(&rt.version))
            .unwrap_or(DEFAULT_CHROMIUM_MAJOR)
    }

    /// Returns the host machine's logical CPU core count (clamped to at least 1).
    pub fn host_cores(&self) -> u32 {
        host_cores()
    }
}

/// Returns the default persistent application data directory on macOS:
/// `~/Library/Application Support/com.antidebrowser.desktop`.
pub fn default_data_dir() -> PathBuf {
    if let Some(app_support) = dirs::data_dir() {
        return app_support.join(APP_IDENTIFIER);
    }
    if let Some(home) = dirs::home_dir() {
        return home
            .join("Library")
            .join("Application Support")
            .join(APP_IDENTIFIER);
    }
    PathBuf::from(".").join(APP_IDENTIFIER)
}

/// Returns the host machine's logical CPU core count (falling back to 8 if unavailable).
pub fn host_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8)
        .max(1)
}
