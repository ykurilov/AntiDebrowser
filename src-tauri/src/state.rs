use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use antidebrowser_core::launcher::Launcher;
use antidebrowser_core::local_api::LocalApiHandle;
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
    pub confirmed_exit: AtomicBool,
    pub local_api: Mutex<Option<LocalApiHandle>>,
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
            confirmed_exit: AtomicBool::new(false),
            local_api: Mutex::new(None),
        })
    }

    /// Starts the authenticated loopback MCP control API and stores its handle in state.
    pub async fn start_local_api(&self, app_version: String) -> std::io::Result<u16> {
        let handle = LocalApiHandle::start(
            Arc::clone(&self.store),
            Arc::clone(&self.launcher),
            self.data_dir.clone(),
            app_version,
        )
        .await?;
        let port = handle.port();
        let previous = {
            let mut guard = self
                .local_api
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.replace(handle)
        };
        if let Some(prev) = previous {
            prev.shutdown().await;
        }
        Ok(port)
    }

    /// Removes and returns the running [`LocalApiHandle`], if present.
    pub fn take_local_api(&self) -> Option<LocalApiHandle> {
        self.local_api
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    /// Gracefully stops the running local control API and removes its descriptor if generation matches.
    pub async fn shutdown_local_api(&self) {
        if let Some(handle) = self.take_local_api() {
            handle.shutdown().await;
        }
    }

    /// Returns the loopback TCP port of the running local control API, if active.
    pub fn local_api_port(&self) -> Option<u16> {
        self.local_api
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(LocalApiHandle::port)
    }

    /// Subscribes to profile mutation events emitted by the local control API, if active.
    pub fn subscribe_profiles_changed(&self) -> Option<tokio::sync::broadcast::Receiver<()>> {
        self.local_api
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(LocalApiHandle::subscribe_profiles_changed)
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
