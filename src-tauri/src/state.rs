use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};

use antidebrowser_core::launcher::Launcher;
use antidebrowser_core::local_api::LocalApiHandle;
use antidebrowser_core::profile_id::{validate_profile_id, ProfileIdError};
use antidebrowser_core::runtime::{extract_chromium_major, resolve_active_runtime};
use antidebrowser_core::store::{Store, StoreError};
use antidebrowser_core::APP_IDENTIFIER;
use tokio_util::sync::CancellationToken;

/// Fallback Chromium major version when no runtime is installed or version probing fails.
pub const DEFAULT_CHROMIUM_MAJOR: u32 = 136;

/// Shared application state managed by Tauri and passed to IPC commands and lifecycle hooks.
pub struct AppState {
    pub store: Arc<Store>,
    pub launcher: Arc<Launcher>,
    pub data_dir: PathBuf,
    pub cancel_bg: CancellationToken,
    pub closing: AtomicBool,
    pub confirmed_exit: AtomicBool,
    pub updating: AtomicBool,
    pub local_api: Mutex<Option<LocalApiHandle>>,
    pub cached_update: tokio::sync::Mutex<Option<(std::time::Instant, tauri_plugin_updater::Update)>>,
}

impl AppState {
    pub fn open(data_dir: PathBuf) -> Result<Self, StoreError> {
        std::fs::create_dir_all(&data_dir)?;
        let store = Arc::new(Store::open(&data_dir.join("antidebrowser.sqlite"))?);
        reconcile_purging_backups(&data_dir, &store);
        let launcher = Arc::new(Launcher::new(Arc::clone(&store), data_dir.clone()));

        Ok(Self {
            store,
            launcher,
            data_dir,
            cancel_bg: CancellationToken::new(),
            closing: AtomicBool::new(false),
            confirmed_exit: AtomicBool::new(false),
            updating: AtomicBool::new(false),
            local_api: Mutex::new(None),
            cached_update: tokio::sync::Mutex::new(None),
        })
    }

    fn lock_local_api(&self) -> MutexGuard<'_, Option<LocalApiHandle>> {
        self.local_api.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub async fn start_local_api(&self, app_version: String) -> std::io::Result<u16> {
        let handle = LocalApiHandle::start(
            Arc::clone(&self.store),
            Arc::clone(&self.launcher),
            self.data_dir.clone(),
            app_version,
        )
        .await?;
        let port = handle.port();
        let previous = self.lock_local_api().replace(handle);
        if let Some(prev) = previous {
            prev.shutdown().await;
        }
        Ok(port)
    }

    pub fn take_local_api(&self) -> Option<LocalApiHandle> {
        self.lock_local_api().take()
    }

    pub async fn shutdown_local_api(&self) {
        if let Some(handle) = self.take_local_api() {
            handle.shutdown().await;
        }
    }

    pub fn local_api_port(&self) -> Option<u16> {
        self.lock_local_api().as_ref().map(LocalApiHandle::port)
    }

    pub fn subscribe_profiles_changed(&self) -> Option<tokio::sync::broadcast::Receiver<()>> {
        self.lock_local_api()
            .as_ref()
            .map(LocalApiHandle::subscribe_profiles_changed)
    }

    pub fn data_dir_str(&self) -> String {
        self.data_dir.to_string_lossy().into_owned()
    }

    pub fn profiles_root(&self) -> PathBuf {
        self.launcher.profiles_root()
    }

    pub fn extensions_root(&self) -> PathBuf {
        self.data_dir.join("extensions")
    }

    pub fn active_chromium_major(&self) -> u32 {
        let Ok(settings) = self.store.get_settings(&self.data_dir_str()) else {
            return DEFAULT_CHROMIUM_MAJOR;
        };
        resolve_active_runtime(&self.data_dir, &settings)
            .ok()
            .and_then(|rt| extract_chromium_major(&rt.version))
            .unwrap_or(DEFAULT_CHROMIUM_MAJOR)
    }

    pub fn host_cores(&self) -> u32 {
        host_cores()
    }
}

/// Default persistent application data directory (`~/Library/Application Support/com.antidebrowser.desktop` on macOS,
/// `%APPDATA%\com.antidebrowser.desktop` on Windows).
pub fn default_data_dir() -> PathBuf {
    if let Some(app_support) = dirs::data_dir() {
        return app_support.join(APP_IDENTIFIER);
    }
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "windows")]
        return home.join("AppData").join("Roaming").join(APP_IDENTIFIER);
        #[cfg(not(target_os = "windows"))]
        return home.join("Library/Application Support").join(APP_IDENTIFIER);
    }
    PathBuf::from(".").join(APP_IDENTIFIER)
}

fn parse_purging_backup_dir_name(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(".purging-")?;
    if rest.len() <= 33 {
        return None;
    }
    let split_at = rest.len() - 33;
    if !rest.is_char_boundary(split_at) {
        return None;
    }
    let (pid, suffix) = rest.split_at(split_at);
    let hex = suffix.strip_prefix('-')?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match validate_profile_id(pid) {
        Ok(()) | Err(ProfileIdError::ReservedId(_)) => {}
        Err(_) => return None,
    }
    let mut comps = Path::new(pid).components();
    if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
        return None;
    }
    Some(pid)
}

/// Reconciles leftover `backups/.purging-<pid>-<32_hex>` quarantine directories on startup:
/// - If `<pid>` still exists in DB (crash before DB purge) and `backups/<pid>` is absent,
///   moves the quarantined backups back to `backups/<pid>`.
/// - If `<pid>` is gone from DB (crash/busy-file after DB purge), deletes the orphaned directory.
/// Errors are logged and never abort application startup.
pub fn reconcile_purging_backups(data_dir: &Path, store: &Store) {
    let backups_root = data_dir.join("backups");
    if !backups_root.is_dir() {
        return;
    }
    let canon_root = match std::fs::canonicalize(&backups_root) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(path = %backups_root.display(), error = %err, "Failed to canonicalize backups root during startup reconciliation");
            return;
        }
    };
    let entries = match std::fs::read_dir(&canon_root) {
        Ok(rd) => rd,
        Err(err) => {
            tracing::warn!(path = %canon_root.display(), error = %err, "Failed to read backups directory during startup reconciliation");
            return;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to inspect backups entry during startup reconciliation");
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Some(pid) = parse_purging_backup_dir_name(name_str) else {
            continue;
        };
        let quarantine = entry.path();
        match entry.file_type() {
            Ok(ft) if ft.is_symlink() => {
                tracing::warn!(path = %quarantine.display(), "Skipping symlinked .purging-* entry during startup reconciliation");
                continue;
            }
            Err(err) => {
                tracing::warn!(path = %quarantine.display(), error = %err, "Failed to stat .purging-* entry during startup reconciliation");
                continue;
            }
            Ok(_) => {}
        }

        match store.get_profile_lenient(pid) {
            Ok(Some(_)) => {
                let target = canon_root.join(pid);
                if target.parent() != Some(canon_root.as_path()) || !target.starts_with(&canon_root) {
                    continue;
                }
                if std::fs::symlink_metadata(&target).is_err() {
                    match std::fs::rename(&quarantine, &target) {
                        Ok(()) => {
                            tracing::warn!(
                                profile_id = %pid,
                                from = %quarantine.display(),
                                to = %target.display(),
                                "Restored quarantined profile backups after interrupted purge"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                profile_id = %pid,
                                from = %quarantine.display(),
                                to = %target.display(),
                                error = %err,
                                "Failed to restore quarantined profile backups on startup"
                            );
                        }
                    }
                } else {
                    tracing::warn!(
                        profile_id = %pid,
                        quarantine = %quarantine.display(),
                        target = %target.display(),
                        "Skipped restoring quarantined backups because live backups directory already exists"
                    );
                }
            }
            Ok(None) => {
                if let Err(err) = std::fs::remove_dir_all(&quarantine) {
                    tracing::warn!(
                        profile_id = %pid,
                        path = %quarantine.display(),
                        error = %err,
                        "Failed to remove orphaned quarantined profile backups on startup"
                    );
                } else {
                    tracing::info!(
                        profile_id = %pid,
                        path = %quarantine.display(),
                        "Removed orphaned quarantined profile backups on startup"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    profile_id = %pid,
                    path = %quarantine.display(),
                    error = %err,
                    "Failed to check profile existence during startup backup reconciliation"
                );
            }
        }
    }
}

pub fn host_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8)
        .max(1)
}
