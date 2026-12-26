use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use antidebrowser_core::backup::{
    self, BackupError, BackupKind, ProfileBackupInfo, RestoreBackupResult,
};
use antidebrowser_core::extensions::{
    compute_extension_id_from_dir_path, install_extension_from_archive,
    install_extension_from_dir, install_extension_from_webstore as core_install_webstore,
    manifest_has_key, parse_webstore_extension_id, ExtensionError,
};
use antidebrowser_core::fingerprint::regenerate_fingerprint_with_seed;
use antidebrowser_core::launcher::{CloseOutcome, LaunchOptions, LaunchOutcome, LauncherError};
use antidebrowser_core::local_api::runtime_descriptor_path;
use antidebrowser_core::locale;
use antidebrowser_core::models::{
    AppSettings, AppSettingsPatch, CloneMode, CredentialCreateInput, CredentialSummary,
    CredentialUpdateInput, DeleteSavedProxyResult, ExtensionRecord, FingerprintConfig,
    FingerprintVerdict, GroupRecord, ObservedFingerprint, PlatformOs, Profile, ProfileCreateInput,
    ProfileRuntimeView, ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec,
    RedactedString, RuntimeInfo, SavedProxyCreateInput, SavedProxyReveal, SavedProxyUpdateInput,
    SavedProxyView,
};
use antidebrowser_core::process_macos::canonicalize_or_abs;
use antidebrowser_core::proxy::{self, ProxyCheckOptions, ProxyParseError};
use antidebrowser_core::runtime::{
    discover_runtimes, download_chrome_for_testing, download_patched_chromium,
    validate_custom_runtime_path, RuntimeError,
};
use antidebrowser_core::store::{ProfileListFilter, StoreError};
use antidebrowser_core::{health_check, CoreHealth};
use serde::{Deserialize, Serialize, Serializer};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::UpdaterExt;

use crate::mcp_installer::{self, McpClientInstallStatus};
use crate::state::{host_cores, AppState};

pub const MCP_TOOLS_COUNT: usize = 29;

#[cfg(target_os = "macos")]
pub const DEFAULT_MACOS_MCP_BINARY_PATH: &str =
    "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";

#[cfg(target_os = "macos")]
pub const FALLBACK_MCP_BINARY_PATH: &str = DEFAULT_MACOS_MCP_BINARY_PATH;

#[cfg(target_os = "windows")]
pub const MCP_BINARY_NAME: &str = "antidebrowser-mcp.exe";
#[cfg(not(target_os = "windows"))]
pub const MCP_BINARY_NAME: &str = "antidebrowser-mcp";

/// IPC error serialized as a plain human-readable string for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError(String);

impl CommandError {
    pub fn msg(message: impl Into<String>) -> Self { Self(message.into()) }
    pub fn into_string(self) -> String { self.0 }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

impl Serialize for CommandError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&self.0) }
}

impl From<StoreError> for CommandError {
    fn from(err: StoreError) -> Self {
        Self(match err {
            StoreError::ProfileBusy(id) => format!("Сначала остановите профиль '{id}': он сейчас запущен или завершает работу"),
            StoreError::ProfileTrashed(id) => format!("Профиль '{id}' находится в корзине. Сначала восстановите его"),
            StoreError::NotTrashed(_) => "Профиль уже восстановлен из корзины".into(),
            StoreError::GroupHasChildren(n) => format!("Нельзя удалить группу '{n}', пока в ней есть подгруппы"),
            StoreError::NotFound(w) => format!("Запись не найдена: {w}"),
            StoreError::AlreadyExists(id) => format!("Профиль с ID '{id}' уже существует"),
            StoreError::InvalidInput(r) => format!("Некорректные данные: {r}"),
            StoreError::ProfileId(e) => format!("Некорректный ID профиля: {e}"),
            other => other.to_string(),
        })
    }
}

impl From<LauncherError> for CommandError {
    fn from(err: LauncherError) -> Self {
        match err {
            LauncherError::Store(e) => Self::from(e),
            LauncherError::Runtime(e) => Self::from(e),
            LauncherError::ProfileNotFound(id) => Self(format!("Профиль '{id}' не найден")),
            LauncherError::ProfileTrashed(id) => Self(format!("Профиль '{id}' находится в корзине и не может быть запущен")),
            LauncherError::ProxyQuarantined { profile_id, reason } => Self(format!(
                "Запуск профиля '{profile_id}' заблокирован из-за ошибки прокси: {reason}. Исправьте или очистите прокси"
            )),
            LauncherError::NoFreeDebugPort => Self("Нет свободного локального порта отладки CDP (9333–9999)".into()),
            LauncherError::NotRunning(id) => Self(format!("Профиль '{id}' сейчас не запущен")),
            other => Self(other.to_string()),
        }
    }
}

impl From<RuntimeError> for CommandError {
    fn from(err: RuntimeError) -> Self {
        Self(match err {
            RuntimeError::NoRuntimeAvailable => {
                "Не найден движок Chromium. Установите Chrome for Testing в настройках или укажите путь к бинарнику".into()
            }
            RuntimeError::InvalidBinary(detail) => {
                format!("Выбранный путь не является подходящим движком Chromium: {detail}")
            }
            other => other.to_string(),
        })
    }
}

impl From<ExtensionError> for CommandError {
    fn from(err: ExtensionError) -> Self {
        Self(match err {
            ExtensionError::InvalidWebStoreInput(d) => format!("Некорректная ссылка или ID Chrome Web Store: {d}"),
            ExtensionError::WebStoreNotFound => "Расширение не найдено в Chrome Web Store или недоступно для скачивания".into(),
            ExtensionError::WebStoreDownloadFailed(d) => format!("Не удалось скачать расширение из Chrome Web Store: {d}"),
            ExtensionError::ExtensionIdMismatch { expected, actual } => {
                format!("Подпись CRX не совпадает с запрошенным расширением (ожидался {expected}, получен {actual})")
            }
            other => format!("Ошибка установки расширения: {other}"),
        })
    }
}

impl From<ProxyParseError> for CommandError {
    fn from(err: ProxyParseError) -> Self {
        Self(match err {
            ProxyParseError::EmptyInput => "Введите адрес прокси".into(),
            ProxyParseError::UnsupportedScheme(s) => format!("Неподдерживаемый протокол прокси '{s}' (допустимы http, https, socks5)"),
            ProxyParseError::PasswordWithoutUsername => "Для пароля прокси необходимо указать логин".into(),
            other => format!("Некорректный формат прокси: {other}"),
        })
    }
}

impl From<std::io::Error> for CommandError {
    fn from(err: std::io::Error) -> Self { Self(format!("Ошибка файловой системы: {err}")) }
}

impl From<BackupError> for CommandError {
    fn from(err: BackupError) -> Self {
        Self(match err {
            BackupError::ProfileId(e) => format!("Некорректный ID профиля: {e}"),
            BackupError::InvalidBackupId(id) => format!("Некорректный ID снимка '{id}'"),
            BackupError::NotFound(id) => format!("Снимок '{id}' не найден"),
            BackupError::EmptyProfile(_) => "У профиля ещё нет сохранённых данных для снимка — сначала откройте его хотя бы один раз".into(),
            BackupError::CorruptManifest(d) => format!("Повреждён манифест снимка: {d}"),
            BackupError::Sqlite(d) => format!("Ошибка резервного копирования базы SQLite: {d}"),
            BackupError::FileLocked(_) => "Файл занят запущенным браузером — закройте профиль перед снимком".into(),
            BackupError::Io(e) => format!("Ошибка файловой системы при работе со снимком: {e}"),
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub ok: bool,
    pub app_name: String,
    pub core: CoreHealth,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapPayload {
    pub profiles: Vec<Profile>,
    pub runtime_views: Vec<ProfileRuntimeView>,
    pub groups: Vec<GroupRecord>,
    pub extensions: Vec<ExtensionRecord>,
    pub saved_proxies: Vec<SavedProxyView>,
    pub runtimes: Vec<RuntimeInfo>,
    pub active_runtime: Option<RuntimeInfo>,
    pub settings: AppSettings,
    pub core: CoreHealth,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SavedProxyCreateCommandInput {
    pub name: String,
    #[serde(default)]
    pub proxy_input: Option<String>,
    #[serde(default)]
    pub default_scheme: Option<ProxyScheme>,
    #[serde(default)]
    pub spec: Option<ProxySpec>,
    #[serde(default)]
    pub scheme: Option<ProxyScheme>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SavedProxyUpdateCommandInput {
    pub name: Option<String>,
    pub proxy_input: Option<String>,
    pub default_scheme: Option<ProxyScheme>,
    pub spec: Option<ProxySpec>,
    pub scheme: Option<ProxyScheme>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub keep_existing_password: Option<bool>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FingerprintAttestationPayload {
    pub observed: ObservedFingerprint,
    pub verdict: FingerprintVerdict,
    pub profile: Profile,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyCheckCommandResponse {
    #[serde(flatten)]
    pub result: ProxyCheckResult,
    pub persisted: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct McpStatusPayload {
    pub ready: bool,
    pub port: Option<u16>,
    pub binary_path: String,
    pub runtime_file: String,
    pub tools_count: usize,
    pub config_json: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub available: bool,
    pub current_version: String,
    pub version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterStage {
    Downloading,
    ClosingProfiles,
    Installing,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdaterProgressEvent {
    pub stage: UpdaterStage,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

pub(crate) struct UpdatingGuard<'a>(&'a AtomicBool);

impl<'a> UpdatingGuard<'a> {
    pub(crate) fn try_acquire(flag: &'a AtomicBool) -> Result<Self, CommandError> {
        if flag
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CommandError::msg("Обновление уже выполняется"));
        }
        Ok(Self(flag))
    }
}

impl Drop for UpdatingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// ============================================================================
// Service Helpers (shared by Tauri commands and unit tests)
// ============================================================================

async fn scan_runtimes(data_dir: PathBuf, custom: Option<String>) -> Result<Vec<RuntimeInfo>, CommandError> {
    tokio::task::spawn_blocking(move || discover_runtimes(&data_dir, custom.as_deref()))
        .await
        .map_err(|e| CommandError::msg(format!("Не удалось просканировать движки Chromium: {e}")))
}

async fn emit_keep_open(app: &AppHandle, state: &AppState, profile_id: &str, keep_open: bool) {
    if let Some(mut view) = state.launcher.runtime_view(profile_id).await {
        view.keep_open = keep_open;
        let _ = app.emit("profile:status", view);
    }
}

pub(crate) async fn get_bootstrap_impl(state: &AppState) -> Result<BootstrapPayload, CommandError> {
    let profiles = state
        .store
        .list_profiles(&ProfileListFilter { include_trashed: true, ..Default::default() })?
        .into_iter()
        .map(|p| p.redacted_for_ui())
        .collect();
    let runtime_views = state.launcher.runtime_views().await;
    let groups = state.store.list_groups()?;
    let extensions = list_extensions_reconciled(state)?;
    let saved_proxies = state.store.list_saved_proxies()?;
    let settings = state.store.get_settings(&state.data_dir_str())?;
    let runtimes = scan_runtimes(state.data_dir.clone(), settings.custom_chromium_path.clone()).await?;
    let active_runtime = settings
        .active_runtime_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        .and_then(|id| runtimes.iter().find(|r| r.id == id))
        .or_else(|| runtimes.first())
        .cloned();
    Ok(BootstrapPayload { profiles, runtime_views, groups, extensions, saved_proxies, runtimes, active_runtime, settings, core: health_check() })
}

pub(crate) async fn update_profile_impl(
    state: &AppState,
    profile_id: &str,
    mut patch: ProfileUpdateInput,
) -> Result<Profile, CommandError> {
    let _guard = if patch.extensions.is_some() {
        Some(state.launcher.get_profile_lock(profile_id).lock_owned().await)
    } else {
        None
    };
    if let Some(ref mut incoming) = patch.proxy {
        if incoming.password.is_empty() && incoming.has_password {
            match state.store.get_profile(profile_id) {
                Ok(Some(existing_prof)) => {
                    if let Some(existing) = existing_prof.proxy {
                        if existing.host == incoming.host
                            && existing.port == incoming.port
                            && existing.username == incoming.username
                            && !existing.password.is_empty()
                        {
                            incoming.password = existing.password;
                            incoming.has_password = true;
                        }
                    }
                }
                Ok(None) | Err(StoreError::Vault(_)) => {}
                Err(err) => return Err(CommandError::from(err)),
            }
        }
    }
    Ok(state.store.update_profile(profile_id, patch)?.redacted_for_ui())
}

pub(crate) async fn trash_profile_impl(state: &AppState, profile_id: &str) -> Result<Profile, CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    if state.launcher.is_profile_busy(profile_id).await {
        return Err(CommandError::msg("Сначала остановите профиль перед перемещением в корзину"));
    }
    Ok(state.store.trash_profile(profile_id)?.redacted_for_ui())
}

pub(crate) async fn restore_profile_impl(state: &AppState, profile_id: &str) -> Result<Profile, CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    Ok(state.store.restore_profile(profile_id)?.redacted_for_ui())
}

pub(crate) async fn purge_profile_impl(state: &AppState, profile_id: &str) -> Result<(), CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    state.launcher.wait_for_cache_clear(profile_id).await;
    let busy = state.launcher.is_profile_busy(profile_id).await;
    if busy {
        return Err(CommandError::from(StoreError::ProfileBusy(profile_id.to_owned())));
    }
    let Some(profile) = state.store.get_profile_lenient(profile_id)? else {
        return Err(CommandError::from(StoreError::NotFound(profile_id.to_owned())));
    };
    if profile.trashed_at <= 0 {
        return Err(CommandError::from(StoreError::NotTrashed(profile_id.to_owned())));
    }
    let backups_root = state.data_dir.join("backups");
    let pid = profile_id.to_owned();
    let quarantine_paths: Option<(PathBuf, PathBuf)> =
        tokio::task::spawn_blocking(move || -> Result<Option<(PathBuf, PathBuf)>, String> {
            match antidebrowser_core::profile_id::validate_profile_id(&pid) {
                Ok(()) | Err(antidebrowser_core::profile_id::ProfileIdError::ReservedId(_)) => {}
                Err(e) => return Err(format!("Не удалось удалить снимки профиля: {e}")),
            }
            let mut comps = Path::new(&pid).components();
            if !matches!((comps.next(), comps.next()), (Some(std::path::Component::Normal(_)), None)) {
                return Err(format!("Не удалось удалить снимки профиля: некорректный ID '{pid}'"));
            }
            if !backups_root.exists() {
                return Ok(None);
            }
            let canon_root = std::fs::canonicalize(&backups_root)
                .map_err(|e| format!("Не удалось удалить снимки профиля: {e}"))?;
            let orig = canon_root.join(&pid);
            let meta = match std::fs::symlink_metadata(&orig) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(format!("Не удалось удалить снимки профиля: {err}")),
            };
            let resolved = match std::fs::canonicalize(&orig) {
                Ok(p) => p,
                Err(_) if meta.file_type().is_symlink() => {
                    return Err("Не удалось удалить снимки профиля: путь выходит за пределы папки снимков".into());
                }
                Err(err) => return Err(format!("Не удалось удалить снимки профиля: {err}")),
            };
            if orig.parent() != Some(canon_root.as_path())
                || !resolved.starts_with(&canon_root)
                || resolved == canon_root
            {
                return Err("Не удалось удалить снимки профиля: путь выходит за пределы папки снимков".into());
            }
            let quarantine =
                canon_root.join(format!(".purging-{pid}-{}", uuid::Uuid::new_v4().simple()));
            std::fs::rename(&orig, &quarantine)
                .map_err(|e| format!("Не удалось удалить снимки профиля: {e}"))?;
            let probe = quarantine.join(format!(".purge-probe-{}", uuid::Uuid::new_v4().simple()));
            let probe_res =
                std::fs::File::create(&probe).and_then(|_| std::fs::remove_file(&probe));
            if let Err(err) = probe_res {
                let _ = std::fs::rename(&quarantine, &orig);
                return Err(format!("Не удалось удалить снимки профиля: {err}"));
            }
            Ok(Some((orig, quarantine)))
        })
        .await
        .map_err(|e| CommandError::msg(format!("Сбой удаления снимков профиля: {e}")))?
        .map_err(CommandError::msg)?;

    if let Err(err) = state.store.purge_trashed_profile(profile_id, &state.profiles_root(), busy) {
        if let Some((orig, quarantine)) = quarantine_paths {
            let _ = tokio::task::spawn_blocking(move || std::fs::rename(&quarantine, &orig)).await;
        }
        return Err(CommandError::from(err));
    }

    if let Some((_orig, quarantine)) = quarantine_paths {
        let remove_res = tokio::task::spawn_blocking({
            let q = quarantine.clone();
            move || std::fs::remove_dir_all(&q)
        })
        .await;
        let needs_retry = match remove_res {
            Ok(Ok(())) => false,
            Ok(Err(err)) => {
                tracing::warn!(
                    profile_id = %profile_id,
                    path = %quarantine.display(),
                    error = %err,
                    "Profile purged from DB, but immediate removal of quarantined backups failed; scheduling background retry"
                );
                true
            }
            Err(join_err) => {
                tracing::warn!(
                    profile_id = %profile_id,
                    path = %quarantine.display(),
                    error = %join_err,
                    "Profile purged from DB, but backup cleanup task failed; scheduling background retry"
                );
                true
            }
        };
        if needs_retry {
            let pid_log = profile_id.to_owned();
            tokio::spawn(async move {
                const RETRY_DELAYS_MS: [u64; 4] = [200, 500, 1500, 3000];
                for (idx, delay_ms) in RETRY_DELAYS_MS.iter().enumerate() {
                    tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
                    if !quarantine.exists() {
                        return;
                    }
                    let q = quarantine.clone();
                    match tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&q)).await {
                        Ok(Ok(())) => {
                            tracing::info!(
                                profile_id = %pid_log,
                                attempt = idx + 1,
                                "Background retry removed quarantined profile backups"
                            );
                            return;
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(
                                profile_id = %pid_log,
                                attempt = idx + 1,
                                path = %quarantine.display(),
                                error = %err,
                                "Background retry failed to remove quarantined profile backups"
                            );
                        }
                        Err(join_err) => {
                            tracing::warn!(
                                profile_id = %pid_log,
                                attempt = idx + 1,
                                error = %join_err,
                                "Background retry task join error while removing quarantined backups"
                            );
                        }
                    }
                }
            });
        }
    }
    Ok(())
}

pub(crate) async fn list_profile_backups_impl(
    state: &AppState,
    profile_id: &str,
) -> Result<Vec<ProfileBackupInfo>, CommandError> {
    let data_dir = state.data_dir.clone();
    let pid = profile_id.to_owned();
    tokio::task::spawn_blocking(move || backup::list_profile_backups(&data_dir, &pid))
        .await
        .map_err(|e| CommandError::msg(format!("Сбой чтения списка снимков: {e}")))?
        .map_err(CommandError::from)
}

pub(crate) async fn create_profile_backup_impl(
    state: &AppState,
    profile_id: &str,
    note: Option<String>,
) -> Result<ProfileBackupInfo, CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    state.launcher.wait_for_cache_clear(profile_id).await;
    if state.store.get_profile_lenient(profile_id)?.is_none() {
        return Err(CommandError::msg(format!("Профиль '{profile_id}' не найден")));
    }
    if state.launcher.is_profile_busy(profile_id).await {
        return Err(CommandError::msg(
            "Сначала закройте профиль, чтобы снимок вкладок и данных сайтов сохранился целиком",
        ));
    }
    let data_dir = state.data_dir.clone();
    let pid = profile_id.to_owned();
    tokio::task::spawn_blocking(move || {
        backup::create_profile_backup(&data_dir, &pid, BackupKind::Manual, note.as_deref())
    })
    .await
    .map_err(|e| CommandError::msg(format!("Сбой создания снимка профиля: {e}")))?
    .map_err(CommandError::from)
}

pub(crate) async fn restore_profile_backup_impl(
    state: &AppState,
    profile_id: &str,
    backup_id: &str,
) -> Result<RestoreBackupResult, CommandError> {
    if state.store.get_profile_lenient(profile_id)?.is_none() {
        return Err(CommandError::msg(format!("Профиль '{profile_id}' не найден")));
    }
    backup::validate_backup_id(backup_id)?;

    const MAX_STOP_ATTEMPTS: usize = 5;
    let mut stopped_running_profile = false;
    let lock = state.launcher.get_profile_lock(profile_id);
    let mut acquired_guard = None;
    for attempt in 0..MAX_STOP_ATTEMPTS {
        state.launcher.wait_for_cache_clear(profile_id).await;
        if state.launcher.is_profile_busy(profile_id).await {
            let outcome = state.launcher.stop_profile_skip_cleanup(profile_id, false).await?;
            if outcome.closed {
                stopped_running_profile = true;
            }
            state.launcher.wait_for_cache_clear(profile_id).await;
        }
        let guard = lock.lock().await;
        state.launcher.wait_for_cache_clear(profile_id).await;
        if !state.launcher.is_profile_busy(profile_id).await {
            acquired_guard = Some(guard);
            break;
        }
        drop(guard);
        if attempt + 1 < MAX_STOP_ATTEMPTS {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }
    let _guard = acquired_guard.ok_or_else(|| {
        CommandError::msg("Профиль сейчас занят или запускается, повторите откат")
    })?;

    let data_dir = state.data_dir.clone();
    let pid = profile_id.to_owned();
    let bid = backup_id.to_owned();
    let mut res = tokio::task::spawn_blocking(move || {
        backup::restore_profile_backup(&data_dir, &pid, &bid)
    })
    .await
    .map_err(|e| CommandError::msg(format!("Сбой отката профиля: {e}")))?
    .map_err(CommandError::from)?;

    res.stopped_running_profile = stopped_running_profile;
    Ok(res)
}

pub(crate) async fn delete_profile_backup_impl(
    state: &AppState,
    profile_id: &str,
    backup_id: &str,
) -> Result<bool, CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    state.launcher.wait_for_cache_clear(profile_id).await;
    let data_dir = state.data_dir.clone();
    let pid = profile_id.to_owned();
    let bid = backup_id.to_owned();
    tokio::task::spawn_blocking(move || backup::delete_profile_backup(&data_dir, &pid, &bid))
        .await
        .map_err(|e| CommandError::msg(format!("Сбой удаления снимка профиля: {e}")))?
        .map_err(CommandError::from)
}

pub(crate) async fn clone_profile_impl(
    state: &AppState,
    profile_id: &str,
    new_name: Option<String>,
    mode: CloneMode,
) -> Result<Profile, CommandError> {
    let (_guard, is_running) = if mode == CloneMode::WithSessionData {
        let g = state.launcher.get_profile_lock(profile_id).lock_owned().await;
        state.launcher.wait_for_cache_clear(profile_id).await;
        (Some(g), state.launcher.is_profile_busy(profile_id).await)
    } else {
        (None, false)
    };
    Ok(state.store.clone_profile(profile_id, new_name, mode, &state.profiles_root(), is_running, state.active_chromium_major(), host_cores())?.redacted_for_ui())
}

pub(crate) fn generate_fingerprint_preview_impl(
    state: &AppState,
    platform_os: PlatformOs,
    timezone: Option<&str>,
    locale_override: Option<&str>,
) -> FingerprintConfig {
    regenerate_fingerprint_with_seed(
        rand::random::<u32>().max(1),
        platform_os,
        state.active_chromium_major(),
        host_cores(),
        timezone,
        locale_override,
    )
}

const EXT_REINSTALL_BUSY_MSG: &str = "Сначала остановите профили с этим расширением перед его обновлением";

struct StageDirGuard(PathBuf);
impl Drop for StageDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn lock_and_ensure_extension_idle(
    state: &AppState,
    id: &str,
    busy_msg: &str,
    loaded_msg: &str,
) -> Result<Vec<tokio::sync::OwnedMutexGuard<()>>, CommandError> {
    let mut locked_ids: Vec<String> = Vec::new();
    let mut guards = Vec::new();

    loop {
        let profiles = state.store.list_profiles(&ProfileListFilter { include_trashed: true, ..Default::default() })?;
        let mut referencing: Vec<String> = profiles
            .into_iter()
            .filter(|p| p.extensions.iter().any(|ext_id| ext_id == id))
            .map(|p| p.id)
            .collect();
        referencing.sort();
        referencing.dedup();

        if referencing.iter().all(|pid| locked_ids.binary_search(pid).is_ok()) {
            for pid in &referencing {
                if state.launcher.is_profile_busy(pid).await {
                    return Err(CommandError::msg(busy_msg));
                }
            }
            if state.launcher.is_extension_loaded_in_any_running(id).await {
                return Err(CommandError::msg(loaded_msg));
            }
            return Ok(guards);
        }

        guards.clear();
        for pid in &referencing {
            if locked_ids.binary_search(pid).is_err() {
                locked_ids.push(pid.clone());
            }
        }
        locked_ids.sort();
        locked_ids.dedup();
        for pid in &locked_ids {
            guards.push(state.launcher.get_profile_lock(pid).lock_owned().await);
        }
    }
}

fn replace_extension_dir_atomic(stage_dir: &Path, final_dir: &Path) -> Result<Option<PathBuf>, CommandError> {
    let backup = if final_dir.exists() {
        let name = final_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let bak = final_dir.with_file_name(format!(".old-{name}-{:016x}", rand::random::<u64>()));
        std::fs::rename(final_dir, &bak)?;
        Some(bak)
    } else {
        None
    };
    if let Err(err) = std::fs::rename(stage_dir, final_dir) {
        if let Some(ref bak) = backup {
            let _ = std::fs::rename(bak, final_dir);
        }
        return Err(CommandError::from(err));
    }
    Ok(backup)
}

pub(crate) fn list_extensions_reconciled(state: &AppState) -> Result<Vec<ExtensionRecord>, CommandError> {
    let mut extensions = state.store.list_extensions()?;
    for ext in &mut extensions {
        let load_dir = Path::new(&ext.load_dir);
        if load_dir.is_dir() && !manifest_has_key(load_dir) {
            let expected_id = compute_extension_id_from_dir_path(&canonicalize_or_abs(load_dir));
            if ext.extension_id != expected_id {
                ext.extension_id = expected_id;
                if let Err(err) = state.store.upsert_extension(ext) {
                    tracing::warn!(
                        id = %ext.id,
                        error = %err,
                        "Failed to persist reconciled extension_id"
                    );
                }
            }
        }
    }
    Ok(extensions)
}

async fn commit_staged_extension(
    state: &AppState,
    mut record: ExtensionRecord,
    staged_dir: &Path,
) -> Result<ExtensionRecord, CommandError> {
    let ext_root = state.extensions_root();
    std::fs::create_dir_all(&ext_root)?;

    let existing_extensions = state.store.list_extensions()?;
    if !manifest_has_key(staged_dir) && !record.source.is_empty() {
        if record.source.starts_with("zip:") {
            if let Some(existing) = existing_extensions.iter().find(|e| {
                e.source == record.source
                    && e.name.trim().eq_ignore_ascii_case(record.name.trim())
            }) {
                record.id = existing.id.clone();
            } else if existing_extensions.iter().any(|e| e.id == record.id)
                || ext_root.join(&record.id).exists()
            {
                let base_id = record.id.clone();
                loop {
                    let candidate = format!("{base_id}-{:08x}", rand::random::<u32>());
                    if !existing_extensions.iter().any(|e| e.id == candidate)
                        && !ext_root.join(&candidate).exists()
                    {
                        record.id = candidate;
                        break;
                    }
                }
            }
        } else if let Some(existing) = existing_extensions.iter().find(|e| e.source == record.source) {
            record.id = existing.id.clone();
        }
    }

    let final_dir = ext_root.join(&record.id);
    let already_exists =
        existing_extensions.iter().any(|e| e.id == record.id) || final_dir.exists();
    let guards = if already_exists {
        lock_and_ensure_extension_idle(state, &record.id, EXT_REINSTALL_BUSY_MSG, EXT_REINSTALL_BUSY_MSG).await?
    } else {
        Vec::new()
    };

    let backup = replace_extension_dir_atomic(staged_dir, &final_dir)?;
    let canon_final = canonicalize_or_abs(&final_dir);
    record.load_dir = canon_final.to_string_lossy().into_owned();
    if !manifest_has_key(&canon_final) {
        record.extension_id = compute_extension_id_from_dir_path(&canon_final);
    }
    if let Err(err) = state.store.upsert_extension(&record) {
        let _ = std::fs::remove_dir_all(&final_dir);
        if let Some(ref bak) = backup {
            let _ = std::fs::rename(bak, &final_dir);
        }
        drop(guards);
        return Err(CommandError::from(err));
    }
    if let Some(bak) = backup {
        let _ = std::fs::remove_dir_all(bak);
    }
    drop(guards);
    Ok(record)
}

pub(crate) async fn install_extension_impl(state: &AppState, raw_path: &str) -> Result<ExtensionRecord, CommandError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CommandError::msg("Укажите путь к папке или архиву (.zip / .crx) расширения"));
    }
    let src = PathBuf::from(trimmed);
    if !src.exists() {
        return Err(CommandError::msg(format!("Путь расширения не найден: {}", src.display())));
    }
    let ext_root = state.extensions_root();
    std::fs::create_dir_all(&ext_root)?;
    let stage_root = StageDirGuard(ext_root.join(format!(".install-stage-{:016x}", rand::random::<u64>())));
    let stage_path = stage_root.0.clone();
    let record = tokio::task::spawn_blocking(move || {
        if src.is_dir() {
            install_extension_from_dir(&src, &stage_path).map_err(CommandError::from)
        } else if src.is_file() {
            install_extension_from_archive(&src, &stage_path).map_err(CommandError::from)
        } else {
            Err(CommandError::msg("Ожидалась распакованная папка расширения или файл .zip / .crx"))
        }
    })
    .await
    .map_err(|e| CommandError::msg(format!("Сбой фоновой задачи установки расширения: {e}")))??;
    let staged_dir = PathBuf::from(&record.load_dir);
    commit_staged_extension(state, record, &staged_dir).await
}

pub(crate) async fn install_extension_from_webstore_impl(
    state: &AppState,
    input: &str,
    endpoint_override: Option<&str>,
) -> Result<ExtensionRecord, CommandError> {
    let expected_id = parse_webstore_extension_id(input)?;
    let ext_root = state.extensions_root();
    let already_exists = state.store.list_extensions()?.iter().any(|e| e.id == expected_id)
        || ext_root.join(&expected_id).exists();
    if already_exists {
        let _guards = lock_and_ensure_extension_idle(
            state,
            &expected_id,
            EXT_REINSTALL_BUSY_MSG,
            EXT_REINSTALL_BUSY_MSG,
        )
        .await?;
    }

    std::fs::create_dir_all(&ext_root)?;
    let stage_root = StageDirGuard(ext_root.join(format!(".install-stage-{:016x}", rand::random::<u64>())));
    let record = core_install_webstore(input, &stage_root.0, endpoint_override).await?;
    let staged_dir = PathBuf::from(&record.load_dir);
    commit_staged_extension(state, record, &staged_dir).await
}

#[cfg(test)]
pub(crate) fn ensure_extension_not_in_use(
    profiles: &[Profile],
    runtime_views: &[ProfileRuntimeView],
    extension_id: &str,
) -> Result<(), CommandError> {
    use antidebrowser_core::models::ProfileLifecycleState;
    let in_use = runtime_views.iter().any(|v| {
        matches!(v.state, ProfileLifecycleState::Running | ProfileLifecycleState::Starting | ProfileLifecycleState::Stopping)
            && profiles.iter().any(|p| p.id == v.profile_id && p.extensions.iter().any(|id| id == extension_id))
    });
    if in_use {
        return Err(CommandError::msg("Сначала остановите запущенные профили с этим расширением"));
    }
    Ok(())
}

pub(crate) async fn delete_extension_impl(state: &AppState, id: &str) -> Result<(), CommandError> {
    let guards = lock_and_ensure_extension_idle(
        state,
        id,
        "Сначала остановите запущенные или запускающиеся профили с этим расширением",
        "Сначала перезапустите профили, в которых ещё загружено это расширение",
    )
    .await?;

    let existing = state.store.list_extensions()?.into_iter().find(|e| e.id == id);
    state.store.delete_extension(id)?;
    if let Some(ext) = existing {
        let ext_root = canonicalize_or_abs(&state.extensions_root());
        let load_dir = canonicalize_or_abs(Path::new(&ext.load_dir));
        if load_dir.starts_with(&ext_root) && load_dir != ext_root && load_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&load_dir);
        }
    }
    drop(guards);
    Ok(())
}

pub(crate) fn persist_proxy_check_if_unchanged(
    state: &AppState,
    profile_id: &str,
    checked_proxy: &ProxySpec,
    result: &ProxyCheckResult,
) -> Result<bool, CommandError> {
    Ok(state.store.save_proxy_check_if_matching(profile_id, checked_proxy, result)?)
}

fn normalize_proxy_check_geo(result: &mut ProxyCheckResult) {
    if let Some(ref mut geo) = result.geo {
        geo.locale = Some(
            geo.locale
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(locale::normalize_chromium_locale)
                .unwrap_or_else(|| locale::locale_for_country_or_tz(geo.country_code.as_deref(), geo.timezone.as_deref())),
        );
    }
}

fn resolve_saved_proxy_create_spec(input: &SavedProxyCreateCommandInput) -> Result<ProxySpec, CommandError> {
    if let Some(ref spec) = input.spec {
        return Ok(spec.clone());
    }
    if let Some(raw) = input.proxy_input.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(proxy::parse_proxy(raw, input.default_scheme)?);
    }
    if let Some(host) = input.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let port = input.port.filter(|&p| p > 0).ok_or_else(|| CommandError::msg("Укажите корректный порт прокси (1–65535)"))?;
        let username = input.username.clone().unwrap_or_default();
        let password_str = input.password.clone().unwrap_or_default();
        if !password_str.is_empty() && username.trim().is_empty() {
            return Err(CommandError::from(ProxyParseError::PasswordWithoutUsername));
        }
        return Ok(ProxySpec {
            scheme: input.scheme.or(input.default_scheme).unwrap_or(ProxyScheme::Socks5),
            host: host.to_owned(),
            port,
            username,
            has_password: !password_str.is_empty(),
            password: RedactedString::new(password_str),
        });
    }
    Err(CommandError::msg("Введите адрес прокси"))
}

fn resolve_saved_proxy_update_spec(input: &SavedProxyUpdateCommandInput) -> Result<Option<ProxySpec>, CommandError> {
    if let Some(ref spec) = input.spec {
        return Ok(Some(spec.clone()));
    }
    if let Some(raw) = input.proxy_input.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(proxy::parse_proxy(raw, input.default_scheme)?));
    }
    if let Some(host) = input.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let port = input.port.filter(|&p| p > 0).ok_or_else(|| CommandError::msg("Укажите корректный порт прокси (1–65535)"))?;
        let username = input.username.clone().unwrap_or_default();
        let password_str = input.password.clone().unwrap_or_default();
        if !password_str.is_empty() && username.trim().is_empty() {
            return Err(CommandError::from(ProxyParseError::PasswordWithoutUsername));
        }
        return Ok(Some(ProxySpec {
            scheme: input.scheme.or(input.default_scheme).unwrap_or(ProxyScheme::Socks5),
            host: host.to_owned(),
            port,
            username,
            has_password: !password_str.is_empty(),
            password: RedactedString::new(password_str),
        }));
    }
    Ok(None)
}

pub(crate) fn list_saved_proxies_impl(state: &AppState) -> Result<Vec<SavedProxyView>, CommandError> {
    Ok(state.store.list_saved_proxies()?)
}

pub(crate) fn reveal_saved_proxy_impl(state: &AppState, id: &str) -> Result<SavedProxyReveal, CommandError> {
    state
        .store
        .get_saved_proxy_reveal(id)?
        .ok_or_else(|| CommandError::msg(format!("Прокси '{id}' не найден")))
}

pub(crate) fn create_saved_proxy_impl(
    state: &AppState,
    input: SavedProxyCreateCommandInput,
) -> Result<SavedProxyView, CommandError> {
    let spec = resolve_saved_proxy_create_spec(&input)?;
    Ok(state.store.create_saved_proxy(SavedProxyCreateInput {
        name: input.name,
        spec,
        note: input.note,
    })?)
}

pub(crate) fn update_saved_proxy_impl(
    state: &AppState,
    id: &str,
    input: SavedProxyUpdateCommandInput,
) -> Result<SavedProxyView, CommandError> {
    let spec = resolve_saved_proxy_update_spec(&input)?;
    let keep_existing_password = input.keep_existing_password.unwrap_or(true);
    Ok(state.store.update_saved_proxy(
        id,
        SavedProxyUpdateInput {
            name: input.name,
            spec,
            keep_existing_password,
            note: input.note,
        },
    )?)
}

pub(crate) async fn delete_saved_proxy_impl(
    state: &AppState,
    id: &str,
) -> Result<DeleteSavedProxyResult, CommandError> {
    const MAX_LOCK_ATTEMPTS: usize = 8;

    let load_linked = || -> Result<Vec<(String, String)>, CommandError> {
        let profiles = state.store.list_profiles(&ProfileListFilter {
            include_trashed: true,
            ..Default::default()
        })?;
        let mut linked: Vec<(String, String)> = profiles
            .into_iter()
            .filter(|profile| profile.proxy_id.as_deref() == Some(id))
            .map(|profile| (profile.id, profile.name))
            .collect();
        // Sort by profile_id to guarantee a deterministic lock acquisition order (deadlock-free).
        linked.sort_by(|a, b| a.0.cmp(&b.0));
        linked.dedup_by(|a, b| a.0 == b.0);
        Ok(linked)
    };

    let mut locked_ids: Vec<String> = Vec::new();
    let mut guards: Vec<tokio::sync::OwnedMutexGuard<()>> = Vec::new();
    let mut linked_profiles: Option<Vec<(String, String)>> = None;

    for _attempt in 0..MAX_LOCK_ATTEMPTS {
        let current = load_linked()?;
        let current_ids: Vec<String> = current.iter().map(|(pid, _)| pid.clone()).collect();
        if current_ids == locked_ids {
            linked_profiles = Some(current);
            break;
        }
        // Drop previous guards before re-acquiring in deterministic sorted order.
        guards.clear();
        locked_ids = current_ids;
        for pid in &locked_ids {
            let lock = state.launcher.get_profile_lock(pid);
            guards.push(lock.lock_owned().await);
        }
    }

    let linked_profiles = match linked_profiles {
        Some(list) => list,
        None => {
            let current = load_linked()?;
            let current_ids: Vec<String> = current.iter().map(|(pid, _)| pid.clone()).collect();
            if current_ids != locked_ids {
                return Err(CommandError::msg(
                    "Список профилей с этим прокси постоянно меняется. Повторите удаление чуть позже",
                ));
            }
            current
        }
    };

    let mut running_names = Vec::new();
    for (pid, name) in &linked_profiles {
        if state.launcher.is_profile_busy(pid).await {
            running_names.push(name.clone());
        }
    }
    if !running_names.is_empty() {
        return Err(CommandError::msg(format!(
            "Нельзя удалить прокси, пока запущены профили: {}. Сначала остановите их",
            running_names.join(", ")
        )));
    }
    let result = state.store.delete_saved_proxy(id)?;
    drop(guards);
    Ok(result)
}

pub(crate) async fn check_saved_proxy_impl(state: &AppState, id: &str) -> Result<SavedProxyView, CommandError> {
    let saved = state
        .store
        .get_saved_proxy(id)?
        .ok_or_else(|| CommandError::msg(format!("Прокси '{id}' не найден")))?;
    let mut result = proxy::check_proxy(&saved.spec, &ProxyCheckOptions::default(), Some(state.launcher.geo_cache())).await;
    normalize_proxy_check_geo(&mut result);
    if let Some(view) = state.store.save_saved_proxy_check_if_matching(id, &saved.spec, &result)? {
        return Ok(view);
    }
    state
        .store
        .get_saved_proxy_view(id)?
        .ok_or_else(|| CommandError::msg(format!("Прокси '{id}' не найден")))
}

pub(crate) async fn check_all_saved_proxies_impl(state: &AppState) -> Result<Vec<SavedProxyView>, CommandError> {
    let items = state.store.list_saved_proxies()?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let mut join_set: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();
    let mut total = 0usize;
    let mut errors = Vec::new();

    for item in items {
        let saved = match state.store.get_saved_proxy(&item.id) {
            Ok(Some(saved)) => saved,
            Ok(None) => continue,
            Err(err) => {
                total += 1;
                tracing::error!(
                    proxy_id = %item.id,
                    error = %err,
                    "Failed to load saved proxy during bulk check"
                );
                errors.push(format!("{}: {err}", item.name));
                continue;
            }
        };
        total += 1;
        let store = Arc::clone(&state.store);
        let geo_cache = state.launcher.geo_cache().clone();
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return Err(format!("Проверка прокси '{}' отменена", saved.name));
            };
            let mut result = proxy::check_proxy(&saved.spec, &ProxyCheckOptions::default(), Some(&geo_cache)).await;
            normalize_proxy_check_geo(&mut result);
            match store.save_saved_proxy_check_if_matching(&saved.id, &saved.spec, &result) {
                Ok(_) | Err(StoreError::NotFound(_)) => Ok(()),
                Err(err) => {
                    tracing::error!(
                        proxy_id = %saved.id,
                        error = %err,
                        "Failed to persist saved proxy check result"
                    );
                    Err(format!("{}: {err}", saved.name))
                }
            }
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => errors.push(msg),
            Err(join_err) => {
                tracing::error!(error = %join_err, "check_all_saved_proxies task failed");
                errors.push(format!("Сбой задачи проверки: {join_err}"));
            }
        }
    }

    if !errors.is_empty() {
        return Err(CommandError::msg(format!(
            "Не удалось проверить или сохранить результаты для части прокси ({} из {}): {}",
            errors.len(),
            total,
            errors[0]
        )));
    }
    Ok(state.store.list_saved_proxies()?)
}

pub(crate) fn save_settings_impl(state: &AppState, mut settings: AppSettings) -> Result<AppSettings, CommandError> {
    let default_dir = state.data_dir_str();
    if settings.data_dir.trim().is_empty() {
        settings.data_dir = default_dir.clone();
    }
    state.store.save_settings(&settings)?;
    Ok(state.store.get_settings(&default_dir)?)
}

pub(crate) fn patch_settings_impl(state: &AppState, mut patch: AppSettingsPatch) -> Result<AppSettings, CommandError> {
    let default_dir = state.data_dir_str();
    if patch.data_dir.as_deref().is_some_and(|s| s.trim().is_empty()) {
        patch.data_dir = Some(default_dir.clone());
    }
    Ok(state.store.patch_settings(&default_dir, &patch)?)
}

pub(crate) fn activate_runtime_id_impl(state: &AppState, runtime_id: &str) -> Result<AppSettings, CommandError> {
    Ok(state.store.patch_settings(
        &state.data_dir_str(),
        &AppSettingsPatch {
            active_runtime_id: Some(Some(runtime_id.to_owned())),
            ..Default::default()
        },
    )?)
}

pub(crate) async fn set_custom_chromium_path_impl(
    state: &AppState,
    path: Option<String>,
) -> Result<Option<RuntimeInfo>, CommandError> {
    let Some(raw) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned) else {
        state.store.patch_settings(
            &state.data_dir_str(),
            &AppSettingsPatch {
                custom_chromium_path: Some(None),
                ..Default::default()
            },
        )?;
        return Ok(None);
    };

    let info = tokio::task::spawn_blocking(move || validate_custom_runtime_path(Path::new(&raw)))
        .await
        .map_err(|e| CommandError::msg(format!("Не удалось проверить бинарник Chromium: {e}")))?
        .map_err(CommandError::from)?;

    state.store.patch_settings(
        &state.data_dir_str(),
        &AppSettingsPatch {
            custom_chromium_path: Some(Some(info.executable_path.clone())),
            ..Default::default()
        },
    )?;
    Ok(Some(info))
}

pub(crate) fn fallback_mcp_binary_path() -> String {
    #[cfg(target_os = "macos")]
    {
        DEFAULT_MACOS_MCP_BINARY_PATH.to_owned()
    }
    #[cfg(target_os = "windows")]
    {
        dirs::data_local_dir()
            .map(|d| d.join("AntiDebrowser").join(MCP_BINARY_NAME))
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\AntiDebrowser").join(MCP_BINARY_NAME))
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        MCP_BINARY_NAME.to_owned()
    }
}

pub(crate) fn resolve_mcp_binary_path_from(current_exe: Option<&Path>) -> String {
    current_exe
        .and_then(Path::parent)
        .map(|d| d.join(MCP_BINARY_NAME))
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(fallback_mcp_binary_path)
}

fn current_mcp_bin() -> String {
    resolve_mcp_binary_path_from(std::env::current_exe().ok().as_deref())
}

fn user_home_dir() -> Result<PathBuf, CommandError> {
    dirs::home_dir().ok_or_else(|| CommandError::msg("Не удалось определить домашнюю папку пользователя"))
}

pub(crate) fn get_mcp_status_impl(state: &AppState) -> McpStatusPayload {
    let port = state.local_api_port();
    let binary_path = current_mcp_bin();
    let config_json = serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": { "antidebrowser": { "command": &binary_path, "args": ["serve"] } }
    })).unwrap_or_default();
    McpStatusPayload {
        ready: port.is_some(),
        port,
        binary_path,
        runtime_file: runtime_descriptor_path(&state.data_dir).to_string_lossy().into_owned(),
        tools_count: MCP_TOOLS_COUNT,
        config_json,
    }
}

// ============================================================================
// Tauri v2 IPC Commands (exact contract matching UI)
// ============================================================================

#[tauri::command]
pub fn ping() -> PingResponse {
    PingResponse { ok: true, app_name: "AntiDebrowser".into(), core: health_check() }
}

#[tauri::command]
pub async fn get_bootstrap(state: State<'_, AppState>) -> Result<BootstrapPayload, CommandError> {
    get_bootstrap_impl(&state).await
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>, filter: Option<ProfileListFilter>) -> Result<Vec<Profile>, CommandError> {
    Ok(state
        .store
        .list_profiles(&filter.unwrap_or_default())?
        .into_iter()
        .map(|p| p.redacted_for_ui())
        .collect())
}

pub(crate) fn create_profile_impl(state: &AppState, mut input: ProfileCreateInput) -> Result<Profile, CommandError> {
    let host_os = PlatformOs::host();
    input.platform_os = Some(host_os);
    if input.fingerprint.as_ref().is_some_and(|fp| fp.platform_os != host_os) {
        input.fingerprint = None;
    }
    Ok(state.store.create_profile(input, state.active_chromium_major(), host_cores())?.redacted_for_ui())
}

#[tauri::command]
pub fn create_profile(state: State<'_, AppState>, input: ProfileCreateInput) -> Result<Profile, CommandError> {
    create_profile_impl(&state, input)
}

#[tauri::command]
pub async fn update_profile(app: AppHandle, state: State<'_, AppState>, profile_id: String, patch: ProfileUpdateInput) -> Result<Profile, CommandError> {
    let updated = update_profile_impl(&state, &profile_id, patch).await?;
    emit_keep_open(&app, &state, &profile_id, updated.keep_open).await;
    Ok(updated)
}

#[tauri::command]
pub async fn trash_profile(state: State<'_, AppState>, profile_id: String) -> Result<Profile, CommandError> {
    trash_profile_impl(&state, &profile_id).await
}

#[tauri::command]
pub async fn restore_profile(state: State<'_, AppState>, profile_id: String) -> Result<Profile, CommandError> {
    restore_profile_impl(&state, &profile_id).await
}

#[tauri::command]
pub async fn purge_profile(state: State<'_, AppState>, profile_id: String) -> Result<(), CommandError> {
    purge_profile_impl(&state, &profile_id).await
}

#[tauri::command]
pub async fn list_profile_backups(state: State<'_, AppState>, profile_id: String) -> Result<Vec<ProfileBackupInfo>, CommandError> {
    list_profile_backups_impl(&state, &profile_id).await
}

#[tauri::command]
pub async fn create_profile_backup(state: State<'_, AppState>, profile_id: String, note: Option<String>) -> Result<ProfileBackupInfo, CommandError> {
    create_profile_backup_impl(&state, &profile_id, note).await
}

#[tauri::command]
pub async fn restore_profile_backup(state: State<'_, AppState>, profile_id: String, backup_id: String) -> Result<RestoreBackupResult, CommandError> {
    restore_profile_backup_impl(&state, &profile_id, &backup_id).await
}

#[tauri::command]
pub async fn delete_profile_backup(state: State<'_, AppState>, profile_id: String, backup_id: String) -> Result<bool, CommandError> {
    delete_profile_backup_impl(&state, &profile_id, &backup_id).await
}

#[tauri::command]
pub async fn clone_profile(state: State<'_, AppState>, profile_id: String, new_name: Option<String>, mode: Option<CloneMode>) -> Result<Profile, CommandError> {
    clone_profile_impl(&state, &profile_id, new_name, mode.unwrap_or_default()).await
}

#[tauri::command]
pub async fn set_keep_open(app: AppHandle, state: State<'_, AppState>, profile_id: String, keep_open: bool) -> Result<Profile, CommandError> {
    let updated = state.store.set_keep_open(&profile_id, keep_open)?.redacted_for_ui();
    emit_keep_open(&app, &state, &profile_id, updated.keep_open).await;
    Ok(updated)
}

#[tauri::command]
pub async fn start_profile(state: State<'_, AppState>, profile_id: String, sync_geoip: Option<bool>) -> Result<LaunchOutcome, CommandError> {
    let opts = LaunchOptions { headless: false, automation_client: false, sync_geoip: sync_geoip.unwrap_or(false), ..Default::default() };
    Ok(state.launcher.start_profile(&profile_id, opts).await?)
}

#[tauri::command]
pub async fn stop_profile(state: State<'_, AppState>, profile_id: String) -> Result<CloseOutcome, CommandError> {
    Ok(state.launcher.stop_profile(&profile_id, false).await?)
}

#[tauri::command]
pub async fn focus_profile(state: State<'_, AppState>, profile_id: String) -> Result<(), CommandError> {
    Ok(state.launcher.focus_profile(&profile_id).await?)
}

#[tauri::command]
pub async fn get_runtime_views(state: State<'_, AppState>) -> Result<Vec<ProfileRuntimeView>, CommandError> {
    Ok(state.launcher.runtime_views().await)
}

#[tauri::command]
pub fn generate_fingerprint_preview(state: State<'_, AppState>, platform_os: PlatformOs, timezone: Option<String>, locale: Option<String>) -> Result<FingerprintConfig, CommandError> {
    Ok(generate_fingerprint_preview_impl(&state, platform_os, timezone.as_deref(), locale.as_deref()))
}

#[tauri::command]
pub async fn capture_profile_fingerprint(state: State<'_, AppState>, profile_id: String) -> Result<FingerprintAttestationPayload, CommandError> {
    let (observed, verdict) = state.launcher.capture_and_attest_fingerprint(&profile_id).await?;
    let profile = state
        .store
        .get_profile_lenient(&profile_id)?
        .ok_or_else(|| CommandError::msg(format!("Профиль '{profile_id}' не найден")))?
        .redacted_for_ui();
    Ok(FingerprintAttestationPayload { observed, verdict, profile })
}

#[tauri::command]
pub fn parse_proxy_input(raw: String, default_scheme: Option<ProxyScheme>) -> Result<ProxySpec, CommandError> {
    Ok(proxy::parse_proxy(&raw, default_scheme)?)
}

#[tauri::command]
pub async fn check_proxy_spec(
    state: State<'_, AppState>,
    proxy: Option<ProxySpec>,
    profile_id: Option<String>,
    saved_proxy_id: Option<String>,
) -> Result<ProxyCheckCommandResponse, CommandError> {
    let spid = saved_proxy_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(saved_id) = spid {
        let saved = state
            .store
            .get_saved_proxy(saved_id)?
            .ok_or_else(|| CommandError::msg(format!("Прокси '{saved_id}' не найден")))?;
        let mut result = proxy::check_proxy(&saved.spec, &ProxyCheckOptions::default(), Some(state.launcher.geo_cache())).await;
        normalize_proxy_check_geo(&mut result);
        match state.store.save_saved_proxy_check_if_matching(saved_id, &saved.spec, &result)? {
            Some(updated) => {
                let sanitized = updated.last_check.unwrap_or_else(|| {
                    result.direct_ip = None;
                    result
                });
                return Ok(ProxyCheckCommandResponse { result: sanitized, persisted: true });
            }
            None => {
                result.direct_ip = None;
                return Ok(ProxyCheckCommandResponse { result, persisted: false });
            }
        }
    }

    let pid = profile_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let effective_proxy = match proxy {
        Some(spec) if spec.password.is_empty() && spec.has_password => {
            let stored = pid
                .map(|id| state.store.get_profile(id))
                .transpose()?
                .flatten()
                .and_then(|p| p.proxy)
                .filter(|s| {
                    s.host == spec.host
                        && s.port == spec.port
                        && s.username == spec.username
                        && !s.password.is_empty()
                })
                .map(|mut s| {
                    s.scheme = spec.scheme;
                    s
                });
            stored.ok_or_else(|| {
                CommandError::msg("Не удалось найти сохранённый пароль прокси; введите прокси заново")
            })?
        }
        Some(spec) => spec,
        None => {
            let id = pid.ok_or_else(|| CommandError::msg("Укажите адрес прокси или профиль для проверки"))?;
            let profile = state
                .store
                .get_profile(id)?
                .ok_or_else(|| CommandError::msg(format!("Профиль '{id}' не найден")))?;
            if let Some(ref linked_id) = profile.proxy_id {
                let saved = state
                    .store
                    .get_saved_proxy(linked_id)?
                    .ok_or_else(|| CommandError::msg(format!("Прокси '{linked_id}' не найден")))?;
                let mut result = proxy::check_proxy(&saved.spec, &ProxyCheckOptions::default(), Some(state.launcher.geo_cache())).await;
                normalize_proxy_check_geo(&mut result);
                match state.store.save_saved_proxy_check_if_matching(linked_id, &saved.spec, &result)? {
                    Some(updated) => {
                        let sanitized = updated.last_check.unwrap_or_else(|| {
                            result.direct_ip = None;
                            result
                        });
                        return Ok(ProxyCheckCommandResponse { result: sanitized, persisted: true });
                    }
                    None => {
                        result.direct_ip = None;
                        return Ok(ProxyCheckCommandResponse { result, persisted: false });
                    }
                }
            }
            profile
                .proxy
                .ok_or_else(|| CommandError::msg(format!("У профиля '{id}' не настроен прокси")))?
        }
    };
    let mut result = proxy::check_proxy(&effective_proxy, &ProxyCheckOptions::default(), Some(state.launcher.geo_cache())).await;
    normalize_proxy_check_geo(&mut result);
    let persisted = if let Some(pid) = pid {
        let saved = persist_proxy_check_if_unchanged(&state, pid, &effective_proxy, &result)?;
        if saved {
            if let Some(updated_check) = state.store.get_profile(pid)?.and_then(|p| p.last_proxy_check) {
                result = updated_check;
            }
        }
        saved
    } else {
        false
    };
    Ok(ProxyCheckCommandResponse { result, persisted })
}

#[tauri::command]
pub fn list_saved_proxies(state: State<'_, AppState>) -> Result<Vec<SavedProxyView>, CommandError> {
    list_saved_proxies_impl(&state)
}

#[tauri::command]
pub fn reveal_saved_proxy(state: State<'_, AppState>, id: String) -> Result<SavedProxyReveal, CommandError> {
    reveal_saved_proxy_impl(&state, &id)
}

#[tauri::command]
pub fn create_saved_proxy(
    state: State<'_, AppState>,
    input: SavedProxyCreateCommandInput,
) -> Result<SavedProxyView, CommandError> {
    create_saved_proxy_impl(&state, input)
}

#[tauri::command]
pub fn update_saved_proxy(
    state: State<'_, AppState>,
    id: String,
    input: SavedProxyUpdateCommandInput,
) -> Result<SavedProxyView, CommandError> {
    update_saved_proxy_impl(&state, &id, input)
}

#[tauri::command]
pub async fn delete_saved_proxy(
    state: State<'_, AppState>,
    id: String,
) -> Result<DeleteSavedProxyResult, CommandError> {
    delete_saved_proxy_impl(&state, &id).await
}

#[tauri::command]
pub async fn check_saved_proxy(
    state: State<'_, AppState>,
    id: String,
) -> Result<SavedProxyView, CommandError> {
    check_saved_proxy_impl(&state, &id).await
}

#[tauri::command]
pub async fn check_all_saved_proxies(
    state: State<'_, AppState>,
) -> Result<Vec<SavedProxyView>, CommandError> {
    check_all_saved_proxies_impl(&state).await
}

#[tauri::command]
pub fn check_locale_timezone_mismatch(locale: String, timezone: String) -> Option<String> {
    locale::locale_timezone_mismatch(&locale, &timezone)
}

#[tauri::command]
pub fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupRecord>, CommandError> {
    Ok(state.store.list_groups()?)
}

#[tauri::command]
pub fn create_group(state: State<'_, AppState>, name: String, parent_name: Option<String>, label: Option<String>) -> Result<GroupRecord, CommandError> {
    Ok(state.store.create_group(&name, parent_name.as_deref(), label.as_deref(), Vec::new())?)
}

#[tauri::command]
pub fn rename_group(state: State<'_, AppState>, old_name: String, new_name: String, label: Option<String>) -> Result<GroupRecord, CommandError> {
    Ok(state.store.rename_group(&old_name, &new_name, label.as_deref())?)
}

#[tauri::command]
pub fn delete_group(state: State<'_, AppState>, name: String) -> Result<(), CommandError> {
    Ok(state.store.delete_group(&name)?)
}

#[tauri::command]
pub fn list_extensions(state: State<'_, AppState>) -> Result<Vec<ExtensionRecord>, CommandError> {
    list_extensions_reconciled(&state)
}

#[tauri::command]
pub async fn install_extension(state: State<'_, AppState>, path: String) -> Result<ExtensionRecord, CommandError> {
    install_extension_impl(&state, &path).await
}

#[tauri::command]
pub async fn install_extension_from_webstore(state: State<'_, AppState>, input: String) -> Result<ExtensionRecord, CommandError> {
    install_extension_from_webstore_impl(&state, &input, None).await
}

#[tauri::command]
pub async fn delete_extension(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<(), CommandError> {
    delete_extension_impl(&state, &id).await?;
    for view in state.launcher.runtime_views().await {
        let _ = app.emit("profile:status", view);
    }
    Ok(())
}

#[tauri::command]
pub async fn list_runtimes(state: State<'_, AppState>) -> Result<Vec<RuntimeInfo>, CommandError> {
    let settings = state.store.get_settings(&state.data_dir_str())?;
    scan_runtimes(state.data_dir.clone(), settings.custom_chromium_path).await
}

#[tauri::command]
pub async fn download_cft_runtime(app: AppHandle, state: State<'_, AppState>) -> Result<RuntimeInfo, CommandError> {
    Ok(download_chrome_for_testing(&state.data_dir, move |p| { let _ = app.emit("runtime:download-progress", p); }).await?)
}

#[tauri::command]
pub async fn download_patched_chromium_runtime(app: AppHandle, state: State<'_, AppState>) -> Result<RuntimeInfo, CommandError> {
    let installed = download_patched_chromium(&state.data_dir, move |p| { let _ = app.emit("runtime:download-progress", p); }).await?;
    activate_runtime_id_impl(&state, &installed.id)?;
    Ok(installed)
}

#[tauri::command]
pub async fn set_custom_chromium_path(
    state: State<'_, AppState>,
    path: Option<String>,
) -> Result<Option<RuntimeInfo>, CommandError> {
    set_custom_chromium_path_impl(&state, path).await
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, CommandError> {
    Ok(state.store.get_settings(&state.data_dir_str())?)
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<AppSettings, CommandError> {
    save_settings_impl(&state, settings)
}

#[tauri::command]
pub fn patch_settings(state: State<'_, AppState>, patch: AppSettingsPatch) -> Result<AppSettings, CommandError> {
    patch_settings_impl(&state, patch)
}

#[tauri::command]
pub fn get_mcp_status(state: State<'_, AppState>) -> Result<McpStatusPayload, CommandError> {
    Ok(get_mcp_status_impl(&state))
}

#[tauri::command]
pub fn list_profile_credentials(state: State<'_, AppState>, profile_id: String) -> Result<Vec<CredentialSummary>, CommandError> {
    Ok(state.store.list_credentials(&profile_id)?)
}

#[tauri::command]
pub fn create_profile_credential(state: State<'_, AppState>, profile_id: String, input: CredentialCreateInput) -> Result<CredentialSummary, CommandError> {
    Ok(state.store.create_credential(&profile_id, input)?)
}

#[tauri::command]
pub fn update_profile_credential(state: State<'_, AppState>, credential_id: String, input: CredentialUpdateInput) -> Result<CredentialSummary, CommandError> {
    Ok(state.store.update_credential(&credential_id, input)?)
}

#[tauri::command]
pub fn delete_profile_credential(state: State<'_, AppState>, credential_id: String) -> Result<bool, CommandError> {
    Ok(state.store.delete_credential(&credential_id)?)
}

#[tauri::command]
pub fn get_mcp_clients_status() -> Result<Vec<McpClientInstallStatus>, CommandError> {
    Ok(mcp_installer::get_clients_status(&user_home_dir()?, &current_mcp_bin()))
}

#[tauri::command]
pub fn install_mcp_for_client(client_id: String) -> Result<McpClientInstallStatus, CommandError> {
    mcp_installer::install_for_client(&client_id, &user_home_dir()?, &current_mcp_bin())
}

#[tauri::command]
pub fn uninstall_mcp_for_client(client_id: String) -> Result<McpClientInstallStatus, CommandError> {
    mcp_installer::uninstall_for_client(&client_id, &user_home_dir()?, &current_mcp_bin())
}

const UPDATE_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[tauri::command]
pub async fn check_for_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateCheckResult, CommandError> {
    let current_version = app.package_info().version.to_string();
    let updater = app
        .updater()
        .map_err(|err| CommandError::msg(format!("Не удалось инициализировать проверку обновлений: {err}")))?;
    let update = updater
        .check()
        .await
        .map_err(|err| CommandError::msg(format!("Не удалось проверить обновления: {err}")))?;

    match update {
        Some(u) => {
            let pub_date = u
                .raw_json
                .get("pub_date")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| u.date.map(|d| d.to_string()));
            let result = UpdateCheckResult {
                available: true,
                current_version: u.current_version.clone(),
                version: Some(u.version.clone()),
                notes: u.body.clone(),
                pub_date,
            };
            *state.cached_update.lock().await = Some((Instant::now(), u));
            Ok(result)
        }
        None => {
            *state.cached_update.lock().await = None;
            Ok(UpdateCheckResult {
                available: false,
                current_version,
                version: None,
                notes: None,
                pub_date: None,
            })
        }
    }
}

#[tauri::command]
pub async fn install_available_update(
    app: AppHandle,
    state: State<'_, AppState>,
    expected_version: Option<String>,
) -> Result<(), CommandError> {
    let _updating_guard = UpdatingGuard::try_acquire(&state.updating)?;
    let expected_version = expected_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);

    let cached = {
        let mut guard = state.cached_update.lock().await;
        guard
            .take()
            .and_then(|(cached_at, update)| (cached_at.elapsed() < UPDATE_CACHE_TTL).then_some(update))
    };
    let update = match cached {
        Some(update) => update,
        None => {
            let updater = app
                .updater()
                .map_err(|err| CommandError::msg(format!("Не удалось инициализировать обновление: {err}")))?;
            let Some(update) = updater
                .check()
                .await
                .map_err(|err| CommandError::msg(format!("Не удалось проверить доступность обновления: {err}")))?
            else {
                return Err(CommandError::msg("Обновление уже не требуется"));
            };
            update
        }
    };
    if let Some(expected) = expected_version.as_deref() {
        if update.version != expected {
            let version = update.version.clone();
            *state.cached_update.lock().await = Some((Instant::now(), update));
            return Err(CommandError::msg(format!(
                "Вышла более новая версия v{} — подтвердите установку новой версии",
                version
            )));
        }
    }

    let _ = app.emit(
        "updater:progress",
        UpdaterProgressEvent {
            stage: UpdaterStage::Downloading,
            downloaded_bytes: 0,
            total_bytes: None,
        },
    );

    let mut downloaded_bytes: u64 = 0;
    let mut total_bytes: Option<u64> = None;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let app_for_chunk = app.clone();
    let app_for_finish = app.clone();

    let bytes = update
        .download(
            |chunk_len, content_len| {
                downloaded_bytes = downloaded_bytes.saturating_add(chunk_len as u64);
                if content_len.is_some() {
                    total_bytes = content_len;
                }
                if last_emit.elapsed() >= Duration::from_millis(80)
                    || total_bytes.is_some_and(|t| downloaded_bytes >= t)
                {
                    last_emit = Instant::now();
                    let _ = app_for_chunk.emit(
                        "updater:progress",
                        UpdaterProgressEvent {
                            stage: UpdaterStage::Downloading,
                            downloaded_bytes,
                            total_bytes,
                        },
                    );
                }
            },
            || {},
        )
        .await
        .map_err(|err| CommandError::msg(format!("Не удалось скачать обновление: {err}")))?;

    let final_downloaded = bytes.len() as u64;
    let final_total = total_bytes.or(Some(final_downloaded));
    let _ = app_for_finish.emit(
        "updater:progress",
        UpdaterProgressEvent {
            stage: UpdaterStage::Downloading,
            downloaded_bytes: final_downloaded,
            total_bytes: final_total,
        },
    );

    let _ = app.emit(
        "updater:progress",
        UpdaterProgressEvent {
            stage: UpdaterStage::ClosingProfiles,
            downloaded_bytes: final_downloaded,
            total_bytes: final_total,
        },
    );
    tracing::info!(
        "Updater pausing profile launches and stopping all active Chromium profiles before install"
    );
    state
        .launcher
        .pause_and_stop_all_for_update()
        .await
        .map_err(CommandError::msg)?;

    let _ = app.emit(
        "updater:progress",
        UpdaterProgressEvent {
            stage: UpdaterStage::Installing,
            downloaded_bytes: final_downloaded,
            total_bytes: final_total,
        },
    );
    #[cfg(target_os = "windows")]
    let saved_runtime_descriptor = {
        let path = runtime_descriptor_path(&state.data_dir);
        let backup = std::fs::read(&path).ok();
        if let Err(err) = std::fs::remove_file(&path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "Failed to remove agent-runtime.json before Windows update install"
                );
            }
        }
        (path, backup)
    };
    if let Err(err) = update.install(&bytes) {
        #[cfg(target_os = "windows")]
        if let Some(raw) = saved_runtime_descriptor.1 {
            if let Err(restore_err) = std::fs::write(&saved_runtime_descriptor.0, raw) {
                tracing::warn!(
                    path = %saved_runtime_descriptor.0.display(),
                    error = %restore_err,
                    "Failed to restore agent-runtime.json after failed Windows update install"
                );
            }
        }
        state.launcher.resume_after_failed_update();
        return Err(CommandError::msg(format!(
            "Не удалось установить обновление: {err}"
        )));
    }

    tracing::info!(version = %update.version, "Update installed; restarting AntiDebrowser");
    state.cancel_bg.cancel();
    state.shutdown_local_api().await;
    state.confirmed_exit.store(true, Ordering::Release);
    app.restart();
}
