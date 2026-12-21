use std::fmt;
use std::path::{Path, PathBuf};

use antidebrowser_core::extensions::{
    install_extension_from_archive, install_extension_from_dir,
    install_extension_from_webstore as core_install_extension_from_webstore, ExtensionError,
};
use antidebrowser_core::fingerprint::regenerate_fingerprint_with_seed;
use antidebrowser_core::launcher::{CloseOutcome, LaunchOptions, LaunchOutcome, LauncherError};
use antidebrowser_core::local_api::runtime_descriptor_path;
use antidebrowser_core::locale;
use antidebrowser_core::models::{
    AppSettings, CloneMode, CredentialCreateInput, CredentialSummary, CredentialUpdateInput,
    ExtensionRecord, FingerprintConfig, FingerprintVerdict, GroupRecord, ObservedFingerprint,
    PlatformOs, Profile, ProfileCreateInput, ProfileLifecycleState, ProfileRuntimeView,
    ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec, RuntimeInfo,
};
use antidebrowser_core::process_macos::canonicalize_or_abs;
use antidebrowser_core::proxy::{self, ProxyCheckOptions, ProxyParseError};
use antidebrowser_core::runtime::{
    discover_runtimes, download_chrome_for_testing, download_patched_chromium, RuntimeError,
};
use antidebrowser_core::store::{ProfileListFilter, StoreError};
use antidebrowser_core::{health_check, CoreHealth};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::mcp_installer::{self, McpClientInstallStatus};
use crate::state::{host_cores, AppState};

// ============================================================================
// IPC Error & Response DTOs
// ============================================================================

/// Clean IPC error type converted into a human-readable `String` for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError(String);

impl CommandError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<CommandError> for String {
    fn from(err: CommandError) -> Self {
        err.0
    }
}

impl From<StoreError> for CommandError {
    fn from(err: StoreError) -> Self {
        let msg = match err {
            StoreError::ProfileBusy(id) => {
                format!("Сначала остановите профиль '{id}': он сейчас запущен или завершает работу")
            }
            StoreError::ProfileTrashed(id) => {
                format!("Профиль '{id}' находится в корзине. Сначала восстановите его")
            }
            StoreError::GroupHasChildren(name) => {
                format!("Нельзя удалить группу '{name}', пока в ней есть подгруппы")
            }
            StoreError::NotFound(what) => format!("Запись не найдена: {what}"),
            StoreError::AlreadyExists(id) => format!("Профиль с ID '{id}' уже существует"),
            StoreError::InvalidInput(reason) => format!("Некорректные данные: {reason}"),
            StoreError::ProfileId(e) => format!("Некорректный ID профиля: {e}"),
            other => other.to_string(),
        };
        Self(msg)
    }
}

impl From<LauncherError> for CommandError {
    fn from(err: LauncherError) -> Self {
        let msg = match err {
            LauncherError::Store(e) => return Self::from(e),
            LauncherError::Runtime(e) => return Self::from(e),
            LauncherError::ProfileNotFound(id) => format!("Профиль '{id}' не найден"),
            LauncherError::ProfileTrashed(id) => {
                format!("Профиль '{id}' находится в корзине и не может быть запущен")
            }
            LauncherError::ProxyQuarantined { profile_id, reason } => format!(
                "Запуск профиля '{profile_id}' заблокирован из-за ошибки прокси: {reason}. Исправьте или очистите прокси"
            ),
            LauncherError::NoFreeDebugPort => {
                "Нет свободного локального порта отладки CDP (9333–9999)".to_owned()
            }
            LauncherError::NotRunning(id) => format!("Профиль '{id}' сейчас не запущен"),
            other => other.to_string(),
        };
        Self(msg)
    }
}

impl From<RuntimeError> for CommandError {
    fn from(err: RuntimeError) -> Self {
        let msg = match err {
            RuntimeError::NoRuntimeAvailable => {
                "Не найден движок Chromium. Установите Chrome for Testing в настройках или укажите путь к бинарнику".to_owned()
            }
            other => other.to_string(),
        };
        Self(msg)
    }
}

impl From<ExtensionError> for CommandError {
    fn from(err: ExtensionError) -> Self {
        let msg = match err {
            ExtensionError::InvalidWebStoreInput(detail) => {
                format!("Некорректная ссылка или ID Chrome Web Store: {detail}")
            }
            ExtensionError::WebStoreNotFound => {
                "Расширение не найдено в Chrome Web Store или недоступно для скачивания".to_owned()
            }
            ExtensionError::WebStoreDownloadFailed(detail) => {
                format!("Не удалось скачать расширение из Chrome Web Store: {detail}")
            }
            ExtensionError::ExtensionIdMismatch { expected, actual } => format!(
                "Подпись CRX не совпадает с запрошенным расширением (ожидался {expected}, получен {actual})"
            ),
            other => format!("Ошибка установки расширения: {other}"),
        };
        Self(msg)
    }
}

impl From<ProxyParseError> for CommandError {
    fn from(err: ProxyParseError) -> Self {
        let msg = match err {
            ProxyParseError::EmptyInput => "Введите адрес прокси".to_owned(),
            ProxyParseError::UnsupportedScheme(s) => {
                format!("Неподдерживаемый протокол прокси '{s}' (допустимы http, https, socks5)")
            }
            ProxyParseError::PasswordWithoutUsername => {
                "Для пароля прокси необходимо указать логин".to_owned()
            }
            other => format!("Некорректный формат прокси: {other}"),
        };
        Self(msg)
    }
}

impl From<std::io::Error> for CommandError {
    fn from(err: std::io::Error) -> Self {
        Self(format!("Ошибка файловой системы: {err}"))
    }
}

/// Health check response returned by the `ping` IPC command.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub ok: bool,
    pub app_name: String,
    pub core: CoreHealth,
}

/// Initial state bundle returned by `get_bootstrap`.
#[derive(Debug, Clone, Serialize)]
pub struct BootstrapPayload {
    pub profiles: Vec<Profile>,
    pub runtime_views: Vec<ProfileRuntimeView>,
    pub groups: Vec<GroupRecord>,
    pub extensions: Vec<ExtensionRecord>,
    pub runtimes: Vec<RuntimeInfo>,
    pub active_runtime: Option<RuntimeInfo>,
    pub settings: AppSettings,
    pub core: CoreHealth,
}

/// Fingerprint attestation result returned by `capture_profile_fingerprint`.
#[derive(Debug, Clone, Serialize)]
pub struct FingerprintAttestationPayload {
    pub observed: ObservedFingerprint,
    pub verdict: FingerprintVerdict,
    pub profile: Profile,
}

/// Number of MCP tools exposed by the bundled `antidebrowser-mcp` binary.
pub const MCP_TOOLS_COUNT: usize = 29;

/// Default fallback path to `antidebrowser-mcp` when not running from an `.app` bundle.
pub const FALLBACK_MCP_BINARY_PATH: &str =
    "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";

/// Status and ready-to-copy MCP client configuration returned by `get_mcp_status`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct McpStatusPayload {
    pub ready: bool,
    pub port: Option<u16>,
    pub binary_path: String,
    pub runtime_file: String,
    pub tools_count: usize,
    pub config_json: String,
}

#[derive(Serialize)]
struct McpConfigSnippet<'a> {
    #[serde(rename = "mcpServers")]
    mcp_servers: McpServersMap<'a>,
}

#[derive(Serialize)]
struct McpServersMap<'a> {
    antidebrowser: McpServerEntry<'a>,
}

#[derive(Serialize)]
struct McpServerEntry<'a> {
    command: &'a str,
    args: [&'a str; 0],
}

// ============================================================================
// Internal Testable Service Implementations (independent of Tauri runtime)
// ============================================================================

pub(crate) fn ping_impl() -> PingResponse {
    PingResponse {
        ok: true,
        app_name: "AntiDebrowser".to_owned(),
        core: health_check(),
    }
}

pub(crate) async fn get_bootstrap_impl(state: &AppState) -> Result<BootstrapPayload, CommandError> {
    let profiles = state.store.list_profiles(&ProfileListFilter {
        include_trashed: true,
        ..ProfileListFilter::default()
    })?;
    let runtime_views = state.launcher.runtime_views().await;
    let groups = state.store.list_groups()?;
    let extensions = state.store.list_extensions()?;
    let settings = state.store.get_settings(&state.data_dir_str())?;

    let data_dir = state.data_dir.clone();
    let custom_path = settings.custom_chromium_path.clone();
    let runtimes = tokio::task::spawn_blocking(move || {
        discover_runtimes(&data_dir, custom_path.as_deref())
    })
    .await
    .map_err(|e| CommandError::msg(format!("Не удалось просканировать движки Chromium: {e}")))?;

    let active_runtime = pick_active_runtime(&runtimes, &settings);

    Ok(BootstrapPayload {
        profiles,
        runtime_views,
        groups,
        extensions,
        runtimes,
        active_runtime,
        settings,
        core: health_check(),
    })
}

pub(crate) fn pick_active_runtime(
    runtimes: &[RuntimeInfo],
    settings: &AppSettings,
) -> Option<RuntimeInfo> {
    if let Some(ref wanted_id) = settings.active_runtime_id {
        let trimmed = wanted_id.trim();
        if !trimmed.is_empty() {
            if let Some(found) = runtimes.iter().find(|r| r.id == trimmed) {
                return Some(found.clone());
            }
        }
    }
    runtimes.first().cloned()
}

pub(crate) fn list_profiles_impl(
    state: &AppState,
    filter: ProfileListFilter,
) -> Result<Vec<Profile>, CommandError> {
    Ok(state.store.list_profiles(&filter)?)
}

pub(crate) fn create_profile_impl(
    state: &AppState,
    input: ProfileCreateInput,
) -> Result<Profile, CommandError> {
    let major = state.active_chromium_major();
    Ok(state.store.create_profile(input, major, host_cores())?)
}

pub(crate) fn update_profile_impl(
    state: &AppState,
    profile_id: &str,
    patch: ProfileUpdateInput,
) -> Result<Profile, CommandError> {
    Ok(state.store.update_profile(profile_id, patch)?)
}

pub(crate) async fn trash_profile_impl(
    state: &AppState,
    profile_id: &str,
) -> Result<Profile, CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    if state.launcher.is_profile_busy(profile_id).await {
        return Err(CommandError::msg(
            "Сначала остановите профиль перед перемещением в корзину",
        ));
    }
    Ok(state.store.trash_profile(profile_id)?)
}

pub(crate) fn restore_profile_impl(
    state: &AppState,
    profile_id: &str,
) -> Result<Profile, CommandError> {
    Ok(state.store.restore_profile(profile_id)?)
}

pub(crate) async fn purge_profile_impl(
    state: &AppState,
    profile_id: &str,
) -> Result<(), CommandError> {
    let lock = state.launcher.get_profile_lock(profile_id);
    let _guard = lock.lock().await;
    state.launcher.wait_for_cache_clear(profile_id).await;
    let is_busy = state.launcher.is_profile_busy(profile_id).await;
    state
        .store
        .purge_profile(profile_id, &state.profiles_root(), is_busy)?;
    Ok(())
}

pub(crate) async fn clone_profile_impl(
    state: &AppState,
    profile_id: &str,
    new_name: Option<String>,
    mode: CloneMode,
) -> Result<Profile, CommandError> {
    let _guard = if mode == CloneMode::WithSessionData {
        let lock = state.launcher.get_profile_lock(profile_id);
        Some(lock.lock_owned().await)
    } else {
        None
    };
    let is_running = if mode == CloneMode::WithSessionData {
        state.launcher.wait_for_cache_clear(profile_id).await;
        state.launcher.is_profile_busy(profile_id).await
    } else {
        false
    };
    let major = state.active_chromium_major();
    Ok(state.store.clone_profile(
        profile_id,
        new_name,
        mode,
        &state.profiles_root(),
        is_running,
        major,
        host_cores(),
    )?)
}

pub(crate) fn set_keep_open_impl(
    state: &AppState,
    profile_id: &str,
    keep_open: bool,
) -> Result<Profile, CommandError> {
    Ok(state.store.set_keep_open(profile_id, keep_open)?)
}

pub(crate) fn generate_fingerprint_preview_impl(
    state: &AppState,
    platform_os: PlatformOs,
    timezone: Option<&str>,
    locale_override: Option<&str>,
) -> FingerprintConfig {
    let seed = rand::random::<u32>().max(1);
    regenerate_fingerprint_with_seed(
        seed,
        platform_os,
        state.active_chromium_major(),
        host_cores(),
        timezone,
        locale_override,
    )
}

pub(crate) fn parse_proxy_input_impl(
    raw: &str,
    default_scheme: Option<ProxyScheme>,
) -> Result<ProxySpec, CommandError> {
    Ok(proxy::parse_proxy(raw, default_scheme)?)
}

pub(crate) async fn check_proxy_spec_impl(
    state: &AppState,
    proxy_spec: ProxySpec,
    profile_id: Option<String>,
) -> Result<ProxyCheckResult, CommandError> {
    let mut result = proxy::check_proxy(
        &proxy_spec,
        &ProxyCheckOptions::default(),
        Some(state.launcher.geo_cache()),
    )
    .await;

    if let Some(ref mut geo) = result.geo {
        let normalized_existing = geo
            .locale
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(locale::normalize_chromium_locale);
        geo.locale = Some(normalized_existing.unwrap_or_else(|| {
            locale::locale_for_country_or_tz(
                geo.country_code.as_deref(),
                geo.timezone.as_deref(),
            )
        }));
    }

    if let Some(pid) = profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state.store.save_proxy_check(pid, &result)?;
    }

    Ok(result)
}

pub(crate) async fn install_extension_impl(
    state: &AppState,
    raw_path: &str,
) -> Result<ExtensionRecord, CommandError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CommandError::msg(
            "Укажите путь к папке или архиву (.zip / .crx) расширения",
        ));
    }

    let src_path = PathBuf::from(trimmed);
    if !src_path.exists() {
        return Err(CommandError::msg(format!(
            "Путь расширения не найден: {}",
            src_path.display()
        )));
    }

    let extensions_root = state.extensions_root();
    let record = tokio::task::spawn_blocking(move || {
        if src_path.is_dir() {
            install_extension_from_dir(&src_path, &extensions_root).map_err(CommandError::from)
        } else if src_path.is_file() {
            install_extension_from_archive(&src_path, &extensions_root).map_err(CommandError::from)
        } else {
            Err(CommandError::msg(
                "Ожидалась распакованная папка расширения или файл .zip / .crx",
            ))
        }
    })
    .await
    .map_err(|e| CommandError::msg(format!("Сбой фоновой задачи установки расширения: {e}")))??;

    state.store.upsert_extension(&record)?;
    Ok(record)
}

pub(crate) async fn install_extension_from_webstore_impl(
    state: &AppState,
    input: &str,
    endpoint_override: Option<&str>,
) -> Result<ExtensionRecord, CommandError> {
    let extensions_root = state.extensions_root();
    let record =
        core_install_extension_from_webstore(input, &extensions_root, endpoint_override).await?;
    state.store.upsert_extension(&record)?;
    Ok(record)
}

/// Refuses extension removal while a live profile still loads it from the extension folder.
pub(crate) fn ensure_extension_not_in_use(
    profiles: &[Profile],
    runtime_views: &[ProfileRuntimeView],
    extension_id: &str,
) -> Result<(), CommandError> {
    let used_by_live_profile = runtime_views.iter().any(|view| {
        matches!(
            view.state,
            ProfileLifecycleState::Running
                | ProfileLifecycleState::Starting
                | ProfileLifecycleState::Stopping
        ) && profiles.iter().any(|profile| {
            profile.id == view.profile_id
                && profile.extensions.iter().any(|id| id == extension_id)
        })
    });
    if used_by_live_profile {
        return Err(CommandError::msg(
            "Сначала остановите запущенные профили с этим расширением",
        ));
    }
    Ok(())
}

pub(crate) async fn delete_extension_impl(
    state: &AppState,
    id: &str,
) -> Result<(), CommandError> {
    let profiles = state.store.list_profiles(&ProfileListFilter {
        include_trashed: true,
        ..ProfileListFilter::default()
    })?;
    let runtime_views = state.launcher.runtime_views().await;
    ensure_extension_not_in_use(&profiles, &runtime_views, id)?;

    let existing = state
        .store
        .list_extensions()?
        .into_iter()
        .find(|ext| ext.id == id);

    state.store.delete_extension(id)?;

    if let Some(ext) = existing {
        let ext_root = canonicalize_or_abs(&state.extensions_root());
        let load_dir = canonicalize_or_abs(Path::new(&ext.load_dir));
        if load_dir.starts_with(&ext_root) && load_dir != ext_root && load_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&load_dir);
        }
    }

    Ok(())
}

pub(crate) fn get_settings_impl(state: &AppState) -> Result<AppSettings, CommandError> {
    Ok(state.store.get_settings(&state.data_dir_str())?)
}

pub(crate) fn save_settings_impl(
    state: &AppState,
    mut settings: AppSettings,
) -> Result<AppSettings, CommandError> {
    let default_dir = state.data_dir_str();
    if settings.data_dir.trim().is_empty() {
        settings.data_dir = default_dir.clone();
    }
    state.store.save_settings(&settings)?;
    Ok(state.store.get_settings(&default_dir)?)
}

pub(crate) fn resolve_mcp_binary_path_from(current_exe: Option<&Path>) -> String {
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("antidebrowser-mcp");
            if sibling.is_file() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    FALLBACK_MCP_BINARY_PATH.to_owned()
}

pub(crate) fn build_mcp_config_json(binary_path: &str) -> String {
    let snippet = McpConfigSnippet {
        mcp_servers: McpServersMap {
            antidebrowser: McpServerEntry {
                command: binary_path,
                args: [],
            },
        },
    };
    serde_json::to_string_pretty(&snippet).unwrap_or_default()
}

pub(crate) fn get_mcp_status_impl(state: &AppState) -> McpStatusPayload {
    let port = state.local_api_port();
    let current_exe = std::env::current_exe().ok();
    let binary_path = resolve_mcp_binary_path_from(current_exe.as_deref());
    let runtime_file = runtime_descriptor_path(&state.data_dir)
        .to_string_lossy()
        .into_owned();
    let config_json = build_mcp_config_json(&binary_path);

    McpStatusPayload {
        ready: port.is_some(),
        port,
        binary_path,
        runtime_file,
        tools_count: MCP_TOOLS_COUNT,
        config_json,
    }
}

pub(crate) fn list_profile_credentials_impl(
    state: &AppState,
    profile_id: &str,
) -> Result<Vec<CredentialSummary>, CommandError> {
    Ok(state.store.list_credentials(profile_id)?)
}

pub(crate) fn create_profile_credential_impl(
    state: &AppState,
    profile_id: &str,
    input: CredentialCreateInput,
) -> Result<CredentialSummary, CommandError> {
    Ok(state.store.create_credential(profile_id, input)?)
}

pub(crate) fn update_profile_credential_impl(
    state: &AppState,
    credential_id: &str,
    input: CredentialUpdateInput,
) -> Result<CredentialSummary, CommandError> {
    Ok(state.store.update_credential(credential_id, input)?)
}

pub(crate) fn delete_profile_credential_impl(
    state: &AppState,
    credential_id: &str,
) -> Result<bool, CommandError> {
    Ok(state.store.delete_credential(credential_id)?)
}

fn current_mcp_binary_path() -> String {
    let current_exe = std::env::current_exe().ok();
    resolve_mcp_binary_path_from(current_exe.as_deref())
}

fn user_home_dir() -> Result<PathBuf, CommandError> {
    dirs::home_dir()
        .ok_or_else(|| CommandError::msg("Не удалось определить домашнюю папку пользователя"))
}

pub(crate) fn get_mcp_clients_status_impl() -> Result<Vec<McpClientInstallStatus>, CommandError> {
    let home = user_home_dir()?;
    let binary_path = current_mcp_binary_path();
    Ok(mcp_installer::get_clients_status(&home, &binary_path))
}

pub(crate) fn install_mcp_for_client_impl(
    client_id: &str,
) -> Result<McpClientInstallStatus, CommandError> {
    let home = user_home_dir()?;
    let binary_path = current_mcp_binary_path();
    mcp_installer::install_for_client(client_id, &home, &binary_path)
}

pub(crate) fn uninstall_mcp_for_client_impl(
    client_id: &str,
) -> Result<McpClientInstallStatus, CommandError> {
    let home = user_home_dir()?;
    let binary_path = current_mcp_binary_path();
    mcp_installer::uninstall_for_client(client_id, &home, &binary_path)
}

// ============================================================================
// Tauri v2 IPC Commands (exact contract matching UI)
// ============================================================================

#[tauri::command]
pub fn ping() -> PingResponse {
    ping_impl()
}

#[tauri::command]
pub async fn get_bootstrap(state: State<'_, AppState>) -> Result<BootstrapPayload, String> {
    get_bootstrap_impl(&state).await.map_err(String::from)
}

#[tauri::command]
pub fn list_profiles(
    state: State<'_, AppState>,
    filter: Option<ProfileListFilter>,
) -> Result<Vec<Profile>, String> {
    list_profiles_impl(&state, filter.unwrap_or_default()).map_err(String::from)
}

#[tauri::command]
pub fn create_profile(
    state: State<'_, AppState>,
    input: ProfileCreateInput,
) -> Result<Profile, String> {
    create_profile_impl(&state, input).map_err(String::from)
}

#[tauri::command]
pub async fn update_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    patch: ProfileUpdateInput,
) -> Result<Profile, String> {
    let updated = update_profile_impl(&state, &profile_id, patch).map_err(String::from)?;
    if let Some(mut view) = state.launcher.runtime_view(&profile_id).await {
        view.keep_open = updated.keep_open;
        let _ = app.emit("profile:status", view);
    }
    Ok(updated)
}

#[tauri::command]
pub async fn trash_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Profile, String> {
    trash_profile_impl(&state, &profile_id)
        .await
        .map_err(String::from)
}

#[tauri::command]
pub fn restore_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Profile, String> {
    restore_profile_impl(&state, &profile_id).map_err(String::from)
}

#[tauri::command]
pub async fn purge_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    purge_profile_impl(&state, &profile_id)
        .await
        .map_err(String::from)
}

#[tauri::command]
pub async fn clone_profile(
    state: State<'_, AppState>,
    profile_id: String,
    new_name: Option<String>,
    mode: Option<CloneMode>,
) -> Result<Profile, String> {
    clone_profile_impl(&state, &profile_id, new_name, mode.unwrap_or_default())
        .await
        .map_err(String::from)
}

#[tauri::command]
pub async fn set_keep_open(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    keep_open: bool,
) -> Result<Profile, String> {
    let updated = set_keep_open_impl(&state, &profile_id, keep_open).map_err(String::from)?;
    if let Some(mut view) = state.launcher.runtime_view(&profile_id).await {
        view.keep_open = updated.keep_open;
        let _ = app.emit("profile:status", view);
    }
    Ok(updated)
}

#[tauri::command]
pub async fn start_profile(
    state: State<'_, AppState>,
    profile_id: String,
    sync_geoip: Option<bool>,
) -> Result<LaunchOutcome, String> {
    let options = LaunchOptions {
        headless: false,
        automation_client: false,
        sync_geoip: sync_geoip.unwrap_or(false),
    };
    state
        .launcher
        .start_profile(&profile_id, options)
        .await
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub async fn stop_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<CloseOutcome, String> {
    state
        .launcher
        .stop_profile(&profile_id, false)
        .await
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub async fn focus_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    state
        .launcher
        .focus_profile(&profile_id)
        .await
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub async fn get_runtime_views(
    state: State<'_, AppState>,
) -> Result<Vec<ProfileRuntimeView>, String> {
    Ok(state.launcher.runtime_views().await)
}

#[tauri::command]
pub fn generate_fingerprint_preview(
    state: State<'_, AppState>,
    platform_os: PlatformOs,
    timezone: Option<String>,
    locale: Option<String>,
) -> Result<FingerprintConfig, String> {
    Ok(generate_fingerprint_preview_impl(
        &state,
        platform_os,
        timezone.as_deref(),
        locale.as_deref(),
    ))
}

#[tauri::command]
pub async fn capture_profile_fingerprint(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<FingerprintAttestationPayload, String> {
    let (observed, verdict) = state
        .launcher
        .capture_and_attest_fingerprint(&profile_id)
        .await
        .map_err(|e| CommandError::from(e).into_string())?;
    let profile = state
        .store
        .get_profile(&profile_id)
        .map_err(|e| CommandError::from(e).into_string())?
        .ok_or_else(|| format!("Профиль '{profile_id}' не найден"))?;

    Ok(FingerprintAttestationPayload {
        observed,
        verdict,
        profile,
    })
}

#[tauri::command]
pub fn parse_proxy_input(
    raw: String,
    default_scheme: Option<ProxyScheme>,
) -> Result<ProxySpec, String> {
    parse_proxy_input_impl(&raw, default_scheme).map_err(String::from)
}

#[tauri::command]
pub async fn check_proxy_spec(
    state: State<'_, AppState>,
    proxy: ProxySpec,
    profile_id: Option<String>,
) -> Result<ProxyCheckResult, String> {
    check_proxy_spec_impl(&state, proxy, profile_id)
        .await
        .map_err(String::from)
}

#[tauri::command]
pub fn check_locale_timezone_mismatch(locale: String, timezone: String) -> Option<String> {
    locale::locale_timezone_mismatch(&locale, &timezone)
}

#[tauri::command]
pub fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupRecord>, String> {
    state
        .store
        .list_groups()
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub fn create_group(
    state: State<'_, AppState>,
    name: String,
    parent_name: Option<String>,
    label: Option<String>,
) -> Result<GroupRecord, String> {
    state
        .store
        .create_group(&name, parent_name.as_deref(), label.as_deref(), Vec::new())
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub fn rename_group(
    state: State<'_, AppState>,
    old_name: String,
    new_name: String,
    label: Option<String>,
) -> Result<GroupRecord, String> {
    state
        .store
        .rename_group(&old_name, &new_name, label.as_deref())
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub fn delete_group(state: State<'_, AppState>, name: String) -> Result<(), String> {
    state
        .store
        .delete_group(&name)
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub fn list_extensions(state: State<'_, AppState>) -> Result<Vec<ExtensionRecord>, String> {
    state
        .store
        .list_extensions()
        .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub async fn install_extension(
    state: State<'_, AppState>,
    path: String,
) -> Result<ExtensionRecord, String> {
    install_extension_impl(&state, &path)
        .await
        .map_err(String::from)
}

#[tauri::command]
pub async fn install_extension_from_webstore(
    state: State<'_, AppState>,
    input: String,
) -> Result<ExtensionRecord, String> {
    install_extension_from_webstore_impl(&state, &input, None)
        .await
        .map_err(String::from)
}

#[tauri::command]
pub async fn delete_extension(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), String> {
    delete_extension_impl(&state, &id)
        .await
        .map_err(String::from)?;
    for view in state.launcher.runtime_views().await {
        let _ = app.emit("profile:status", view);
    }
    Ok(())
}

#[tauri::command]
pub async fn list_runtimes(state: State<'_, AppState>) -> Result<Vec<RuntimeInfo>, String> {
    let settings = state
        .store
        .get_settings(&state.data_dir_str())
        .map_err(|e| CommandError::from(e).into_string())?;
    let data_dir = state.data_dir.clone();
    let custom_path = settings.custom_chromium_path;

    tokio::task::spawn_blocking(move || discover_runtimes(&data_dir, custom_path.as_deref()))
        .await
        .map_err(|e| format!("Не удалось просканировать движки Chromium: {e}"))
}

#[tauri::command]
pub async fn download_cft_runtime(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RuntimeInfo, String> {
    let data_dir = state.data_dir.clone();
    let app_handle = app.clone();
    download_chrome_for_testing(&data_dir, move |progress| {
        let _ = app_handle.emit("runtime:download-progress", progress);
    })
    .await
    .map_err(|e| CommandError::from(e).into_string())
}

#[tauri::command]
pub async fn download_patched_chromium_runtime(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RuntimeInfo, String> {
    let data_dir = state.data_dir.clone();
    let app_handle = app.clone();
    let installed = download_patched_chromium(&data_dir, move |progress| {
        let _ = app_handle.emit("runtime:download-progress", progress);
    })
    .await
    .map_err(|e| CommandError::from(e).into_string())?;

    let default_dir = state.data_dir_str();
    let mut settings = state
        .store
        .get_settings(&default_dir)
        .map_err(|e| CommandError::from(e).into_string())?;
    settings.active_runtime_id = Some(installed.id.clone());
    state
        .store
        .save_settings(&settings)
        .map_err(|e| CommandError::from(e).into_string())?;

    Ok(installed)
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    get_settings_impl(&state).map_err(String::from)
}

#[tauri::command]
pub fn save_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    save_settings_impl(&state, settings).map_err(String::from)
}

#[tauri::command]
pub fn get_mcp_status(state: State<'_, AppState>) -> Result<McpStatusPayload, String> {
    Ok(get_mcp_status_impl(&state))
}

#[tauri::command]
pub fn list_profile_credentials(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Vec<CredentialSummary>, String> {
    list_profile_credentials_impl(&state, &profile_id).map_err(String::from)
}

#[tauri::command]
pub fn create_profile_credential(
    state: State<'_, AppState>,
    profile_id: String,
    input: CredentialCreateInput,
) -> Result<CredentialSummary, String> {
    create_profile_credential_impl(&state, &profile_id, input).map_err(String::from)
}

#[tauri::command]
pub fn update_profile_credential(
    state: State<'_, AppState>,
    credential_id: String,
    input: CredentialUpdateInput,
) -> Result<CredentialSummary, String> {
    update_profile_credential_impl(&state, &credential_id, input).map_err(String::from)
}

#[tauri::command]
pub fn delete_profile_credential(
    state: State<'_, AppState>,
    credential_id: String,
) -> Result<bool, String> {
    delete_profile_credential_impl(&state, &credential_id).map_err(String::from)
}

#[tauri::command]
pub fn get_mcp_clients_status() -> Result<Vec<McpClientInstallStatus>, String> {
    get_mcp_clients_status_impl().map_err(String::from)
}

#[tauri::command]
pub fn install_mcp_for_client(client_id: String) -> Result<McpClientInstallStatus, String> {
    install_mcp_for_client_impl(&client_id).map_err(String::from)
}

#[tauri::command]
pub fn uninstall_mcp_for_client(client_id: String) -> Result<McpClientInstallStatus, String> {
    uninstall_mcp_for_client_impl(&client_id).map_err(String::from)
}
