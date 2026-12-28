//! Chromium profile launch/stop orchestrator: per-profile locks, pure command builder
//! enforcing Google session & antidetect invariants, provisional launch persistence,
//! `keep_open` contract, graceful CDP close + verified SIGKILL fallback, post-stop cache
//! cleanup barriers, external exit watcher, and survivor reconciliation across restarts.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::cdp::{
    capture_fingerprint_via_cdp, ensure_background_window_via_cdp, fetch_cdp_version,
    graceful_browser_close, raise_browser_window, restore_pending_tabs_in_existing_window,
    spawn_geolocation_watcher, spawn_window_fit_watcher, wait_for_cdp_ready, CdpError,
};
use crate::extensions::resolve_extension_load_dirs;
use crate::fingerprint::{
    compute_legacy_persona_digests, compute_persona_digest, compute_window_size,
    evaluate_attestation, generate_stealth_extension,
};
use crate::locale;
use crate::models::{
    CloseCleanupPolicy, FingerprintConfig, FingerprintVerdict, GeoIpInfo,
    LaunchRecord, ObservedFingerprint, Profile, ProfileLifecycleState, ProfileRuntimeView,
    ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec, ProxyStatus, RuntimeInfo, WebRtcPolicy,
};
use crate::prefs::{
    apply_close_cleanup_policy, clean_post_stop_caches, has_restorable_session,
    prepare_profile_preferences, write_file_atomic,
};
use crate::process_macos::{
    canonicalize_or_abs, extract_arg_value, find_profile_dir_holders, send_sigkill, send_sigterm,
    verify_launch_owner, ProcessInfo,
};
use crate::profile_id::{resolve_profile_dir, ProfileIdError};
use crate::proxy::geoip::geoip_cache_key;
use crate::proxy::{
    lookup_exit_geoip, proxy_identity_key, GeoIpCache, GeoIpEndpoints, ProxyRelayHandle,
    RelayStartError,
};
use crate::runtime::{compute_file_sha256, resolve_active_runtime, RuntimeError};
use crate::session_restore::{
    read_pending_restore, read_saved_session_with_pending, remove_pending_restore,
    write_pending_restore, SavedSession,
};
use crate::store::{resolve_effective_proxy, Store, StoreError};

pub const DEBUG_PORT_MIN: u16 = 9333;
pub const DEBUG_PORT_MAX: u16 = 9999;

const CDP_READY_TIMEOUT: Duration = Duration::from_secs(60);
const PROTECTED_STARTUP_VERIFY_DURATION: Duration = Duration::from_millis(600);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(12);
const TEARDOWN_KILL_TIMEOUT: Duration = Duration::from_secs(4);
const SHUTDOWN_CACHE_CLEAR_TIMEOUT: Duration = Duration::from_secs(15);
const EXTERNAL_EXIT_CONFIRM_TICKS: u32 = 3;
const GEOIP_LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);
const GEOIP_FRESHNESS_TTL_MS: i64 = 6 * 60 * 60 * 1000;
const DISK_CACHE_SIZE_BYTES: u64 = 20_971_520;
const EXISTING_CDP_PROBE_TIMEOUT: Duration = Duration::from_millis(600);

const SHUTTING_DOWN_MESSAGE: &str = "Приложение завершает работу";
const UPDATING_PAUSED_MESSAGE: &str = "Устанавливается обновление, повторите после перезапуска";
const LAUNCH_CANCELLED_MESSAGE: &str = "Запуск профиля был отменён";
const PROXY_CHANGED_DURING_LAUNCH_MESSAGE: &str = "Прокси профиля изменился во время запуска; запустите профиль ещё раз";
const OWNER_STATE_UNKNOWN_MESSAGE: &str = "Не удалось проверить, работает ли уже браузер профиля; повторите попытку";
const RELAY_RESTORE_FAILED_MESSAGE: &str = "Не удалось восстановить локальный прокси-мост; перезапустите профиль";
const FINGERPRINT_CHANGED_RESTART_MESSAGE: &str = "Сначала перезапустите профиль, чтобы применить новый отпечаток";
pub const GEOIP_FALLBACK_WARNING: &str = "Не удалось определить страну и часовой пояс прокси — браузер открыт со старым поясом. Проверьте прокси вручную.";
const LAUNCH_ACTIVE_PROXY_KEY: &str = "antidebrowser_active_proxy";
const LAUNCH_LOADED_EXTENSIONS_KEY: &str = "antidebrowser_loaded_extensions";
const PENDING_CLEANUP_MARKER: &str = ".antidebrowser-pending-cleanup";

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("store error: {0}")] Store(#[from] StoreError),
    #[error("profile id error: {0}")] ProfileId(#[from] ProfileIdError),
    #[error("runtime error: {0}")] Runtime(#[from] RuntimeError),
    #[error("proxy relay error: {0}")] Relay(#[from] RelayStartError),
    #[error("CDP error: {0}")] Cdp(#[from] CdpError),
    #[error("I/O error: {0}")] Io(#[from] io::Error),
    #[error("profile '{0}' not found")] ProfileNotFound(String),
    #[error("profile '{0}' is in trash and cannot be launched")] ProfileTrashed(String),
    #[error("profile '{profile_id}' has a quarantined proxy error: {reason}")] ProxyQuarantined { profile_id: String, reason: String },
    #[error("no free CDP debug port available in {DEBUG_PORT_MIN}..={DEBUG_PORT_MAX}")] NoFreeDebugPort,
    #[error("profile '{profile_id}' is already running with headless={running_headless} (requested headless={requested_headless})")]
    ModeConflict { profile_id: String, running_headless: bool, requested_headless: bool },
    #[error("failed to launch profile: {0}")] LaunchFailed(String),
    #[error("failed to stop profile: {0}")] StopFailed(String),
    #[error("profile '{0}' is not currently running")] NotRunning(String),
    #[error("Браузер этого профиля уже закрыт")] BrowserAlreadyClosed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LaunchOptions {
    #[serde(default)] pub headless: bool,
    #[serde(default)] pub automation_client: bool,
    #[serde(default)] pub sync_geoip: bool,
    #[serde(default)] pub background: bool,
    #[serde(default)] pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchOutcome {
    pub runtime: ProfileRuntimeView,
    pub already_open: bool,
    pub owned_by_connection: bool,
    pub keep_open: bool,
    #[serde(default)] pub warning: Option<String>,
}

pub fn geoip_fallback_warning(geoip_attempted: bool, geoip_succeeded: bool) -> Option<String> {
    (geoip_attempted && !geoip_succeeded).then(|| GEOIP_FALLBACK_WARNING.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseOutcome {
    pub closed: bool,
    pub kept_open: bool,
    pub keep_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_set: Vec<(String, String)>,
    pub env_remove: Vec<String>,
    pub needs_background_window_init: bool,
}

fn is_loopback_proxy_host(host: &str) -> bool {
    let t = host.trim();
    let inner = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
    inner.eq_ignore_ascii_case("localhost") || inner == "127.0.0.1" || inner == "::1"
}

fn has_non_empty(opt: Option<&str>) -> bool {
    opt.map(str::trim).is_some_and(|s| !s.is_empty())
}

/// Decides whether launching `profile` should perform an exit GeoIP lookup before starting Chromium.
pub fn should_auto_sync_geoip(profile: &Profile, options: &LaunchOptions) -> bool {
    should_auto_sync_geoip_with_proxy(profile, profile.proxy.as_ref(), profile.last_proxy_check.as_ref(), options)
}

fn is_geoip_check_stale(check: Option<&ProxyCheckResult>, now_ms: i64) -> bool {
    match check {
        Some(c) if c.checked_at > 0 => now_ms.saturating_sub(c.checked_at) > GEOIP_FRESHNESS_TTL_MS,
        _ => true,
    }
}

fn should_auto_sync_geoip_with_proxy(
    profile: &Profile,
    effective_proxy: Option<&ProxySpec>,
    effective_check: Option<&ProxyCheckResult>,
    options: &LaunchOptions,
) -> bool {
    should_auto_sync_geoip_with_proxy_at(profile, effective_proxy, effective_check, options, Utc::now().timestamp_millis())
}

fn should_auto_sync_geoip_with_proxy_at(
    profile: &Profile,
    effective_proxy: Option<&ProxySpec>,
    effective_check: Option<&ProxyCheckResult>,
    options: &LaunchOptions,
    now_ms: i64,
) -> bool {
    let Some(proxy) = effective_proxy else { return false };
    if options.sync_geoip { return true; }
    if is_loopback_proxy_host(&proxy.host) { return false; }
    if effective_check.is_some_and(|c| c.rotating)
        || !has_non_empty(effective_check.and_then(|c| c.exit_ip.as_deref()))
        || is_geoip_check_stale(effective_check, now_ms)
    {
        return true;
    }
    !profile.fingerprint.timezone_manual
        && !has_non_empty(effective_check.and_then(|c| c.geo.as_ref()).and_then(|g| g.timezone.as_deref()))
}

fn effective_relay_supports_udp(relay_supports_udp: bool, last_check: Option<&ProxyCheckResult>) -> bool {
    relay_supports_udp && !matches!(last_check.and_then(|c| c.udp_supported), Some(false))
}

fn should_background_launch(options: &LaunchOptions, effective_headless: bool) -> bool {
    (options.automation_client || options.background) && !effective_headless
}

fn read_session_for_manual_launch(user_data_dir: &Path) -> SavedSession {
    read_pending_restore(user_data_dir)
}

fn should_restore_session_via_cdp(spec: &ChromiumCommandSpec, close_cleanup: &CloseCleanupPolicy) -> bool {
    spec.needs_background_window_init && !close_cleanup.clear_tabs
}

fn session_restore_timeout(saved_session: &SavedSession) -> Duration {
    if saved_session.is_empty() {
        Duration::from_secs(5)
    } else {
        Duration::from_secs((10 + saved_session.tab_count() as u64).min(60))
    }
}

async fn persist_pending_restore_outcome(user_data_dir: &Path, pending: &SavedSession, clear_tabs: bool) {
    let dir = user_data_dir.to_path_buf();
    let to_store = if clear_tabs {
        SavedSession::default()
    } else {
        pending.clone()
    };
    let res = tokio::task::spawn_blocking(move || {
        if to_store.is_empty() {
            remove_pending_restore(&dir)
        } else {
            write_pending_restore(&dir, &to_store)
        }
    })
    .await;
    if let Ok(Err(err)) = res {
        tracing::warn!(
            dir = %user_data_dir.display(),
            error = %err,
            "failed to update pending session restore file"
        );
    }
}

async fn restore_session_after_launch(
    profile_id: &str,
    debug_port: u16,
    user_data_dir: &Path,
    saved_session: &SavedSession,
    needs_background_window_init: bool,
    clear_tabs: bool,
    cancel: CancellationToken,
) -> SavedSession {
    if !needs_background_window_init && saved_session.is_empty() {
        return SavedSession::default();
    }
    if cancel.is_cancelled() {
        if !clear_tabs && !saved_session.is_empty() {
            persist_pending_restore_outcome(user_data_dir, saved_session, false).await;
            return saved_session.clone();
        }
        return SavedSession::default();
    }
    let init_timeout = session_restore_timeout(saved_session);
    let result = if needs_background_window_init {
        ensure_background_window_via_cdp(debug_port, saved_session, init_timeout, cancel.clone()).await
    } else {
        restore_pending_tabs_in_existing_window(debug_port, saved_session, init_timeout, cancel.clone()).await
    };
    match result {
        Ok(outcome) => {
            persist_pending_restore_outcome(user_data_dir, &outcome.pending, clear_tabs).await;
            if clear_tabs {
                SavedSession::default()
            } else {
                outcome.pending
            }
        }
        Err(err) => {
            tracing::warn!(
                profile_id,
                debug_port,
                error = %err,
                "failed to create initial background window / restore session via CDP"
            );
            if !saved_session.is_empty() {
                persist_pending_restore_outcome(user_data_dir, saved_session, clear_tabs).await;
                if !clear_tabs {
                    return saved_session.clone();
                }
            }
            SavedSession::default()
        }
    }
}

fn should_use_mock_keychain_with(is_test: bool, allow_env: Option<&str>) -> bool {
    cfg!(target_os = "macos") && (is_test || allow_env == Some("1"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBrowserSpec<'a> {
    pub proxy_url: &'a str,
    pub supports_udp: bool,
}

/// Pure function assembling Chromium's exact argv and environment variables.
#[allow(clippy::too_many_arguments)]
pub fn build_chromium_command_spec(
    runtime: &RuntimeInfo,
    profile: &Profile,
    user_data_dir: &Path,
    debug_port: u16,
    relay_browser: Option<RelayBrowserSpec<'_>>,
    extension_dirs: &[PathBuf],
    headless: bool,
    has_session: bool,
    _exit_ip: Option<&str>,
    host_cores: u32,
    background_launch: bool,
) -> ChromiumCommandSpec {
    let chromium_lang = locale::normalize_chromium_locale(&profile.fingerprint.locale);
    let effective_locale = locale::canonicalize_bcp47_locale(&profile.fingerprint.locale);
    let locale_utf8 = locale::posix_utf8_locale(&profile.fingerprint.locale).to_owned();
    let env_set = vec![
        ("GOOGLE_API_KEY".into(), "no".into()),
        ("TZ".into(), profile.fingerprint.timezone.clone()),
        ("LANG".into(), locale_utf8.clone()),
        ("LC_ALL".into(), locale_utf8),
    ];
    let env_remove = vec!["GOOGLE_DEFAULT_CLIENT_ID".into(), "GOOGLE_DEFAULT_CLIENT_SECRET".into()];
    let (win_w, win_h) = compute_window_size(profile.fingerprint.screen_width, profile.fingerprint.screen_height);
    let cdp_enabled = !profile.block_agent_access && debug_port > 0;

    let mut args = vec![format!("--user-data-dir={}", user_data_dir.display())];
    if cdp_enabled {
        args.push(format!("--remote-debugging-port={debug_port}"));
        args.push("--remote-debugging-address=127.0.0.1".into());
    }
    // AutomationControlled ONLY in headless mode on non-patched runtimes (avoids windowed infobar).
    if headless && !runtime.capabilities.supports_native_fingerprint_flags {
        args.push("--disable-blink-features=AutomationControlled".into());
    }
    #[cfg(target_os = "macos")]
    args.push("--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials,EncryptSessionStorage,MacAppCodeSignClone".into());
    #[cfg(not(target_os = "macos"))]
    args.push("--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials,EncryptSessionStorage".into());
    if should_use_mock_keychain_with(
        cfg!(test),
        std::env::var("ANTIDEBROWSER_ALLOW_MOCK_KEYCHAIN").ok().as_deref(),
    ) {
        args.push("--use-mock-keychain".into());
    }
    args.extend([
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-background-mode".into(),
        format!("--disk-cache-size={DISK_CACHE_SIZE_BYTES}"),
        format!("--window-size={win_w},{win_h}"),
        "--window-position=0,0".into(),
        format!("--lang={chromium_lang}"),
        format!("--force-webrtc-ip-handling-policy={}", effective_webrtc_policy(profile).as_chromium_flag_value()),
    ]);
    if let Some(relay_spec) = relay_browser {
        args.push(format!("--proxy-server={}", relay_spec.proxy_url));
        args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into());
        if !relay_spec.supports_udp {
            args.push("--disable-quic".into());
        }
        args.push("--proxy-bypass-list=<-loopback>".into());
    }
    if has_session {
        args.push("--restore-last-session".into());
    }
    if !extension_dirs.is_empty() && runtime.capabilities.supports_load_extension {
        let joined = extension_dirs.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(",");
        args.push(format!("--load-extension={joined}"));
        args.push(format!("--disable-extensions-except={joined}"));
    }
    if headless {
        args.push("--headless=new".into());
        args.push("--disable-renderer-backgrounding".into());
    }
    let program = PathBuf::from(&runtime.executable_path);
    let mut needs_background_window_init = false;
    if background_launch && !headless && cdp_enabled {
        // Defer initial window creation so Chromium never activates itself on startup (even under `open -g`
        // on macOS, creating a startup window calls NSApp activateIgnoringOtherApps). Immediately after
        // CDP is ready, `ensure_background_window_via_cdp` creates an inactive window (`newWindow: true,
        // background: true`) strictly behind the user's active window with 0 focus switches on macOS & Windows.
        args.push("--no-startup-window".into());
        needs_background_window_init = true;
    }
    if runtime.capabilities.supports_native_fingerprint_flags {
        let effective_languages = effective_launch_languages(&effective_locale, &profile.fingerprint.languages);
        let fingerprint_locale = if effective_languages.is_empty() {
            effective_locale.clone()
        } else {
            effective_languages.join(",")
        };
        args.extend([
            format!("--fingerprint={}", profile.fingerprint.seed),
            format!("--fingerprint-platform={}", profile.fingerprint.platform_os.as_str()),
            format!("--fingerprint-timezone={}", profile.fingerprint.timezone),
            format!("--fingerprint-locale={fingerprint_locale}"),
        ]);
        if profile.fingerprint.screen_override {
            let clamped_cores = profile.fingerprint.hardware_concurrency.clamp(1, host_cores.max(1));
            args.extend([
                format!("--fingerprint-screen-width={}", profile.fingerprint.screen_width),
                format!("--fingerprint-screen-height={}", profile.fingerprint.screen_height),
                format!("--fingerprint-hardware-concurrency={clamped_cores}"),
            ]);
        }
        if profile.fingerprint.canvas_noise
            || profile.fingerprint.audio_noise
            || profile.fingerprint.webgl_noise
        {
            args.push("--fingerprint-noise".into());
        }
        // Intentionally omit `--fingerprint-webrtc-ip` (leaks real LAN IP via ICE foundation hash).
        let _ = runtime.capabilities.supports_native_webrtc_ip;
        if runtime.capabilities.supports_native_window_label && !profile.name.trim().is_empty() {
            args.push(format!("--aliasmode-window-label={}", profile.name.trim()));
        }
    }
    ChromiumCommandSpec {
        program,
        args,
        env_set,
        env_remove,
        needs_background_window_init,
    }
}

struct RunningProfileHandle {
    profile_id: String,
    pid: u32,
    debug_port: u16,
    relay_port: Option<u16>,
    ws_url: String,
    started_at: i64,
    launch_request_id: Option<String>,
    binary_path: PathBuf,
    user_data_dir: PathBuf,
    persona_digest: String,
    launched_fingerprint: Option<FingerprintConfig>,
    loaded_extension_ids: Vec<String>,
    headless: bool,
    keep_open: bool,
    relay_restore_failed: bool,
    child: Option<Child>,
    relay: Option<ProxyRelayHandle>,
    cancel_token: CancellationToken,
    window_fit_task: Option<tokio::task::JoinHandle<()>>,
    geo_watcher_task: Option<tokio::task::JoinHandle<()>>,
    exit_watcher_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningProfileHandle {
    fn shutdown_aux_tasks(&mut self, abort_exit_watcher: bool) {
        self.cancel_token.cancel();
        if let Some(t) = self.window_fit_task.take() { t.abort(); }
        if let Some(t) = self.geo_watcher_task.take() { t.abort(); }
        if let Some(t) = self.exit_watcher_task.take() { if abort_exit_watcher { t.abort(); } }
        if let Some(r) = self.relay.take() { r.close(); }
    }

    fn to_view(&self, current_digest: Option<&str>) -> ProfileRuntimeView {
        ProfileRuntimeView {
            profile_id: self.profile_id.clone(),
            state: ProfileLifecycleState::Running,
            pid: Some(self.pid),
            debug_port: (self.debug_port > 0).then_some(self.debug_port),
            relay_port: self.relay_port,
            needs_restart: self.relay_restore_failed || current_digest.is_some_and(|d| d != self.persona_digest),
            keep_open: self.keep_open,
            started_at: Some(self.started_at),
            error: self.relay_restore_failed.then(|| RELAY_RESTORE_FAILED_MESSAGE.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerCheck { Alive, Dead, Unknown }
type CacheClearRx = watch::Receiver<Option<Vec<String>>>;
struct CacheClearBarrier { generation: u64, done: CacheClearRx }
struct StartingEntry {
    entry_id: u64,
    request_id: Option<String>,
    started_at: i64,
    cancel: CancellationToken,
}
struct StartingGuard {
    profiles: Arc<StdMutex<HashMap<String, Vec<StartingEntry>>>>,
    profile_id: String,
    entry_id: u64,
    started_at: i64,
}
struct StoppingGuard { profiles: Arc<StdMutex<HashMap<String, ProfileRuntimeView>>>, profile_id: String }

impl StoppingGuard {
    fn enter(profiles: &Arc<StdMutex<HashMap<String, ProfileRuntimeView>>>, profile_id: &str, view: ProfileRuntimeView) -> Self {
        if let Ok(mut map) = profiles.lock() { map.insert(profile_id.to_owned(), view); }
        Self { profiles: profiles.clone(), profile_id: profile_id.to_owned() }
    }
}
impl Drop for StoppingGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.profiles.lock() { map.remove(&self.profile_id); }
    }
}

impl StartingGuard {
    fn enter(
        profiles: &Arc<StdMutex<HashMap<String, Vec<StartingEntry>>>>,
        seq: &AtomicU64,
        profile_id: &str,
        request_id: Option<String>,
        cancel: CancellationToken,
    ) -> Self {
        let entry_id = seq.fetch_add(1, Ordering::SeqCst) + 1;
        let started_at = Utc::now().timestamp_millis();
        let entry = StartingEntry {
            entry_id,
            request_id,
            started_at,
            cancel,
        };
        if let Ok(mut map) = profiles.lock() {
            map.entry(profile_id.to_owned()).or_default().push(entry);
        }
        Self { profiles: profiles.clone(), profile_id: profile_id.to_owned(), entry_id, started_at }
    }

    fn started_at(&self) -> i64 {
        self.started_at
    }
}
impl Drop for StartingGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.profiles.lock() {
            if let Some(entries) = map.get_mut(&self.profile_id) {
                entries.retain(|e| e.entry_id != self.entry_id);
                if entries.is_empty() {
                    map.remove(&self.profile_id);
                }
            }
        }
    }
}

fn state_view(profile_id: &str, state: ProfileLifecycleState, keep_open: bool, error: Option<String>) -> ProfileRuntimeView {
    ProfileRuntimeView { profile_id: profile_id.into(), state, pid: None, debug_port: None, relay_port: None, needs_restart: false, keep_open, started_at: None, error }
}

fn attach_outcome(profile: &Profile, view: ProfileRuntimeView, running_headless: bool, options: &LaunchOptions) -> Result<LaunchOutcome, LauncherError> {
    if !profile.keep_open && running_headless != options.headless {
        return Err(LauncherError::ModeConflict { profile_id: profile.id.clone(), running_headless, requested_headless: options.headless });
    }
    Ok(LaunchOutcome { runtime: view, already_open: true, owned_by_connection: false, keep_open: profile.keep_open, warning: None })
}

struct LauncherState {
    store: Arc<Store>,
    data_dir: PathBuf,
    geo_cache: Arc<GeoIpCache>,
    running: RwLock<HashMap<String, RunningProfileHandle>>,
    reserved_ports: StdMutex<HashSet<u16>>,
    profile_locks: StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    cache_clears: Arc<StdMutex<HashMap<String, CacheClearBarrier>>>,
    cache_clear_generation: AtomicU64,
    starting_profiles: Arc<StdMutex<HashMap<String, Vec<StartingEntry>>>>,
    starting_entry_seq: AtomicU64,
    stopping_profiles: Arc<StdMutex<HashMap<String, ProfileRuntimeView>>>,
    shutting_down: Arc<AtomicBool>,
    updating_paused: Arc<AtomicBool>,
    paused_keep_open_profiles: StdMutex<Vec<String>>,
    rollback_cleanup_errors: StdMutex<Vec<String>>,
    shutdown_cancel: StdMutex<CancellationToken>,
    status_tx: broadcast::Sender<ProfileRuntimeView>,
}

/// Central orchestrator for Chromium profile lifecycles, proxy relays, CDP attestation,
/// survivor reconciliation, and persistent (`keep_open`) profiles.
pub struct Launcher {
    inner: Arc<LauncherState>,
}

impl Launcher {
    pub fn new(store: Arc<Store>, data_dir: PathBuf) -> Self {
        let (status_tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(LauncherState {
                store, data_dir, geo_cache: Arc::new(GeoIpCache::new()),
                running: RwLock::new(HashMap::new()),
                reserved_ports: StdMutex::new(HashSet::new()),
                profile_locks: StdMutex::new(HashMap::new()),
                cache_clears: Arc::new(StdMutex::new(HashMap::new())),
                cache_clear_generation: AtomicU64::new(0),
                starting_profiles: Arc::new(StdMutex::new(HashMap::new())),
                starting_entry_seq: AtomicU64::new(0),
                stopping_profiles: Arc::new(StdMutex::new(HashMap::new())),
                shutting_down: Arc::new(AtomicBool::new(false)),
                updating_paused: Arc::new(AtomicBool::new(false)),
                paused_keep_open_profiles: StdMutex::new(Vec::new()),
                rollback_cleanup_errors: StdMutex::new(Vec::new()),
                shutdown_cancel: StdMutex::new(CancellationToken::new()),
                status_tx,
            }),
        }
    }

    pub fn is_launch_blocked(&self) -> bool {
        self.inner.shutting_down.load(Ordering::SeqCst)
            || self.inner.updating_paused.load(Ordering::SeqCst)
    }

    fn launch_blocked_message(&self) -> Option<&'static str> {
        if self.inner.shutting_down.load(Ordering::SeqCst) {
            Some(SHUTTING_DOWN_MESSAGE)
        } else if self.inner.updating_paused.load(Ordering::SeqCst) {
            Some(UPDATING_PAUSED_MESSAGE)
        } else {
            None
        }
    }

    fn launch_cancel_error(&self, launch_cancel: &CancellationToken) -> Option<LauncherError> {
        if let Some(msg) = self.launch_blocked_message() {
            Some(LauncherError::LaunchFailed(msg.into()))
        } else if launch_cancel.is_cancelled() {
            Some(LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into()))
        } else {
            None
        }
    }

    pub fn store(&self) -> &Arc<Store> { &self.inner.store }
    pub fn data_dir(&self) -> &Path { &self.inner.data_dir }
    pub fn profiles_root(&self) -> PathBuf { self.inner.data_dir.join("profiles") }
    pub fn geo_cache(&self) -> &Arc<GeoIpCache> { &self.inner.geo_cache }
    pub fn subscribe_status(&self) -> broadcast::Receiver<ProfileRuntimeView> { self.inner.status_tx.subscribe() }

    /// Starts a profile (or attaches to an already-running / survivor instance respecting `keep_open`).
    pub async fn start_profile(&self, profile_id: &str, options: LaunchOptions) -> Result<LaunchOutcome, LauncherError> {
        let request_id = options
            .client_request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let launch_cancel = self.current_shutdown_token().child_token();
        let starting = StartingGuard::enter(
            &self.inner.starting_profiles,
            &self.inner.starting_entry_seq,
            profile_id,
            request_id.clone(),
            launch_cancel.clone(),
        );
        let started_at = starting.started_at();
        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;

        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            return Err(err);
        }
        let mut profile = self.inner.store.get_profile(profile_id)?.ok_or_else(|| LauncherError::ProfileNotFound(profile_id.into()))?;
        self.validate_launchable(&profile)?;
        let conflicts = self.inner.store.conflicting_profile_ids(profile_id)?;
        if !conflicts.is_empty() {
            return Err(LauncherError::LaunchFailed(format!(
                "Профиль '{profile_id}' конфликтует по регистру ID с профилем ({}); запуск заблокирован, чтобы не смешать каталоги данных",
                conflicts.join(", ")
            )));
        }

        if let Some(existing) = self.check_existing_running(&profile, &options).await? { return Ok(existing); }
        if let Some(adopted) = self.adopt_recorded_survivor(&profile, &options).await? { return Ok(adopted); }

        self.wait_for_cache_clear(profile_id).await;
        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            return Err(err);
        }

        let profiles_root = self.profiles_root();
        std::fs::create_dir_all(&profiles_root)?;
        let user_data_dir = resolve_profile_dir(&profiles_root, profile_id)?;
        std::fs::create_dir_all(&user_data_dir)?;
        let user_data_dir = canonicalize_or_abs(&user_data_dir);
        reap_orphan_holders(&user_data_dir).await?;
        if let Err(err) = crate::backup::recover_interrupted_restore(&user_data_dir) {
            return Err(LauncherError::LaunchFailed(format!(
                "failed to recover interrupted backup restore: {err}"
            )));
        }
        finish_pending_cleanup_if_marked(&user_data_dir, &profile.close_cleanup).await?;

        // Daily automatic backup while profile files are completely idle (non-fatal on error).
        let backup_data_dir = self.inner.data_dir.clone();
        let backup_profile_id = profile_id.to_owned();
        match tokio::task::spawn_blocking(move || {
            crate::backup::maybe_create_daily_auto_backup(&backup_data_dir, &backup_profile_id)
        })
        .await
        {
            Ok(Ok(Some(info))) => {
                tracing::info!(
                    profile_id,
                    backup_id = %info.id,
                    size_bytes = info.size_bytes,
                    "created daily auto backup before profile launch"
                );
            }
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                tracing::warn!(profile_id, error = %err, "daily auto backup failed; continuing launch");
            }
            Err(err) => {
                tracing::warn!(profile_id, error = %err, "daily auto backup task panicked; continuing launch");
            }
        }

        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            return Err(err);
        }
        let settings = self.inner.store.get_settings(&self.inner.data_dir.to_string_lossy())?;
        let runtime = resolve_active_runtime(&self.inner.data_dir, &settings)?;

        let debug_port = if profile.block_agent_access {
            0
        } else {
            self.allocate_debug_port()?
        };
        let (relay, launched_proxy, warning, effective_headless, spec) = {
            let mut prepared = None;
            for prepare_attempt in 0..2 {
                let (relay, launched_proxy, exit_ip, warning) = match self
                    .start_relay_and_sync_geoip_cancel(profile_id, &mut profile, &options, &launch_cancel)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        self.release_debug_port(debug_port);
                        return Err(err);
                    }
                };
                if let Some(err) = self.launch_cancel_error(&launch_cancel) {
                    if let Some(r) = relay { r.close(); }
                    self.release_debug_port(debug_port);
                    return Err(err);
                }

                let effective_headless = !profile.keep_open && options.headless;
                let effective_check = if let Some(ref spid) = profile.proxy_id {
                    self.inner.store.get_saved_proxy(spid).ok().flatten().and_then(|sp| sp.last_check)
                } else {
                    profile.last_proxy_check.clone()
                };
                let relay_proxy_url = relay.as_ref().map(ProxyRelayHandle::browser_proxy_url);
                let relay_supports_udp = effective_relay_supports_udp(
                    relay.as_ref().is_some_and(ProxyRelayHandle::supports_udp),
                    effective_check.as_ref(),
                );
                let relay_browser = relay_proxy_url.as_deref().map(|proxy_url| RelayBrowserSpec {
                    proxy_url,
                    supports_udp: relay_supports_udp,
                });
                let effective_webrtc = effective_webrtc_policy(&profile);
                let effective_locale = locale::canonicalize_bcp47_locale(&profile.fingerprint.locale);
                let effective_languages = effective_launch_languages(&effective_locale, &profile.fingerprint.languages);
                let block_geolocation = profile.block_agent_access
                    || (relay.is_some() && profile.fingerprint.geolocation.is_none());
                if let Err(err) = prepare_profile_preferences(
                    &user_data_dir,
                    effective_webrtc,
                    &effective_languages,
                    true,
                    relay.is_some(),
                    block_geolocation,
                ) {
                    if let Some(r) = relay { r.close(); }
                    self.release_debug_port(debug_port);
                    return Err(LauncherError::Io(err));
                }

                let mut launch_fp = profile.fingerprint.clone();
                (launch_fp.locale, launch_fp.languages) = (effective_locale, effective_languages);
                let builtin_ext_dir = if should_load_builtin_stealth_extension(&runtime) {
                    let dir = user_data_dir.join("_antidebrowser_stealth");
                    if let Err(err) = generate_stealth_extension(
                        &dir,
                        &launch_fp,
                        effective_webrtc,
                        false,
                    ) {
                        if let Some(r) = relay { r.close(); }
                        self.release_debug_port(debug_port);
                        return Err(LauncherError::Io(err));
                    }
                    Some(dir)
                } else {
                    None
                };
                let extension_dirs = resolve_extension_load_dirs(&self.inner.store, &profile.extensions, builtin_ext_dir.as_deref());
                let background_launch = should_background_launch(&options, effective_headless);
                let spec = build_chromium_command_spec(
                    &runtime, &profile, &user_data_dir, debug_port, relay_browser, &extension_dirs,
                    effective_headless, has_restorable_session(&user_data_dir), exit_ip.as_deref(), host_logical_cores(),
                    background_launch,
                );

                // Re-read latest profile right before spawning Chromium so concurrent proxy or
                // fingerprint edits during GeoIP/prep rebuild relay & spec instead of launching stale config.
                let fresh = match self.inner.store.get_profile(profile_id) {
                    Ok(Some(p)) => p,
                    Ok(None) => {
                        if let Some(r) = relay { r.close(); }
                        self.release_debug_port(debug_port);
                        return Err(LauncherError::ProfileNotFound(profile_id.into()));
                    }
                    Err(err) => {
                        if let Some(r) = relay { r.close(); }
                        self.release_debug_port(debug_port);
                        return Err(LauncherError::Store(err));
                    }
                };
                if let Err(err) = self.validate_launchable(&fresh) {
                    if let Some(r) = relay { r.close(); }
                    self.release_debug_port(debug_port);
                    return Err(err);
                }
                if fresh.block_agent_access != profile.block_agent_access {
                    if let Some(r) = relay { r.close(); }
                    self.release_debug_port(debug_port);
                    return Err(LauncherError::LaunchFailed("Настройка защиты профиля от ИИ-агентов изменилась во время запуска; повторите запуск".into()));
                }
                let fresh_proxy = match resolve_effective_proxy(&self.inner.store, &fresh) {
                    Ok(p) => p,
                    Err(err) => {
                        if let Some(r) = relay { r.close(); }
                        self.release_debug_port(debug_port);
                        return Err(LauncherError::Store(err));
                    }
                };
                let proxy_changed = fresh_proxy.as_ref().map(proxy_identity_key)
                    != launched_proxy.as_ref().map(proxy_identity_key);
                let fp_or_webrtc_changed = fresh.fingerprint != profile.fingerprint
                    || fresh.webrtc_policy != profile.webrtc_policy;
                if proxy_changed || fp_or_webrtc_changed {
                    if let Some(r) = relay { r.close(); }
                    if prepare_attempt > 0 {
                        self.release_debug_port(debug_port);
                        return Err(LauncherError::LaunchFailed(PROXY_CHANGED_DURING_LAUNCH_MESSAGE.into()));
                    }
                    profile = fresh;
                    continue;
                }
                let meta_changed = fresh.name != profile.name
                    || fresh.keep_open != profile.keep_open
                    || fresh.extensions != profile.extensions
                    || fresh.close_cleanup != profile.close_cleanup;
                profile = fresh;
                let (effective_headless, spec) = if meta_changed {
                    let effective_headless = !profile.keep_open && options.headless;
                    let extension_dirs = resolve_extension_load_dirs(&self.inner.store, &profile.extensions, builtin_ext_dir.as_deref());
                    let background_launch = should_background_launch(&options, effective_headless);
                    let spec = build_chromium_command_spec(
                        &runtime, &profile, &user_data_dir, debug_port, relay_browser, &extension_dirs,
                        effective_headless, has_restorable_session(&user_data_dir), exit_ip.as_deref(), host_logical_cores(),
                        background_launch,
                    );
                    (effective_headless, spec)
                } else {
                    (effective_headless, spec)
                };
                prepared = Some((relay, launched_proxy, warning, effective_headless, spec));
                break;
            }
            match prepared {
                Some(v) => v,
                None => {
                    self.release_debug_port(debug_port);
                    return Err(LauncherError::LaunchFailed(PROXY_CHANGED_DURING_LAUNCH_MESSAGE.into()));
                }
            }
        };
        let relay_port = relay.as_ref().map(ProxyRelayHandle::port);

        // Read previous SNSS session (merged with any unrecovered pending restore) strictly BEFORE
        // spawning Chromium so `--no-startup-window` cannot overwrite `Default/Sessions/Session_*`
        // first. Atomically write a pre-launch snapshot to `.antidebrowser-pending-restore.json`
        // BEFORE spawning Chromium so a mid-startup crash/SIGKILL never loses original tabs.
        let saved_session = if should_restore_session_via_cdp(&spec, &profile.close_cleanup) {
            let dir_for_session = user_data_dir.clone();
            let prep_res = tokio::task::spawn_blocking(move || -> io::Result<SavedSession> {
                let merged = read_saved_session_with_pending(&dir_for_session);
                if !merged.is_empty() {
                    let snapshot = merged.as_prelaunch_snapshot();
                    write_pending_restore(&dir_for_session, &snapshot)?;
                }
                Ok(merged)
            })
            .await;
            match prep_res {
                Ok(Ok(merged)) => merged,
                Ok(Err(err)) => {
                    let msg = format!("Не удалось сохранить резервную копию вкладок перед фоновым запуском: {err}");
                    self.rollback_failed_launch(profile_id, debug_port, relay, profile.keep_open, msg.clone());
                    return Err(LauncherError::LaunchFailed(msg));
                }
                Err(err) => {
                    let msg = format!("Сбой сохранения резервной копии вкладок перед фоновым запуском: {err}");
                    self.rollback_failed_launch(profile_id, debug_port, relay, profile.keep_open, msg.clone());
                    return Err(LauncherError::LaunchFailed(msg));
                }
            }
        } else if !effective_headless && !profile.close_cleanup.clear_tabs {
            let dir_for_session = user_data_dir.clone();
            tokio::task::spawn_blocking(move || read_session_for_manual_launch(&dir_for_session))
                .await
                .unwrap_or_default()
        } else {
            SavedSession::default()
        };

        let binary_sha256 = runtime.sha256.clone().or_else(|| compute_file_sha256(&spec.program).ok()).unwrap_or_default();
        let loaded_extension_ids = profile.extensions.clone();
        let launched_fingerprint = profile.fingerprint.clone();
        let persona_digest = compute_persona_digest(
            &profile.fingerprint,
            launched_proxy.as_ref(),
            profile.webrtc_policy,
            &profile.extensions,
            profile.block_agent_access,
        );
        let provisional = LaunchRecord {
            profile_id: profile_id.into(), pid: 0, debug_port, relay_port, ws_url: String::new(), started_at,
            binary_path: spec.program.to_string_lossy().into_owned(), binary_sha256,
            user_data_dir: user_data_dir.to_string_lossy().into_owned(),
            persona_digest: persona_digest.clone(),
            persona_json: launch_persona_json_with_extensions(&profile.fingerprint, launched_proxy.as_ref(), &loaded_extension_ids),
            headless: effective_headless,
        };
        if let Err(err) = self.inner.store.upsert_launch(&provisional) {
            self.release_debug_port(debug_port);
            if let Some(r) = relay { r.close(); }
            return Err(LauncherError::Store(err));
        }

        let mut sv = state_view(profile_id, ProfileLifecycleState::Starting, profile.keep_open, None);
        (sv.debug_port, sv.relay_port, sv.started_at) = ((debug_port > 0).then_some(debug_port), relay_port, Some(started_at));
        self.broadcast_status(sv);

        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            self.rollback_failed_launch(profile_id, debug_port, relay, profile.keep_open, err.to_string());
            return Err(err);
        }

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        for key in &spec.env_remove { cmd.env_remove(key); }
        for (k, v) in &spec.env_set { cmd.env(k, v); }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                self.rollback_failed_launch(profile_id, debug_port, relay, profile.keep_open, format!("spawn failed: {err}"));
                return Err(LauncherError::LaunchFailed(format!("failed to spawn Chromium '{}': {err}", spec.program.display())));
            }
        };
        let pid = child.id().unwrap_or(0);
        let shutdown_cancel = self.current_shutdown_token();
        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            let _ = child.kill().await;
            let _ = child.wait().await;
            self.rollback_failed_launch_after_exit(
                profile_id, debug_port, relay, profile.keep_open, &user_data_dir, &profile.close_cleanup, err.to_string(),
            ).await;
            return Err(err);
        }
        let shutting_down = self.inner.shutting_down.clone();
        let updating_paused = self.inner.updating_paused.clone();
        let cancel_for_alive = launch_cancel.clone();
        let ws_url = if debug_port == 0 {
            let check_deadline = Instant::now() + PROTECTED_STARTUP_VERIFY_DURATION;
            let mut startup_err: Option<LauncherError> = None;
            while Instant::now() < check_deadline {
                if let Some(err) = self.launch_cancel_error(&launch_cancel) {
                    startup_err = Some(err);
                    break;
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        startup_err = Some(LauncherError::LaunchFailed(format!(
                            "Защищённый браузер завершился сразу после запуска ({status})"
                        )));
                        break;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        startup_err = Some(LauncherError::LaunchFailed(format!(
                            "Не удалось проверить состояние защищённого браузера: {err}"
                        )));
                        break;
                    }
                }
                let rem = check_deadline.saturating_duration_since(Instant::now());
                let step = Duration::from_millis(100).min(rem);
                if step.is_zero() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown_cancel.cancelled() => {
                        startup_err = Some(self.launch_cancel_error(&launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(SHUTTING_DOWN_MESSAGE.into())));
                        break;
                    }
                    _ = launch_cancel.cancelled() => {
                        startup_err = Some(self.launch_cancel_error(&launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into())));
                        break;
                    }
                    _ = tokio::time::sleep(step) => {}
                }
            }
            if let Some(err) = startup_err {
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.rollback_failed_launch_after_exit(
                    profile_id, debug_port, relay, profile.keep_open, &user_data_dir, &profile.close_cleanup, err.to_string(),
                ).await;
                return Err(err);
            }
            String::new()
        } else {
            let wait_res = tokio::select! {
                biased;
                _ = shutdown_cancel.cancelled() => Err(self.launch_cancel_error(&launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(SHUTTING_DOWN_MESSAGE.into()))),
                _ = launch_cancel.cancelled() => Err(self.launch_cancel_error(&launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into()))),
                res = wait_for_cdp_ready(debug_port, CDP_READY_TIMEOUT, || {
                    !shutting_down.load(Ordering::SeqCst)
                        && !updating_paused.load(Ordering::SeqCst)
                        && !cancel_for_alive.is_cancelled()
                        && matches!(child.try_wait(), Ok(None))
                }) => match res {
                    Ok(_) if self.launch_blocked_message().is_some() => {
                        Err(LauncherError::LaunchFailed(self.launch_blocked_message().unwrap_or(SHUTTING_DOWN_MESSAGE).into()))
                    }
                    Ok(_) if launch_cancel.is_cancelled() => Err(LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into())),
                    Ok(info) => Ok(info),
                    Err(_) if self.launch_blocked_message().is_some() => {
                        Err(LauncherError::LaunchFailed(self.launch_blocked_message().unwrap_or(SHUTTING_DOWN_MESSAGE).into()))
                    }
                    Err(_) if launch_cancel.is_cancelled() => Err(LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into())),
                    Err(err) => Err(LauncherError::Cdp(err)),
                }
            };
            match wait_res {
                Ok(info) => info.web_socket_debugger_url,
                Err(err) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    self.rollback_failed_launch_after_exit(
                        profile_id, debug_port, relay, profile.keep_open, &user_data_dir, &profile.close_cleanup, err.to_string(),
                    ).await;
                    return Err(err);
                }
            }
        };

        let persisted_pending = if debug_port > 0 {
            restore_session_after_launch(
                profile_id,
                debug_port,
                &user_data_dir,
                &saved_session,
                spec.needs_background_window_init,
                profile.close_cleanup.clear_tabs,
                launch_cancel.clone(),
            )
            .await
        } else {
            SavedSession::default()
        };

        if let Some(err) = self.launch_cancel_error(&launch_cancel) {
            if !profile.close_cleanup.clear_tabs && persisted_pending.is_empty() && !saved_session.is_empty() {
                let snapshot = saved_session.as_prelaunch_snapshot();
                persist_pending_restore_outcome(&user_data_dir, &snapshot, false).await;
            }
            if debug_port > 0 {
                let _ = graceful_browser_close(debug_port, Duration::from_secs(2)).await;
            } else if pid > 0 {
                let _ = tokio::task::spawn_blocking(move || send_sigterm(pid)).await;
            }
            let exited_gracefully = matches!(
                tokio::time::timeout(Duration::from_secs(3), child.wait()).await,
                Ok(Ok(_))
            );
            if !exited_gracefully {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            self.rollback_failed_launch_after_exit(
                profile_id, debug_port, relay, profile.keep_open, &user_data_dir, &profile.close_cleanup, err.to_string(),
            ).await;
            return Err(err);
        }

        let _ = self.inner.store.upsert_launch(&LaunchRecord { pid, ws_url: ws_url.clone(), ..provisional });
        let _ = self.inner.store.touch_last_open(profile_id);

        let view = self
            .register_running_handle(
                profile_id.into(), pid, debug_port, relay_port, ws_url, started_at,
                request_id, spec.program, user_data_dir, persona_digest.clone(), Some(launched_fingerprint), loaded_extension_ids,
                effective_headless, profile.keep_open, false,
                Some(child), relay, Some((profile.fingerprint.avail_width, profile.fingerprint.avail_height)), Some(&persona_digest),
            )
            .await;

        Ok(LaunchOutcome {
            runtime: view, already_open: false,
            owned_by_connection: options.automation_client && !profile.keep_open,
            keep_open: profile.keep_open, warning,
        })
    }

    pub async fn stop_profile(&self, profile_id: &str, from_automation: bool) -> Result<CloseOutcome, LauncherError> {
        self.stop_profile_inner(profile_id, from_automation, None, None, true, false).await.map(|(o, _, _)| o)
    }

    /// Stops a running profile WITHOUT running `CloseCleanupPolicy` (e.g. before a `PreRestore`
    /// backup snapshot during restore, so live profile data is preserved for the safety snapshot).
    pub async fn stop_profile_skip_cleanup(&self, profile_id: &str, automation_client: bool) -> Result<CloseOutcome, LauncherError> {
        self.stop_profile_inner(profile_id, automation_client, None, None, true, true).await.map(|(o, _, _)| o)
    }

    /// Atomically verifies `expected_started_at` under the per-profile lock before stopping.
    pub async fn stop_profile_if_started_at(
        &self,
        profile_id: &str,
        from_automation: bool,
        expected_started_at: Option<i64>,
    ) -> Result<(CloseOutcome, bool), LauncherError> {
        self.stop_profile_inner(profile_id, from_automation, expected_started_at, None, true, false)
            .await
            .map(|(o, changed, _)| (o, changed))
    }

    /// Atomically verifies `expected_request_id` (cancelling an in-flight start if matching,
    /// stopping a running handle launched with that `request_id`, or returning `instance_changed: true`
    /// without touching manual/other-client instances).
    pub async fn stop_profile_if_request(
        &self,
        profile_id: &str,
        from_automation: bool,
        expected_request_id: Option<&str>,
    ) -> Result<(CloseOutcome, bool), LauncherError> {
        self.stop_profile_inner(profile_id, from_automation, None, expected_request_id, true, false)
            .await
            .map(|(o, changed, _)| (o, changed))
    }

    /// Atomically verifies optional `expected_started_at` and/or `expected_request_id` before stopping.
    pub async fn stop_profile_guarded(
        &self,
        profile_id: &str,
        from_automation: bool,
        expected_started_at: Option<i64>,
        expected_request_id: Option<&str>,
    ) -> Result<(CloseOutcome, bool), LauncherError> {
        self.stop_profile_inner(profile_id, from_automation, expected_started_at, expected_request_id, true, false)
            .await
            .map(|(o, changed, _)| (o, changed))
    }

    async fn stop_profile_inner(
        &self,
        profile_id: &str,
        from_automation: bool,
        expected_started_at: Option<i64>,
        expected_request_id: Option<&str>,
        wait_for_cleanup: bool,
        skip_close_cleanup: bool,
    ) -> Result<(CloseOutcome, bool, Option<CacheClearRx>), LauncherError> {
        if from_automation
            && self
                .inner
                .store
                .get_profile(profile_id)?
                .is_some_and(|p| p.keep_open)
        {
            return Ok((CloseOutcome { closed: false, kept_open: true, keep_open: true }, false, None));
        }

        let normalized_req_id = expected_request_id.map(str::trim).filter(|s| !s.is_empty());
        let mut cancelled_starting = false;
        if let Some(req_id) = normalized_req_id {
            if let Ok(starting) = self.inner.starting_profiles.lock() {
                if let Some(entries) = starting.get(profile_id) {
                    for entry in entries {
                        if entry.request_id.as_deref() == Some(req_id) {
                            entry.cancel.cancel();
                            cancelled_starting = true;
                        }
                    }
                }
            }
        }

        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;

        let profile_opt = self.inner.store.get_profile(profile_id)?;
        let keep_open = profile_opt.as_ref().is_some_and(|p| p.keep_open);

        if from_automation && keep_open {
            return Ok((CloseOutcome { closed: false, kept_open: true, keep_open: true }, false, None));
        }

        if let Some(req_id) = normalized_req_id {
            let running_match = self.inner.running.read().await.get(profile_id).map(|h| {
                (h.launch_request_id.clone(), h.started_at)
            });
            match running_match {
                Some((ref current_req_id, current_started_at)) => {
                    if current_req_id.as_deref() != Some(req_id)
                        || expected_started_at.is_some_and(|exp| exp != current_started_at)
                    {
                        return Ok((CloseOutcome { closed: false, kept_open: false, keep_open }, true, None));
                    }
                }
                None => {
                    if cancelled_starting {
                        return Ok((CloseOutcome { closed: true, kept_open: false, keep_open }, false, None));
                    }
                    return Ok((CloseOutcome { closed: false, kept_open: false, keep_open }, true, None));
                }
            }
        } else if let Some(exp) = expected_started_at {
            let current_started_at = match self.inner.running.read().await.get(profile_id).map(|h| h.started_at) {
                Some(sa) => Some(sa),
                None => self.inner.store.get_launch(profile_id)?.map(|l| l.started_at),
            };
            if current_started_at != Some(exp) {
                return Ok((CloseOutcome { closed: false, kept_open: false, keep_open }, true, None));
            }
        }

        let (debug_port, binary_path, user_data_dir, mut handle_opt, stopping_guard) = {
            let mut running = self.inner.running.write().await;
            let handle_opt = running.remove(profile_id);
            let (debug_port, binary_path, user_data_dir, pid, relay_port, started_at, handle_opt) = if let Some(h) = handle_opt {
                (h.debug_port, h.binary_path.clone(), h.user_data_dir.clone(), Some(h.pid), h.relay_port, Some(h.started_at), Some(h))
            } else if let Some(l) = self.inner.store.get_launch(profile_id)? {
                (l.debug_port, PathBuf::from(l.binary_path), PathBuf::from(l.user_data_dir), (l.pid > 0).then_some(l.pid), l.relay_port, Some(l.started_at), None)
            } else {
                return Ok((CloseOutcome { closed: false, kept_open: false, keep_open }, false, None));
            };
            let mut stopping = state_view(profile_id, ProfileLifecycleState::Stopping, keep_open, None);
            stopping.pid = pid;
            stopping.debug_port = (debug_port > 0).then_some(debug_port);
            stopping.relay_port = relay_port;
            stopping.started_at = started_at;
            let guard = StoppingGuard::enter(&self.inner.stopping_profiles, profile_id, stopping.clone());
            drop(running);
            self.broadcast_status(stopping);
            (debug_port, binary_path, user_data_dir, handle_opt, guard)
        };

        let owner_before_close = {
            let (b, d) = (binary_path.clone(), user_data_dir.clone());
            tokio::task::spawn_blocking(move || {
                let owner = verify_launch_owner(&b, debug_port, &d);
                let holders = if matches!(owner, Ok(None)) { Some(find_profile_dir_holders(&d)) } else { None };
                (owner, holders)
            })
            .await
            .unwrap_or_else(|e| (Err(io::Error::other(e.to_string())), None))
        };

        let mut exited_cleanly = false;
        let mut skip_kill_due_to_scan_err = false;
        match owner_before_close {
            (Ok(Some(owner_pi)), _) => {
                if debug_port == 0 {
                    let owner_pid = owner_pi.pid;
                    let _ = tokio::task::spawn_blocking(move || send_sigterm(owner_pid)).await;
                    let graceful_deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
                    while Instant::now() < graceful_deadline {
                        let child_done = handle_opt.as_mut().and_then(|h| h.child.as_mut()).is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
                        if !has_live_owner_blocking(&binary_path, 0, &user_data_dir).await {
                            if child_done || handle_opt.as_ref().and_then(|h| h.child.as_ref()).is_none() {
                                exited_cleanly = true;
                                break;
                            }
                            if let Some(c) = handle_opt.as_mut().and_then(|h| h.child.as_mut()) {
                                let _ = c.try_wait();
                            }
                            exited_cleanly = true;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                } else {
                    let _ = graceful_browser_close(debug_port, Duration::from_secs(3)).await;

                    let graceful_deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
                    while Instant::now() < graceful_deadline {
                        let child_done = handle_opt.as_mut().and_then(|h| h.child.as_mut()).is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
                        if child_done && !has_live_owner_blocking(&binary_path, debug_port, &user_data_dir).await {
                            exited_cleanly = true;
                            break;
                        }
                        match fetch_cdp_version(debug_port, Duration::from_millis(400)).await {
                            Ok(_) | Err(CdpError::Timeout(_)) => {}
                            Err(_) if !has_live_owner_blocking(&binary_path, debug_port, &user_data_dir).await => { exited_cleanly = true; break; }
                            Err(_) => {}
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                }
            }
            (Ok(None), Some(Ok(holders))) if holders.is_empty() => {
                exited_cleanly = true;
            }
            (Ok(None), Some(Ok(_))) => {
                // Port is not owned by our browser; skip Browser.close and fall through to SIGKILL on holders.
            }
            _ => {
                // Process scan failed; never send Browser.close to an unverified debug_port.
                skip_kill_due_to_scan_err = true;
            }
        }

        if !exited_cleanly && !skip_kill_due_to_scan_err {
            kill_profile_processes_blocking(&binary_path, debug_port, &user_data_dir).await;
            let kill_deadline = Instant::now() + TEARDOWN_KILL_TIMEOUT;
            while Instant::now() < kill_deadline {
                if let Some(c) = handle_opt.as_mut().and_then(|h| h.child.as_mut()) { let _ = c.try_wait(); }
                if !has_live_owner_blocking(&binary_path, debug_port, &user_data_dir).await { break; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        let final_check = if exited_cleanly {
            OwnerCheck::Dead
        } else if skip_kill_due_to_scan_err {
            OwnerCheck::Unknown
        } else {
            check_live_owner_blocking(&binary_path, debug_port, &user_data_dir).await
        };
        if final_check != OwnerCheck::Dead {
            let why = if final_check == OwnerCheck::Alive { "браузер не завершился даже после принудительной остановки" } else { "не удалось проверить, завершился ли браузер" };
            let message = format!("{why}; профиль '{profile_id}' остаётся запущенным");
            if let Some(handle) = handle_opt.take() {
                let mut view = handle.to_view(None);
                (view.keep_open, view.error) = (keep_open, Some(message.clone()));
                self.inner.running.write().await.insert(profile_id.into(), handle);
                drop(stopping_guard);
                self.broadcast_status(view);
            } else {
                drop(stopping_guard);
                self.broadcast_error(profile_id, keep_open, message.clone());
            }
            return Err(LauncherError::StopFailed(message));
        }

        if let Some(ref mut h) = handle_opt {
            if let Some(ref mut c) = h.child { let _ = tokio::time::timeout(Duration::from_secs(1), c.wait()).await; }
            h.shutdown_aux_tasks(true);
        }

        let _ = self.inner.store.delete_launch(profile_id);
        self.release_debug_port(debug_port);
        let clear_rx = self.spawn_post_stop_cache_clear_inner(profile_id.into(), user_data_dir, skip_close_cleanup);
        if wait_for_cleanup && (skip_close_cleanup || profile_opt.as_ref().is_some_and(|p| p.close_cleanup.is_any_enabled())) {
            let cleanup_errors = await_cache_clear_rx(clear_rx).await;
            if !cleanup_errors.is_empty() {
                let message = format!(
                    "Профиль остановлен, но не удалось полностью очистить данные: {}",
                    cleanup_errors.join("; ")
                );
                drop(stopping_guard);
                self.broadcast_error(profile_id, keep_open, message.clone());
                return Err(LauncherError::StopFailed(message));
            }
            drop(stopping_guard);
            self.broadcast_status(state_view(profile_id, ProfileLifecycleState::Stopped, keep_open, None));
            return Ok((CloseOutcome { closed: true, kept_open: false, keep_open }, false, None));
        }

        drop(stopping_guard);
        self.broadcast_status(state_view(profile_id, ProfileLifecycleState::Stopped, keep_open, None));
        Ok((CloseOutcome { closed: true, kept_open: false, keep_open }, false, Some(clear_rx)))
    }

    /// Raises and focuses the browser window of a running profile (cleaning up if exited externally).
    pub async fn focus_profile(&self, profile_id: &str) -> Result<(), LauncherError> {
        let meta = self.inner.running.read().await.get(profile_id).map(|h| {
            (h.debug_port, Some(h.pid), Some(h.started_at), h.binary_path.clone(), h.user_data_dir.clone())
        });
        let (port, pid, started_at, bin, dir) = if let Some(m) = meta {
            m
        } else if let Some(l) = self.inner.store.get_launch(profile_id).ok().flatten() {
            (l.debug_port, (l.pid > 0).then_some(l.pid), None, PathBuf::from(l.binary_path), PathBuf::from(l.user_data_dir))
        } else {
            return Err(LauncherError::NotRunning(profile_id.into()));
        };

        if !self.check_focus_alive_or_cleanup(profile_id, port, started_at, &bin, &dir).await {
            return Err(LauncherError::BrowserAlreadyClosed(profile_id.into()));
        }
        let effective_pid = if port == 0 && pid.is_none() {
            let (b, d) = (bin.clone(), dir.clone());
            tokio::task::spawn_blocking(move || verify_launch_owner(&b, 0, &d).ok().flatten().map(|pi| pi.pid))
                .await
                .ok()
                .flatten()
        } else {
            pid
        };
        match raise_browser_window(port, effective_pid).await {
            Ok(()) => Ok(()),
            Err(err) => {
                if !self.check_focus_alive_or_cleanup(profile_id, port, started_at, &bin, &dir).await {
                    return Err(LauncherError::BrowserAlreadyClosed(profile_id.into()));
                }
                Err(LauncherError::Cdp(err))
            }
        }
    }

    pub async fn capture_and_attest_fingerprint(&self, profile_id: &str) -> Result<(ObservedFingerprint, FingerprintVerdict), LauncherError> {
        let (port, launched_fp) = self.resolve_verified_attestation_target(profile_id).await?;
        let profile_before = self.inner.store.get_profile(profile_id)?.ok_or_else(|| LauncherError::ProfileNotFound(profile_id.into()))?;
        if launched_fp.as_ref().is_some_and(|lfp| lfp != &profile_before.fingerprint) {
            return Err(LauncherError::LaunchFailed(FINGERPRINT_CHANGED_RESTART_MESSAGE.into()));
        }
        let observed = capture_fingerprint_via_cdp(port, Duration::from_secs(20)).await?;
        let profile = self.inner.store.get_profile(profile_id)?.ok_or_else(|| LauncherError::ProfileNotFound(profile_id.into()))?;
        if profile.fingerprint != profile_before.fingerprint
            || launched_fp.as_ref().is_some_and(|lfp| lfp != &profile.fingerprint)
        {
            return Err(LauncherError::LaunchFailed(FINGERPRINT_CHANGED_RESTART_MESSAGE.into()));
        }
        let had_baseline = profile.fp_expected.is_some();
        let expected = profile.fp_expected.unwrap_or_else(|| observed.clone());
        let verdict = evaluate_attestation(&expected, &observed);
        // Never freeze an incomplete baseline snapshot (missing fields) as fp_expected.
        let expected_to_save = (had_baseline || verdict.matched).then_some(&expected);
        self.inner.store.save_fingerprint_attestation(profile_id, expected_to_save, Some(&observed), Some(&verdict))?;
        Ok((observed, verdict))
    }

    pub async fn reconcile_survivors(&self) -> Result<Vec<ProfileRuntimeView>, LauncherError> {
        let mut recovered = Vec::new();
        for listed in self.inner.store.list_launches()? {
            let lock = self.get_profile_lock(&listed.profile_id);
            let _guard = lock.lock().await;
            if self.inner.running.read().await.contains_key(&listed.profile_id) { continue; }
            let Some(launch) = self.inner.store.get_launch(&listed.profile_id)? else { continue };
            match verify_launch_owner_blocking(&launch).await {
                Ok(Some(pi)) => {
                    let prof = self.inner.store.get_profile(&launch.profile_id)?;
                    if let Some(view) = self.adopt_survivor(launch, pi, prof).await {
                        recovered.push(view);
                    }
                }
                Ok(None) => {
                    self.cleanup_dead_launch(&launch.profile_id, launch.debug_port, PathBuf::from(launch.user_data_dir));
                }
                Err(err) => {
                    tracing::warn!(profile_id = %launch.profile_id, debug_port = launch.debug_port, error = %err, "OS scan failed; quarantining port");
                    self.reserve_explicit_port(launch.debug_port);
                }
            }
        }
        Ok(recovered)
    }

    pub async fn auto_start_persistent_profiles(&self, cancel: CancellationToken) -> Vec<(String, Result<LaunchOutcome, LauncherError>)> {
        let Ok(profiles) = self.inner.store.list_keep_open_profiles() else { return Vec::new() };
        let mut results = Vec::new();
        for p in profiles {
            if cancel.is_cancelled() || self.is_launch_blocked() { break; }
            if p.trashed_at > 0 || p.proxy_error.is_some() { continue; }
            let res = self.start_profile(&p.id, LaunchOptions { background: true, ..Default::default() }).await;
            if let Err(ref err) = res { tracing::warn!(profile_id = %p.id, error = %err, "auto-start failed"); }
            results.push((p.id, res));
        }
        results
    }

    fn current_shutdown_token(&self) -> CancellationToken {
        self.inner
            .shutdown_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn stop_all_internal(&self, cache_clear_timeout: Duration, for_update: bool) -> (Vec<String>, Vec<String>) {
        if for_update {
            self.inner.updating_paused.store(true, Ordering::SeqCst);
        } else {
            self.inner.shutting_down.store(true, Ordering::SeqCst);
            if let Ok(mut paused) = self.inner.paused_keep_open_profiles.lock() {
                paused.clear();
            }
        }
        self.current_shutdown_token().cancel();
        let starting: Vec<String> = self
            .inner
            .starting_profiles
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for id in &starting {
            let lock = self.get_profile_lock(id);
            let _wait = lock.lock().await;
        }
        let mut errors: Vec<String> = Vec::new();
        let mut ids: HashSet<String> = self.inner.running.read().await.keys().cloned().collect();
        match self.inner.store.list_launches() {
            Ok(launches) => ids.extend(launches.into_iter().map(|l| l.profile_id)),
            Err(err) => {
                tracing::warn!(error = %err, "failed to list active launches during stop_all");
                errors.push(format!("не удалось получить список запущенных профилей: {err}"));
            }
        }
        let mut sorted_ids: Vec<String> = ids.into_iter().collect();
        sorted_ids.sort();

        let mut keep_open_candidates: Vec<String> = sorted_ids
            .iter()
            .filter(|id| {
                self.inner
                    .store
                    .get_profile(id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.keep_open && p.trashed_at == 0 && p.proxy_error.is_none())
            })
            .cloned()
            .collect();
        for id in &starting {
            if !keep_open_candidates.contains(id)
                && self
                    .inner
                    .store
                    .get_profile(id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.keep_open && p.trashed_at == 0 && p.proxy_error.is_none())
            {
                keep_open_candidates.push(id.clone());
            }
        }

        let results = futures_util::future::join_all(sorted_ids.iter().map(|id| async move {
            (id.clone(), self.stop_profile_inner(id, false, None, None, false, false).await)
        }))
        .await;
        let mut failed_stop_ids: HashSet<String> = HashSet::new();
        let mut clear_rxs: Vec<(String, CacheClearRx)> = Vec::new();
        for (id, res) in results {
            match res {
                Ok((_, _, Some(rx))) => clear_rxs.push((id, rx)),
                Ok((_, _, None)) => {}
                Err(err) => {
                    tracing::warn!(profile_id = %id, error = %err, "error stopping profile during shutdown");
                    errors.push(format!("профиль '{id}': {err}"));
                    failed_stop_ids.insert(id);
                }
            }
        }
        let stopped_keep_open: Vec<String> = keep_open_candidates
            .into_iter()
            .filter(|id| !failed_stop_ids.contains(id))
            .collect();
        if for_update {
            if let Ok(mut paused) = self.inner.paused_keep_open_profiles.lock() {
                *paused = stopped_keep_open.clone();
            }
        }

        let waited = tokio::time::timeout(cache_clear_timeout, async {
            let mut cleanup_errors: Vec<String> = Vec::new();
            let direct_results = futures_util::future::join_all(
                clear_rxs.into_iter().map(|(pid, rx)| async move { (pid, await_cache_clear_rx(rx).await) }),
            )
            .await;
            let mut seen_pids: HashSet<String> = HashSet::new();
            for (pid, errs) in direct_results {
                seen_pids.insert(pid.clone());
                for e in errs {
                    cleanup_errors.push(format!("очистка профиля '{pid}': {e}"));
                }
            }
            for e in self.wait_for_all_cache_clears().await {
                if !cleanup_errors.contains(&e)
                    && !seen_pids.iter().any(|pid| e.starts_with(&format!("очистка профиля '{pid}': ")))
                {
                    cleanup_errors.push(e);
                }
            }
            cleanup_errors
        })
        .await;
        match waited {
            Ok(cleanup_errors) => errors.extend(cleanup_errors),
            Err(_) => {
                tracing::warn!("timed out waiting for post-stop cache/privacy cleanup barriers during shutdown");
                errors.push("фоновая очистка кэша и данных профилей не успела завершиться вовремя".into());
            }
        }
        let rollback_errors = std::mem::take(
            &mut *self
                .inner
                .rollback_cleanup_errors
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for e in rollback_errors {
            if !errors.contains(&e) {
                errors.push(e);
            }
        }
        (errors, stopped_keep_open)
    }

    /// Gracefully stops ALL active profiles (including `keep_open`) in parallel on app exit.
    pub async fn stop_all_graceful(&self) {
        let _ = self.stop_all_internal(SHUTDOWN_CACHE_CLEAR_TIMEOUT, false).await;
    }

    /// Gracefully stops ALL active profiles on app exit and returns an error listing any profiles
    /// that failed to stop or clean up. On failure, resets `shutting_down`, restores a fresh
    /// cancellation token, and restarts any stopped `keep_open` profiles so the app remains usable.
    pub async fn stop_all_graceful_checked(&self) -> Result<(), String> {
        self.stop_all_graceful_checked_with_timeout(SHUTDOWN_CACHE_CLEAR_TIMEOUT).await
    }

    async fn stop_all_graceful_checked_with_timeout(&self, cache_clear_timeout: Duration) -> Result<(), String> {
        let (errors, stopped_keep_open) = self.stop_all_internal(cache_clear_timeout, false).await;
        if !errors.is_empty() {
            self.inner.shutting_down.store(false, Ordering::SeqCst);
            if !self.inner.updating_paused.load(Ordering::SeqCst) {
                *self
                    .inner
                    .shutdown_cancel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = CancellationToken::new();
                self.spawn_restart_keep_open_profiles(stopped_keep_open);
            }
            return Err(format!(
                "Не удалось корректно остановить все профили перед выходом: {}",
                errors.join("; ")
            ));
        }
        Ok(())
    }

    /// Pauses new profile launches and gracefully stops all active profiles before installing an app update.
    /// Automatically calls [`Self::resume_after_failed_update`] and returns a descriptive Russian error
    /// if any profile fails to stop or post-stop cleanup fails or times out.
    pub async fn pause_and_stop_all_for_update(&self) -> Result<(), String> {
        self.pause_and_stop_all_with_timeout(SHUTDOWN_CACHE_CLEAR_TIMEOUT).await
    }

    async fn pause_and_stop_all_with_timeout(&self, cache_clear_timeout: Duration) -> Result<(), String> {
        let (errors, _) = self.stop_all_internal(cache_clear_timeout, true).await;
        if !errors.is_empty() {
            self.resume_after_failed_update();
            return Err(format!(
                "Не удалось подготовить приложение к обновлению: {}",
                errors.join("; ")
            ));
        }
        Ok(())
    }

    /// Restores launcher availability after an aborted or failed app update installation.
    /// Never clears irreversible `shutting_down`. Re-starts previously running `keep_open`
    /// profiles silently in the background when the app is not shutting down.
    pub fn resume_after_failed_update(&self) {
        self.inner.updating_paused.store(false, Ordering::SeqCst);
        if self.inner.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        *self
            .inner
            .shutdown_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = CancellationToken::new();
        let to_restart: Vec<String> = self
            .inner
            .paused_keep_open_profiles
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        self.spawn_restart_keep_open_profiles(to_restart);
    }

    fn spawn_restart_keep_open_profiles(&self, to_restart: Vec<String>) {
        if to_restart.is_empty() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let launcher = Launcher { inner: self.inner.clone() };
            rt.spawn(async move {
                for id in to_restart {
                    if launcher.is_launch_blocked() {
                        break;
                    }
                    let still_keep_open = launcher
                        .inner
                        .store
                        .get_profile(&id)
                        .ok()
                        .flatten()
                        .is_some_and(|p| p.keep_open && p.trashed_at == 0 && p.proxy_error.is_none());
                    if !still_keep_open {
                        continue;
                    }
                    if let Err(err) = launcher
                        .start_profile(&id, LaunchOptions { background: true, ..Default::default() })
                        .await
                    {
                        tracing::warn!(profile_id = %id, error = %err, "failed to restart keep_open profile after aborted stop/update");
                    }
                }
            });
        }
    }

    pub async fn active_profile_count(&self) -> usize {
        let mut ids: HashSet<String> = self.inner.running.read().await.keys().cloned().collect();
        if let Ok(starting) = self.inner.starting_profiles.lock() {
            ids.extend(starting.keys().cloned());
        }
        if let Ok(stopping) = self.inner.stopping_profiles.lock() {
            ids.extend(stopping.keys().cloned());
        }
        if let Ok(launches) = self.inner.store.list_launches() {
            ids.extend(launches.into_iter().map(|l| l.profile_id));
        }
        ids.len()
    }

    pub async fn is_extension_loaded_in_any_running(&self, ext_id: &str) -> bool {
        if self
            .inner
            .running
            .read()
            .await
            .values()
            .any(|h| h.loaded_extension_ids.iter().any(|id| id == ext_id))
        {
            return true;
        }
        if let Ok(launches) = self.inner.store.list_launches() {
            for launch in launches {
                if let Some(loaded) = launch_loaded_extensions(&launch.persona_json) {
                    if loaded.iter().any(|id| id == ext_id) {
                        return true;
                    }
                } else if self
                    .inner
                    .store
                    .get_profile(&launch.profile_id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.extensions.iter().any(|id| id == ext_id))
                {
                    return true;
                }
            }
        }
        false
    }

    /// Verifies that `profile_id` is currently running with a CDP port owned by our Chromium binary.
    pub async fn verify_running_cdp_owner(&self, profile_id: &str) -> Result<u16, LauncherError> {
        let meta = self.inner.running.read().await.get(profile_id).map(|h| {
            (h.debug_port, h.binary_path.clone(), h.user_data_dir.clone())
        });
        let Some((debug_port, binary_path, user_data_dir)) = meta else {
            return Err(LauncherError::NotRunning(profile_id.into()));
        };
        if debug_port == 0 {
            return Err(LauncherError::NotRunning(profile_id.into()));
        }
        let owner = tokio::task::spawn_blocking(move || verify_launch_owner(&binary_path, debug_port, &user_data_dir))
            .await
            .map_err(|e| LauncherError::LaunchFailed(format!("OS owner check task failed: {e}")))?;
        match owner {
            Ok(Some(_)) => Ok(debug_port),
            Ok(None) => Err(LauncherError::NotRunning(profile_id.into())),
            Err(_) => Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into())),
        }
    }

    #[cfg(test)]
    pub(crate) async fn insert_test_running_handle(&self, profile: &Profile, started_at: i64) {
        self.insert_test_running_handle_with_request(profile, started_at, None).await;
    }

    #[cfg(test)]
    pub(crate) async fn insert_test_running_handle_on_port(&self, profile: &Profile, started_at: i64, debug_port: u16) {
        let h = RunningProfileHandle {
            profile_id: profile.id.clone(), pid: 4242, debug_port, relay_port: None,
            ws_url: format!("ws://127.0.0.1:{debug_port}/devtools/browser/test"), started_at,
            launch_request_id: None,
            binary_path: PathBuf::from("/bin/bash"), user_data_dir: self.profiles_root().join(&profile.id),
            persona_digest: self.persona_digest(profile),
            launched_fingerprint: Some(profile.fingerprint.clone()),
            loaded_extension_ids: profile.extensions.clone(),
            headless: false, keep_open: profile.keep_open,
            relay_restore_failed: false, child: None, relay: None, cancel_token: CancellationToken::new(),
            window_fit_task: None, geo_watcher_task: None, exit_watcher_task: None,
        };
        self.inner.running.write().await.insert(profile.id.clone(), h);
    }

    #[cfg(test)]
    pub(crate) async fn insert_test_running_handle_with_request(
        &self,
        profile: &Profile,
        started_at: i64,
        launch_request_id: Option<String>,
    ) {
        let h = RunningProfileHandle {
            profile_id: profile.id.clone(), pid: 4242, debug_port: 9556, relay_port: None,
            ws_url: "ws://127.0.0.1:9556/devtools/browser/test".into(), started_at,
            launch_request_id,
            binary_path: PathBuf::from("/bin/bash"), user_data_dir: self.profiles_root().join(&profile.id),
            persona_digest: self.persona_digest(profile),
            launched_fingerprint: Some(profile.fingerprint.clone()),
            loaded_extension_ids: profile.extensions.clone(),
            headless: false, keep_open: profile.keep_open,
            relay_restore_failed: false, child: None, relay: None, cancel_token: CancellationToken::new(),
            window_fit_task: None, geo_watcher_task: None, exit_watcher_task: None,
        };
        self.inner.running.write().await.insert(profile.id.clone(), h);
    }

    pub async fn runtime_views(&self) -> Vec<ProfileRuntimeView> {
        let running = self.inner.running.read().await;
        let mut seen: HashSet<String> = running.keys().cloned().collect();
        let mut views: Vec<ProfileRuntimeView> = running.iter().map(|(id, h)| self.view_with_current_profile(id, h)).collect();
        let stopping_views: Vec<ProfileRuntimeView> = self
            .inner
            .stopping_profiles
            .lock()
            .map(|m| m.iter().filter(|(id, _)| !seen.contains(*id)).map(|(_, v)| v.clone()).collect())
            .unwrap_or_default();
        for v in &stopping_views {
            seen.insert(v.profile_id.clone());
        }
        let starting_ids: Vec<String> = self
            .inner
            .starting_profiles
            .lock()
            .map(|m| m.keys().filter(|id| !seen.contains(*id)).cloned().collect())
            .unwrap_or_default();
        drop(running);
        views.extend(stopping_views);
        for id in starting_ids {
            views.push(self.starting_view(&id));
        }
        views
    }

    pub async fn runtime_view(&self, profile_id: &str) -> Option<ProfileRuntimeView> {
        let map = self.inner.running.read().await;
        if let Some(h) = map.get(profile_id) {
            return Some(self.view_with_current_profile(profile_id, h));
        }
        drop(map);
        if let Ok(stopping) = self.inner.stopping_profiles.lock() {
            if let Some(v) = stopping.get(profile_id) {
                return Some(v.clone());
            }
        }
        if self.inner.starting_profiles.lock().is_ok_and(|m| m.contains_key(profile_id)) {
            return Some(self.starting_view(profile_id));
        }
        None
    }

    pub async fn is_profile_busy(&self, profile_id: &str) -> bool {
        self.inner.starting_profiles.lock().is_ok_and(|m| m.contains_key(profile_id))
            || self.inner.stopping_profiles.lock().is_ok_and(|m| m.contains_key(profile_id))
            || self.inner.running.read().await.contains_key(profile_id)
            || self.inner.store.get_launch(profile_id).ok().flatten().is_some()
            || self.inner.cache_clears.lock().ok().and_then(|m| m.get(profile_id).map(|b| b.done.borrow().is_none())).unwrap_or(false)
    }

    pub async fn wait_for_cache_clear(&self, profile_id: &str) -> Vec<String> {
        let rx_opt = self.inner.cache_clears.lock().ok().and_then(|m| m.get(profile_id).map(|b| b.done.clone()));
        if let Some(rx) = rx_opt {
            return await_cache_clear_rx(rx).await;
        }
        Vec::new()
    }

    pub async fn ws_url(&self, profile_id: &str) -> Option<String> {
        self.inner.running.read().await.get(profile_id).map(|h| h.ws_url.clone())
    }

    pub fn get_profile_lock(&self, profile_id: &str) -> Arc<AsyncMutex<()>> {
        self.inner.profile_locks.lock().expect("profile_locks mutex")
            .entry(profile_id.to_owned()).or_insert_with(|| Arc::new(AsyncMutex::new(()))).clone()
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    async fn register_running_handle(
        &self,
        profile_id: String,
        pid: u32,
        debug_port: u16,
        relay_port: Option<u16>,
        ws_url: String,
        started_at: i64,
        launch_request_id: Option<String>,
        binary_path: PathBuf,
        user_data_dir: PathBuf,
        persona_digest: String,
        launched_fingerprint: Option<FingerprintConfig>,
        loaded_extension_ids: Vec<String>,
        headless: bool,
        keep_open: bool,
        relay_restore_failed: bool,
        child: Option<Child>,
        relay: Option<ProxyRelayHandle>,
        window_fit_bounds: Option<(u32, u32)>,
        current_digest: Option<&str>,
    ) -> ProfileRuntimeView {
        let cancel_token = CancellationToken::new();
        let window_fit_task = (!headless && debug_port > 0).then(|| {
            window_fit_bounds.map(|(w, h)| spawn_window_fit_watcher(debug_port, w, h, cancel_token.clone()))
        }).flatten();
        let geo_watcher_task = (debug_port > 0).then(|| {
            launched_fingerprint.as_ref().and_then(|fp| fp.geolocation.as_ref()).map(|geo| {
                spawn_geolocation_watcher(
                    debug_port,
                    geo.latitude,
                    geo.longitude,
                    geo.accuracy,
                    cancel_token.clone(),
                )
            })
        }).flatten();
        let exit_watcher_task = Some(self.spawn_external_exit_watcher(
            profile_id.clone(), started_at, debug_port, binary_path.clone(), user_data_dir.clone(), cancel_token.clone(),
        ));
        let handle = RunningProfileHandle {
            profile_id: profile_id.clone(), pid, debug_port, relay_port, ws_url, started_at,
            launch_request_id,
            binary_path, user_data_dir, persona_digest, launched_fingerprint, loaded_extension_ids,
            headless, keep_open, relay_restore_failed,
            child, relay, cancel_token, window_fit_task, geo_watcher_task, exit_watcher_task,
        };
        let view = handle.to_view(current_digest);
        self.inner.running.write().await.insert(profile_id, handle);
        self.broadcast_status(view.clone());
        view
    }

    fn rollback_failed_launch(&self, profile_id: &str, debug_port: u16, relay: Option<ProxyRelayHandle>, keep_open: bool, error: String) {
        let _ = self.inner.store.delete_launch(profile_id);
        self.release_debug_port(debug_port);
        if let Some(r) = relay { r.close(); }
        self.broadcast_error(profile_id, keep_open, error);
    }

    #[allow(clippy::too_many_arguments)]
    async fn rollback_failed_launch_after_exit(
        &self,
        profile_id: &str,
        debug_port: u16,
        relay: Option<ProxyRelayHandle>,
        keep_open: bool,
        user_data_dir: &Path,
        close_cleanup: &CloseCleanupPolicy,
        error: String,
    ) {
        let _ = self.inner.store.delete_launch(profile_id);
        self.release_debug_port(debug_port);
        if let Some(r) = relay { r.close(); }
        if close_cleanup.is_any_enabled() {
            let clear_rx = self.spawn_post_stop_cache_clear(profile_id.to_owned(), user_data_dir.to_path_buf());
            let cleanup_errs = await_cache_clear_rx(clear_rx).await;
            if !cleanup_errs.is_empty() && self.is_launch_blocked() {
                let mut buf = self
                    .inner
                    .rollback_cleanup_errors
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for e in cleanup_errs {
                    buf.push(format!("очистка профиля '{profile_id}': {e}"));
                }
            }
        }
        self.broadcast_error(profile_id, keep_open, error);
    }

    async fn resolve_verified_attestation_target(
        &self,
        profile_id: &str,
    ) -> Result<(u16, Option<FingerprintConfig>), LauncherError> {
        if let Some(h) = self.inner.running.read().await.get(profile_id) {
            if h.debug_port == 0 {
                return Err(LauncherError::LaunchFailed("Аттестация через CDP недоступна для защищённого профиля (CDP отключён)".into()));
            }
            return Ok((h.debug_port, h.launched_fingerprint.clone()));
        }
        let Some(launch) = self.inner.store.get_launch(profile_id)? else {
            return Err(LauncherError::NotRunning(profile_id.into()));
        };
        if launch.debug_port == 0 {
            return Err(LauncherError::LaunchFailed("Аттестация через CDP недоступна для защищённого профиля (CDP отключён)".into()));
        }
        match verify_launch_owner_blocking(&launch).await {
            Ok(Some(_)) => {
                let fp = serde_json::from_str::<FingerprintConfig>(&launch.persona_json).ok();
                Ok((launch.debug_port, fp))
            }
            Ok(None) => Err(LauncherError::NotRunning(profile_id.into())),
            Err(_) => Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into())),
        }
    }

    async fn wait_for_all_cache_clears(&self) -> Vec<String> {
        let mut all_errors: Vec<String> = Vec::new();
        loop {
            let receivers: Vec<(String, u64, CacheClearRx)> = self
                .inner
                .cache_clears
                .lock()
                .ok()
                .map(|m| {
                    m.iter()
                        .filter(|(_, b)| b.done.borrow().is_none())
                        .map(|(pid, b)| (pid.clone(), b.generation, b.done.clone()))
                        .collect()
                })
                .unwrap_or_default();
            if receivers.is_empty() {
                break;
            }
            let clears = self.inner.cache_clears.clone();
            let batch = futures_util::future::join_all(receivers.into_iter().map(|(pid, gen, mut rx)| {
                let clears = clears.clone();
                async move {
                    loop {
                        if let Some(errs) = rx.borrow().clone() {
                            return (pid, errs);
                        }
                        if rx.changed().await.is_err() {
                            let errs = rx.borrow().clone().unwrap_or_default();
                            finish_cache_clear(&clears, &pid, gen);
                            return (pid, errs);
                        }
                    }
                }
            }))
            .await;
            for (pid, errs) in batch {
                for e in errs {
                    all_errors.push(format!("очистка профиля '{pid}': {e}"));
                }
            }
        }
        all_errors
    }

    fn starting_view(&self, profile_id: &str) -> ProfileRuntimeView {
        let keep_open = self.inner.store.get_profile(profile_id).ok().flatten().is_some_and(|p| p.keep_open);
        let mut view = state_view(profile_id, ProfileLifecycleState::Starting, keep_open, None);
        if let Ok(Some(l)) = self.inner.store.get_launch(profile_id) {
            view.debug_port = (l.debug_port > 0).then_some(l.debug_port);
            view.relay_port = l.relay_port;
            view.started_at = Some(l.started_at);
        } else if let Ok(starting) = self.inner.starting_profiles.lock() {
            if let Some(first) = starting.get(profile_id).and_then(|v| v.first()) {
                view.started_at = Some(first.started_at);
            }
        }
        view
    }

    async fn check_focus_alive_or_cleanup(&self, profile_id: &str, debug_port: u16, started_at: Option<i64>, bin: &Path, dir: &Path) -> bool {
        let (b, d) = (bin.to_path_buf(), dir.to_path_buf());
        let alive = tokio::task::spawn_blocking(move || has_live_owner(&b, debug_port, &d)).await.unwrap_or(true);
        if !alive {
            if let Some(sa) = started_at {
                self.handle_external_exit(profile_id, sa, debug_port).await;
            } else {
                self.cleanup_dead_launch(profile_id, debug_port, dir.to_path_buf());
            }
        }
        alive
    }

    async fn check_existing_running(&self, profile: &Profile, options: &LaunchOptions) -> Result<Option<LaunchOutcome>, LauncherError> {
        let (started_at, debug_port, binary_path, user_data_dir, child_state) = {
            let mut map = self.inner.running.write().await;
            let Some(h) = map.get_mut(&profile.id) else { return Ok(None) };
            let st = h.child.as_mut().and_then(|c| c.try_wait().ok().map(|s| s.is_some()));
            (h.started_at, h.debug_port, h.binary_path.clone(), h.user_data_dir.clone(), st)
        };
        let liveness = match child_state {
            Some(true) => OwnerCheck::Dead,
            Some(false) => OwnerCheck::Alive,
            None => {
                if debug_port > 0 && fetch_cdp_version(debug_port, EXISTING_CDP_PROBE_TIMEOUT).await.is_ok() {
                    OwnerCheck::Alive
                } else {
                    tokio::task::spawn_blocking(move || check_live_owner(&binary_path, debug_port, &user_data_dir))
                        .await.unwrap_or(OwnerCheck::Unknown)
                }
            }
        };

        let mut map = self.inner.running.write().await;
        let Some(handle) = map.get_mut(&profile.id).filter(|h| h.started_at == started_at && h.debug_port == debug_port) else {
            return Ok(None);
        };
        match liveness {
            OwnerCheck::Alive => {
                handle.keep_open = profile.keep_open;
                let view = handle.to_view(Some(&self.persona_digest(profile)));
                attach_outcome(profile, view, handle.headless, options).map(Some)
            }
            OwnerCheck::Unknown => Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into())),
            OwnerCheck::Dead => {
                if let Some(mut dead) = map.remove(&profile.id) {
                    drop(map);
                    if let Some(ref mut c) = dead.child { let _ = c.try_wait(); }
                    dead.shutdown_aux_tasks(true);
                    self.cleanup_dead_launch(&profile.id, dead.debug_port, dead.user_data_dir);
                }
                Ok(None)
            }
        }
    }

    async fn adopt_recorded_survivor(&self, profile: &Profile, options: &LaunchOptions) -> Result<Option<LaunchOutcome>, LauncherError> {
        let Some(launch) = self.inner.store.get_launch(&profile.id)? else { return Ok(None) };
        match verify_launch_owner_blocking(&launch).await {
            Ok(Some(pi)) => {
                let hl = launch.headless;
                if let Some(view) = self.adopt_survivor(launch, pi, Some(profile.clone())).await {
                    return attach_outcome(profile, view, hl, options).map(Some);
                }
                Ok(None)
            }
            Ok(None) => {
                self.cleanup_dead_launch(&profile.id, launch.debug_port, PathBuf::from(launch.user_data_dir));
                Ok(None)
            }
            Err(err) => {
                tracing::warn!(profile_id = %profile.id, error = %err, "OS scan failed checking recorded launch");
                Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into()))
            }
        }
    }

    async fn adopt_survivor(&self, launch: LaunchRecord, pi: ProcessInfo, profile_opt: Option<Profile>) -> Option<ProfileRuntimeView> {
        let keep_open = profile_opt.as_ref().is_some_and(|p| p.keep_open);
        let current_effective_proxy = profile_opt
            .as_ref()
            .and_then(|p| resolve_effective_proxy(&self.inner.store, p).ok().flatten());
        let active_proxy = resolve_survivor_proxy(&launch.persona_json, current_effective_proxy.as_ref());

        let mut relay_restore_failed = false;
        let relay = match (launch.relay_port, active_proxy) {
            (None, _) => None,
            (Some(rp), Some(spec)) => match ProxyRelayHandle::start(spec, rp).await {
                Ok(r) => Some(r),
                Err(err) => {
                    tracing::warn!(profile_id = %launch.profile_id, relay_port = rp, error = %err, "failed to re-bind survivor relay; forcibly stopping survivor Chromium");
                    relay_restore_failed = true;
                    None
                }
            },
            (Some(rp), None) => {
                tracing::warn!(profile_id = %launch.profile_id, relay_port = rp, "survivor relay proxy unknown or credentials changed; forcibly stopping survivor Chromium");
                relay_restore_failed = true;
                None
            }
        };

        if relay_restore_failed {
            let bin = PathBuf::from(&launch.binary_path);
            let dir = PathBuf::from(&launch.user_data_dir);
            let pid = pi.pid;
            let _ = tokio::task::spawn_blocking(move || send_sigkill(pid)).await;
            kill_profile_processes_blocking(&bin, launch.debug_port, &dir).await;
            let kill_deadline = Instant::now() + TEARDOWN_KILL_TIMEOUT;
            while Instant::now() < kill_deadline {
                if !has_live_owner_blocking(&bin, launch.debug_port, &dir).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            self.cleanup_dead_launch(&launch.profile_id, launch.debug_port, dir);
            self.broadcast_error(&launch.profile_id, keep_open, RELAY_RESTORE_FAILED_MESSAGE.into());
            return None;
        }

        let ws_url = if launch.debug_port == 0 {
            String::new()
        } else {
            fetch_cdp_version(launch.debug_port, Duration::from_secs(2))
                .await.map(|v| v.web_socket_debugger_url).unwrap_or_else(|_| launch.ws_url.clone())
        };
        let cur_digest = profile_opt.as_ref().map(|p| self.persona_digest(p));
        let mut adopted_digest = launch.persona_digest.clone();
        if let (Some(ref p), Some(ref cur)) = (&profile_opt, &cur_digest) {
            if adopted_digest != *cur
                && (launch.debug_port == 0) == p.block_agent_access
                && !p.block_agent_access
                && !p.fingerprint.screen_override
                && compute_legacy_persona_digests(
                    &p.fingerprint,
                    current_effective_proxy.as_ref(),
                    p.webrtc_policy,
                    &p.extensions,
                )
                .iter()
                .any(|legacy| legacy == &adopted_digest)
            {
                tracing::info!(
                    profile_id = %launch.profile_id,
                    "migrating legacy survivor persona_digest to current format"
                );
                adopted_digest = cur.clone();
            }
        }
        let _ = self.inner.store.upsert_launch(&LaunchRecord {
            pid: pi.pid,
            ws_url: ws_url.clone(),
            persona_digest: adopted_digest.clone(),
            ..launch.clone()
        });
        self.reserve_explicit_port(launch.debug_port);

        let bounds = profile_opt.as_ref().map(|p| (p.fingerprint.avail_width, p.fingerprint.avail_height));
        let launched_fp = serde_json::from_str::<FingerprintConfig>(&launch.persona_json).ok();
        let loaded_exts = launch_loaded_extensions(&launch.persona_json)
            .unwrap_or_else(|| profile_opt.as_ref().map(|p| p.extensions.clone()).unwrap_or_default());
        Some(self.register_running_handle(
            launch.profile_id, pi.pid, launch.debug_port, launch.relay_port, ws_url, launch.started_at,
            None, PathBuf::from(launch.binary_path), PathBuf::from(launch.user_data_dir), adopted_digest,
            launched_fp, loaded_exts,
            launch.headless, keep_open, false, None, relay, bounds, cur_digest.as_deref(),
        ).await)
    }

    #[cfg(test)]
    async fn start_relay_and_sync_geoip(
        &self,
        profile_id: &str,
        profile: &mut Profile,
        options: &LaunchOptions,
    ) -> Result<(Option<ProxyRelayHandle>, Option<ProxySpec>, Option<String>, Option<String>), LauncherError> {
        let cancel = self.current_shutdown_token().child_token();
        self.start_relay_and_sync_geoip_with(profile_id, profile, options, GEOIP_LAUNCH_TIMEOUT, &GeoIpEndpoints::default(), &cancel).await
    }

    async fn start_relay_and_sync_geoip_cancel(
        &self,
        profile_id: &str,
        profile: &mut Profile,
        options: &LaunchOptions,
        launch_cancel: &CancellationToken,
    ) -> Result<(Option<ProxyRelayHandle>, Option<ProxySpec>, Option<String>, Option<String>), LauncherError> {
        self.start_relay_and_sync_geoip_with(profile_id, profile, options, GEOIP_LAUNCH_TIMEOUT, &GeoIpEndpoints::default(), launch_cancel).await
    }

    async fn start_relay_and_sync_geoip_with(
        &self,
        profile_id: &str,
        profile: &mut Profile,
        options: &LaunchOptions,
        geoip_timeout: Duration,
        endpoints: &GeoIpEndpoints,
        launch_cancel: &CancellationToken,
    ) -> Result<(Option<ProxyRelayHandle>, Option<ProxySpec>, Option<String>, Option<String>), LauncherError> {
        for attempt in 0..2 {
            if let Some(err) = self.launch_cancel_error(launch_cancel) {
                return Err(err);
            }
            // Always refresh profile from store before binding relay (even if GeoIP will be skipped).
            let latest = self.inner.store.get_profile(profile_id)?.ok_or_else(|| LauncherError::ProfileNotFound(profile_id.into()))?;
            self.validate_launchable(&latest)?;
            *profile = latest;

            let effective_proxy = resolve_effective_proxy(&self.inner.store, profile)?;
            let effective_check = if let Some(ref spid) = profile.proxy_id {
                self.inner.store.get_saved_proxy(spid)?.and_then(|sp| sp.last_check)
            } else {
                profile.last_proxy_check.clone()
            };
            let initial_proxy_key = effective_proxy.as_ref().map(proxy_identity_key);
            let relay = match effective_proxy {
                Some(ref spec) => Some(ProxyRelayHandle::start(spec.clone(), 0).await?),
                None => None,
            };
            let saved_ip = effective_check.as_ref().and_then(|c| c.exit_ip.clone()).filter(|ip| !ip.trim().is_empty());
            if !should_auto_sync_geoip_with_proxy(profile, effective_proxy.as_ref(), effective_check.as_ref(), options) {
                let fresh = match self.inner.store.get_profile(profile_id) {
                    Ok(Some(p)) => p,
                    Ok(None) => {
                        if let Some(r) = relay { r.close(); }
                        return Err(LauncherError::ProfileNotFound(profile_id.into()));
                    }
                    Err(err) => {
                        if let Some(r) = relay { r.close(); }
                        return Err(LauncherError::Store(err));
                    }
                };
                if let Err(err) = self.validate_launchable(&fresh) {
                    if let Some(r) = relay { r.close(); }
                    return Err(err);
                }
                let fresh_proxy = match resolve_effective_proxy(&self.inner.store, &fresh) {
                    Ok(p) => p,
                    Err(err) => {
                        if let Some(r) = relay { r.close(); }
                        return Err(LauncherError::Store(err));
                    }
                };
                if fresh_proxy.as_ref().map(proxy_identity_key) != initial_proxy_key {
                    if let Some(r) = relay { r.close(); }
                    if attempt > 0 { return Err(LauncherError::LaunchFailed(PROXY_CHANGED_DURING_LAUNCH_MESSAGE.into())); }
                    *profile = fresh;
                    continue;
                }
                *profile = fresh;
                // If the effective proxy (inline or shared library) has a fresh last_check.geo
                // whose country/timezone differs from the profile's auto-managed fingerprint
                // fields, sync it directly without an extra network roundtrip.
                if let Some(ref geo) = effective_check.as_ref().and_then(|c| c.geo.clone()) {
                    self.sync_profile_fingerprint_from_geo(profile_id, profile, geo);
                }
                return Ok((relay, effective_proxy, saved_ip, None));
            }
            let (Some(launch_proxy), Some(rh)) = (effective_proxy, relay.as_ref()) else {
                return Ok((relay, None, saved_ip, None));
            };

            let (key, url) = (proxy_identity_key(&launch_proxy), rh.local_proxy_url());
            let is_rotating = effective_check.as_ref().is_some_and(|c| c.rotating);
            let cache_key = geoip_cache_key(&key, saved_ip.as_deref());
            let geo_cache_opt: Option<&GeoIpCache> = if is_rotating { None } else { Some(&self.inner.geo_cache) };
            let shutdown_cancel = self.current_shutdown_token();
            if let Some(err) = self.launch_cancel_error(launch_cancel) {
                if let Some(r) = relay { r.close(); }
                return Err(err);
            }
            let geo_opt = tokio::select! {
                biased;
                _ = shutdown_cancel.cancelled() => {
                    if let Some(r) = relay { r.close(); }
                    return Err(self.launch_cancel_error(launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(SHUTTING_DOWN_MESSAGE.into())));
                }
                _ = launch_cancel.cancelled() => {
                    if let Some(r) = relay { r.close(); }
                    return Err(self.launch_cancel_error(launch_cancel).unwrap_or_else(|| LauncherError::LaunchFailed(LAUNCH_CANCELLED_MESSAGE.into())));
                }
                res = tokio::time::timeout(
                    geoip_timeout,
                    lookup_exit_geoip(Some(&url), Some(&cache_key), geo_cache_opt, endpoints),
                ) => res.ok().flatten(),
            };

            if let Some(err) = self.launch_cancel_error(launch_cancel) {
                if let Some(r) = relay { r.close(); }
                return Err(err);
            }

            let fresh = match self.inner.store.get_profile(profile_id) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    if let Some(r) = relay { r.close(); }
                    return Err(LauncherError::ProfileNotFound(profile_id.into()));
                }
                Err(err) => {
                    if let Some(r) = relay { r.close(); }
                    return Err(LauncherError::Store(err));
                }
            };
            if let Err(err) = self.validate_launchable(&fresh) {
                if let Some(r) = relay { r.close(); }
                return Err(err);
            }
            let fresh_proxy = match resolve_effective_proxy(&self.inner.store, &fresh) {
                Ok(p) => p,
                Err(err) => {
                    if let Some(r) = relay { r.close(); }
                    return Err(LauncherError::Store(err));
                }
            };
            if fresh_proxy.as_ref().map(proxy_identity_key).as_deref() != Some(key.as_str()) {
                if let Some(r) = relay { r.close(); }
                if attempt > 0 { return Err(LauncherError::LaunchFailed(PROXY_CHANGED_DURING_LAUNCH_MESSAGE.into())); }
                *profile = fresh;
                continue;
            }
            *profile = fresh;

            let Some(geo) = geo_opt else {
                tracing::warn!(profile_id, "Auto-GeoIP lookup failed or timed out during launch");
                let fresh_saved_ip = effective_check.as_ref().and_then(|c| c.exit_ip.clone()).filter(|ip| !ip.trim().is_empty());
                return Ok((relay, Some(launch_proxy), fresh_saved_ip, geoip_fallback_warning(true, false)));
            };
            let exit_ip = geo.ip.clone();
            self.apply_launch_geoip(profile_id, profile, &launch_proxy, geo, options.sync_geoip);
            return Ok((relay, Some(launch_proxy), Some(exit_ip), geoip_fallback_warning(true, true)));
        }
        Err(LauncherError::LaunchFailed(PROXY_CHANGED_DURING_LAUNCH_MESSAGE.into()))
    }

    fn sync_profile_fingerprint_from_geo(&self, profile_id: &str, profile: &mut Profile, geo: &GeoIpInfo) {
        let mut fp = profile.fingerprint.clone();
        if crate::store::apply_geo_to_fingerprint(&mut fp, geo) {
            if let Ok(u) = self.inner.store.update_profile(
                profile_id,
                ProfileUpdateInput {
                    fingerprint: Some(fp),
                    ..Default::default()
                },
            ) {
                *profile = u;
            }
        }
    }

    fn apply_launch_geoip(&self, profile_id: &str, profile: &mut Profile, launch_proxy: &ProxySpec, mut geo: GeoIpInfo, explicit_sync: bool) {
        geo.locale = Some(
            geo.locale.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(locale::canonicalize_bcp47_locale)
                .unwrap_or_else(|| locale::locale_for_country_or_tz(geo.country_code.as_deref(), geo.timezone.as_deref())),
        );
        self.sync_profile_fingerprint_from_geo(profile_id, profile, &geo);
        let saved_prev = profile
            .proxy_id
            .as_deref()
            .and_then(|spid| self.inner.store.get_saved_proxy(spid).ok().flatten())
            .and_then(|sp| sp.last_check);
        let prev = saved_prev.as_ref().or(profile.last_proxy_check.as_ref());
        let rotating = prev.is_some_and(|c| c.rotating);
        let incomplete = prev.is_none_or(|c| !has_non_empty(c.exit_ip.as_deref()) || !has_non_empty(c.geo.as_ref().and_then(|g| g.timezone.as_deref())));
        let stale = is_geoip_check_stale(prev, Utc::now().timestamp_millis());
        if !(explicit_sync || rotating || incomplete || stale) { return; }

        let check = ProxyCheckResult {
            status: ProxyStatus::Working, failure_reason: None,
            diagnostic_message: "Автоматически определено при запуске".into(),
            exit_ip: Some(geo.ip.clone()), direct_ip: None,
            rotating, latency_ms: prev.and_then(|c| c.latency_ms), geo: Some(geo),
            attempts: Vec::new(), checked_at: Utc::now().timestamp_millis(),
            udp_supported: prev.and_then(|c| c.udp_supported),
            region_changed_from: None,
            last_known_country_code: None,
        };
        if let Some(ref spid) = profile.proxy_id {
            let _ = self.inner.store.save_saved_proxy_check_if_matching(spid, launch_proxy, &check);
        } else if let Ok(true) = self.inner.store.save_proxy_check_if_matching(profile_id, launch_proxy, &check) {
            if let Ok(Some(u)) = self.inner.store.get_profile(profile_id) { *profile = u; }
        }
    }

    fn persona_digest(&self, profile: &Profile) -> String {
        let effective = resolve_effective_proxy(&self.inner.store, profile).ok().flatten();
        compute_persona_digest(
            &profile.fingerprint,
            effective.as_ref(),
            profile.webrtc_policy,
            &profile.extensions,
            profile.block_agent_access,
        )
    }

    fn view_with_current_profile(&self, profile_id: &str, handle: &RunningProfileHandle) -> ProfileRuntimeView {
        let profile = self.inner.store.get_profile(profile_id).ok().flatten();
        let digest = profile.as_ref().map(|p| self.persona_digest(p));
        let mut view = handle.to_view(digest.as_deref());
        if let Some(p) = profile { view.keep_open = p.keep_open; }
        view
    }

    fn allocate_debug_port(&self) -> Result<u16, LauncherError> {
        let mut reserved = self.inner.reserved_ports.lock().expect("reserved_ports mutex");
        if let Ok(launches) = self.inner.store.list_launches() {
            reserved.extend(launches.into_iter().map(|l| l.debug_port));
        }
        let span = (DEBUG_PORT_MAX - DEBUG_PORT_MIN + 1) as usize;
        let offset = rand::thread_rng().gen_range(0..span);
        for i in 0..span {
            let port = DEBUG_PORT_MIN + ((offset + i) % span) as u16;
            if !reserved.contains(&port) && TcpListener::bind(("127.0.0.1", port)).is_ok() {
                reserved.insert(port);
                return Ok(port);
            }
        }
        Err(LauncherError::NoFreeDebugPort)
    }

    fn reserve_explicit_port(&self, port: u16) {
        if port == 0 { return; }
        if let Ok(mut r) = self.inner.reserved_ports.lock() { r.insert(port); }
    }
    fn release_debug_port(&self, port: u16) {
        if port == 0 { return; }
        if let Ok(mut r) = self.inner.reserved_ports.lock() { r.remove(&port); }
    }

    fn cleanup_dead_launch(&self, profile_id: &str, debug_port: u16, user_data_dir: PathBuf) {
        let _ = self.inner.store.delete_launch(profile_id);
        self.release_debug_port(debug_port);
        if !user_data_dir.as_os_str().is_empty() {
            let _ = self.spawn_post_stop_cache_clear(profile_id.into(), user_data_dir);
        }
    }

    fn spawn_post_stop_cache_clear(&self, profile_id: String, user_data_dir: PathBuf) -> CacheClearRx {
        self.spawn_post_stop_cache_clear_inner(profile_id, user_data_dir, false)
    }

    fn spawn_post_stop_cache_clear_inner(
        &self,
        profile_id: String,
        user_data_dir: PathBuf,
        skip_close_cleanup: bool,
    ) -> CacheClearRx {
        let initial_policy = if skip_close_cleanup {
            CloseCleanupPolicy::default()
        } else {
            self.inner
                .store
                .get_profile(&profile_id)
                .ok()
                .flatten()
                .map(|p| p.close_cleanup)
                .unwrap_or_default()
        };
        if !skip_close_cleanup && initial_policy.is_any_enabled() && user_data_dir.is_dir() {
            let marker = user_data_dir.join(PENDING_CLEANUP_MARKER);
            if let Ok(payload) = serde_json::to_vec(&initial_policy) {
                let _ = write_file_atomic(&marker, &payload);
            }
        }
        let generation = self.inner.cache_clear_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = watch::channel::<Option<Vec<String>>>(None);
        let rx_ret = rx.clone();
        let prev = self.inner.cache_clears.lock().ok()
            .and_then(|mut m| m.insert(profile_id.clone(), CacheClearBarrier { generation, done: rx }).map(|b| b.done));
        let (clears, store) = (self.inner.cache_clears.clone(), self.inner.store.clone());
        tokio::spawn(async move {
            if let Some(p) = prev {
                let _ = await_cache_clear_rx(p).await;
            }
            if let Err(err) = reap_orphan_holders(&user_data_dir).await {
                tracing::warn!(
                    profile_id = %profile_id,
                    dir = %user_data_dir.display(),
                    error = %err,
                    "skipping post-stop cache/privacy cleanup because orphan profile holders could not be cleared"
                );
                let _ = tx.send(Some(vec![err.to_string()]));
                finish_cache_clear(&clears, &profile_id, generation);
                return;
            }
            let pid = profile_id.clone();
            let cleanup_errors = match tokio::task::spawn_blocking(move || {
                clean_post_stop_caches(&user_data_dir);
                if skip_close_cleanup {
                    return Vec::new();
                }
                let marker = user_data_dir.join(PENDING_CLEANUP_MARKER);
                let current_policy = store.get_profile(&pid).ok().flatten().map(|p| p.close_cleanup).unwrap_or_default();
                let effective = merge_cleanup_policies(&read_pending_cleanup_policy(&marker, &current_policy), &initial_policy);
                let errors = if effective.is_any_enabled() {
                    apply_close_cleanup_policy(&user_data_dir, &effective)
                } else {
                    Vec::new()
                };
                if errors.is_empty() {
                    let _ = std::fs::remove_file(&marker);
                } else {
                    tracing::warn!(
                        profile_id = %pid,
                        dir = %user_data_dir.display(),
                        errors = ?errors,
                        "keeping pending cleanup marker because post-stop close cleanup reported errors"
                    );
                }
                errors
            })
            .await
            {
                Ok(errs) => errs,
                Err(join_err) => vec![format!("сбой фоновой задачи очистки профиля: {join_err}")],
            };
            let _ = tx.send(Some(cleanup_errors));
            finish_cache_clear(&clears, &profile_id, generation);
        });
        rx_ret
    }

    fn spawn_external_exit_watcher(
        &self,
        profile_id: String,
        started_at: i64,
        debug_port: u16,
        binary_path: PathBuf,
        user_data_dir: PathBuf,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let launcher = Launcher { inner: self.inner.clone() };
        tokio::spawn(async move {
            let mut consecutive_dead = 0u32;
            loop {
                tokio::select! { _ = cancel.cancelled() => break, _ = tokio::time::sleep(Duration::from_secs(2)) => {} }
                if cancel.is_cancelled() { break; }
                let child_alive = {
                    let mut map = launcher.inner.running.write().await;
                    let Some(h) = map.get_mut(&profile_id) else { break };
                    if h.started_at != started_at || h.debug_port != debug_port { break; }
                    h.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
                };
                if child_alive {
                    advance_external_exit_streak(true, OwnerCheck::Alive, &mut consecutive_dead);
                    continue;
                }
                let check = check_live_owner_blocking(&binary_path, debug_port, &user_data_dir).await;
                if advance_external_exit_streak(false, check, &mut consecutive_dead) {
                    if !cancel.is_cancelled() {
                        launcher.handle_external_exit(&profile_id, started_at, debug_port).await;
                    }
                    break;
                }
            }
        })
    }

    async fn handle_external_exit(&self, profile_id: &str, expected_started_at: i64, expected_debug_port: u16) -> bool {
        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;
        let mut handle = {
            let mut map = self.inner.running.write().await;
            if !map.get(profile_id).is_some_and(|h| h.started_at == expected_started_at && h.debug_port == expected_debug_port) {
                return false;
            }
            let Some(h) = map.remove(profile_id) else { return false };
            h
        };
        if let Some(ref mut c) = handle.child { let _ = c.try_wait(); }
        handle.shutdown_aux_tasks(false);
        self.cleanup_dead_launch(profile_id, handle.debug_port, handle.user_data_dir);

        let keep_open = self.inner.store.get_profile(profile_id).ok().flatten().map_or(handle.keep_open, |p| p.keep_open);
        self.broadcast_status(state_view(profile_id, ProfileLifecycleState::Stopped, keep_open, None));
        true
    }

    fn broadcast_status(&self, view: ProfileRuntimeView) { let _ = self.inner.status_tx.send(view); }
    fn broadcast_error(&self, profile_id: &str, keep_open: bool, error: String) {
        self.broadcast_status(state_view(profile_id, ProfileLifecycleState::Error, keep_open, Some(error)));
    }
    fn validate_launchable(&self, profile: &Profile) -> Result<(), LauncherError> {
        if profile.trashed_at > 0 {
            return Err(LauncherError::ProfileTrashed(profile.id.clone()));
        }
        if let Some(ref reason) = profile.proxy_error {
            return Err(LauncherError::ProxyQuarantined {
                profile_id: profile.id.clone(),
                reason: reason.clone(),
            });
        }
        if let Some(ref spid) = profile.proxy_id {
            match self.inner.store.get_saved_proxy(spid) {
                Ok(Some(saved)) => {
                    if let Some(ref chk) = saved.last_check {
                        if chk.status == ProxyStatus::Failed
                            && crate::models::is_fatal_proxy_failure(chk.failure_reason)
                        {
                            let detail = if chk.diagnostic_message.trim().is_empty() {
                                chk.failure_reason
                                    .map(|r| r.user_message_ru())
                                    .unwrap_or("прокси не прошёл проверку")
                            } else {
                                chk.diagnostic_message.trim()
                            };
                            return Err(LauncherError::ProxyQuarantined {
                                profile_id: profile.id.clone(),
                                reason: format!("Прокси «{}» не прошёл проверку: {detail}", saved.name),
                            });
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    return Err(LauncherError::ProxyQuarantined {
                        profile_id: profile.id.clone(),
                        reason: format!("Не удалось прочитать библиотечный прокси: {err}"),
                    });
                }
            }
        }
        Ok(())
    }
}

fn effective_webrtc_policy(profile: &Profile) -> WebRtcPolicy {
    match profile.webrtc_policy {
        WebRtcPolicy::Disabled => WebRtcPolicy::Disabled,
        _ if profile.proxy.is_some() || profile.proxy_id.is_some() => WebRtcPolicy::DisableNonProxiedUdp,
        other => other,
    }
}

fn should_load_builtin_stealth_extension(runtime: &RuntimeInfo) -> bool {
    !runtime.capabilities.supports_native_fingerprint_flags
}

fn effective_launch_languages(effective_locale: &str, stored_languages: &[String]) -> Vec<String> {
    if stored_languages.first().is_some_and(|f| f.eq_ignore_ascii_case(effective_locale)) {
        stored_languages.to_vec()
    } else {
        locale::languages_for_locale(effective_locale)
    }
}

fn host_logical_cores() -> u32 {
    std::thread::available_parallelism().map_or(8, |n| n.get() as u32)
}

#[cfg(test)]
fn current_persona_digest(profile: &Profile) -> String {
    compute_persona_digest(
        &profile.fingerprint,
        profile.proxy.as_ref(),
        profile.webrtc_policy,
        &profile.extensions,
        profile.block_agent_access,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LaunchActiveProxyMeta {
    proxy_scheme: ProxyScheme,
    proxy_host: String,
    proxy_port: u16,
    has_auth: bool,
    proxy_auth_digest: String,
}

impl LaunchActiveProxyMeta {
    fn from_spec(proxy: &ProxySpec) -> Self {
        Self {
            proxy_scheme: proxy.scheme,
            proxy_host: proxy.host.clone(),
            proxy_port: proxy.port,
            has_auth: proxy.has_auth(),
            proxy_auth_digest: compute_proxy_auth_digest(proxy),
        }
    }

    fn matches_spec(&self, proxy: &ProxySpec) -> bool {
        self.proxy_scheme == proxy.scheme
            && self.proxy_host.eq_ignore_ascii_case(&proxy.host)
            && self.proxy_port == proxy.port
            && self.has_auth == proxy.has_auth()
            && self.proxy_auth_digest == compute_proxy_auth_digest(proxy)
    }
}

fn compute_proxy_auth_digest(proxy: &ProxySpec) -> String {
    let payload = serde_json::json!([proxy.username, proxy.password.expose()]).to_string();
    let digest = Sha256::digest(payload.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
fn launch_persona_json(fingerprint: &impl Serialize, active_proxy: Option<&ProxySpec>) -> String {
    launch_persona_json_with_extensions(fingerprint, active_proxy, &[])
}

fn launch_persona_json_with_extensions(
    fingerprint: &impl Serialize,
    active_proxy: Option<&ProxySpec>,
    loaded_extensions: &[String],
) -> String {
    let mut val = serde_json::to_value(fingerprint).unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()));
    if let serde_json::Value::Object(ref mut map) = val {
        let proxy_meta = active_proxy.map(LaunchActiveProxyMeta::from_spec);
        map.insert(LAUNCH_ACTIVE_PROXY_KEY.into(), serde_json::to_value(proxy_meta).unwrap_or(serde_json::Value::Null));
        map.insert(LAUNCH_LOADED_EXTENSIONS_KEY.into(), serde_json::to_value(loaded_extensions).unwrap_or(serde_json::Value::Null));
    }
    val.to_string()
}

fn launch_loaded_extensions(persona_json: &str) -> Option<Vec<String>> {
    let val: serde_json::Value = serde_json::from_str(persona_json).ok()?;
    serde_json::from_value(val.as_object()?.get(LAUNCH_LOADED_EXTENSIONS_KEY)?.clone()).ok()
}

fn advance_external_exit_streak(child_alive: bool, owner: OwnerCheck, streak: &mut u32) -> bool {
    if child_alive || owner != OwnerCheck::Dead {
        *streak = 0;
        return false;
    }
    *streak = streak.saturating_add(1);
    *streak >= EXTERNAL_EXIT_CONFIRM_TICKS
}

fn launch_active_proxy_meta(persona_json: &str) -> Option<Option<LaunchActiveProxyMeta>> {
    let val: serde_json::Value = serde_json::from_str(persona_json).ok()?;
    serde_json::from_value(val.as_object()?.get(LAUNCH_ACTIVE_PROXY_KEY)?.clone()).ok()
}

fn resolve_survivor_proxy(persona_json: &str, current_profile_proxy: Option<&ProxySpec>) -> Option<ProxySpec> {
    match launch_active_proxy_meta(persona_json) {
        Some(None) => None,
        Some(Some(meta)) => {
            if let Some(current) = current_profile_proxy {
                if meta.matches_spec(current) {
                    return Some(current.clone());
                }
            }
            if !meta.has_auth {
                return Some(ProxySpec {
                    scheme: meta.proxy_scheme,
                    host: meta.proxy_host,
                    port: meta.proxy_port,
                    username: String::new(),
                    password: crate::models::RedactedString::default(),
                    has_password: false,
                });
            }
            None
        }
        None => current_profile_proxy.cloned(),
    }
}

async fn await_cache_clear_rx(mut rx: CacheClearRx) -> Vec<String> {
    loop {
        if let Some(errors) = rx.borrow().clone() {
            return errors;
        }
        if rx.changed().await.is_err() {
            return rx.borrow().clone().unwrap_or_default();
        }
    }
}

fn finish_cache_clear(clears: &StdMutex<HashMap<String, CacheClearBarrier>>, profile_id: &str, generation: u64) {
    if let Ok(mut map) = clears.lock() {
        if map.get(profile_id).is_some_and(|b| b.generation == generation) { map.remove(profile_id); }
    }
}

fn merge_cleanup_policies(a: &CloseCleanupPolicy, b: &CloseCleanupPolicy) -> CloseCleanupPolicy {
    CloseCleanupPolicy {
        clear_history: a.clear_history || b.clear_history,
        clear_tabs: a.clear_tabs || b.clear_tabs,
        clear_cookies: a.clear_cookies || b.clear_cookies,
        clear_site_storage: a.clear_site_storage || b.clear_site_storage,
    }
}

fn intersect_cleanup_policies(a: &CloseCleanupPolicy, b: &CloseCleanupPolicy) -> CloseCleanupPolicy {
    CloseCleanupPolicy {
        clear_history: a.clear_history && b.clear_history,
        clear_tabs: a.clear_tabs && b.clear_tabs,
        clear_cookies: a.clear_cookies && b.clear_cookies,
        clear_site_storage: a.clear_site_storage && b.clear_site_storage,
    }
}

fn read_pending_cleanup_policy(marker: &Path, fallback: &CloseCleanupPolicy) -> CloseCleanupPolicy {
    let from_file = std::fs::read(marker)
        .ok()
        .and_then(|b| serde_json::from_slice::<CloseCleanupPolicy>(&b).ok());
    match from_file {
        Some(p) if p.is_any_enabled() => merge_cleanup_policies(&p, fallback),
        _ => fallback.clone(),
    }
}

async fn finish_pending_cleanup_if_marked(
    user_data_dir: &Path,
    current_policy: &CloseCleanupPolicy,
) -> Result<(), LauncherError> {
    let marker = user_data_dir.join(PENDING_CLEANUP_MARKER);
    if std::fs::symlink_metadata(&marker).is_err() {
        return Ok(());
    }
    let dir = user_data_dir.to_path_buf();
    let current = current_policy.clone();
    let errors = tokio::task::spawn_blocking(move || {
        let marker = dir.join(PENDING_CLEANUP_MARKER);
        let from_file = std::fs::read(&marker)
            .ok()
            .and_then(|b| serde_json::from_slice::<CloseCleanupPolicy>(&b).ok());
        // Apply ONLY categories that are still enabled in the profile's current CloseCleanupPolicy,
        // so turning off a cleanup checkbox in the UI always unblocks a profile stuck on locked files.
        let policy = match from_file {
            Some(marked) => intersect_cleanup_policies(&marked, &current),
            None => current.clone(),
        };
        clean_post_stop_caches(&dir);
        let errors = if policy.is_any_enabled() {
            apply_close_cleanup_policy(&dir, &policy)
        } else {
            Vec::new()
        };
        if errors.is_empty() {
            let _ = std::fs::remove_file(&marker);
        }
        errors
    })
    .await
    .map_err(|e| LauncherError::LaunchFailed(format!("сбой фоновой задачи очистки профиля: {e}")))?;

    if !errors.is_empty() {
        return Err(LauncherError::LaunchFailed(format!(
            "Не удалось завершить очистку данных профиля перед запуском (повторите попытку или проверьте блокировки файлов): {}",
            errors.join("; ")
        )));
    }
    Ok(())
}

fn classify_owner_check(owner: io::Result<Option<ProcessInfo>>, holders: impl FnOnce() -> io::Result<Vec<ProcessInfo>>) -> OwnerCheck {
    if matches!(owner, Ok(Some(_))) { return OwnerCheck::Alive; }
    match holders() {
        Ok(list) if !list.is_empty() => OwnerCheck::Alive,
        Ok(_) if owner.is_ok() => OwnerCheck::Dead,
        _ => OwnerCheck::Unknown,
    }
}

fn check_live_owner(bin: &Path, port: u16, dir: &Path) -> OwnerCheck {
    classify_owner_check(verify_launch_owner(bin, port, dir), || find_profile_dir_holders(dir))
}

fn has_live_owner(bin: &Path, port: u16, dir: &Path) -> bool {
    check_live_owner(bin, port, dir) != OwnerCheck::Dead
}

async fn check_live_owner_blocking(bin: &Path, port: u16, dir: &Path) -> OwnerCheck {
    let (b, d) = (bin.to_path_buf(), dir.to_path_buf());
    tokio::task::spawn_blocking(move || check_live_owner(&b, port, &d))
        .await
        .unwrap_or(OwnerCheck::Unknown)
}

async fn has_live_owner_blocking(bin: &Path, port: u16, dir: &Path) -> bool {
    check_live_owner_blocking(bin, port, dir).await != OwnerCheck::Dead
}

async fn kill_profile_processes_blocking(bin: &Path, port: u16, dir: &Path) {
    let (b, d) = (bin.to_path_buf(), dir.to_path_buf());
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(Some(owner)) = verify_launch_owner(&b, port, &d) {
            let _ = send_sigkill(owner.pid);
        }
        for p in find_profile_dir_holders(&d).unwrap_or_default() {
            let _ = send_sigkill(p.pid);
        }
    })
    .await;
}

async fn verify_launch_owner_blocking(launch: &LaunchRecord) -> io::Result<Option<ProcessInfo>> {
    let (bin, dir, port, recorded_pid) = (
        PathBuf::from(&launch.binary_path),
        PathBuf::from(&launch.user_data_dir),
        launch.debug_port,
        (launch.pid > 0).then_some(launch.pid),
    );
    tokio::task::spawn_blocking(move || {
        crate::process_macos::verify_launch_owner_preferring_pid(&bin, port, &dir, recorded_pid)
    })
    .await.unwrap_or_else(|err| Err(io::Error::other(err.to_string())))
}

async fn reap_orphan_holders(user_data_dir: &Path) -> Result<(), LauncherError> {
    let dir = user_data_dir.to_path_buf();
    let scan = move || {
        let d = dir.clone();
        async move {
            tokio::task::spawn_blocking(move || find_profile_dir_holders(&d))
                .await
                .unwrap_or_else(|e| Err(io::Error::other(e.to_string())))
        }
    };
    reap_orphan_holders_with(user_data_dir, scan, send_sigkill, Duration::from_secs(2)).await
}

async fn reap_orphan_holders_with<F, Fut>(
    user_data_dir: &Path,
    mut scan_holders: F,
    mut kill_pid: impl FnMut(u32) -> io::Result<()>,
    wait_timeout: Duration,
) -> Result<(), LauncherError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<Vec<ProcessInfo>>>,
{
    let holders = match scan_holders().await {
        Ok(list) => list,
        Err(err) if cfg!(not(any(target_os = "macos", target_os = "windows"))) && err.kind() == io::ErrorKind::Unsupported => return Ok(()),
        Err(err) => {
            tracing::warn!(dir = %user_data_dir.display(), error = %err, "failed to scan orphan profile holders");
            return Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into()));
        }
    };
    if holders.is_empty() {
        return Ok(());
    }

    // Try graceful CDP Browser.close first if an orphan main browser exposes a debug port.
    let cdp_port = holders.iter().find_map(|p| {
        extract_arg_value(&p.argv, "--type")
            .is_none()
            .then(|| extract_arg_value(&p.argv, "--remote-debugging-port")?.parse::<u16>().ok())
            .flatten()
    });
    if let Some(port) = cdp_port {
        if graceful_browser_close(port, Duration::from_secs(2)).await.is_ok() {
            let g_deadline = Instant::now() + Duration::from_millis(1500).min(wait_timeout);
            while Instant::now() < g_deadline {
                if scan_holders().await.is_ok_and(|rem| rem.is_empty()) {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
    }

    let remaining = match scan_holders().await {
        Ok(list) if list.is_empty() => return Ok(()),
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(dir = %user_data_dir.display(), error = %err, "failed to re-scan orphan holders");
            return Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into()));
        }
    };
    for p in &remaining {
        tracing::warn!(pid = p.pid, dir = %user_data_dir.display(), "reaping orphan profile holder");
        let _ = kill_pid(p.pid);
    }
    let deadline = Instant::now() + wait_timeout;
    while Instant::now() < deadline {
        if scan_holders().await.is_ok_and(|rem| rem.is_empty()) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    match scan_holders().await {
        Ok(rem) if rem.is_empty() => Ok(()),
        Ok(rem) => {
            let pids = rem.iter().map(|p| p.pid.to_string()).collect::<Vec<_>>().join(", ");
            Err(LauncherError::LaunchFailed(format!(
                "Профиль всё ещё занят живыми процессами ({pids}); запуск отменён, чтобы не повредить данные"
            )))
        }
        Err(_) => Err(LauncherError::LaunchFailed(OWNER_STATE_UNKNOWN_MESSAGE.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::get_browser_histogram_sum;
    use crate::models::{AppSettings, GeolocationConfig, PlatformOs, ProfileCreateInput, ProxyScheme, ProxySpec, RedactedString, RuntimeCapabilities, RuntimeKind};
    use crate::process_macos::inspect_process;
    use crate::runtime::discover_runtimes;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{json, Value};
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    const FAKE_BROWSER_BINARY: &str = "/bin/bash";

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let d = std::env::temp_dir().join(format!("antidebrowser-launcher-{prefix}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if let Ok(entries) = std::fs::read_dir(self.0.join("profiles")) {
                for e in entries.flatten() {
                    for h in find_profile_dir_holders(&e.path()).unwrap_or_default() { let _ = send_sigkill(h.pid); }
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_profile(store: &Store, id: &str) -> Profile {
        store.create_profile(ProfileCreateInput { id: Some(id.into()), name: format!("Test {id}"), ..Default::default() }, 136, 8).unwrap()
    }
    fn headless_opts() -> LaunchOptions { LaunchOptions { headless: true, automation_client: true, ..Default::default() } }
    fn test_runtime(patched: bool) -> RuntimeInfo {
        RuntimeInfo {
            id: if patched { "patched" } else { "cft" }.into(), name: "Rt".into(), version: "136.0.0.0".into(),
            kind: if patched { RuntimeKind::PatchedChromium } else { RuntimeKind::ChromeForTesting },
            executable_path: "/opt/cft/Google Chrome for Testing".into(), sha256: None, managed: false, installed: true,
            capabilities: RuntimeCapabilities { supports_load_extension: true, supports_native_fingerprint_flags: patched, supports_native_webrtc_ip: patched, supports_native_window_label: patched, supports_keep_alive: false },
        }
    }
    fn fake_launch(p: &Profile, pid: u32, dp: u16, rp: Option<u16>, dir: &Path, pj: String) -> LaunchRecord {
        LaunchRecord { profile_id: p.id.clone(), pid, debug_port: dp, relay_port: rp, ws_url: String::new(), started_at: 1, binary_path: FAKE_BROWSER_BINARY.into(), binary_sha256: String::new(), user_data_dir: dir.to_string_lossy().into_owned(), persona_digest: current_persona_digest(p), persona_json: pj, headless: true }
    }
    fn fake_handle(p: &Profile, pid: u32, dp: u16, dir: &Path, hl: bool) -> RunningProfileHandle {
        RunningProfileHandle { profile_id: p.id.clone(), pid, debug_port: dp, relay_port: None, ws_url: String::new(), started_at: 1, launch_request_id: None, binary_path: PathBuf::from(FAKE_BROWSER_BINARY), user_data_dir: dir.to_path_buf(), persona_digest: current_persona_digest(p), launched_fingerprint: Some(p.fingerprint.clone()), loaded_extension_ids: p.extensions.clone(), headless: hl, keep_open: p.keep_open, relay_restore_failed: false, child: None, relay: None, cancel_token: CancellationToken::new(), window_fit_task: None, geo_watcher_task: None, exit_watcher_task: None }
    }
    async fn spawn_fake_browser(dp: u16, dir: &Path) -> Child {
        let c = Command::new(FAKE_BROWSER_BINARY)
            .args(["-c", "sleep 30; true", &format!("--remote-debugging-port={dp}"), &format!("--user-data-dir={}", dir.display())])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl {
            if matches!(verify_launch_owner(Path::new(FAKE_BROWSER_BINARY), dp, dir), Ok(Some(_))) { return c; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("fake browser never appeared");
    }
    fn silent_listener() -> (TcpListener, u16) {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    #[test]
    fn build_chromium_command_spec_enforces_google_session_and_security_invariants() {
        let store = Store::open_in_memory().unwrap();
        let profile = store.create_profile(ProfileCreateInput {
            id: Some("p_spec_test01".into()), name: "Spec Profile".into(),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Socks5, host: "proxy.example.net".into(), port: 1080, username: "secret_user".into(), password: RedactedString::new("super_secret_password_999"), has_password: true }),
            platform_os: Some(PlatformOs::MacOs), webrtc_policy: Some(WebRtcPolicy::DefaultPublicInterfaceOnly), ..Default::default()
        }, 136, 8).unwrap();
        let (stock_rt, patched_rt, user_dir, ext_dirs) = (test_runtime(false), test_runtime(true), PathBuf::from("/tmp/antidebrowser/profiles/p_spec_test01"), vec![PathBuf::from("/tmp/antidebrowser/ext1")]);

        let http_relay = Some(RelayBrowserSpec { proxy_url: "http://127.0.0.1:51234", supports_udp: false });
        let socks5_relay = Some(RelayBrowserSpec { proxy_url: "socks5://127.0.0.1:51234", supports_udp: true });

        let spec = build_chromium_command_spec(&stock_rt, &profile, &user_dir, 9455, http_relay, &ext_dirs, false, true, None, 8, false);
        assert!(spec.env_set.iter().any(|(k, v)| k == "GOOGLE_API_KEY" && v == "no"));
        assert!(spec.env_set.iter().any(|(k, v)| k == "TZ" && v == &profile.fingerprint.timezone));
        assert!(spec.env_remove.contains(&"GOOGLE_DEFAULT_CLIENT_ID".into()) && spec.env_remove.contains(&"GOOGLE_DEFAULT_CLIENT_SECRET".into()));
        let expected_disable_features = if cfg!(target_os = "macos") {
            "--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials,EncryptSessionStorage,MacAppCodeSignClone"
        } else {
            "--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials,EncryptSessionStorage"
        };
        let disable_features_args: Vec<&String> = spec.args.iter().filter(|a| a.starts_with("--disable-features=")).collect();
        assert_eq!(disable_features_args, vec![expected_disable_features]);
        assert_eq!(disable_features_args[0].contains("MacAppCodeSignClone"), cfg!(target_os = "macos"));
        if cfg!(target_os = "macos") { assert!(spec.args.contains(&"--use-mock-keychain".into())); }
        assert!(!should_use_mock_keychain_with(false, None), "--use-mock-keychain must be disabled in production without explicit opt-in");
        assert_eq!(should_use_mock_keychain_with(false, Some("1")), cfg!(target_os = "macos"));
        assert!(spec.args.contains(&"--proxy-server=http://127.0.0.1:51234".into()));
        assert!(spec.args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into()));
        assert!(spec.args.contains(&"--disable-quic".into()));
        assert!(spec.args.contains(&"--proxy-bypass-list=<-loopback>".into()));
        assert!(!spec.args.iter().any(|a| a.contains("secret_user") || a.contains("super_secret_password_999")));
        assert!(spec.args.contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into()));
        assert!(spec.args.contains(&"--restore-last-session".into()) && spec.args.contains(&"--load-extension=/tmp/antidebrowser/ext1".into()) && spec.args.contains(&"--disable-extensions-except=/tmp/antidebrowser/ext1".into()));
        assert!(!spec.args.iter().any(|a| a.starts_with("--headless") || a == "--disable-blink-features=AutomationControlled" || a == "--disable-renderer-backgrounding" || a == "--no-startup-window"));
        assert!(!spec.needs_background_window_init);
        for bad in ["--enable-automation", "--no-sandbox", "--disable-background-timer-throttling", "--disable-window-occlusion", "--remote-debugging-port=0"] {
            assert!(!spec.args.iter().any(|a| a == bad), "{bad}");
        }

        // SOCKS5 relay supports UDP ASSOCIATE -> uses socks5:// and omits --disable-quic (enables HTTP/3 + WebRTC over SOCKS5 UDP)
        let socks5_spec = build_chromium_command_spec(&patched_rt, &profile, &user_dir, 9455, socks5_relay, &ext_dirs, false, true, None, 8, false);
        assert!(socks5_spec.args.contains(&"--proxy-server=socks5://127.0.0.1:51234".into()));
        assert!(!socks5_spec.args.contains(&"--disable-quic".into()));
        assert!(socks5_spec.args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into()));
        assert!(socks5_spec.args.contains(&"--proxy-bypass-list=<-loopback>".into()));
        assert!(socks5_spec.args.contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into()));
        assert!(!socks5_spec.args.iter().any(|a| a.starts_with("--fingerprint-webrtc-ip=")));

        // Protected profile (block_agent_access = true) MUST NOT expose any CDP port or address
        let mut protected = profile.clone();
        protected.block_agent_access = true;
        let prot_spec = build_chromium_command_spec(&stock_rt, &protected, &user_dir, 9455, http_relay, &ext_dirs, false, false, None, 8, true);
        assert!(!prot_spec.args.iter().any(|a| a.starts_with("--remote-debugging-port")));
        assert!(!prot_spec.args.iter().any(|a| a.starts_with("--remote-debugging-address")));
        assert!(!prot_spec.args.contains(&"--no-startup-window".into()));
        assert!(!prot_spec.needs_background_window_init);

        // WebRtcPolicy::Disabled stays Disabled even when proxy is configured
        let mut rtc_off = profile.clone();
        rtc_off.webrtc_policy = WebRtcPolicy::Disabled;
        assert_eq!(effective_webrtc_policy(&rtc_off), WebRtcPolicy::Disabled);

        let stock_hl = build_chromium_command_spec(&stock_rt, &profile, &user_dir, 9455, http_relay, &ext_dirs, true, false, None, 8, true);
        assert!(stock_hl.args.contains(&"--headless=new".into()) && stock_hl.args.contains(&"--disable-renderer-backgrounding".into()) && stock_hl.args.contains(&"--disable-blink-features=AutomationControlled".into()));
        assert!(!stock_hl.args.contains(&"--no-startup-window".into()) && !stock_hl.needs_background_window_init);

        let mut hc = profile.clone();
        hc.fingerprint.hardware_concurrency = 16;
        // Default patched Chromium launch (screen_override = false) MUST NOT override Apostate's
        // built-in screen/cores catalog with generated values.
        let ph_default = build_chromium_command_spec(&patched_rt, &hc, &user_dir, 9456, socks5_relay, &ext_dirs, true, false, Some("203.0.113.42"), 4, false);
        assert!(ph_default.args.contains(&"--headless=new".into()) && ph_default.args.contains(&"--disable-renderer-backgrounding".into()) && ph_default.args.contains(&"--fingerprint-noise".into()));
        assert!(!ph_default.args.contains(&"--disable-blink-features=AutomationControlled".into()) && !ph_default.args.contains(&"--restore-last-session".into()));
        assert!(!ph_default.args.iter().any(|a| a.starts_with("--fingerprint-webrtc-ip=")));
        assert!(!ph_default.args.iter().any(|a| a.starts_with("--fingerprint-screen-width=")));
        assert!(!ph_default.args.iter().any(|a| a.starts_with("--fingerprint-screen-height=")));
        assert!(!ph_default.args.iter().any(|a| a.starts_with("--fingerprint-hardware-concurrency=")));
        assert!(ph_default.args.contains(&"--aliasmode-window-label=Spec Profile".into()));

        // When all noise toggles are off, --fingerprint-noise is omitted.
        let mut no_noise = hc.clone();
        (no_noise.fingerprint.canvas_noise, no_noise.fingerprint.audio_noise, no_noise.fingerprint.webgl_noise) = (false, false, false);
        let ph_quiet = build_chromium_command_spec(&patched_rt, &no_noise, &user_dir, 9456, socks5_relay, &ext_dirs, false, false, None, 4, false);
        assert!(!ph_quiet.args.contains(&"--fingerprint-noise".into()));
        no_noise.fingerprint.webgl_noise = true;
        let ph_webgl_only = build_chromium_command_spec(&patched_rt, &no_noise, &user_dir, 9456, socks5_relay, &ext_dirs, false, false, None, 4, false);
        assert!(ph_webgl_only.args.contains(&"--fingerprint-noise".into()));

        // Explicit screen_override = true passes clamped hardware_concurrency and screen dimensions.
        let mut hc_override = hc.clone();
        hc_override.fingerprint.screen_override = true;
        let ph = build_chromium_command_spec(&patched_rt, &hc_override, &user_dir, 9456, socks5_relay, &ext_dirs, true, false, Some("203.0.113.42"), 4, false);
        assert!(ph.args.contains(&"--fingerprint-hardware-concurrency=4".into()));
        assert!(ph.args.contains(&format!("--fingerprint-screen-width={}", hc_override.fingerprint.screen_width)));
        assert!(ph.args.contains(&format!("--fingerprint-screen-height={}", hc_override.fingerprint.screen_height)));

        // SOCKS5 proxy whose last check showed udp_supported == Some(false) must add --disable-quic.
        let tcp_only_check = ProxyCheckResult {
            status: ProxyStatus::Working, failure_reason: None, diagnostic_message: "OK".into(),
            exit_ip: Some("198.51.100.1".into()), direct_ip: None, rotating: false, latency_ms: Some(30),
            geo: None, attempts: vec![], checked_at: Utc::now().timestamp_millis(),
            udp_supported: Some(false), region_changed_from: None, last_known_country_code: None,
        };
        assert!(!effective_relay_supports_udp(true, Some(&tcp_only_check)));
        assert!(effective_relay_supports_udp(true, None));
        let socks5_no_udp_relay = Some(RelayBrowserSpec {
            proxy_url: "socks5://127.0.0.1:51234",
            supports_udp: effective_relay_supports_udp(true, Some(&tcp_only_check)),
        });
        let socks5_no_udp_spec = build_chromium_command_spec(&patched_rt, &profile, &user_dir, 9455, socks5_no_udp_relay, &ext_dirs, false, true, None, 8, false);
        assert!(socks5_no_udp_spec.args.contains(&"--disable-quic".into()));

        for (raw_loc, raw_langs, exp_lang_flag, exp_posix, exp_langs, exp_fp_locale) in [
            ("es-ES", vec!["es-ES", "es", "en-US", "en"], "es", "es_ES.UTF-8", vec!["es-ES", "es", "en-US", "en"], "es-ES,es,en-US,en"),
            ("en-SG", vec!["en-SG", "en"], "en-GB", "en_GB.UTF-8", vec!["en-SG", "en"], "en-SG,en"),
            ("de-DE", vec!["de-DE", "de"], "de", "de_DE.UTF-8", vec!["de-DE", "de"], "de-DE,de"),
            ("de-DE", vec!["de", "en-US", "en"], "de", "de_DE.UTF-8", vec!["de-DE", "de", "en-US", "en"], "de-DE,de,en-US,en"),
            ("ru-RU", vec!["ru-RU", "ru", "en-US", "en"], "ru", "ru_RU.UTF-8", vec!["ru-RU", "ru", "en-US", "en"], "ru-RU,ru,en-US,en"),
        ] {
            let mut p = hc.clone();
            p.fingerprint.locale = raw_loc.into();
            p.fingerprint.languages = raw_langs.into_iter().map(str::to_owned).collect();
            let s = build_chromium_command_spec(&patched_rt, &p, &user_dir, 9458, None, &ext_dirs, false, false, None, 8, false);
            assert!(s.args.contains(&format!("--lang={exp_lang_flag}")), "missing --lang={exp_lang_flag} in {:?}", s.args);
            assert!(s.args.contains(&format!("--fingerprint-locale={exp_fp_locale}")), "missing --fingerprint-locale={exp_fp_locale} in {:?}", s.args);
            assert!(s.env_set.iter().any(|(k, v)| k == "LANG" && v == exp_posix) && s.env_set.iter().any(|(k, v)| k == "LC_ALL" && v == exp_posix));
            assert_eq!(effective_launch_languages(&locale::canonicalize_bcp47_locale(&p.fingerprint.locale), &p.fingerprint.languages), exp_langs);
        }

        // Patched Chromium skips builtin _antidebrowser_stealth; without user extensions, no --load-extension flags are emitted.
        assert!(!should_load_builtin_stealth_extension(&patched_rt));
        assert!(should_load_builtin_stealth_extension(&stock_rt));
        let patched_no_ext = build_chromium_command_spec(&patched_rt, &profile, &user_dir, 9459, None, &[], false, false, None, 8, false);
        assert!(!patched_no_ext.args.iter().any(|a| a.starts_with("--load-extension=")));
        assert!(!patched_no_ext.args.iter().any(|a| a.starts_with("--disable-extensions-except=")));

        let pw = build_chromium_command_spec(&patched_rt, &hc_override, &user_dir, 9457, None, &ext_dirs, false, false, None, 8, false);
        assert!(!pw.args.contains(&"--disable-blink-features=AutomationControlled".into()) && !pw.args.contains(&"--disable-renderer-backgrounding".into()) && pw.args.contains(&"--fingerprint-hardware-concurrency=8".into()));
    }

    #[test]
    fn background_launch_no_focus_steal_rules_for_automation_vs_manual() {
        let store = Store::open_in_memory().unwrap();
        let profile = test_profile(&store, "p_bg_focus01");
        let user_dir = PathBuf::from("/tmp/antidebrowser/profiles/p_bg_focus01");
        let rt = test_runtime(true);

        // 1. Manual launch (automation_client=false -> background_launch=false) stays normal foreground launch.
        let manual_new = build_chromium_command_spec(&rt, &profile, &user_dir, 9460, None, &[], false, false, None, 8, false);
        assert!(!manual_new.needs_background_window_init);
        assert!(!manual_new.args.contains(&"--no-startup-window".into()));

        let manual_sess = build_chromium_command_spec(&rt, &profile, &user_dir, 9461, None, &[], false, true, None, 8, false);
        assert!(!manual_sess.needs_background_window_init);
        assert!(!manual_sess.args.contains(&"--no-startup-window".into()));
        assert!(manual_sess.args.contains(&"--restore-last-session".into()));

        // 2. Automation windowed launch (automation_client=true && !headless) always defers initial window
        // via --no-startup-window and creates an inactive background window via CDP on all platforms.
        let bg_new = build_chromium_command_spec(&rt, &profile, &user_dir, 9462, None, &[], false, false, None, 8, true);
        assert!(bg_new.needs_background_window_init);
        assert!(bg_new.args.contains(&"--no-startup-window".into()));
        assert!(!bg_new.args.contains(&"--restore-last-session".into()));

        let bg_sess = build_chromium_command_spec(&rt, &profile, &user_dir, 9463, None, &[], false, true, None, 8, true);
        assert!(bg_sess.needs_background_window_init);
        assert!(bg_sess.args.contains(&"--no-startup-window".into()));
        assert!(bg_sess.args.contains(&"--restore-last-session".into()));

        // 3. Automation headless launch never passes --no-startup-window or initializes a GUI window.
        let bg_hl = build_chromium_command_spec(&rt, &profile, &user_dir, 9464, None, &[], true, false, None, 8, true);
        assert!(!bg_hl.needs_background_window_init);
        assert!(!bg_hl.args.contains(&"--no-startup-window".into()));
        assert!(bg_hl.args.contains(&"--headless=new".into()));

        // 4. CDP session restoration is enabled only for background windowed launches without clear_tabs.
        let keep_tabs = CloseCleanupPolicy::default();
        let clear_tabs = CloseCleanupPolicy { clear_tabs: true, ..Default::default() };
        assert!(!should_restore_session_via_cdp(&manual_sess, &keep_tabs));
        assert!(should_restore_session_via_cdp(&bg_sess, &keep_tabs));
        assert!(!should_restore_session_via_cdp(&bg_sess, &clear_tabs));
        assert!(!should_restore_session_via_cdp(&bg_hl, &keep_tabs));
    }

    #[tokio::test]
    async fn live_chromium_integration_signin_histogram_fingerprints_keep_open_and_proxy_relay() {
        let tmp = TempDirGuard::new("live-cft");
        let runtimes = discover_runtimes(tmp.path(), None);
        if runtimes.is_empty() { return; }
        let store = Arc::new(Store::open(&tmp.path().join("antidebrowser.sqlite")).unwrap());
        store.save_settings(&AppSettings { active_runtime_id: Some(runtimes[0].id.clone()), data_dir: tmp.path().to_string_lossy().into_owned(), ..Default::default() }).unwrap();
        let launcher = Launcher::new(store.clone(), tmp.path().to_path_buf());

        let mut fp_a = crate::fingerprint::generate_fingerprint("p_live_alpha01", PlatformOs::MacOs, 136, 8, Some("Asia/Tokyo"), Some("ja-JP"));
        (fp_a.hardware_concurrency, fp_a.screen_width, fp_a.screen_height, fp_a.avail_width, fp_a.avail_height) = (4, 1440, 900, 1440, 875);
        let mut fp_b = crate::fingerprint::generate_fingerprint("p_live_beta02", PlatformOs::MacOs, 136, 8, Some("Europe/Berlin"), Some("de-DE"));
        (fp_b.hardware_concurrency, fp_b.screen_width, fp_b.screen_height, fp_b.avail_width, fp_b.avail_height) = (8, 1920, 1080, 1920, 1055);
        let prof_a = store.create_profile(ProfileCreateInput { id: Some("p_live_alpha01".into()), name: "Live Alpha".into(), fingerprint: Some(fp_a.clone()), ..Default::default() }, 136, 8).unwrap();
        let prof_b = store.create_profile(ProfileCreateInput { id: Some("p_live_beta02".into()), name: "Live Beta".into(), fingerprint: Some(fp_b.clone()), ..Default::default() }, 136, 8).unwrap();

        let la = launcher.start_profile(&prof_a.id, headless_opts()).await.unwrap();
        let lb = launcher.start_profile(&prof_b.id, headless_opts()).await.unwrap();
        let port_a = la.runtime.debug_port.unwrap();
        assert_ne!(port_a, lb.runtime.debug_port.unwrap());
        assert_eq!(get_browser_histogram_sum(port_a, "Signin.SigninAllowed").await.unwrap().unwrap_or(0), 0);

        let (obs_a, v_a) = launcher.capture_and_attest_fingerprint(&prof_a.id).await.unwrap();
        let (obs_b, v_b) = launcher.capture_and_attest_fingerprint(&prof_b.id).await.unwrap();
        let (obs_a2, v_a2) = launcher.capture_and_attest_fingerprint(&prof_a.id).await.unwrap();
        assert!(v_a.matched && v_b.matched && v_a2.matched && obs_a.canvas == obs_a2.canvas && obs_a.audio == obs_a2.audio);
        assert_eq!((obs_a.webdriver, obs_b.webdriver), (Some(false), Some(false)));
        assert!(obs_a.canvas.is_some() && obs_b.canvas.is_some() && obs_a.canvas != obs_b.canvas);
        assert!(obs_a.audio.is_some() && obs_b.audio.is_some() && obs_a.audio != obs_b.audio);
        assert_eq!((obs_a.timezone.as_deref(), obs_b.timezone.as_deref()), (Some("Asia/Tokyo"), Some("Europe/Berlin")));
        assert_eq!((&obs_a.languages, &obs_b.languages), (&fp_a.languages, &fp_b.languages));
        assert_eq!((obs_a.hardware_concurrency, obs_b.hardware_concurrency, obs_a.screen.as_deref(), obs_b.screen.as_deref()), (Some(4), Some(8), Some("1440x900"), Some("1920x1080")));
        assert!(launcher.stop_profile(&prof_a.id, false).await.unwrap().closed && launcher.stop_profile(&prof_b.id, false).await.unwrap().closed);

        // 2. keep_open contract + post-stop cache cleanup preserving Default/Preferences
        let pk = store.create_profile(ProfileCreateInput { id: Some("p_live_keep03".into()), name: "Keep Open".into(), keep_open: true, ..Default::default() }, 136, 8).unwrap();
        let kl = launcher.start_profile(&pk.id, headless_opts()).await.unwrap();
        assert!(!kl.owned_by_connection && kl.keep_open);
        let kr = launcher.start_profile(&pk.id, headless_opts()).await.unwrap();
        assert!(kr.already_open && !kr.owned_by_connection);
        let auto_s = launcher.stop_profile(&pk.id, true).await.unwrap();
        assert!(!auto_s.closed && auto_s.kept_open && fetch_cdp_version(kl.runtime.debug_port.unwrap(), Duration::from_secs(2)).await.is_ok());

        let kdir = resolve_profile_dir(&launcher.profiles_root(), &pk.id).unwrap();
        std::fs::create_dir_all(kdir.join("Default/GPUCache")).unwrap();
        std::fs::write(kdir.join("Default/GPUCache/m.bin"), b"cache").unwrap();
        assert!(launcher.stop_profile(&pk.id, false).await.unwrap().closed);
        launcher.wait_for_cache_clear(&pk.id).await;
        assert!(!kdir.join("Default/GPUCache").exists() && kdir.join("Default/Preferences").is_file());

        // 3. Local Rust Proxy Relay + real Chromium with authenticated mock HTTP proxy
        let auth_seen = Arc::new(AtomicBool::new(false));
        let exp_auth = format!("Basic {}", BASE64_STANDARD.encode("relayuser:relaypass:42"));
        let mock_l = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let mock_cancel = CancellationToken::new();
        let (mc, af, ea) = (mock_cancel.clone(), auth_seen.clone(), exp_auth.clone());
        let mock_srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = mc.cancelled() => break,
                    res = mock_l.accept() => {
                        let Ok((mut s, _)) = res else { break };
                        let (af, ea) = (af.clone(), ea.clone());
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            let Ok(n) = s.read(&mut buf).await else { return };
                            let req = String::from_utf8_lossy(&buf[..n]);
                            if req.lines().any(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:") && l.contains(&ea)) {
                                af.store(true, Ordering::SeqCst);
                                let b = "<!doctype html><html><body>ANTIDEBROWSER_PROXY_OK_200</body></html>";
                                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes()).await;
                            } else {
                                let _ = s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            }
                        });
                    }
                }
            }
        });

        let pp = store.create_profile(ProfileCreateInput {
            id: Some("p_live_proxy04".into()), name: "Proxy Relay".into(),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Http, host: "127.0.0.1".into(), port: mock_port, username: "relayuser".into(), password: RedactedString::new("relaypass:42"), has_password: true }),
            ..Default::default()
        }, 136, 8).unwrap();
        let pl = launcher.start_profile(&pp.id, headless_opts()).await.unwrap();
        let (pid, dp, rp) = (pl.runtime.pid.unwrap(), pl.runtime.debug_port.unwrap(), pl.runtime.relay_port.unwrap());
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let pi = inspect_process(pid).unwrap();
            assert!(pi.argv.iter().any(|a| a == &format!("--proxy-server=http://127.0.0.1:{rp}")));
            assert!(!pi.argv.iter().any(|a| a.contains("relayuser") || a.contains("relaypass")));
        }
        assert!(fetch_page_body_via_cdp(dp, "http://proxycheck.antidebrowser.invalid/ping").await.unwrap().contains("ANTIDEBROWSER_PROXY_OK_200"));
        assert!(auth_seen.load(Ordering::SeqCst));
        let _ = launcher.stop_profile(&pp.id, false).await;
        mock_cancel.cancel();
        mock_srv.abort();
    }

    async fn fetch_page_body_via_cdp(debug_port: u16, url: &str) -> Result<String, CdpError> {
        let ver = fetch_cdp_version(debug_port, Duration::from_secs(3)).await?;
        let (mut ws, _) = connect_async(&ver.web_socket_debugger_url).await.map_err(|e| CdpError::WebSocket(e.to_string()))?;
        let mut nid = 0u64;
        macro_rules! rpc {
            ($m:expr, $p:expr, $s:expr) => {{
                nid += 1;
                let id = nid;
                let mut req = json!({ "id": id, "method": $m, "params": $p });
                if let Some(sid) = $s { req["sessionId"] = Value::String(sid.to_owned()); }
                ws.send(Message::Text(req.to_string().into())).await.map_err(|e| CdpError::WebSocket(e.to_string()))?;
                let dl = Instant::now() + Duration::from_secs(10);
                loop {
                    let frame = tokio::time::timeout(dl.saturating_duration_since(Instant::now()), ws.next()).await.map_err(|_| CdpError::Timeout($m.into()))?;
                    if let Some(Ok(Message::Text(txt))) = frame {
                        let v: Value = serde_json::from_str(txt.as_ref())?;
                        if v.get("id").and_then(Value::as_u64) == Some(id) { break v.get("result").cloned().unwrap_or(Value::Null); }
                    }
                }
            }};
        }
        let tid = rpc!("Target.createTarget", json!({ "url": "about:blank", "background": true }), None::<&str>)["targetId"].as_str().unwrap().to_owned();
        let sid = rpc!("Target.attachToTarget", json!({ "targetId": tid, "flatten": true }), None::<&str>)["sessionId"].as_str().unwrap().to_owned();
        let _ = rpc!("Page.enable", json!({}), Some(sid.as_str()));
        let _ = rpc!("Page.navigate", json!({ "url": url }), Some(sid.as_str()));
        let mut body = String::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let eval = rpc!("Runtime.evaluate", json!({ "expression": "document.body ? document.body.innerText : ''", "returnByValue": true }), Some(sid.as_str()));
            if let Some(t) = eval.pointer("/result/value").and_then(Value::as_str).filter(|s| !s.is_empty()) { body = t.into(); break; }
        }
        let _ = rpc!("Target.closeTarget", json!({ "targetId": tid }), None::<&str>);
        Ok(body)
    }

    #[test]
    fn geoip_sync_owner_check_persona_json_cache_clear_and_warning_invariants() {
        let store = Store::open_in_memory().unwrap();
        let (def, exp) = (LaunchOptions::default(), LaunchOptions { sync_geoip: true, ..Default::default() });
        let p_dir = store.create_profile(ProfileCreateInput { name: "Direct".into(), ..Default::default() }, 136, 8).unwrap();
        assert!(!should_auto_sync_geoip(&p_dir, &def) && !should_auto_sync_geoip(&p_dir, &exp));

        let p_ext = store.create_profile(ProfileCreateInput {
            name: "Ext".into(),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Socks5, host: "de-edge.proxynode.io".into(), port: 1080, username: "u".into(), password: RedactedString::new("p"), has_password: true }),
            ..Default::default()
        }, 136, 8).unwrap();
        assert!(should_auto_sync_geoip(&p_ext, &def));

        let now_ms = Utc::now().timestamp_millis();
        let mut p_chk = p_ext.clone();
        p_chk.last_proxy_check = Some(ProxyCheckResult {
            status: ProxyStatus::Working, failure_reason: None, diagnostic_message: "OK".into(),
            exit_ip: Some("91.64.218.73".into()), direct_ip: None, rotating: false, latency_ms: Some(50),
            geo: Some(GeoIpInfo { ip: "91.64.218.73".into(), country_code: Some("DE".into()), country_name: Some("Germany".into()), region: Some("Berlin".into()), city: Some("Berlin".into()), timezone: Some("Europe/Berlin".into()), locale: Some("de-DE".into()), isp: None, latitude: Some(52.52), longitude: Some(13.405), source: "geojs".into() }),
            attempts: vec![], checked_at: now_ms, udp_supported: None, region_changed_from: None, last_known_country_code: None,
        });
        assert!(!should_auto_sync_geoip(&p_chk, &def) && should_auto_sync_geoip(&p_chk, &exp));
        // 6-hour freshness TTL for static proxies: <= 6h skips sync, > 6h or unknown checked_at triggers sync
        assert!(!should_auto_sync_geoip_with_proxy_at(&p_chk, p_chk.proxy.as_ref(), p_chk.last_proxy_check.as_ref(), &def, now_ms + GEOIP_FRESHNESS_TTL_MS - 1_000));
        assert!(should_auto_sync_geoip_with_proxy_at(&p_chk, p_chk.proxy.as_ref(), p_chk.last_proxy_check.as_ref(), &def, now_ms + GEOIP_FRESHNESS_TTL_MS + 1_000));
        let mut p_unknown_ts = p_chk.clone();
        p_unknown_ts.last_proxy_check.as_mut().unwrap().checked_at = 0;
        assert!(should_auto_sync_geoip(&p_unknown_ts, &def));
        let mut p_rot = p_chk.clone();
        p_rot.last_proxy_check.as_mut().unwrap().rotating = true;
        assert!(should_auto_sync_geoip(&p_rot, &def));
        p_rot.proxy.as_mut().unwrap().host = "127.0.0.1".into();
        assert!(!should_auto_sync_geoip(&p_rot, &def));
        let mut p_man = p_chk.clone();
        p_man.fingerprint.timezone_manual = true;
        p_man.last_proxy_check.as_mut().unwrap().geo = None;
        assert!(!should_auto_sync_geoip(&p_man, &def));
        for h in ["127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"] {
            let mut pl = p_ext.clone();
            pl.proxy.as_mut().unwrap().host = h.into();
            assert!(!should_auto_sync_geoip(&pl, &def) && should_auto_sync_geoip(&pl, &exp), "{h}");
        }

        // OwnerCheck
        let pi = ProcessInfo { pid: 4242, exe_path: PathBuf::from("/opt/chromium"), argv: Vec::new() };
        let err = || io::Error::other("scan failed");
        assert_eq!(classify_owner_check(Ok(Some(pi.clone())), || Ok(vec![])), OwnerCheck::Alive);
        assert_eq!(classify_owner_check(Ok(None), || Ok(vec![pi])), OwnerCheck::Alive);
        assert_eq!(classify_owner_check(Ok(None), || Ok(vec![])), OwnerCheck::Dead);
        assert_eq!(classify_owner_check(Err(err()), || Ok(vec![])), OwnerCheck::Unknown);
        assert_eq!(classify_owner_check(Ok(None), || Err(err())), OwnerCheck::Unknown);
        assert_eq!(classify_owner_check(Err(err()), || Err(err())), OwnerCheck::Unknown);

        // launch_persona_json stores ONLY redacted proxy metadata + SHA-256 auth digest (never plaintext password!)
        let fp = crate::fingerprint::generate_fingerprint("p_persona01", PlatformOs::MacOs, 136, 8, None, None);
        let legacy = serde_json::to_string(&fp).unwrap();
        assert_eq!((launch_active_proxy_meta(&legacy), launch_active_proxy_meta("{}"), launch_active_proxy_meta("bad")), (None, None, None));
        let proxy = ProxySpec { scheme: ProxyScheme::Socks5, host: "proxy.example.net".into(), port: 1080, username: "user".into(), password: RedactedString::new("pw-123"), has_password: true };
        let rec = launch_persona_json(&fp, Some(&proxy));
        assert!(!rec.contains("pw-123"), "launches.persona_json must never contain plaintext proxy password");
        let meta = launch_active_proxy_meta(&rec).unwrap().unwrap();
        assert_eq!((meta.proxy_scheme, meta.proxy_host.as_str(), meta.proxy_port, meta.has_auth), (ProxyScheme::Socks5, "proxy.example.net", 1080, true));
        assert!(meta.proxy_auth_digest.len() == 64 && meta.matches_spec(&proxy));
        let changed_pw_proxy = ProxySpec { password: RedactedString::new("pw-999"), ..proxy.clone() };
        assert!(!meta.matches_spec(&changed_pw_proxy), "password rotation must invalidate proxy_auth_digest");
        assert_eq!(resolve_survivor_proxy(&rec, Some(&proxy)), Some(proxy.clone()));
        assert_eq!(resolve_survivor_proxy(&rec, Some(&changed_pw_proxy)), None);
        assert_eq!(launch_active_proxy_meta(&launch_persona_json(&fp, None)), Some(None));
        let (lv, rv): (Value, Value) = (serde_json::from_str(&legacy).unwrap(), serde_json::from_str(&rec).unwrap());
        for (k, v) in lv.as_object().unwrap() { assert_eq!(rv.get(k), Some(v), "{k}"); }

        // CacheClearBarrier + LaunchOutcome warning
        let clears = StdMutex::new(HashMap::new());
        let (_tx, rx) = watch::channel::<Option<Vec<String>>>(None);
        clears.lock().unwrap().insert("p_c".into(), CacheClearBarrier { generation: 2, done: rx });
        finish_cache_clear(&clears, "p_c", 1);
        assert_eq!(clears.lock().unwrap().get("p_c").map(|b| b.generation), Some(2));
        finish_cache_clear(&clears, "p_c", 2);
        assert!(clears.lock().unwrap().get("p_c").is_none());

        assert_eq!((geoip_fallback_warning(false, false), geoip_fallback_warning(false, true), geoip_fallback_warning(true, true)), (None, None, None));
        assert_eq!(geoip_fallback_warning(true, false).as_deref(), Some(GEOIP_FALLBACK_WARNING));
        let lo: LaunchOutcome = serde_json::from_value(json!({
            "runtime": { "profile_id": "p_w", "state": "running", "pid": 42, "debug_port": 9333, "relay_port": null, "needs_restart": false, "keep_open": false, "started_at": 1_700_000_000_000_i64, "error": null },
            "already_open": false, "owned_by_connection": false, "keep_open": false
        })).unwrap();
        assert_eq!(lo.warning, None);
        assert_eq!(serde_json::to_value(LaunchOutcome { warning: geoip_fallback_warning(true, false), ..lo }).unwrap().get("warning"), Some(&json!(GEOIP_FALLBACK_WARNING)));
    }

    #[tokio::test]
    async fn survivor_adoption_cdp_timeout_relay_rebind_and_shutdown_refusal() {
        let tmp = TempDirGuard::new("lifecycle");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // keep_open live toggle
        let pk = test_profile(&store, "p_keep_view01");
        launcher.inner.running.write().await.insert(pk.id.clone(), fake_handle(&pk, 4242, 9400, tmp.path(), false));
        assert!(!launcher.runtime_view(&pk.id).await.unwrap().keep_open);
        store.update_profile(&pk.id, ProfileUpdateInput { keep_open: Some(true), ..Default::default() }).unwrap();
        assert!(launcher.runtime_view(&pk.id).await.unwrap().keep_open && launcher.runtime_views().await[0].keep_open);
        launcher.inner.running.write().await.remove(&pk.id);

        if cfg!(target_os = "macos") {
            let p1 = test_profile(&store, "p_cdp_slow01");
            let (_s1, dp1) = silent_listener();
            let d1 = tmp.path().join("profiles").join(&p1.id); std::fs::create_dir_all(&d1).unwrap();
            let mut f1 = spawn_fake_browser(dp1, &d1).await;
            let pid1 = f1.id().unwrap();
            launcher.inner.running.write().await.insert(p1.id.clone(), fake_handle(&p1, pid1, dp1, &d1, false));
            let o1 = launcher.start_profile(&p1.id, LaunchOptions::default()).await.unwrap();
            assert!(o1.already_open && o1.runtime.pid == Some(pid1) && matches!(f1.try_wait(), Ok(None)));
            launcher.inner.running.write().await.remove(&p1.id);
            let _ = f1.kill().await;

            let p2 = test_profile(&store, "p_survivor01");
            let (_s2, dp2) = silent_listener();
            let d2 = tmp.path().join("profiles").join(&p2.id); std::fs::create_dir_all(&d2).unwrap();
            let mut f2 = spawn_fake_browser(dp2, &d2).await;
            let pid2 = f2.id().unwrap();
            store.upsert_launch(&fake_launch(&p2, pid2, dp2, None, &d2, "{}".into())).unwrap();
            let o2 = launcher.start_profile(&p2.id, LaunchOptions { headless: true, ..Default::default() }).await.unwrap();
            let f2_wait = f2.try_wait();
            assert!(
                o2.already_open && o2.runtime.pid == Some(pid2) && matches!(f2_wait, Ok(None)),
                "unexpected survivor adoption outcome: already_open={}, runtime_pid={:?}, expected_pid={}, f2_try_wait={:?}, runtime={:?}",
                o2.already_open, o2.runtime.pid, pid2, f2_wait, o2.runtime
            );
            launcher.inner.running.write().await.remove(&p2.id);
            let _ = store.delete_launch(&p2.id);
            let _ = f2.kill().await;

            // When survivor's relay_port cannot be re-bound, adopt_survivor MUST forcibly terminate
            // the survivor Chromium process instead of leaving it sending traffic to an unknown port.
            let p3 = test_profile(&store, "p_relay_lost01");
            let (_s3, dp3) = silent_listener();
            let (_occ, rp3) = silent_listener();
            let d3 = tmp.path().join("profiles").join(&p3.id); std::fs::create_dir_all(&d3).unwrap();
            let mut f3 = spawn_fake_browser(dp3, &d3).await;
            let proxy = ProxySpec { scheme: ProxyScheme::Http, host: "proxy.example.net".into(), port: 8080, username: "u".into(), password: RedactedString::new("p"), has_password: true };
            store.update_profile(&p3.id, ProfileUpdateInput { proxy: Some(proxy.clone()), ..Default::default() }).unwrap();
            store.upsert_launch(&fake_launch(&p3, f3.id().unwrap(), dp3, Some(rp3), &d3, launch_persona_json(&p3.fingerprint, Some(&proxy)))).unwrap();
            let views = launcher.reconcile_survivors().await.unwrap();
            assert!(views.is_empty(), "survivor with lost relay port must be forcibly stopped, not adopted");
            assert!(store.get_launch(&p3.id).unwrap().is_none(), "launch record must be cleaned up after forced stop");
            let exited = tokio::time::timeout(Duration::from_secs(3), f3.wait()).await;
            assert!(exited.is_ok(), "survivor Chromium process must be terminated when relay port re-bind fails");
        }

        // Start busy before lock + refused once shutdown begins
        let ps = test_profile(&store, "p_shutdown01");
        let held = launcher.get_profile_lock(&ps.id).lock_owned().await;
        let start_task = { let (l, id) = (launcher.clone(), ps.id.clone()); tokio::spawn(async move { l.start_profile(&id, LaunchOptions::default()).await }) };
        let dl = Instant::now() + Duration::from_secs(5);
        while !launcher.is_profile_busy(&ps.id).await { assert!(Instant::now() < dl); tokio::time::sleep(Duration::from_millis(10)).await; }
        let stop_task = { let l = launcher.clone(); tokio::spawn(async move { l.stop_all_graceful().await }) };
        while !launcher.inner.shutting_down.load(Ordering::SeqCst) { assert!(Instant::now() < dl); tokio::time::sleep(Duration::from_millis(10)).await; }
        drop(held);
        assert!(matches!(start_task.await.unwrap(), Err(LauncherError::LaunchFailed(m)) if m == SHUTTING_DOWN_MESSAGE));
        tokio::time::timeout(Duration::from_secs(10), stop_task).await.unwrap().unwrap();
        assert!(!launcher.is_profile_busy(&ps.id).await);
    }

    #[tokio::test]
    async fn audit2_dead_launch_cleanup_and_persistent_stop_guard() {
        let tmp = TempDirGuard::new("audit2-launcher");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // Item 3: dead recorded launch with CloseCleanupPolicy must clear cookies before restart
        let p_clean = store.create_profile(ProfileCreateInput {
            id: Some("p_clean_dead01".into()), name: "CleanDead".into(),
            close_cleanup: Some(crate::models::CloseCleanupPolicy { clear_cookies: true, ..Default::default() }),
            ..Default::default()
        }, 136, 8).unwrap();
        let pdir = tmp.path().join("profiles").join(&p_clean.id);
        let cookies = pdir.join("Default/Network/Cookies");
        std::fs::create_dir_all(cookies.parent().unwrap()).unwrap();
        std::fs::write(&cookies, b"secret-cookie").unwrap();
        store.upsert_launch(&fake_launch(&p_clean, 999_999, 9411, None, &pdir, "{}".into())).unwrap();

        let adopted = launcher.adopt_recorded_survivor(&p_clean, &LaunchOptions::default()).await.unwrap();
        assert!(adopted.is_none());
        launcher.wait_for_cache_clear(&p_clean.id).await;
        assert!(!cookies.exists(), "cookies must be cleaned when dead recorded launch is cleared before restart");

        // Item 6: stop_profile_if_started_at respects persistent launch started_at and checks owner before Browser.close
        let p_pers = test_profile(&store, "p_persist_stp1");
        let dir_pers = tmp.path().join("profiles").join(&p_pers.id);
        std::fs::create_dir_all(&dir_pers).unwrap();
        let mock_cdp = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_cdp.local_addr().unwrap().port();
        let hit_cdp = Arc::new(AtomicBool::new(false));
        let hit_clone = hit_cdp.clone();
        let mock_task = tokio::spawn(async move {
            if let Ok((_s, _)) = mock_cdp.accept().await {
                hit_clone.store(true, Ordering::SeqCst);
            }
        });

        let mut rec = fake_launch(&p_pers, 999_998, mock_port, None, &dir_pers, "{}".into());
        rec.started_at = 777_000;
        store.upsert_launch(&rec).unwrap();

        let (o_mismatch, changed) = launcher.stop_profile_if_started_at(&p_pers.id, true, Some(111_000)).await.unwrap();
        assert!(!o_mismatch.closed && changed, "mismatched expected_started_at must report instance_changed");
        assert!(store.get_launch(&p_pers.id).unwrap().is_some(), "launch record must remain untouched on mismatch");

        let (o_match, changed2) = launcher.stop_profile_if_started_at(&p_pers.id, true, Some(777_000)).await.unwrap();
        assert!(o_match.closed && !changed2, "matching expected_started_at on persistent launch must clean up stale launch");
        assert!(!hit_cdp.load(Ordering::SeqCst), "must NOT send Browser.close to an unverified process occupying debug_port");
        mock_task.abort();

        // Item 3 (OwnerCheck::Dead on running handle): dead running handle triggers CloseCleanupPolicy
        let p_dead_run = store.create_profile(ProfileCreateInput {
            id: Some("p_dead_run0001".into()), name: "DeadRun".into(),
            close_cleanup: Some(crate::models::CloseCleanupPolicy { clear_cookies: true, ..Default::default() }),
            ..Default::default()
        }, 136, 8).unwrap();
        let d_run = tmp.path().join("profiles").join(&p_dead_run.id);
        let cookies_run = d_run.join("Default/Network/Cookies");
        std::fs::create_dir_all(cookies_run.parent().unwrap()).unwrap();
        std::fs::write(&cookies_run, b"cookie-2").unwrap();
        let mut dead_h = fake_handle(&p_dead_run, 999_997, 9412, &d_run, true);
        #[cfg(unix)]
        let exited_child = Command::new("/usr/bin/true").spawn().unwrap();
        #[cfg(windows)]
        let exited_child = Command::new("cmd").args(["/C", "exit", "0"]).spawn().unwrap();
        dead_h.child = Some(exited_child);
        tokio::time::sleep(Duration::from_millis(50)).await;
        launcher.inner.running.write().await.insert(p_dead_run.id.clone(), dead_h);
        assert!(launcher.check_existing_running(&p_dead_run, &LaunchOptions::default()).await.unwrap().is_none());
        launcher.wait_for_cache_clear(&p_dead_run.id).await;
        assert!(!cookies_run.exists(), "OwnerCheck::Dead must clear cookies via CloseCleanupPolicy");

        // Item 5: reap_orphan_holders_with fails safely on scan error or stubborn live holder
        let err_scan = reap_orphan_holders_with(
            tmp.path(),
            || async { Err(io::Error::other("proc scan failed")) },
            |_| Ok(()),
            Duration::from_millis(100),
        ).await;
        assert!(matches!(err_scan, Err(LauncherError::LaunchFailed(_))));
        let stubborn = reap_orphan_holders_with(
            tmp.path(),
            || async { Ok(vec![ProcessInfo { pid: 999_996, exe_path: PathBuf::from("/opt/chromium"), argv: vec![] }]) },
            |_| Ok(()),
            Duration::from_millis(120),
        ).await;
        assert!(matches!(stubborn, Err(LauncherError::LaunchFailed(_))));

        // Item 4: start_relay_and_sync_geoip re-checks proxy on GeoIP timeout/error
        let stall_proxy = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_proxy.local_addr().unwrap().port();
        let p_geo_mut = store.create_profile(ProfileCreateInput {
            id: Some("p_geo_mut00001".into()), name: "GeoMut".into(),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Http, host: "127.0.0.1".into(), port: stall_port, username: String::new(), password: RedactedString::default(), has_password: false }),
            ..Default::default()
        }, 136, 8).unwrap();
        let store_mut = store.clone();
        let pid_mut = p_geo_mut.id.clone();
        let geo_srv = tokio::spawn(async move {
            let _acc = stall_proxy.accept().await;
            let _ = store_mut.update_profile(&pid_mut, ProfileUpdateInput { clear_proxy: true, ..Default::default() });
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let ep = GeoIpEndpoints {
            primary_url: "http://geo.invalid/p".into(), primary_timeout: Duration::from_millis(200),
            secondary_url: "http://geo.invalid/s".into(), secondary_timeout: Duration::from_millis(200),
            ipv6_fallback_url: "http://geo.invalid/6".into(), ipv6_fallback_timeout: Duration::from_millis(200),
        };
        let mut p_mut_copy = p_geo_mut.clone();
        let (relay_after, launched_proxy_after, _ip, warn_after) = launcher
            .start_relay_and_sync_geoip_with(
                &p_geo_mut.id,
                &mut p_mut_copy,
                &LaunchOptions { sync_geoip: true, ..Default::default() },
                Duration::from_millis(250),
                &ep,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(relay_after.is_none() && launched_proxy_after.is_none() && p_mut_copy.proxy.is_none() && warn_after.is_none(), "proxy removal during GeoIP timeout must drop relay instead of keeping stale proxy");
        geo_srv.abort();

        // Item 7: stop_all_graceful immediately cancels start_profile waiting inside wait_for_cdp_ready
        let tmp_sd = TempDirGuard::new("audit2-fast-sd");
        let fake_chrome = tmp_sd.path().join(if cfg!(windows) { "fake-chromium.cmd" } else { "fake-chromium" });
        #[cfg(unix)]
        {
            std::fs::write(&fake_chrome, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nsleep 60\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        std::fs::write(&fake_chrome, "@if \"%~1\"==\"--version\" (echo Chromium 136.0.0.1 & exit /b 0)\r\n@ping -n 61 127.0.0.1 >nul\r\n").unwrap();
        let store_sd = Arc::new(Store::open_in_memory().unwrap());
        store_sd.save_settings(&AppSettings {
            active_runtime_id: Some("custom".into()),
            custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
            data_dir: tmp_sd.path().to_string_lossy().into_owned(),
            ..Default::default()
        }).unwrap();
        let launcher_sd = Arc::new(Launcher::new(store_sd.clone(), tmp_sd.path().to_path_buf()));
        let p_sd = test_profile(&store_sd, "p_fast_sd00001");
        let mut status_rx = launcher_sd.subscribe_status();
        let l_start = launcher_sd.clone();
        let pid_sd = p_sd.id.clone();
        let start_fut = tokio::spawn(async move { l_start.start_profile(&pid_sd, LaunchOptions::default()).await });
        // Wait until launch reaches Starting state (inside wait_for_cdp_ready)
        let wait_dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_dl {
            if let Ok(Ok(v)) = tokio::time::timeout(Duration::from_millis(200), status_rx.recv()).await {
                if v.profile_id == p_sd.id && v.state == ProfileLifecycleState::Starting { break; }
            }
        }
        let t0 = Instant::now();
        launcher_sd.stop_all_graceful().await;
        let start_res = tokio::time::timeout(Duration::from_secs(3), start_fut).await.unwrap().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5), "shutdown must cancel wait_for_cdp_ready immediately, took {:?}", t0.elapsed());
        assert!(matches!(start_res, Err(LauncherError::LaunchFailed(ref m)) if m == SHUTTING_DOWN_MESSAGE), "expected shutdown error, got {start_res:?}");
    }

    #[tokio::test]
    async fn audit3_shutdown_waits_external_cache_clears_starting_count_and_reliability() {
        let tmp = TempDirGuard::new("audit3-launcher");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 3a. active_profile_count and runtime_views include starting_profiles
        let p_start = test_profile(&store, "p_starting0001");
        let guard = StartingGuard::enter(
            &launcher.inner.starting_profiles,
            &launcher.inner.starting_entry_seq,
            &p_start.id,
            None,
            CancellationToken::new(),
        );
        assert_eq!(launcher.active_profile_count().await, 1);
        let views = launcher.runtime_views().await;
        assert!(views.iter().any(|v| v.profile_id == p_start.id && v.state == ProfileLifecycleState::Starting));
        drop(guard);
        assert_eq!(launcher.active_profile_count().await, 0);

        // 3b. stop_all_graceful waits for cache_clears of already-exited profiles not in running/launches
        let (tx, rx) = watch::channel::<Option<Vec<String>>>(None);
        launcher.inner.cache_clears.lock().unwrap().insert(
            "p_ext_closed01".into(),
            CacheClearBarrier { generation: 1, done: rx },
        );
        let done_flag = Arc::new(AtomicBool::new(false));
        let df = done_flag.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(180)).await;
            df.store(true, Ordering::SeqCst);
            let _ = tx.send(Some(Vec::new()));
        });
        let launcher_sd = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));
        let (tx2, rx2) = watch::channel::<Option<Vec<String>>>(None);
        launcher_sd.inner.cache_clears.lock().unwrap().insert(
            "p_ext_closed02".into(),
            CacheClearBarrier { generation: 1, done: rx2 },
        );
        let done_flag2 = Arc::new(AtomicBool::new(false));
        let df2 = done_flag2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(180)).await;
            df2.store(true, Ordering::SeqCst);
            let _ = tx2.send(Some(Vec::new()));
        });
        launcher_sd.stop_all_graceful().await;
        assert!(done_flag2.load(Ordering::SeqCst), "stop_all_graceful must await active cache_clears even for externally exited profiles");
        // clean up first barrier
        let _ = launcher.inner.cache_clears.lock().unwrap().remove("p_ext_closed01");

        // 9d. is_extension_loaded_in_any_running tracks extensions loaded at launch even after removal from profile
        let p_ext = store.create_profile(ProfileCreateInput {
            id: Some("p_ext_track001".into()), name: "ExtTrack".into(),
            extensions: vec!["ext_live_1".into()], ..Default::default()
        }, 136, 8).unwrap();
        launcher.insert_test_running_handle(&p_ext, 1000).await;
        // Remove extension from profile in DB before restart
        store.update_profile(&p_ext.id, ProfileUpdateInput { extensions: Some(vec![]), ..Default::default() }).unwrap();
        assert!(launcher.is_extension_loaded_in_any_running("ext_live_1").await, "must report loaded extension until restart");
        assert!(!launcher.is_extension_loaded_in_any_running("ext_other").await);
        launcher.inner.running.write().await.remove(&p_ext.id);

        // 9b. capture_and_attest_fingerprint refuses if fingerprint changed since launch, and verifies owner on DB fallback
        let p_fp = test_profile(&store, "p_fp_stale0001");
        launcher.insert_test_running_handle(&p_fp, 2000).await;
        let mut new_fp = p_fp.fingerprint.clone();
        new_fp.timezone = if new_fp.timezone == "Asia/Tokyo" { "Europe/Berlin".into() } else { "Asia/Tokyo".into() };
        store.update_profile(&p_fp.id, ProfileUpdateInput { fingerprint: Some(new_fp), ..Default::default() }).unwrap();
        let fp_err = launcher.capture_and_attest_fingerprint(&p_fp.id).await.unwrap_err();
        assert!(fp_err.to_string().contains("перезапустите профиль"), "expected restart required error, got: {fp_err}");
        launcher.inner.running.write().await.remove(&p_fp.id);

        // DB fallback with dead owner must reject BEFORE connecting to debug_port
        let p_dead_fp = test_profile(&store, "p_fp_dead00001");
        let mock_l = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_p = mock_l.local_addr().unwrap().port();
        let hit = Arc::new(AtomicBool::new(false));
        let hit_c = hit.clone();
        let mock_t = tokio::spawn(async move {
            if let Ok((_s, _)) = mock_l.accept().await { hit_c.store(true, Ordering::SeqCst); }
        });
        store.upsert_launch(&fake_launch(&p_dead_fp, 999_991, mock_p, None, tmp.path(), launch_persona_json(&p_dead_fp.fingerprint, None))).unwrap();
        let res_dead = launcher.capture_and_attest_fingerprint(&p_dead_fp.id).await;
        assert!(matches!(res_dead, Err(LauncherError::NotRunning(_))), "expected NotRunning on unverified launch fallback, got {res_dead:?}");
        assert!(!hit.load(Ordering::SeqCst), "must not connect to CDP when verify_launch_owner fails");
        mock_t.abort();

        // 9c. Proxy change before relay creation when should_auto_sync_geoip == false must use fresh proxy
        let mut p_nogeo = store.create_profile(ProfileCreateInput {
            id: Some("p_nogeo_proxy1".into()), name: "NoGeo".into(),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Http, host: "127.0.0.1".into(), port: 18080, username: String::new(), password: RedactedString::default(), has_password: false }),
            ..Default::default()
        }, 136, 8).unwrap();
        assert!(!should_auto_sync_geoip(&p_nogeo, &LaunchOptions::default()));
        // Simulate concurrent clear_proxy before start_relay_and_sync_geoip runs
        let p_nogeo_id = p_nogeo.id.clone();
        store.update_profile(&p_nogeo_id, ProfileUpdateInput { clear_proxy: true, ..Default::default() }).unwrap();
        let (relay_res, launched_proxy_res, _, _) = launcher.start_relay_and_sync_geoip(&p_nogeo_id, &mut p_nogeo, &LaunchOptions::default()).await.unwrap();
        assert!(relay_res.is_none() && launched_proxy_res.is_none() && p_nogeo.proxy.is_none(), "must reload fresh profile before starting relay even when GeoIP is skipped");

        // 9a. External exit watcher requires 3 consecutive Dead checks and resets on alive child / non-Dead
        let mut streak = 0u32;
        assert!(!advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 1);
        assert!(!advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 2);
        assert!(!advance_external_exit_streak(true, OwnerCheck::Dead, &mut streak) && streak == 0);
        assert!(!advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 1);
        assert!(!advance_external_exit_streak(false, OwnerCheck::Unknown, &mut streak) && streak == 0);
        assert!(!advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 1);
        assert!(!advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 2);
        assert!(advance_external_exit_streak(false, OwnerCheck::Dead, &mut streak) && streak == 3);

        // 1. Legacy case-insensitive ID collision blocks profile launch with clear error
        let p_col = test_profile(&store, "col_case_01");
        store.insert_raw_profile_for_collision_test("COL_CASE_01");
        let col_err = launcher.start_profile(&p_col.id, LaunchOptions::default()).await.unwrap_err();
        assert!(col_err.to_string().contains("конфликтует по регистру"), "expected collision launch block, got: {col_err}");
    }

    #[tokio::test]
    async fn audit4_launcher_stopping_view_launches_exts_geoip_validate_pending_cleanup_and_dropped_barrier() {
        let tmp = TempDirGuard::new("audit4-launcher");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 1. launch_persona_json_with_extensions always writes key (including []) and is_extension_loaded_in_any_running checks launches
        let p_empty = test_profile(&store, "p_ext_empty001");
        let empty_json = launch_persona_json_with_extensions(&p_empty.fingerprint, None, &[]);
        assert_eq!(
            launch_loaded_extensions(&empty_json),
            Some(Vec::new()),
            "empty extensions list must be explicitly persisted as []"
        );
        let p_launch_ext = test_profile(&store, "p_ext_launch01");
        let loaded_json = launch_persona_json_with_extensions(
            &p_launch_ext.fingerprint,
            None,
            &["ext_in_launches".into()],
        );
        store
            .upsert_launch(&fake_launch(
                &p_launch_ext,
                999_888,
                9511,
                None,
                tmp.path(),
                loaded_json,
            ))
            .unwrap();
        assert!(
            launcher.is_extension_loaded_in_any_running("ext_in_launches").await,
            "is_extension_loaded_in_any_running must inspect launches table"
        );
        let _ = store.delete_launch(&p_launch_ext.id);

        // 2. start_relay_and_sync_geoip_with enforces validate_launchable on GeoIP timeout when proxy_error appears on same proxy
        let stall_proxy = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_proxy.local_addr().unwrap().port();
        let p_q = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_geo_quar0001".into()),
                    name: "GeoQuarantine".into(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "127.0.0.1".into(),
                        port: stall_port,
                        username: String::new(),
                        password: RedactedString::default(),
                        has_password: false,
                    }),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let store_q = store.clone();
        let pid_q = p_q.id.clone();
        let q_srv = tokio::spawn(async move {
            let _acc = stall_proxy.accept().await;
            let _ = store_q.update_profile(
                &pid_q,
                ProfileUpdateInput {
                    proxy_error: Some("Proxy auth failed 407".into()),
                    ..Default::default()
                },
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let ep = GeoIpEndpoints {
            primary_url: "http://geo.invalid/p".into(),
            primary_timeout: Duration::from_millis(200),
            secondary_url: "http://geo.invalid/s".into(),
            secondary_timeout: Duration::from_millis(200),
            ipv6_fallback_url: "http://geo.invalid/6".into(),
            ipv6_fallback_timeout: Duration::from_millis(200),
        };
        let mut p_q_copy = p_q.clone();
        let res_q = launcher
            .start_relay_and_sync_geoip_with(
                &p_q.id,
                &mut p_q_copy,
                &LaunchOptions { sync_geoip: true, ..Default::default() },
                Duration::from_millis(250),
                &ep,
                &CancellationToken::new(),
            )
            .await;
        q_srv.abort();
        match res_q {
            Err(LauncherError::ProxyQuarantined { .. }) => {}
            Err(other) => panic!("expected ProxyQuarantined when proxy_error appears during GeoIP timeout, got Err({other:?})"),
            Ok((relay, _proxy, ip, warn)) => {
                if let Some(r) = relay { r.close(); }
                panic!("expected ProxyQuarantined when proxy_error appears during GeoIP timeout, got Ok(ip={ip:?}, warn={warn:?})");
            }
        }

        // 3. wait_for_all_cache_clears must exit promptly if a watch sender was dropped without sending Some(...)
        let (dropped_tx, dropped_rx) = watch::channel::<Option<Vec<String>>>(None);
        launcher.inner.cache_clears.lock().unwrap().insert(
            "p_dropped_bar1".into(),
            CacheClearBarrier { generation: 1, done: dropped_rx },
        );
        drop(dropped_tx);
        let t_bar = Instant::now();
        tokio::time::timeout(Duration::from_secs(1), launcher.wait_for_all_cache_clears())
            .await
            .expect("wait_for_all_cache_clears must not spin forever on dropped sender");
        assert!(t_bar.elapsed() < Duration::from_millis(500));

        // 4. Stopping status stays visible in runtime_view/runtime_views while stop_profile is in progress
        if cfg!(target_os = "macos") {
            let p_stop = test_profile(&store, "p_stopping_v01");
            let (_s_stop, dp_stop) = silent_listener();
            let d_stop = tmp.path().join("profiles").join(&p_stop.id);
            std::fs::create_dir_all(&d_stop).unwrap();
            let mut f_stop = spawn_fake_browser(dp_stop, &d_stop).await;
            let pid_stop = f_stop.id().unwrap();
            launcher
                .inner
                .running
                .write()
                .await
                .insert(p_stop.id.clone(), fake_handle(&p_stop, pid_stop, dp_stop, &d_stop, true));
            let l_stop = launcher.clone();
            let id_stop = p_stop.id.clone();
            let stop_task = tokio::spawn(async move { l_stop.stop_profile(&id_stop, false).await });
            let mut saw_stopping = false;
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl {
                if launcher
                    .runtime_view(&p_stop.id)
                    .await
                    .is_some_and(|v| v.state == ProfileLifecycleState::Stopping)
                    && launcher
                        .runtime_views()
                        .await
                        .iter()
                        .any(|v| v.profile_id == p_stop.id && v.state == ProfileLifecycleState::Stopping)
                {
                    saw_stopping = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = f_stop.kill().await;
            let _ = f_stop.wait().await;
            let _ = stop_task.await;
            assert!(
                saw_stopping,
                "runtime_view() and runtime_views() must report ProfileLifecycleState::Stopping while stopping"
            );
            assert!(launcher.runtime_view(&p_stop.id).await.is_none());

            // 5. Helper process (--type=renderer) holding user_data_dir is reaped before cleanup_dead_launch clears cookies
            let p_help = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_helper_reap1".into()),
                        name: "HelperReap".into(),
                        close_cleanup: Some(crate::models::CloseCleanupPolicy {
                            clear_cookies: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let d_help = tmp.path().join("profiles").join(&p_help.id);
            let cookies_help = d_help.join("Default/Network/Cookies");
            std::fs::create_dir_all(cookies_help.parent().unwrap()).unwrap();
            std::fs::write(&cookies_help, b"cookie-helper").unwrap();
            let mut helper = Command::new(FAKE_BROWSER_BINARY)
                .args([
                    "-c",
                    "sleep 30; true",
                    "--type=renderer",
                    &format!("--user-data-dir={}", d_help.display()),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let dl_h = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl_h {
                if !find_profile_dir_holders(&d_help).unwrap_or_default().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(!find_profile_dir_holders(&d_help).unwrap_or_default().is_empty());
            launcher.cleanup_dead_launch(&p_help.id, 9522, d_help.clone());
            launcher.wait_for_cache_clear(&p_help.id).await;
            let _ = helper.try_wait();
            assert!(
                find_profile_dir_holders(&d_help).unwrap_or_default().is_empty(),
                "helper processes holding user_data_dir must be reaped before cleanup"
            );
            assert!(!cookies_help.exists(), "cookies must be cleaned after helper is reaped");
        }

        // 6. Pending cleanup marker left from interrupted Cmd+Q is executed on start_profile before Chromium launches
        let p_pend = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_pending_cln1".into()),
                    name: "PendingCleanup".into(),
                    close_cleanup: Some(crate::models::CloseCleanupPolicy {
                        clear_cookies: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let d_pend = resolve_profile_dir(&launcher.profiles_root(), &p_pend.id).unwrap();
        let cookies_pend = d_pend.join("Default/Network/Cookies");
        std::fs::create_dir_all(cookies_pend.parent().unwrap()).unwrap();
        std::fs::write(&cookies_pend, b"leftover-cookie").unwrap();
        let marker = d_pend.join(".antidebrowser-pending-cleanup");
        std::fs::write(
            &marker,
            serde_json::to_vec(&p_pend.close_cleanup).unwrap(),
        )
        .unwrap();
        // Configure a fast-failing fake custom runtime so start_profile gets past pending cleanup without launching real Chromium
        let fast_fail_bin = tmp.path().join(if cfg!(windows) { "fast-fail-chromium.cmd" } else { "fast-fail-chromium" });
        #[cfg(unix)]
        {
            std::fs::write(
                &fast_fail_bin,
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nexit 1\n",
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fast_fail_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        std::fs::write(
            &fast_fail_bin,
            "@if \"%~1\"==\"--version\" (echo Chromium 136.0.0.1 & exit /b 0)\r\n@exit /b 1\r\n",
        )
        .unwrap();
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fast_fail_bin.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let _ = launcher.start_profile(&p_pend.id, LaunchOptions::default()).await;
        assert!(
            !cookies_pend.exists(),
            "pending CloseCleanupPolicy must finish cleaning cookies before Chromium starts"
        );
        assert!(
            !marker.exists(),
            "pending cleanup marker must be removed once cleanup completes"
        );
    }

    #[tokio::test]
    async fn audit5_pause_resume_for_update_and_session_restore_timeout() {
        let tmp = TempDirGuard::new("audit5-update-pause");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // Timeout scales with tab count and caps at 60s
        let make_session = |n: usize| SavedSession::from_windows(if n == 0 {
            vec![]
        } else {
            vec![crate::session_restore::SavedWindow::new(
                (0..n).map(|i| format!("https://tab{i}.example/")).collect(),
            )]
        });
        assert_eq!(session_restore_timeout(&make_session(0)), Duration::from_secs(5));
        assert_eq!(session_restore_timeout(&make_session(5)), Duration::from_secs(15));
        assert_eq!(session_restore_timeout(&make_session(30)), Duration::from_secs(40));
        assert_eq!(session_restore_timeout(&make_session(80)), Duration::from_secs(60));

        // 1. Reversible pause for update uses updating_paused (NOT irreversible shutting_down)
        launcher.pause_and_stop_all_for_update().await.unwrap();
        assert!(launcher.inner.updating_paused.load(Ordering::SeqCst));
        assert!(!launcher.inner.shutting_down.load(Ordering::SeqCst));
        assert!(launcher.is_launch_blocked());
        let paused_err = launcher.start_profile("p_nonexistent_01", LaunchOptions::default()).await.unwrap_err();
        assert!(
            matches!(paused_err, LauncherError::LaunchFailed(ref m) if m == UPDATING_PAUSED_MESSAGE),
            "start_profile must be blocked while paused for update, got: {paused_err:?}"
        );

        launcher.resume_after_failed_update();
        assert!(
            !launcher.inner.updating_paused.load(Ordering::SeqCst) && !launcher.is_launch_blocked(),
            "resume_after_failed_update must clear updating_paused flag"
        );
        assert!(
            !launcher.current_shutdown_token().is_cancelled(),
            "resume_after_failed_update must install a fresh uncancelled shutdown token"
        );
        let resumed_err = launcher.start_profile("p_nonexistent_01", LaunchOptions::default()).await.unwrap_err();
        assert!(
            matches!(resumed_err, LauncherError::ProfileNotFound(_)),
            "after resume_after_failed_update, start_profile must not fail with SHUTTING_DOWN_MESSAGE, got: {resumed_err:?}"
        );

        // 2. Cache clear timeout during pause returns Err and automatically resumes launcher
        let (_stuck_tx, stuck_rx) = watch::channel::<Option<Vec<String>>>(None);
        launcher.inner.cache_clears.lock().unwrap().insert(
            "p_stuck_clear1".into(),
            CacheClearBarrier { generation: 1, done: stuck_rx },
        );
        let pause_err = launcher
            .pause_and_stop_all_with_timeout(Duration::from_millis(80))
            .await
            .expect_err("stuck cache clear barrier must cause pause_and_stop_all_for_update to fail");
        assert!(
            pause_err.contains("очистк"),
            "expected Russian error mentioning cleanup timeout, got: {pause_err}"
        );
        assert!(
            !launcher.is_launch_blocked(),
            "failed pause_and_stop_all_for_update must automatically resume launcher"
        );
        assert!(
            !launcher.current_shutdown_token().is_cancelled(),
            "failed pause_and_stop_all_for_update must restore a fresh uncancelled shutdown token"
        );
        let _ = launcher.inner.cache_clears.lock().unwrap().remove("p_stuck_clear1");

        // 3. restore_session_after_launch persists pending on disconnect and replays/clears it on normal launch
        async fn spawn_restore_cdp(
            initial_targets: Value,
            disconnect_on_create: Option<usize>,
        ) -> (u16, tokio::sync::oneshot::Receiver<Vec<String>>) {
            let listener = AsyncTcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut created_urls = Vec::new();
                let mut creates = 0usize;
                loop {
                    let Ok((mut s, _)) = listener.accept().await else { break };
                    let mut peek = [0u8; 512];
                    let n = s.peek(&mut peek).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&peek[..n]);
                    if head.starts_with("GET /json/version") {
                        let _ = s.read(&mut [0u8; 1024]).await;
                        let body = json!({
                            "Browser": "Chrome/155.0.0.0",
                            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/mock")
                        })
                        .to_string();
                        let _ = s
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        continue;
                    }
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(s).await {
                        while let Some(Ok(Message::Text(text))) = ws.next().await {
                            let req: Value = serde_json::from_str(&text).unwrap();
                            let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                            let resp = match method {
                                "Target.getTargets" => json!({ "id": id, "result": { "targetInfos": initial_targets } }),
                                "Target.createTarget" => {
                                    creates += 1;
                                    if disconnect_on_create == Some(creates) {
                                        let _ = ws.close(None).await;
                                        break;
                                    }
                                    if let Some(u) = req.pointer("/params/url").and_then(Value::as_str) {
                                        created_urls.push(u.to_owned());
                                    }
                                    json!({ "id": id, "result": { "targetId": format!("t-{creates}") } })
                                }
                                _ => json!({ "id": id, "result": { "success": true } }),
                            };
                            if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    break;
                }
                let _ = tx.send(created_urls);
            });
            (port, rx)
        }

        let user_dir = tmp.path().join("profiles/p_pending_replay");
        std::fs::create_dir_all(&user_dir).unwrap();
        let initial_saved = SavedSession::from_windows(vec![crate::session_restore::SavedWindow::new(vec![
            "https://one.example/".into(),
            "https://two.example/".into(),
            "https://three.example/".into(),
        ])]);
        let (p_disc, _rx_disc) = spawn_restore_cdp(json!([]), Some(2)).await;
        restore_session_after_launch(
            "p_pending_replay",
            p_disc,
            &user_dir,
            &initial_saved,
            true,
            false,
            CancellationToken::new(),
        )
        .await;
        let saved_pending = read_pending_restore(&user_dir);
        assert_eq!(
            saved_pending,
            SavedSession {
                windows: vec![crate::session_restore::SavedWindow {
                    tabs: vec![
                        "https://one.example/".into(),
                        "https://two.example/".into(),
                        "https://three.example/".into(),
                    ],
                    anchor_urls: vec!["https://one.example/".into()],
                }],
                failed_attempts: std::collections::BTreeMap::new(),
                is_unopened_remainder: false,
            }
        );

        // Normal (non-background) launch replays pending tabs skipping already-open https://two.example/ and removes the file
        let (p_norm, rx_norm) = spawn_restore_cdp(
            json!([
                { "targetId": "open-1", "type": "page", "url": "https://one.example/" },
                { "targetId": "open-2", "type": "page", "url": "https://two.example" }
            ]),
            None,
        )
        .await;
        restore_session_after_launch(
            "p_pending_replay",
            p_norm,
            &user_dir,
            &saved_pending,
            false,
            false,
            CancellationToken::new(),
        )
        .await;
        assert_eq!(rx_norm.await.unwrap(), vec!["https://three.example/".to_owned()]);
        assert!(
            !crate::session_restore::pending_restore_path(&user_dir).exists(),
            "pending restore file must be deleted once all pending tabs are restored"
        );
    }

    #[tokio::test]
    async fn audit6_quiet_keep_open_autostart_prelaunch_snapshot_and_cleanup_error_guard() {
        let tmp = TempDirGuard::new("audit6-autostart-snap");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let args_log = tmp.path().join("spawned_args.txt");
        let fake_chrome = tmp.path().join("fake-chrome");
        #[cfg(unix)]
        {
            std::fs::write(
                &fake_chrome,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                    args_log.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 1. should_background_launch logic
        assert!(!should_background_launch(&LaunchOptions::default(), false));
        assert!(should_background_launch(&LaunchOptions { background: true, ..Default::default() }, false));
        assert!(should_background_launch(&LaunchOptions { automation_client: true, ..Default::default() }, false));
        assert!(!should_background_launch(&LaunchOptions { background: true, headless: true, ..Default::default() }, true));

        // 2. auto_start_persistent_profiles launches keep_open profiles silently (--no-startup-window)
        // AND writes pre-launch snapshot to .antidebrowser-pending-restore.json BEFORE spawning Chromium!
        let p_keep = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_keep_quiet01".into()),
                    name: "KeepQuiet".into(),
                    keep_open: true,
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let pdir = resolve_profile_dir(&launcher.profiles_root(), &p_keep.id).unwrap();
        let sessions_dir = pdir.join("Default/Sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        // Minimal valid SNSS v3 with one tab https://keep-quiet.example/
        let mut snss = Vec::new();
        snss.extend_from_slice(b"SNSS\x03\x00\x00\x00");
        let push_cmd = |buf: &mut Vec<u8>, id: u8, payload: &[u8]| {
            buf.extend_from_slice(&((1 + payload.len()) as u16).to_le_bytes());
            buf.push(id);
            buf.extend_from_slice(payload);
        };
        push_cmd(&mut snss, 0, &[1, 0, 0, 0, 2, 0, 0, 0]); // SetTabWindow(win=1, tab=2)
        let url_bytes = b"https://keep-quiet.example/";
        let mut body = Vec::new();
        body.extend_from_slice(&2i32.to_le_bytes());
        body.extend_from_slice(&0i32.to_le_bytes());
        body.extend_from_slice(&(url_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(url_bytes);
        while body.len() % 4 != 0 { body.push(0); }
        let mut nav_payload = Vec::new();
        nav_payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
        nav_payload.extend_from_slice(&body);
        push_cmd(&mut snss, 6, &nav_payload); // UpdateTabNavigation
        std::fs::write(sessions_dir.join("Session_13442474500000000"), &snss).unwrap();

        #[cfg(unix)]
        {
            let res = launcher.auto_start_persistent_profiles(CancellationToken::new()).await;
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].0, p_keep.id);
            let logged = std::fs::read_to_string(&args_log).unwrap();
            assert!(
                logged.lines().any(|l| l == "--no-startup-window"),
                "auto_start_persistent_profiles must launch keep_open profiles with --no-startup-window, got args:\n{logged}"
            );
            // Even though Chromium crashed immediately on exit 1, pre-launch snapshot must exist on disk!
            let snap = read_pending_restore(&pdir);
            assert_eq!(snap.windows.len(), 1);
            assert_eq!(snap.windows[0].tabs, vec!["https://keep-quiet.example/"]);
            assert!(!snap.is_unopened_remainder, "pre-launch snapshot must have is_unopened_remainder=false");
        }

        // 3. Pending cleanup failure blocks profile launch and keeps marker until cleanup succeeds
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let p_cln = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_cln_fail0001".into()),
                        name: "CleanFail".into(),
                        close_cleanup: Some(CloseCleanupPolicy { clear_cookies: true, ..Default::default() }),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let d_cln = resolve_profile_dir(&launcher.profiles_root(), &p_cln.id).unwrap();
            let net_dir = d_cln.join("Default/Network");
            std::fs::create_dir_all(&net_dir).unwrap();
            std::fs::write(net_dir.join("Cookies"), b"stale-cookies").unwrap();
            let marker = d_cln.join(PENDING_CLEANUP_MARKER);
            std::fs::write(&marker, serde_json::to_vec(&p_cln.close_cleanup).unwrap()).unwrap();
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

            let err = launcher.start_profile(&p_cln.id, LaunchOptions::default()).await.unwrap_err();
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                matches!(err, LauncherError::LaunchFailed(ref m) if m.contains("очистку")),
                "failed pending cleanup must refuse to start profile, got: {err:?}"
            );
            assert!(marker.exists(), "marker must remain when pending cleanup fails");
            assert!(net_dir.join("Cookies").exists(), "cookies file could not be deleted while read-only");

            // Once permissions are restored, next launch retries cleanup, removes Cookies and marker
            let _ = launcher.start_profile(&p_cln.id, LaunchOptions::default()).await;
            assert!(!net_dir.join("Cookies").exists());
            assert!(!marker.exists());
        }
    }

    #[tokio::test]
    async fn audit6_shutdown_vs_update_pause_checked_shutdown_and_keep_open_restart() {
        let tmp = TempDirGuard::new("audit6-sd-pause");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let restart_log = tmp.path().join("restarted_args.txt");
        let fake_chrome = tmp.path().join("fake-chrome");
        #[cfg(unix)]
        {
            std::fs::write(
                &fake_chrome,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                    restart_log.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 1. stop_all_graceful_checked resets shutting_down on failure so the app does not lock up
        let (_stuck_tx, stuck_rx) = watch::channel::<Option<Vec<String>>>(None);
        launcher.inner.cache_clears.lock().unwrap().insert(
            "p_stuck_sd01".into(),
            CacheClearBarrier { generation: 1, done: stuck_rx },
        );
        let checked_err = launcher
            .stop_all_graceful_checked_with_timeout(Duration::from_millis(80))
            .await
            .expect_err("stuck cleanup must fail stop_all_graceful_checked");
        assert!(checked_err.contains("очистк"));
        assert!(!launcher.inner.shutting_down.load(Ordering::SeqCst), "failed stop_all_graceful_checked must reset shutting_down");
        assert!(!launcher.current_shutdown_token().is_cancelled());
        let _ = launcher.inner.cache_clears.lock().unwrap().remove("p_stuck_sd01");

        // 2. pause_and_stop_all_for_update remembers running keep_open profiles and resume_after_failed_update restarts them silently
        #[cfg(unix)]
        {
            let p_keep = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_keep_resume1".into()),
                        name: "KeepResume".into(),
                        keep_open: true,
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let d_keep = resolve_profile_dir(&launcher.profiles_root(), &p_keep.id).unwrap();
            std::fs::create_dir_all(&d_keep).unwrap();
            // Insert a dead-pid running handle so stop_all stops it cleanly without spawning real Chromium
            launcher
                .inner
                .running
                .write()
                .await
                .insert(p_keep.id.clone(), fake_handle(&p_keep, 999_995, 9611, &d_keep, false));

            launcher.pause_and_stop_all_for_update().await.unwrap();
            assert!(launcher.inner.updating_paused.load(Ordering::SeqCst));
            assert!(!launcher.inner.shutting_down.load(Ordering::SeqCst));

            launcher.resume_after_failed_update();
            let dl = Instant::now() + Duration::from_secs(3);
            while !restart_log.exists() && Instant::now() < dl {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(restart_log.exists(), "resume_after_failed_update must restart paused keep_open profile");
            let args = std::fs::read_to_string(&restart_log).unwrap();
            assert!(args.lines().any(|l| l == "--no-startup-window"), "restarted keep_open must launch silently in background");
        }

        // 3. Once real shutting_down is set, resume_after_failed_update MUST NOT clear it
        launcher.stop_all_graceful().await;
        assert!(launcher.inner.shutting_down.load(Ordering::SeqCst));
        launcher.inner.updating_paused.store(true, Ordering::SeqCst);
        launcher.resume_after_failed_update();
        assert!(!launcher.inner.updating_paused.load(Ordering::SeqCst));
        assert!(launcher.inner.shutting_down.load(Ordering::SeqCst), "resume_after_failed_update must never clear irreversible shutting_down");
        assert!(launcher.is_launch_blocked());
        assert!(launcher.current_shutdown_token().is_cancelled());
    }

    #[tokio::test]
    async fn audit6_client_request_id_cancels_inflight_geoip_and_guards_manual_instances() {
        let tmp = TempDirGuard::new("audit6-req-id");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let spawned_flag = tmp.path().join("chromium_was_spawned");
        let fake_chrome = tmp.path().join(if cfg!(windows) { "fake-chrome.cmd" } else { "fake-chrome" });
        #[cfg(unix)]
        {
            std::fs::write(
                &fake_chrome,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\ntouch \"{}\"\nexit 1\n",
                    spawned_flag.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            std::fs::write(
                &fake_chrome,
                format!(
                    "@if \"%~1\"==\"--version\" (echo Chromium 136.0.0.1 & exit /b 0)\r\n@if \"%~1\"==\"--help\" (exit /b 0)\r\n@type nul > \"{}\"\r\n@exit /b 1\r\n",
                    spawned_flag.display()
                ),
            )
            .unwrap();
        }
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 1. Manual running profile (launch_request_id = None) is NEVER closed by expected_request_id
        let p_man = test_profile(&store, "p_manual_grd01");
        launcher.insert_test_running_handle_with_request(&p_man, 555, None).await;
        let (out_man, changed_man) = launcher
            .stop_profile_if_request(&p_man.id, true, Some("req-abc"))
            .await
            .unwrap();
        assert!(!out_man.closed && changed_man, "manual profile must not be closed by automation request_id");
        assert!(launcher.runtime_view(&p_man.id).await.is_some());

        // 2. Profile launched with req-A is NOT closed by req-B, and IS closed by req-A
        let p_req = test_profile(&store, "p_req_guard001");
        launcher.insert_test_running_handle_with_request(&p_req, 666, Some("req-A".into())).await;
        let (out_wrong, changed_wrong) = launcher
            .stop_profile_if_request(&p_req.id, true, Some("req-B"))
            .await
            .unwrap();
        assert!(!out_wrong.closed && changed_wrong);
        assert!(launcher.runtime_view(&p_req.id).await.is_some());

        let (out_ok, changed_ok) = launcher
            .stop_profile_if_request(&p_req.id, true, Some("req-A"))
            .await
            .unwrap();
        assert!(out_ok.closed && !changed_ok);
        assert!(launcher.runtime_view(&p_req.id).await.is_none());

        // 3. In-flight start during GeoIP is immediately cancelled by matching expected_request_id without spawning Chromium
        let stall_proxy = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_proxy.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _acc = stall_proxy.accept().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let p_geo = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_cancel_geo01".into()),
                    name: "CancelGeo".into(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "127.0.0.1".into(),
                        port: stall_port,
                        username: String::new(),
                        password: RedactedString::default(),
                        has_password: false,
                    }),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let l_start = launcher.clone();
        let pid_geo = p_geo.id.clone();
        let start_handle = tokio::spawn(async move {
            l_start
                .start_profile(
                    &pid_geo,
                    LaunchOptions {
                        automation_client: true,
                        sync_geoip: true,
                        client_request_id: Some("req-geo-cancel".into()),
                        ..Default::default()
                    },
                )
                .await
        });
        let dl = Instant::now() + Duration::from_secs(3);
        while !launcher.is_profile_busy(&p_geo.id).await && Instant::now() < dl {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let t0 = Instant::now();
        let (cancel_out, cancel_changed) = launcher
            .stop_profile_if_request(&p_geo.id, true, Some("req-geo-cancel"))
            .await
            .unwrap();
        assert!(cancel_out.closed && !cancel_changed, "cancelling in-flight start must return closed=true");
        assert!(t0.elapsed() < Duration::from_secs(2), "in-flight GeoIP cancellation must be fast, took {:?}", t0.elapsed());
        let start_res = tokio::time::timeout(Duration::from_secs(2), start_handle).await.unwrap().unwrap();
        assert!(matches!(start_res, Err(LauncherError::LaunchFailed(ref m)) if m == LAUNCH_CANCELLED_MESSAGE), "expected launch cancelled error, got {start_res:?}");
        assert!(!spawned_flag.exists(), "Chromium must NEVER be spawned after in-flight request cancellation");
        accept_task.abort();

        // 4. Proxy/fingerprint change during GeoIP rebuilds relay/spec before spawning Chromium
        #[cfg(unix)]
        {
            let args_log2 = tmp.path().join("rebuilt_args.txt");
            let fake_chrome2 = tmp.path().join("fake-chrome-rebuild");
            std::fs::write(
                &fake_chrome2,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                    args_log2.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_chrome2, std::fs::Permissions::from_mode(0o755)).unwrap();
            store
                .save_settings(&AppSettings {
                    active_runtime_id: Some("custom".into()),
                    custom_chromium_path: Some(fake_chrome2.to_string_lossy().into_owned()),
                    data_dir: tmp.path().to_string_lossy().into_owned(),
                    ..Default::default()
                })
                .unwrap();

            let stall_p2 = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
            let stall_port2 = stall_p2.local_addr().unwrap().port();
            let p_reb = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_fp_rebuild01".into()),
                        name: "FpRebuild".into(),
                        proxy: Some(ProxySpec {
                            scheme: ProxyScheme::Http,
                            host: "127.0.0.1".into(),
                            port: stall_port2,
                            username: String::new(),
                            password: RedactedString::default(),
                            has_password: false,
                        }),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let store_c = store.clone();
            let pid_reb = p_reb.id.clone();
            let mut new_fp = p_reb.fingerprint.clone();
            new_fp.timezone = "America/New_York".into();
            new_fp.timezone_manual = true;
            let mutate_task = tokio::spawn(async move {
                let _acc = stall_p2.accept().await;
                let _ = store_c.update_profile(
                    &pid_reb,
                    ProfileUpdateInput {
                        clear_proxy: true,
                        fingerprint: Some(new_fp),
                        ..Default::default()
                    },
                );
            });
            let _ = launcher
                .start_profile(
                    &p_reb.id,
                    LaunchOptions { sync_geoip: true, ..Default::default() },
                )
                .await;
            mutate_task.abort();
            let logged = std::fs::read_to_string(&args_log2).unwrap();
            assert!(
                !logged.lines().any(|l| l.starts_with("--proxy-server=")),
                "removed proxy during launch must NOT be passed to Chromium:\n{logged}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit7_cancel_during_restore_preserves_full_snapshot_waits_graceful_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("audit7-cancel-restore");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let port_file = tmp.path().join("debug_port.txt");
        let exit_signal_file = tmp.path().join("exit.signal");
        let graceful_exit_file = tmp.path().join("graceful_exit.ok");
        let fake_chrome = tmp.path().join("fake-chrome-graceful");
        std::fs::write(
            &fake_chrome,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\n\
                 if [ \"$1\" = \"--help\" ]; then exit 0; fi\n\
                 PORT=\"\"\n\
                 for arg in \"$@\"; do\n\
                   case \"$arg\" in --remote-debugging-port=*) PORT=\"${{arg#--remote-debugging-port=}}\" ;; esac\n\
                 done\n\
                 printf '%s' \"$PORT\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\n\
                 i=0\n\
                 while [ $i -lt 300 ]; do\n\
                   if [ -f \"{1}\" ]; then\n\
                     touch \"{2}\"\n\
                     exit 0\n\
                   fi\n\
                   sleep 0.05\n\
                   i=$((i + 1))\n\
                 done\n\
                 exit 1\n",
                port_file.display(),
                exit_signal_file.display(),
                graceful_exit_file.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();

        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        let profile = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_cancel_rst01".into()),
                    name: "CancelRestore".into(),
                    close_cleanup: Some(CloseCleanupPolicy {
                        clear_cookies: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();

        let pdir = resolve_profile_dir(&launcher.profiles_root(), &profile.id).unwrap();
        let sessions_dir = pdir.join("Default/Sessions");
        let net_dir = pdir.join("Default/Network");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&net_dir).unwrap();
        let cookies_path = net_dir.join("Cookies");
        std::fs::write(&cookies_path, b"session-cookie-secret").unwrap();

        // Build SNSS v3 with 3 tabs
        let mut snss = Vec::new();
        snss.extend_from_slice(b"SNSS\x03\x00\x00\x00");
        let push_cmd = |buf: &mut Vec<u8>, id: u8, payload: &[u8]| {
            buf.extend_from_slice(&((1 + payload.len()) as u16).to_le_bytes());
            buf.push(id);
            buf.extend_from_slice(payload);
        };
        for (idx, url) in [
            "https://c1-tab1.example/",
            "https://c1-tab2.example/",
            "https://c1-tab3.example/",
        ]
        .iter()
        .enumerate()
        {
            let tid = (idx + 10) as i32;
            let mut w = Vec::new();
            w.extend_from_slice(&1i32.to_le_bytes());
            w.extend_from_slice(&tid.to_le_bytes());
            push_cmd(&mut snss, 0, &w);
            let mut ti = Vec::new();
            ti.extend_from_slice(&tid.to_le_bytes());
            ti.extend_from_slice(&(idx as i32).to_le_bytes());
            push_cmd(&mut snss, 2, &ti);
            let ub = url.as_bytes();
            let mut body = Vec::new();
            body.extend_from_slice(&tid.to_le_bytes());
            body.extend_from_slice(&0i32.to_le_bytes());
            body.extend_from_slice(&(ub.len() as u32).to_le_bytes());
            body.extend_from_slice(ub);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            let mut nav = Vec::new();
            nav.extend_from_slice(&(body.len() as u32).to_le_bytes());
            nav.extend_from_slice(&body);
            push_cmd(&mut snss, 6, &nav);
        }
        std::fs::write(sessions_dir.join("Session_13442474500000000"), &snss).unwrap();

        let (first_tab_tx, first_tab_rx) = tokio::sync::oneshot::channel::<()>();
        let server_cancel = CancellationToken::new();
        let sc = server_cancel.clone();
        let pf = port_file.clone();
        let esf = exit_signal_file.clone();
        let cdp_srv = tokio::spawn(async move {
            let dl = Instant::now() + Duration::from_secs(5);
            let port: u16 = loop {
                if let Ok(txt) = std::fs::read_to_string(&pf) {
                    if let Ok(p) = txt.trim().parse::<u16>() {
                        break p;
                    }
                }
                assert!(Instant::now() < dl, "fake chrome never wrote debug_port");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let listener = AsyncTcpListener::bind(("127.0.0.1", port)).await.unwrap();
            let first_tx = Arc::new(StdMutex::new(Some(first_tab_tx)));
            let create_count = Arc::new(AtomicU64::new(0));
            loop {
                tokio::select! {
                    _ = sc.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        let ft = first_tx.clone();
                        let cc = create_count.clone();
                        let esf = esf.clone();
                        tokio::spawn(async move {
                            let mut peek = [0u8; 512];
                            let n = stream.peek(&mut peek).await.unwrap_or(0);
                            let head = String::from_utf8_lossy(&peek[..n]);
                            if head.starts_with("GET /json/version") {
                                let _ = stream.read(&mut [0u8; 1024]).await;
                                let body = json!({
                                    "Browser": "Chrome/136.0.0.1",
                                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/mock")
                                }).to_string();
                                let _ = stream.write_all(format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                ).as_bytes()).await;
                                return;
                            }
                            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return };
                            while let Some(Ok(Message::Text(text))) = ws.next().await {
                                let req: Value = serde_json::from_str(&text).unwrap();
                                let (id, method) = (req["id"].as_u64().unwrap(), req["method"].as_str().unwrap_or(""));
                                let resp = match method {
                                    "Target.getTargets" => json!({ "id": id, "result": { "targetInfos": [] } }),
                                    "Target.createTarget" => {
                                        let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                                        if n == 1 {
                                            if let Some(tx) = ft.lock().unwrap().take() {
                                                let _ = tx.send(());
                                            }
                                            json!({ "id": id, "result": { "targetId": "t-1" } })
                                        } else {
                                            tokio::time::sleep(Duration::from_secs(3)).await;
                                            json!({ "id": id, "result": { "targetId": format!("t-{n}") } })
                                        }
                                    }
                                    "Browser.close" => {
                                        let esf_c = esf.clone();
                                        tokio::spawn(async move {
                                            tokio::time::sleep(Duration::from_millis(180)).await;
                                            let _ = std::fs::write(&esf_c, b"exit");
                                        });
                                        json!({ "id": id, "result": {} })
                                    }
                                    _ => json!({ "id": id, "result": {} }),
                                };
                                if ws.send(Message::Text(resp.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        });

        let l_start = launcher.clone();
        let pid = profile.id.clone();
        let start_task = tokio::spawn(async move {
            l_start
                .start_profile(
                    &pid,
                    LaunchOptions {
                        automation_client: true,
                        background: true,
                        client_request_id: Some("req-cancel-mid-restore".into()),
                        ..Default::default()
                    },
                )
                .await
        });

        // Wait until 1st tab has been restored and 2nd tab is in-flight, then cancel
        tokio::time::timeout(Duration::from_secs(8), first_tab_rx)
            .await
            .expect("first tab must be restored")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        let (cancel_out, changed) = launcher
            .stop_profile_if_request(&profile.id, true, Some("req-cancel-mid-restore"))
            .await
            .unwrap();
        assert!(cancel_out.closed && !changed);

        let start_res = tokio::time::timeout(Duration::from_secs(8), start_task)
            .await
            .unwrap()
            .unwrap();
        server_cancel.cancel();
        cdp_srv.abort();
        assert!(
            matches!(start_res, Err(LauncherError::LaunchFailed(ref m)) if m == LAUNCH_CANCELLED_MESSAGE),
            "expected LAUNCH_CANCELLED_MESSAGE, got {start_res:?}"
        );

        // 1) Full pre-launch snapshot (all 3 tabs, is_unopened_remainder=false) must be saved!
        let snap = read_pending_restore(&pdir);
        assert!(!snap.is_unopened_remainder, "cancelled launch must save full pre-launch snapshot");
        assert_eq!(snap.windows.len(), 1);
        assert_eq!(
            snap.windows[0].tabs,
            vec![
                "https://c1-tab1.example/",
                "https://c1-tab2.example/",
                "https://c1-tab3.example/",
            ]
        );
        // 2) Graceful Browser.close must be given time to exit before SIGKILL
        assert!(
            graceful_exit_file.exists(),
            "Chromium must be allowed to exit gracefully after Browser.close instead of immediate SIGKILL"
        );
        // 3) CloseCleanupPolicy must execute on cancelled launch rollback
        assert!(
            !cookies_path.exists(),
            "CloseCleanupPolicy (clear_cookies) must run during cancelled launch rollback"
        );
    }

    #[tokio::test]
    async fn audit7_cleanup_errors_policy_intersection_keep_open_guards_started_at_and_pause_msg() {
        let tmp = TempDirGuard::new("audit7-launcher-misc");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let restart_log = tmp.path().join("restarted_checked.txt");
        let fake_chrome = tmp.path().join("fake-chrome");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(
                &fake_chrome,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                    restart_log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // #26: updating_paused returns distinct message from shutting_down
        launcher.pause_and_stop_all_for_update().await.unwrap();
        let paused_err = launcher.start_profile("p_missing_01", LaunchOptions::default()).await.unwrap_err();
        assert!(
            matches!(paused_err, LauncherError::LaunchFailed(ref m) if m == UPDATING_PAUSED_MESSAGE),
            "expected UPDATING_PAUSED_MESSAGE, got {paused_err:?}"
        );
        launcher.resume_after_failed_update();

        // #5: CacheClearBarrier propagates cleanup errors through wait_for_cache_clear, stop_profile, stop_all_graceful_checked, pause_and_stop_all_for_update
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;

            let p_err = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_cln_err00001".into()),
                        name: "CleanErr".into(),
                        close_cleanup: Some(CloseCleanupPolicy {
                            clear_cookies: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let d_err = resolve_profile_dir(&launcher.profiles_root(), &p_err.id).unwrap();
            let net_dir = d_err.join("Default/Network");
            std::fs::create_dir_all(&net_dir).unwrap();
            std::fs::write(net_dir.join("Cookies"), b"locked-cookie").unwrap();
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

            launcher
                .inner
                .running
                .write()
                .await
                .insert(p_err.id.clone(), fake_handle(&p_err, 999_990, 9621, &d_err, false));
            let stop_res = launcher.stop_profile(&p_err.id, false).await;
            assert!(
                matches!(stop_res, Err(LauncherError::StopFailed(ref m)) if m.contains("очист")),
                "stop_profile must fail when post-stop CloseCleanupPolicy fails, got: {stop_res:?}"
            );

            // #16: Disabling clear_cookies in profile policy unblocks profile even while Cookies is still unwritable!
            let marker = d_err.join(PENDING_CLEANUP_MARKER);
            assert!(marker.exists(), "marker must exist after failed cleanup");
            store
                .update_profile(
                    &p_err.id,
                    ProfileUpdateInput {
                        close_cleanup: Some(CloseCleanupPolicy::default()),
                        ..Default::default()
                    },
                )
                .unwrap();
            finish_pending_cleanup_if_marked(&d_err, &CloseCleanupPolicy::default())
                .await
                .expect("disabling cleanup in UI must unblock profile via marker/policy intersection");
            assert!(!marker.exists(), "marker must be removed once current policy has no enabled categories");

            // Also verify stop_all_graceful_checked propagates cleanup errors AND restarts stopped keep_open profiles (#5 + #20)
            store
                .update_profile(
                    &p_err.id,
                    ProfileUpdateInput {
                        close_cleanup: Some(CloseCleanupPolicy {
                            clear_cookies: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
                .unwrap();
            let p_err_fresh = store.get_profile(&p_err.id).unwrap().unwrap();
            let p_keep = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_keep_chk0001".into()),
                        name: "KeepChecked".into(),
                        keep_open: true,
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let d_keep = resolve_profile_dir(&launcher.profiles_root(), &p_keep.id).unwrap();
            std::fs::create_dir_all(&d_keep).unwrap();
            let _ = std::fs::remove_file(&restart_log);
            {
                let mut running = launcher.inner.running.write().await;
                running.insert(p_err.id.clone(), fake_handle(&p_err_fresh, 999_989, 9622, &d_err, false));
                running.insert(p_keep.id.clone(), fake_handle(&p_keep, 999_988, 9623, &d_keep, false));
            }
            let chk_err = launcher
                .stop_all_graceful_checked_with_timeout(Duration::from_secs(5))
                .await
                .expect_err("stop_all_graceful_checked must fail when cleanup reports errors");
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(chk_err.contains("Cookies") || chk_err.contains("очист"), "got: {chk_err}");
            assert!(!launcher.inner.shutting_down.load(Ordering::SeqCst));
            let dl = Instant::now() + Duration::from_secs(3);
            while !restart_log.exists() && Instant::now() < dl {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(
                restart_log.exists(),
                "aborted stop_all_graceful_checked must restart stopped keep_open profiles in background"
            );
        }

        // #14: Pre-launch snapshot write I/O error aborts background launch without spawning Chromium
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;

            let p_io = test_profile(&store, "p_snap_iofail1");
            let d_io = resolve_profile_dir(&launcher.profiles_root(), &p_io.id).unwrap();
            let sessions_dir = d_io.join("Default/Sessions");
            std::fs::create_dir_all(&sessions_dir).unwrap();
            let mut snss = Vec::new();
            snss.extend_from_slice(b"SNSS\x03\x00\x00\x00");
            let push_cmd = |buf: &mut Vec<u8>, id: u8, payload: &[u8]| {
                buf.extend_from_slice(&((1 + payload.len()) as u16).to_le_bytes());
                buf.push(id);
                buf.extend_from_slice(payload);
            };
            push_cmd(&mut snss, 0, &[1, 0, 0, 0, 2, 0, 0, 0]);
            let ub = b"https://snap-fail.example/";
            let mut body = Vec::new();
            body.extend_from_slice(&2i32.to_le_bytes());
            body.extend_from_slice(&0i32.to_le_bytes());
            body.extend_from_slice(&(ub.len() as u32).to_le_bytes());
            body.extend_from_slice(ub);
            while body.len() % 4 != 0 { body.push(0); }
            let mut nav = Vec::new();
            nav.extend_from_slice(&(body.len() as u32).to_le_bytes());
            nav.extend_from_slice(&body);
            push_cmd(&mut snss, 6, &nav);
            std::fs::write(sessions_dir.join("Session_13442474500000000"), &snss).unwrap();
            // Create a directory at the pending restore file path so write_file_atomic fails with EISDIR/error!
            let pending_blocker = crate::session_restore::pending_restore_path(&d_io);
            std::fs::create_dir_all(&pending_blocker).unwrap();
            std::fs::set_permissions(&pending_blocker, std::fs::Permissions::from_mode(0o555)).unwrap();

            let _ = std::fs::remove_file(&restart_log);
            let io_err = launcher
                .start_profile(&p_io.id, LaunchOptions { background: true, ..Default::default() })
                .await
                .unwrap_err();
            std::fs::set_permissions(&pending_blocker, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::remove_dir_all(&pending_blocker);
            assert!(
                matches!(io_err, LauncherError::LaunchFailed(_)),
                "pre-launch snapshot write error must fail launch, got: {io_err:?}"
            );
            assert!(
                !restart_log.exists(),
                "Chromium must NOT be spawned when pre-launch snapshot write fails"
            );
        }

        // #9: Manual launch reads ONLY pending (must NOT mix SNSS read_saved_session into pending)
        {
            let d_man = tmp.path().join("profiles/p_manual_pending_only");
            let s_dir = d_man.join("Default/Sessions");
            std::fs::create_dir_all(&s_dir).unwrap();
            let mut snss = Vec::new();
            snss.extend_from_slice(b"SNSS\x03\x00\x00\x00");
            let push_cmd = |buf: &mut Vec<u8>, id: u8, payload: &[u8]| {
                buf.extend_from_slice(&((1 + payload.len()) as u16).to_le_bytes());
                buf.push(id);
                buf.extend_from_slice(payload);
            };
            push_cmd(&mut snss, 0, &[1, 0, 0, 0, 2, 0, 0, 0]);
            let ub = b"https://snss-only.example/";
            let mut body = Vec::new();
            body.extend_from_slice(&2i32.to_le_bytes());
            body.extend_from_slice(&0i32.to_le_bytes());
            body.extend_from_slice(&(ub.len() as u32).to_le_bytes());
            body.extend_from_slice(ub);
            while body.len() % 4 != 0 { body.push(0); }
            let mut nav = Vec::new();
            nav.extend_from_slice(&(body.len() as u32).to_le_bytes());
            nav.extend_from_slice(&body);
            push_cmd(&mut snss, 6, &nav);
            std::fs::write(s_dir.join("Session_13442474500000000"), &snss).unwrap();
            let pend = SavedSession {
                windows: vec![crate::session_restore::SavedWindow::new(vec!["https://pending-only.example/".into()])],
                failed_attempts: std::collections::BTreeMap::new(),
                is_unopened_remainder: true,
            };
            write_pending_restore(&d_man, &pend).unwrap();
            let loaded_manual = read_session_for_manual_launch(&d_man);
            assert_eq!(loaded_manual.windows.len(), 1);
            assert_eq!(loaded_manual.windows[0].tabs, vec!["https://pending-only.example/"]);
        }

        // #21: stop_profile_if_request checks from_automation && keep_open BEFORE cancelling starting entry
        let p_ko = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_ko_guard0001".into()),
                    name: "KeepOpenGuard".into(),
                    keep_open: true,
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let start_tok = CancellationToken::new();
        let _sg = StartingGuard::enter(
            &launcher.inner.starting_profiles,
            &launcher.inner.starting_entry_seq,
            &p_ko.id,
            Some("req-ko-1".into()),
            start_tok.clone(),
        );
        let (ko_out, ko_changed) = launcher
            .stop_profile_if_request(&p_ko.id, true, Some("req-ko-1"))
            .await
            .unwrap();
        assert!(!ko_out.closed && ko_out.kept_open && !ko_changed);
        assert!(
            !start_tok.is_cancelled(),
            "from_automation stop on keep_open profile must NOT cancel in-flight starting entry"
        );
        drop(_sg);

        // #29: StartingGuard exposes unified started_at matching provisional LaunchRecord
        let sg_ts = StartingGuard::enter(
            &launcher.inner.starting_profiles,
            &launcher.inner.starting_entry_seq,
            "p_ts_check0001",
            None,
            CancellationToken::new(),
        );
        let view_ts = launcher.starting_view("p_ts_check0001").started_at;
        assert_eq!(view_ts, Some(sg_ts.started_at()));
        drop(sg_ts);

        // #11: Concurrent keep_open change during GeoIP rebuilds effective_headless & background_launch & spec
        #[cfg(unix)]
        {
            let stall_p = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
            let stall_port = stall_p.local_addr().unwrap().port();
            let p_mut = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_geo_ko_mut01".into()),
                        name: "GeoKeepOpenMut".into(),
                        keep_open: false,
                        proxy: Some(ProxySpec {
                            scheme: ProxyScheme::Http,
                            host: "127.0.0.1".into(),
                            port: stall_port,
                            username: String::new(),
                            password: RedactedString::default(),
                            has_password: false,
                        }),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            let sc = store.clone();
            let pid_m = p_mut.id.clone();
            let mut_task = tokio::spawn(async move {
                let _acc = stall_p.accept().await;
                let _ = sc.update_profile(
                    &pid_m,
                    ProfileUpdateInput {
                        keep_open: Some(true),
                        ..Default::default()
                    },
                );
                // Close connection quickly so GeoIP falls back fast
            });
            let _ = std::fs::remove_file(&restart_log);
            let _ = launcher
                .start_profile(
                    &p_mut.id,
                    LaunchOptions {
                        headless: true,
                        automation_client: true,
                        sync_geoip: true,
                        ..Default::default()
                    },
                )
                .await;
            mut_task.abort();
            let logged = std::fs::read_to_string(&restart_log).unwrap();
            assert!(
                !logged.lines().any(|l| l == "--headless=new"),
                "concurrent keep_open=true during GeoIP must drop --headless=new:\n{logged}"
            );
            assert!(
                logged.lines().any(|l| l == "--no-startup-window"),
                "concurrent keep_open=true during GeoIP must recompute background_launch:\n{logged}"
            );
        }
    }

    #[tokio::test]
    async fn audit8_c3_rollback_cleanup_errors_and_name_change_during_geoip() {
        let tmp = TempDirGuard::new("audit8-c3");
        let store = Arc::new(Store::open(&tmp.path().join("test.db")).unwrap());
        let restart_log = tmp.path().join("chrome-args.log");
        let patched_dir = tmp.path().join("runtimes/patched-chromium-155.0.8059.85");
        std::fs::create_dir_all(&patched_dir).unwrap();
        let fake_chrome = patched_dir.join("chrome");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(
                &fake_chrome,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 155.0.8059.85'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                    restart_log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));

        // 1. C3 #3: Rollback cleanup errors during cancelled launch must propagate to stop_all_internal
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;

            let p_rb = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_rb_clnerr001".into()),
                        name: "RollbackCleanupErr".into(),
                        close_cleanup: Some(CloseCleanupPolicy {
                            clear_cookies: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    155,
                    8,
                )
                .unwrap();
            let d_rb = resolve_profile_dir(&launcher.profiles_root(), &p_rb.id).unwrap();
            let net_dir = d_rb.join("Default/Network");
            std::fs::create_dir_all(&net_dir).unwrap();
            std::fs::write(net_dir.join("Cookies"), b"locked-cookie").unwrap();
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

            let launcher_bg = launcher.clone();
            let pid_bg = p_rb.id.clone();
            let dir_bg = d_rb.clone();
            let cleanup_policy = p_rb.close_cleanup.clone();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let bg_task = tokio::spawn(async move {
                let tok = launcher_bg.current_shutdown_token().child_token();
                let _sg = StartingGuard::enter(
                    &launcher_bg.inner.starting_profiles,
                    &launcher_bg.inner.starting_entry_seq,
                    &pid_bg,
                    None,
                    tok.clone(),
                );
                let lock = launcher_bg.get_profile_lock(&pid_bg);
                let _guard = lock.lock().await;
                let _ = ready_tx.send(());
                tok.cancelled().await;
                launcher_bg
                    .rollback_failed_launch_after_exit(
                        &pid_bg,
                        9699,
                        None,
                        false,
                        &dir_bg,
                        &cleanup_policy,
                        "cancelled during shutdown".into(),
                    )
                    .await;
            });

            ready_rx.await.unwrap();
            let err = launcher
                .stop_all_graceful_checked_with_timeout(Duration::from_secs(5))
                .await
                .expect_err("stop_all_graceful_checked must report rollback cleanup failure");
            let _ = bg_task.await;
            std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                err.contains("Cookies") || err.contains("очист"),
                "expected rollback cleanup error in stop_all output, got: {err}"
            );
        }

        // 2. C3 #20: Concurrent name change during GeoIP rebuilds spec with updated --aliasmode-window-label
        #[cfg(unix)]
        {
            let stall_p = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
            let stall_port = stall_p.local_addr().unwrap().port();
            let p_ren = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_geo_ren00001".into()),
                        name: "OriginalName".into(),
                        proxy: Some(ProxySpec {
                            scheme: ProxyScheme::Http,
                            host: "127.0.0.1".into(),
                            port: stall_port,
                            username: String::new(),
                            password: RedactedString::default(),
                            has_password: false,
                        }),
                        ..Default::default()
                    },
                    155,
                    8,
                )
                .unwrap();
            let sc = store.clone();
            let pid_r = p_ren.id.clone();
            let mut_task = tokio::spawn(async move {
                let _acc = stall_p.accept().await;
                let _ = sc.update_profile(
                    &pid_r,
                    ProfileUpdateInput {
                        name: Some("RenamedDuringGeoIP".into()),
                        ..Default::default()
                    },
                );
            });
            let _ = std::fs::remove_file(&restart_log);
            let _ = launcher
                .start_profile(
                    &p_ren.id,
                    LaunchOptions {
                        sync_geoip: true,
                        ..Default::default()
                    },
                )
                .await;
            mut_task.abort();
            let logged = std::fs::read_to_string(&restart_log).unwrap();
            assert!(
                logged.lines().any(|l| l == "--aliasmode-window-label=RenamedDuringGeoIP"),
                "concurrent name change during GeoIP must update --aliasmode-window-label:\n{logged}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sec_protected_profile_launches_without_cdp_and_stops_via_sigterm() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("sec-protected-launch");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let args_log = tmp.path().join("protected_args.txt");
        let fake_chrome = tmp.path().join("fake-protected-chrome");
        std::fs::write(
            &fake_chrome,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 136.0.0.1'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then exit 0; fi\nprintf '%s\\n' \"$@\" > \"{}\"\ntrap 'exit 0' TERM\nwhile true; do sleep 1; done\n",
                args_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();
        let launcher = Arc::new(Launcher::new(store.clone(), tmp.path().to_path_buf()));
        let prof = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_prot_nocdp01".into()),
                    name: "ProtectedNoCdp".into(),
                    block_agent_access: true,
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();

        let out = launcher.start_profile(&prof.id, LaunchOptions::default()).await.unwrap();
        assert_eq!(out.runtime.state, ProfileLifecycleState::Running);
        assert_eq!(out.runtime.debug_port, None, "protected profile must not expose debug_port");
        assert_eq!(launcher.ws_url(&prof.id).await.as_deref(), Some(""));

        let logged = std::fs::read_to_string(&args_log).unwrap();
        assert!(!logged.contains("--remote-debugging-port"), "protected profile must not receive --remote-debugging-port:\n{logged}");
        assert!(!logged.contains("--remote-debugging-address"), "protected profile must not receive --remote-debugging-address:\n{logged}");

        // Stopping protected profile must succeed gracefully via SIGTERM (no CDP)
        let stop_out = launcher.stop_profile(&prof.id, false).await.unwrap();
        assert!(stop_out.closed);
        assert!(launcher.runtime_view(&prof.id).await.is_none());
    }

    #[tokio::test]
    async fn saved_proxy_resolves_for_relay_digest_webrtc_and_redacted_persona_json() {
        let tmp = TempDirGuard::new("saved-proxy-launcher");
        let store = Arc::new(Store::open_in_memory().unwrap());
        let launcher = Launcher::new(store.clone(), tmp.path().to_path_buf());

        let saved = store
            .create_saved_proxy(crate::models::SavedProxyCreateInput {
                name: "NL Studio".into(),
                spec: ProxySpec {
                    scheme: ProxyScheme::Http,
                    host: "127.0.0.1".into(),
                    port: 18080,
                    username: "studio_u".into(),
                    password: crate::models::RedactedString::new("ULTRA_SECRET_LIB_PW"),
                    has_password: true,
                },
                note: String::new(),
            })
            .unwrap();

        let mut prof = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_saved_px01".into()),
                    name: "Studio Profile".into(),
                    proxy_id: Some(saved.id.clone()),
                    webrtc_policy: Some(WebRtcPolicy::DefaultPublicInterfaceOnly),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();

        // 1. WebRTC enforces DisableNonProxiedUdp even when proxy is only referenced via proxy_id
        assert_eq!(effective_webrtc_policy(&prof), WebRtcPolicy::DisableNonProxiedUdp);

        // 2. Launcher starts local relay for saved proxy referenced by proxy_id and returns exact launched ProxySpec
        let prof_id = prof.id.clone();
        let (relay, launched_proxy, _ip, _warn) = launcher
            .start_relay_and_sync_geoip(&prof_id, &mut prof, &LaunchOptions::default())
            .await
            .unwrap();
        let relay = relay.expect("relay must start for profile with saved proxy_id");
        assert!(relay.port() > 0);
        let launched_proxy = launched_proxy.expect("launched_proxy must be returned when relay starts");
        assert_eq!(launched_proxy.port, 18080);
        relay.close();

        // 3. Persona JSON never contains saved proxy password
        let persona_json = launch_persona_json_with_extensions(&prof.fingerprint, Some(&launched_proxy), &prof.extensions);
        assert!(!persona_json.contains("ULTRA_SECRET_LIB_PW"));

        // 4. Updating saved proxy host/port changes persona_digest and diverges from launched_proxy
        let digest_before = launcher.persona_digest(&prof);
        store
            .update_saved_proxy(
                &saved.id,
                crate::models::SavedProxyUpdateInput {
                    spec: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "127.0.0.1".into(),
                        port: 18081,
                        username: "studio_u".into(),
                        password: crate::models::RedactedString::default(),
                        has_password: true,
                    }),
                    keep_existing_password: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let fresh_proxy = resolve_effective_proxy(&store, &prof).unwrap();
        assert_ne!(
            fresh_proxy.as_ref().map(proxy_identity_key),
            Some(proxy_identity_key(&launched_proxy)),
            "concurrent saved_proxy edit must be detected against the actual launched_proxy"
        );
        let digest_after = launcher.persona_digest(&prof);
        assert_ne!(digest_before, digest_after);
    }

    #[tokio::test]
    async fn audit9_block_agent_access_in_digest_saved_proxy_quarantine_and_stop_skip_cleanup() {
        let tmp = TempDirGuard::new("audit9-launcher");
        let store = Arc::new(Store::open(&tmp.0.join("store.sqlite")).unwrap());
        let launcher = Launcher::new(store.clone(), tmp.0.clone());

        // #21: Toggling block_agent_access changes persona_digest and raises needs_restart = true
        let prof = store.create_profile(ProfileCreateInput {
            name: "Protected".into(),
            ..Default::default()
        }, 136, 8).unwrap();
        launcher.insert_test_running_handle(&prof, 1000).await;
        assert!(!launcher.runtime_view(&prof.id).await.unwrap().needs_restart);
        store.update_profile(&prof.id, ProfileUpdateInput {
            block_agent_access: Some(true),
            ..Default::default()
        }).unwrap();
        assert!(
            launcher.runtime_view(&prof.id).await.unwrap().needs_restart,
            "enabling block_agent_access on a running profile must raise needs_restart"
        );

        // #29: Saved proxy with Failed fatal check quarantines launch with proxy name
        let saved = store.create_saved_proxy(crate::models::SavedProxyCreateInput {
            name: "Broken EU Proxy".into(),
            spec: ProxySpec {
                scheme: ProxyScheme::Http,
                host: "198.51.100.55".into(),
                port: 8080,
                username: "u".into(),
                password: crate::models::RedactedString::new("p"),
                has_password: true,
            },
            note: String::new(),
        }).unwrap();
        store.save_saved_proxy_check(&saved.id, &ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::AuthenticationFailed),
            diagnostic_message: "HTTP 407 auth failed".into(),
            exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None,
            attempts: vec![], checked_at: 1000, udp_supported: None, region_changed_from: None,
            last_known_country_code: None,
        }).unwrap();
        let linked = store.create_profile(ProfileCreateInput {
            name: "Linked Failed".into(),
            proxy_id: Some(saved.id.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        let err = launcher.validate_launchable(&linked).expect_err("failed saved proxy must quarantine launch");
        assert!(
            matches!(err, LauncherError::ProxyQuarantined { ref reason, .. } if reason.contains("Broken EU Proxy")),
            "expected ProxyQuarantined mentioning saved proxy name, got: {err:?}"
        );

        // #8: stop_profile_skip_cleanup stops profile without running CloseCleanupPolicy
        let prof_clean = store.create_profile(ProfileCreateInput {
            name: "SkipCleanup".into(),
            close_cleanup: Some(CloseCleanupPolicy { clear_cookies: true, clear_history: true, ..Default::default() }),
            ..Default::default()
        }, 136, 8).unwrap();
        let prof_dir = tmp.0.join("profiles").join(&prof_clean.id);
        std::fs::create_dir_all(prof_dir.join("Default/Network")).unwrap();
        std::fs::write(prof_dir.join("Default/Network/Cookies"), b"keep-for-prerestore").unwrap();
        std::fs::write(prof_dir.join("Default/History"), b"keep-history-for-prerestore").unwrap();
        launcher.insert_test_running_handle(&prof_clean, 2000).await;

        let out = launcher.stop_profile_skip_cleanup(&prof_clean.id, false).await.unwrap();
        assert!(out.closed);
        assert!(prof_dir.join("Default/Network/Cookies").is_file(), "stop_profile_skip_cleanup must preserve Cookies");
        assert!(prof_dir.join("Default/History").is_file(), "stop_profile_skip_cleanup must preserve History");
    }

    #[tokio::test]
    async fn audit10_quarantine_fatal_only_shared_proxy_geo_sync_rotating_cache_and_legacy_digest() {
        let tmp = TempDirGuard::new("audit10-launcher");
        let store = Arc::new(Store::open(&tmp.0.join("store.sqlite")).unwrap());
        let launcher = Launcher::new(store.clone(), tmp.0.clone());

        // #19: Transient network failures on saved proxy do NOT quarantine launch; fatal auth/payment/forbidden DO.
        let saved = store.create_saved_proxy(crate::models::SavedProxyCreateInput {
            name: "Shared EU Proxy".into(),
            spec: ProxySpec {
                scheme: ProxyScheme::Http,
                host: "198.51.100.77".into(),
                port: 8080,
                username: "u".into(),
                password: crate::models::RedactedString::new("p"),
                has_password: true,
            },
            note: String::new(),
        }).unwrap();
        let mut linked = store.create_profile(ProfileCreateInput {
            name: "Linked Transient".into(),
            proxy_id: Some(saved.id.clone()),
            ..Default::default()
        }, 136, 8).unwrap();

        for transient in [
            crate::models::ProxyFailureReason::Timeout,
            crate::models::ProxyFailureReason::ConnectionFailed,
            crate::models::ProxyFailureReason::DnsFailed,
            crate::models::ProxyFailureReason::NetworkUnreachable,
            crate::models::ProxyFailureReason::CheckUnavailable,
        ] {
            store.save_saved_proxy_check(&saved.id, &ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(transient),
                diagnostic_message: "transient".into(),
                exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None,
                attempts: vec![], checked_at: Utc::now().timestamp_millis(), udp_supported: None,
                region_changed_from: None, last_known_country_code: None,
            }).unwrap();
            assert!(
                launcher.validate_launchable(&linked).is_ok(),
                "transient failure {transient:?} must NOT quarantine launch"
            );
        }
        for fatal in [
            crate::models::ProxyFailureReason::AuthenticationFailed,
            crate::models::ProxyFailureReason::PaymentRequired,
            crate::models::ProxyFailureReason::ForbiddenByProxy,
        ] {
            store.save_saved_proxy_check(&saved.id, &ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(fatal),
                diagnostic_message: "fatal".into(),
                exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None,
                attempts: vec![], checked_at: Utc::now().timestamp_millis(), udp_supported: None,
                region_changed_from: None, last_known_country_code: None,
            }).unwrap();
            assert!(
                matches!(launcher.validate_launchable(&linked), Err(LauncherError::ProxyQuarantined { .. })),
                "fatal failure {fatal:?} MUST quarantine launch"
            );
        }

        // #20: Fresh saved_proxy.last_check.geo syncs into profile's auto timezone/locale/geolocation without network roundtrip.
        store.save_saved_proxy_check(&saved.id, &ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".into(),
            exit_ip: Some("198.51.100.77".into()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(42),
            geo: Some(GeoIpInfo {
                ip: "198.51.100.77".into(),
                country_code: Some("NL".into()),
                country_name: Some("Netherlands".into()),
                region: None,
                city: Some("Amsterdam".into()),
                timezone: Some("Europe/Amsterdam".into()),
                locale: Some("nl-NL".into()),
                isp: None,
                latitude: Some(52.3676),
                longitude: Some(4.9041),
                source: "test".into(),
            }),
            attempts: vec![],
            checked_at: Utc::now().timestamp_millis(),
            udp_supported: None,
            region_changed_from: None,
            last_known_country_code: None,
        }).unwrap();
        linked.fingerprint.timezone = "Europe/Berlin".into();
        linked.fingerprint.timezone_manual = false;
        linked.fingerprint.locale = "de-DE".into();
        linked.fingerprint.geolocation = Some(GeolocationConfig {
            latitude: 52.52,
            longitude: 13.405,
            accuracy: 100.0,
            manual: false,
        });
        linked = store.update_profile(&linked.id, ProfileUpdateInput {
            fingerprint: Some(linked.fingerprint.clone()),
            ..Default::default()
        }).unwrap();

        let linked_id = linked.id.clone();
        let (relay, _spec, exit_ip, warn) = launcher
            .start_relay_and_sync_geoip(&linked_id, &mut linked, &LaunchOptions::default())
            .await
            .unwrap();
        if let Some(r) = relay { r.close(); }
        assert_eq!(exit_ip.as_deref(), Some("198.51.100.77"));
        assert!(warn.is_none());
        assert_eq!(linked.fingerprint.timezone, "Europe/Amsterdam");
        assert_eq!(
            linked.fingerprint.locale,
            locale::locale_for_country_or_tz(Some("NL"), Some("Europe/Amsterdam"))
        );
        let geo = linked.fingerprint.geolocation.as_ref().unwrap();
        assert!((geo.latitude - 52.3676).abs() < 0.001 && (geo.longitude - 4.9041).abs() < 0.001);

        // #37: adopt_survivor silently migrates legacy persona_digest (before block_agent_access / screen_override)
        // so upgrading the app does not raise a false needs_restart.
        let surv_prof = store.create_profile(ProfileCreateInput {
            name: "Legacy Survivor".into(),
            ..Default::default()
        }, 136, 8).unwrap();
        let legacy_digests = compute_legacy_persona_digests(
            &surv_prof.fingerprint,
            None,
            surv_prof.webrtc_policy,
            &surv_prof.extensions,
        );
        assert!(!legacy_digests.is_empty());
        let current_digest = launcher.persona_digest(&surv_prof);
        assert_ne!(legacy_digests[0], current_digest);

        let surv_dir = tmp.0.join("profiles").join(&surv_prof.id);
        std::fs::create_dir_all(&surv_dir).unwrap();
        let unused_port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let launch_rec = LaunchRecord {
            profile_id: surv_prof.id.clone(),
            pid: std::process::id(),
            debug_port: unused_port,
            relay_port: None,
            ws_url: String::new(),
            started_at: 100,
            binary_path: FAKE_BROWSER_BINARY.into(),
            binary_sha256: String::new(),
            user_data_dir: surv_dir.to_string_lossy().into_owned(),
            persona_digest: legacy_digests[0].clone(),
            persona_json: serde_json::to_string(&surv_prof.fingerprint).unwrap(),
            headless: true,
        };
        store.upsert_launch(&launch_rec).unwrap();
        let view = launcher
            .adopt_survivor(
                launch_rec,
                ProcessInfo {
                    pid: std::process::id(),
                    exe_path: FAKE_BROWSER_BINARY.into(),
                    argv: vec![],
                },
                Some(surv_prof.clone()),
            )
            .await
            .unwrap();
        assert!(!view.needs_restart, "legacy persona_digest must be migrated silently without false needs_restart");
        let updated_launch = store.get_launch(&surv_prof.id).unwrap().unwrap();
        assert_eq!(updated_launch.persona_digest, current_digest);
    }

    #[tokio::test]
    async fn audit11_bypass_quarantine_manual_tz_geo_legacy_block_agent_and_unreadable_saved_proxy() {
        let tmp = TempDirGuard::new("audit11-launcher");
        let store = Arc::new(Store::open(&tmp.0.join("store.sqlite")).unwrap());
        let launcher = Launcher::new(store.clone(), tmp.0.clone());

        // #5: ProxyBypassed on saved proxy MUST quarantine launch
        let saved = store.create_saved_proxy(crate::models::SavedProxyCreateInput {
            name: "Bypassed Proxy".into(),
            spec: ProxySpec {
                scheme: ProxyScheme::Http,
                host: "198.51.100.88".into(),
                port: 8080,
                username: "u".into(),
                password: crate::models::RedactedString::new("p"),
                has_password: true,
            },
            note: String::new(),
        }).unwrap();
        let mut linked = store.create_profile(ProfileCreateInput {
            name: "Linked Bypass".into(),
            proxy_id: Some(saved.id.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        store.save_saved_proxy_check(&saved.id, &ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::ProxyBypassed),
            diagnostic_message: "IP leak".into(),
            exit_ip: Some("1.2.3.4".into()), direct_ip: Some("1.2.3.4".into()),
            rotating: false, latency_ms: Some(10), geo: None, attempts: vec![],
            checked_at: Utc::now().timestamp_millis(), udp_supported: None,
            region_changed_from: None, last_known_country_code: None,
        }).unwrap();
        assert!(
            matches!(launcher.validate_launchable(&linked), Err(LauncherError::ProxyQuarantined { .. })),
            "ProxyBypassed on saved proxy MUST quarantine launch"
        );

        // #11: sync_profile_fingerprint_from_geo with timezone_manual == true must NOT pull proxy country coords,
        // and must sync auto-geo from the manual timezone instead.
        linked.fingerprint.timezone = "America/New_York".into();
        linked.fingerprint.timezone_manual = true;
        linked.fingerprint.geolocation = Some(GeolocationConfig {
            latitude: 52.52,
            longitude: 13.405,
            accuracy: 100.0,
            manual: false,
        });
        linked = store.update_profile(&linked.id, ProfileUpdateInput {
            fingerprint: Some(linked.fingerprint.clone()),
            ..Default::default()
        }).unwrap();
        let nl_geo = GeoIpInfo {
            ip: "198.51.100.88".into(),
            country_code: Some("NL".into()),
            country_name: Some("Netherlands".into()),
            region: None,
            city: Some("Amsterdam".into()),
            timezone: Some("Europe/Amsterdam".into()),
            locale: Some("nl-NL".into()),
            isp: None,
            latitude: Some(52.3676),
            longitude: Some(4.9041),
            source: "test".into(),
        };
        let linked_id = linked.id.clone();
        launcher.sync_profile_fingerprint_from_geo(&linked_id, &mut linked, &nl_geo);
        assert_eq!(linked.fingerprint.timezone, "America/New_York");
        assert_eq!(
            linked.fingerprint.geolocation,
            crate::fingerprint::geolocation_for_timezone(linked.fingerprint.seed, "America/New_York"),
            "timezone_manual=true must sync auto-geo to manual timezone, NOT proxy country"
        );

        // Manual geolocation stays untouched even when timezone_manual == true
        let custom_geo = Some(GeolocationConfig {
            latitude: 35.6762,
            longitude: 139.6503,
            accuracy: 25.0,
            manual: true,
        });
        linked.fingerprint.geolocation = custom_geo.clone();
        linked = store.update_profile(&linked.id, ProfileUpdateInput {
            fingerprint: Some(linked.fingerprint.clone()),
            ..Default::default()
        }).unwrap();
        launcher.sync_profile_fingerprint_from_geo(&linked_id, &mut linked, &nl_geo);
        assert_eq!(linked.fingerprint.geolocation, custom_geo);

        // #27: validate_launchable must NOT swallow Vault/Store errors from get_saved_proxy(spid)
        {
            let conn = rusqlite::Connection::open(tmp.0.join("store.sqlite")).unwrap();
            conn.execute(
                "UPDATE saved_proxies SET password = 'enc:v1:broken_vault_cipher' WHERE id = ?1",
                rusqlite::params![&saved.id],
            ).unwrap();
        }
        let err_unreadable = launcher
            .validate_launchable(&linked)
            .expect_err("unreadable saved proxy must NOT pass validate_launchable");
        assert!(
            matches!(err_unreadable, LauncherError::ProxyQuarantined { .. } | LauncherError::Store(_)),
            "expected ProxyQuarantined or Store error for unreadable saved proxy, got: {err_unreadable:?}"
        );

        // #15: adopt_survivor must NOT migrate legacy persona_digest if (debug_port == 0) != block_agent_access
        let surv_prof = store.create_profile(ProfileCreateInput {
            name: "Mismatch DebugPort Survivor".into(),
            block_agent_access: false,
            ..Default::default()
        }, 136, 8).unwrap();
        let legacy_digests = compute_legacy_persona_digests(
            &surv_prof.fingerprint,
            None,
            surv_prof.webrtc_policy,
            &surv_prof.extensions,
        );
        let surv_dir = tmp.0.join("profiles").join(&surv_prof.id);
        std::fs::create_dir_all(&surv_dir).unwrap();
        let launch_rec = LaunchRecord {
            profile_id: surv_prof.id.clone(),
            pid: std::process::id(),
            debug_port: 0, // Mismatch: block_agent_access == false, yet survivor has no debug_port!
            relay_port: None,
            ws_url: String::new(),
            started_at: 100,
            binary_path: FAKE_BROWSER_BINARY.into(),
            binary_sha256: String::new(),
            user_data_dir: surv_dir.to_string_lossy().into_owned(),
            persona_digest: legacy_digests[0].clone(),
            persona_json: serde_json::to_string(&surv_prof.fingerprint).unwrap(),
            headless: true,
        };
        store.upsert_launch(&launch_rec).unwrap();
        let view = launcher
            .adopt_survivor(
                launch_rec,
                ProcessInfo {
                    pid: std::process::id(),
                    exe_path: FAKE_BROWSER_BINARY.into(),
                    argv: vec![],
                },
                Some(surv_prof.clone()),
            )
            .await
            .unwrap();
        assert!(
            view.needs_restart,
            "survivor with debug_port==0 for block_agent_access==false must NOT migrate legacy digest"
        );
        let updated_launch = store.get_launch(&surv_prof.id).unwrap().unwrap();
        assert_eq!(updated_launch.persona_digest, legacy_digests[0]);
    }

    #[tokio::test]
    async fn inline_proxy_fast_path_syncs_fingerprint_and_launch_args_from_fresh_geo() {
        let tmp = TempDirGuard::new("inline_proxy_fast_geo");
        let store = Arc::new(Store::open(&tmp.0.join("store.sqlite")).unwrap());
        let launcher = Launcher::new(store.clone(), tmp.0.clone());

        let inline_proxy = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "87.81.17.130".into(),
            port: 8080,
            username: "u".into(),
            password: RedactedString::new("p"),
            has_password: true,
        };
        let uk_geo = GeoIpInfo {
            ip: "87.81.17.130".into(),
            country_code: Some("GB".into()),
            country_name: Some("United Kingdom".into()),
            region: Some("England".into()),
            city: Some("London".into()),
            timezone: Some("Europe/London".into()),
            locale: Some("en-GB".into()),
            isp: Some("TalkTalk".into()),
            latitude: Some(51.5074),
            longitude: Some(-0.1278),
            source: "test".into(),
        };
        let fresh_check = ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "ok".into(),
            exit_ip: Some("87.81.17.130".into()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(42),
            geo: Some(uk_geo),
            attempts: vec![],
            checked_at: Utc::now().timestamp_millis(),
            udp_supported: Some(true),
            region_changed_from: None,
            last_known_country_code: None,
        };

        let mut profile = store
            .create_profile(
                ProfileCreateInput {
                    name: "Inline UK Proxy".into(),
                    proxy: Some(inline_proxy.clone()),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        // Force a stale home timezone/locale while storing a fresh UK proxy check directly,
        // simulating the exact state where the fast launch path skips network GeoIP lookup.
        profile.fingerprint.timezone = "Asia/Makassar".into();
        profile.fingerprint.timezone_manual = false;
        profile.fingerprint.locale = "en-US".into();
        profile.fingerprint.languages = vec!["en-US".into(), "en".into()];
        profile.fingerprint.geolocation = Some(GeolocationConfig {
            latitude: -8.65,
            longitude: 115.2167,
            accuracy: 100.0,
            manual: false,
        });
        profile = store
            .update_profile(
                &profile.id,
                ProfileUpdateInput {
                    fingerprint: Some(profile.fingerprint.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        // Persist fresh_check directly into SQLite so this test isolates launcher's fast path
        // regardless of store auto-sync behavior.
        {
            let conn = rusqlite::Connection::open(tmp.0.join("store.sqlite")).unwrap();
            conn.execute(
                "UPDATE profiles SET last_proxy_check_json = ?2 WHERE id = ?1",
                rusqlite::params![&profile.id, serde_json::to_string(&fresh_check).unwrap()],
            )
            .unwrap();
        }
        profile = store.get_profile(&profile.id).unwrap().unwrap();
        assert!(profile.proxy_id.is_none());
        assert_eq!(profile.fingerprint.timezone, "Asia/Makassar");
        assert!(
            !should_auto_sync_geoip(&profile, &LaunchOptions::default()),
            "fresh inline proxy check must take the fast path without network GeoIP lookup"
        );

        let profile_id = profile.id.clone();
        let (relay, _spec, exit_ip, warn) = launcher
            .start_relay_and_sync_geoip(&profile_id, &mut profile, &LaunchOptions::default())
            .await
            .unwrap();
        if let Some(r) = relay {
            r.close();
        }
        assert_eq!(exit_ip.as_deref(), Some("87.81.17.130"));
        assert!(warn.is_none());
        assert_eq!(profile.fingerprint.timezone, "Europe/London");
        assert_eq!(profile.fingerprint.locale, "en-GB");
        assert_eq!(profile.fingerprint.languages, locale::languages_for_locale("en-GB"));
        let geo = profile.fingerprint.geolocation.as_ref().unwrap();
        assert!((geo.latitude - 51.5074).abs() < 0.001 && (geo.longitude - (-0.1278)).abs() < 0.001);

        let persisted = store.get_profile(&profile_id).unwrap().unwrap();
        assert_eq!(persisted.fingerprint.timezone, "Europe/London");
        assert_eq!(persisted.fingerprint.locale, "en-GB");

        let runtime = test_runtime(true);
        let cmd_spec = build_chromium_command_spec(
            &runtime,
            &profile,
            &tmp.0.join("profiles").join(&profile_id),
            9222,
            None,
            &[],
            true,
            false,
            exit_ip.as_deref(),
            8,
            false,
        );
        assert!(
            cmd_spec.args.iter().any(|a| a == "--fingerprint-timezone=Europe/London"),
            "expected --fingerprint-timezone=Europe/London in {:?}",
            cmd_spec.args
        );
        assert!(
            cmd_spec.env_set.iter().any(|(k, v)| k == "TZ" && v == "Europe/London"),
            "expected TZ=Europe/London in {:?}",
            cmd_spec.env_set
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn patched_chromium_launch_omits_stealth_extension_and_preserves_full_regional_locale() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("patched-no-stealth-es");
        let store = Arc::new(Store::open(&tmp.path().join("test.db")).unwrap());
        let args_log = tmp.path().join("chrome-args.log");
        let patched_dir = tmp.path().join("runtimes/patched-chromium-159.0.8154.34");
        std::fs::create_dir_all(&patched_dir).unwrap();
        let fake_chrome = patched_dir.join("chrome");
        std::fs::write(
            &fake_chrome,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Chromium 159.0.8154.34'; exit 0; fi\nif [ \"$1\" = \"--help\" ]; then echo '--fingerprint-platform'; exit 0; fi\nprintf '%s\\n' \"$@\" > \"{0}.tmp\" && mv \"{0}.tmp\" \"{0}\"\nexit 1\n",
                args_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_chrome, std::fs::Permissions::from_mode(0o755)).unwrap();

        store
            .save_settings(&AppSettings {
                active_runtime_id: Some("custom".into()),
                custom_chromium_path: Some(fake_chrome.to_string_lossy().into_owned()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .unwrap();

        let fp = crate::fingerprint::regenerate_fingerprint_with_seed(
            42,
            PlatformOs::MacOs,
            159,
            8,
            Some("Europe/Madrid"),
            Some("es-ES"),
        );
        let profile = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_patched_es01".into()),
                    name: "Spain Patched".into(),
                    fingerprint: Some(fp),
                    ..Default::default()
                },
                159,
                8,
            )
            .unwrap();
        assert_eq!(profile.fingerprint.locale, "es-ES");
        assert_eq!(profile.fingerprint.languages, vec!["es-ES", "es", "en-US", "en"]);

        let launcher = Launcher::new(store.clone(), tmp.path().to_path_buf());
        let _ = launcher.start_profile(&profile.id, LaunchOptions::default()).await;

        let logged = std::fs::read_to_string(&args_log).expect("fake patched chrome must have been invoked");
        assert!(!logged.contains("--load-extension="), "Patched Chromium without user extensions must omit --load-extension:\n{logged}");
        assert!(!logged.contains("--disable-extensions-except="), "Patched Chromium without user extensions must omit --disable-extensions-except:\n{logged}");
        assert!(logged.lines().any(|l| l == "--lang=es"), "expected --lang=es:\n{logged}");
        assert!(logged.lines().any(|l| l == "--fingerprint-locale=es-ES,es,en-US,en"), "expected --fingerprint-locale=es-ES,es,en-US,en:\n{logged}");

        let profile_dir = resolve_profile_dir(&launcher.profiles_root(), &profile.id).unwrap();
        assert!(!profile_dir.join("_antidebrowser_stealth").exists(), "Patched Chromium must not generate _antidebrowser_stealth");
        let prefs: serde_json::Value = serde_json::from_slice(&std::fs::read(profile_dir.join("Default/Preferences")).unwrap()).unwrap();
        assert_eq!(prefs.pointer("/intl/accept_languages").and_then(serde_json::Value::as_str), Some("es-ES,es,en-US,en"));
    }
}
