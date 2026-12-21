//! Chromium profile launch/stop orchestrator:
//! - Per-profile async serialization (`profile_locks`)
//! - Pure testable command builder (`build_chromium_command_spec`) enforcing Google session invariants
//! - Provisional `launches` persistence before `spawn()`, CDP readiness polling, `window_fit`
//! - `keep_open` contract (auto-start, no `mode_conflict`, automation close protection, manual/app exit stop)
//! - Graceful CDP `Browser.close` -> verified `SIGKILL` fallback -> background cache cleanup with barrier
//! - Survivor reconciliation across AntiDebrowser restarts (re-binding saved `relay_port`).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::cdp::{
    capture_fingerprint_via_cdp, fetch_cdp_version, graceful_browser_close,
    raise_browser_window, spawn_window_fit_watcher, wait_for_cdp_ready, CdpError,
};
use crate::extensions::resolve_extension_load_dirs;
use crate::fingerprint::{
    compute_persona_digest, compute_window_size, evaluate_attestation, generate_stealth_extension,
};
use crate::locale;
use crate::models::{
    FingerprintVerdict, GeolocationConfig, LaunchRecord, ObservedFingerprint, Profile,
    ProfileLifecycleState, ProfileRuntimeView, ProfileUpdateInput, ProxyCheckResult, ProxyStatus,
    RuntimeInfo, WebRtcPolicy,
};
use crate::prefs::{clean_post_stop_caches, has_restorable_session, prepare_profile_preferences};
use crate::process_macos::{
    canonicalize_or_abs, find_profile_dir_holders, send_sigkill, verify_launch_owner,
};
use crate::profile_id::{resolve_profile_dir, ProfileIdError};
use crate::proxy::{
    lookup_exit_geoip, proxy_identity_key, GeoIpCache, GeoIpEndpoints, ProxyRelayHandle,
    RelayStartError,
};
use crate::runtime::{compute_file_sha256, resolve_active_runtime, RuntimeError};
use crate::store::{Store, StoreError};

/// Debug port range reserved for per-profile Chromium CDP endpoints (never port `0`!).
pub const DEBUG_PORT_MIN: u16 = 9333;
pub const DEBUG_PORT_MAX: u16 = 9999;

const CDP_READY_TIMEOUT: Duration = Duration::from_secs(60);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const TEARDOWN_KILL_TIMEOUT: Duration = Duration::from_secs(4);
const GEOIP_LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);
const DISK_CACHE_SIZE_BYTES: u64 = 20_971_520; // 20 MiB

/// Errors returned by [`Launcher`] operations.
#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("profile id error: {0}")]
    ProfileId(#[from] ProfileIdError),
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("proxy relay error: {0}")]
    Relay(#[from] RelayStartError),
    #[error("CDP error: {0}")]
    Cdp(#[from] CdpError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("profile '{0}' not found")]
    ProfileNotFound(String),
    #[error("profile '{0}' is in trash and cannot be launched")]
    ProfileTrashed(String),
    #[error("profile '{profile_id}' has a quarantined proxy error: {reason}")]
    ProxyQuarantined { profile_id: String, reason: String },
    #[error("no free CDP debug port available in {DEBUG_PORT_MIN}..={DEBUG_PORT_MAX}")]
    NoFreeDebugPort,
    #[error("profile '{profile_id}' is already running with headless={running_headless} (requested headless={requested_headless})")]
    ModeConflict {
        profile_id: String,
        running_headless: bool,
        requested_headless: bool,
    },
    #[error("failed to launch profile: {0}")]
    LaunchFailed(String),
    #[error("failed to stop profile: {0}")]
    StopFailed(String),
    #[error("profile '{0}' is not currently running")]
    NotRunning(String),
    #[error("Браузер этого профиля уже закрыт")]
    BrowserAlreadyClosed(String),
}

/// Options controlling how a profile is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LaunchOptions {
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub automation_client: bool,
    #[serde(default)]
    pub sync_geoip: bool,
}

/// Outcome returned by [`Launcher::start_profile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchOutcome {
    pub runtime: ProfileRuntimeView,
    pub already_open: bool,
    pub owned_by_connection: bool,
    pub keep_open: bool,
}

/// Outcome returned by [`Launcher::stop_profile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseOutcome {
    pub closed: bool,
    pub kept_open: bool,
    pub keep_open: bool,
}

/// Pure, inspectable specification of the Chromium process command line and environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_set: Vec<(String, String)>,
    pub env_remove: Vec<String>,
}

fn is_loopback_proxy_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed == "127.0.0.1"
        || unbracketed == "::1"
}

/// Decides whether launching `profile` should perform an exit GeoIP lookup before starting Chromium.
///
/// - Profiles without a proxy never run GeoIP.
/// - Explicit `options.sync_geoip = true` always runs GeoIP for proxied profiles.
/// - Loopback proxy hosts (`127.0.0.1`, `::1`, `localhost`) skip implicit GeoIP so local tests stay offline/fast.
/// - Otherwise, GeoIP runs automatically on first launch (or after proxy change) when `exit_ip` is missing
///   or when `!timezone_manual` and `geo.timezone` has not yet been resolved.
/// - Once `last_proxy_check` holds `exit_ip` (and `geo.timezone` unless `timezone_manual`), subsequent launches
///   return `false` and start instantaneously.
pub fn should_auto_sync_geoip(profile: &Profile, options: &LaunchOptions) -> bool {
    let Some(ref proxy) = profile.proxy else {
        return false;
    };
    if options.sync_geoip {
        return true;
    }
    if is_loopback_proxy_host(&proxy.host) {
        return false;
    }

    let has_exit_ip = profile
        .last_proxy_check
        .as_ref()
        .and_then(|c| c.exit_ip.as_deref())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_exit_ip {
        return true;
    }

    let has_geo_timezone = profile
        .last_proxy_check
        .as_ref()
        .and_then(|c| c.geo.as_ref())
        .and_then(|g| g.timezone.as_deref())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    !profile.fingerprint.timezone_manual && !has_geo_timezone
}

/// Pure function assembling Chromium's exact argv and environment variables.
///
/// Enforces critical invariants:
/// - `GOOGLE_API_KEY=no`, and explicitly removes `GOOGLE_DEFAULT_CLIENT_ID` & `GOOGLE_DEFAULT_CLIENT_SECRET`.
/// - Single `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials` flag.
/// - `--use-mock-keychain` on macOS.
/// - Non-zero `--remote-debugging-port` on `127.0.0.1`.
/// - `--disable-blink-features=AutomationControlled` ONLY in headless mode on stock/CfT runtimes
///   (omitted in windowed mode and on PatchedChromium so no unsupported-flag infobar ever appears).
/// - Proxy credentials NEVER appear in `args` (always routed via `127.0.0.1:<relay_port>`).
/// - Never emits `--enable-automation`, `--no-sandbox`, `--disable-background-timer-throttling`,
///   or `--disable-window-occlusion`.
#[allow(clippy::too_many_arguments)]
pub fn build_chromium_command_spec(
    runtime: &RuntimeInfo,
    profile: &Profile,
    user_data_dir: &Path,
    debug_port: u16,
    relay_port: Option<u16>,
    extension_dirs: &[PathBuf],
    headless: bool,
    has_session: bool,
    exit_ip: Option<&str>,
    host_cores: u32,
) -> ChromiumCommandSpec {
    let locale_utf8 = locale_to_utf8_env(&profile.fingerprint.locale);
    let env_set = vec![
        ("GOOGLE_API_KEY".to_owned(), "no".to_owned()),
        ("TZ".to_owned(), profile.fingerprint.timezone.clone()),
        ("LANG".to_owned(), locale_utf8.clone()),
        ("LC_ALL".to_owned(), locale_utf8),
    ];
    let env_remove = vec![
        "GOOGLE_DEFAULT_CLIENT_ID".to_owned(),
        "GOOGLE_DEFAULT_CLIENT_SECRET".to_owned(),
    ];

    let effective_webrtc = effective_webrtc_policy(profile);
    let (win_w, win_h) = compute_window_size(
        profile.fingerprint.screen_width,
        profile.fingerprint.screen_height,
    );

    let mut args = vec![
        format!("--user-data-dir={}", user_data_dir.display()),
        format!("--remote-debugging-port={debug_port}"),
        "--remote-debugging-address=127.0.0.1".to_owned(),
    ];

    // In windowed mode with a non-zero --remote-debugging-port and without --enable-automation,
    // Chromium already reports navigator.webdriver = false natively; passing
    // --disable-blink-features=AutomationControlled would trigger an unsupported-flag infobar.
    // Emit it ONLY in headless mode on non-patched runtimes.
    if headless && !runtime.capabilities.supports_native_fingerprint_flags {
        args.push("--disable-blink-features=AutomationControlled".to_owned());
    }

    args.push("--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials".to_owned());

    if cfg!(target_os = "macos") {
        args.push("--use-mock-keychain".to_owned());
    }

    args.extend([
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-background-mode".to_owned(),
        "--disable-renderer-backgrounding".to_owned(),
        format!("--disk-cache-size={DISK_CACHE_SIZE_BYTES}"),
        format!("--window-size={win_w},{win_h}"),
        "--window-position=0,0".to_owned(),
        format!("--lang={}", profile.fingerprint.locale),
        format!(
            "--force-webrtc-ip-handling-policy={}",
            effective_webrtc.as_chromium_flag_value()
        ),
    ]);

    if let Some(rp) = relay_port {
        args.push(format!("--proxy-server=http://127.0.0.1:{rp}"));
    }

    if has_session {
        args.push("--restore-last-session".to_owned());
    }

    if !extension_dirs.is_empty() && runtime.capabilities.supports_load_extension {
        let joined = extension_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(",");
        args.push(format!("--load-extension={joined}"));
        args.push(format!("--disable-extensions-except={joined}"));
    }

    if headless {
        args.push("--headless=new".to_owned());
    }

    if runtime.capabilities.supports_native_fingerprint_flags {
        let clamped_cores = profile
            .fingerprint
            .hardware_concurrency
            .clamp(1, host_cores.max(1));
        args.push(format!("--fingerprint={}", profile.fingerprint.seed));
        args.push(format!(
            "--fingerprint-platform={}",
            profile.fingerprint.platform_os.as_str()
        ));
        args.push(format!(
            "--fingerprint-screen-width={}",
            profile.fingerprint.screen_width
        ));
        args.push(format!(
            "--fingerprint-screen-height={}",
            profile.fingerprint.screen_height
        ));
        args.push(format!(
            "--fingerprint-timezone={}",
            profile.fingerprint.timezone
        ));
        args.push(format!(
            "--fingerprint-locale={}",
            profile.fingerprint.locale
        ));
        args.push(format!(
            "--fingerprint-hardware-concurrency={clamped_cores}"
        ));
        args.push("--fingerprint-noise".to_owned());

        if runtime.capabilities.supports_native_webrtc_ip {
            if let Some(ip) = exit_ip.map(str::trim).filter(|s| !s.is_empty()) {
                args.push(format!("--fingerprint-webrtc-ip={ip}"));
            }
        }
        if runtime.capabilities.supports_native_window_label && !profile.name.trim().is_empty() {
            args.push(format!("--aliasmode-window-label={}", profile.name.trim()));
        }
    }

    ChromiumCommandSpec {
        program: PathBuf::from(&runtime.executable_path),
        args,
        env_set,
        env_remove,
    }
}

struct RunningProfileHandle {
    profile_id: String,
    pid: u32,
    debug_port: u16,
    relay_port: Option<u16>,
    ws_url: String,
    started_at: i64,
    binary_path: PathBuf,
    user_data_dir: PathBuf,
    persona_digest: String,
    headless: bool,
    keep_open: bool,
    child: Option<Child>,
    relay: Option<ProxyRelayHandle>,
    cancel_token: CancellationToken,
    window_fit_task: Option<tokio::task::JoinHandle<()>>,
    exit_watcher_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningProfileHandle {
    fn shutdown_aux_tasks(&mut self, abort_exit_watcher: bool) {
        self.cancel_token.cancel();
        if let Some(task) = self.window_fit_task.take() {
            task.abort();
        }
        if let Some(task) = self.exit_watcher_task.take() {
            if abort_exit_watcher {
                task.abort();
            }
        }
        if let Some(relay) = self.relay.take() {
            relay.close();
        }
    }

    fn to_view(&self, current_persona_digest: Option<&str>) -> ProfileRuntimeView {
        let needs_restart = current_persona_digest
            .map(|d| d != self.persona_digest)
            .unwrap_or(false);
        ProfileRuntimeView {
            profile_id: self.profile_id.clone(),
            state: ProfileLifecycleState::Running,
            pid: Some(self.pid),
            debug_port: Some(self.debug_port),
            relay_port: self.relay_port,
            needs_restart,
            keep_open: self.keep_open,
            started_at: Some(self.started_at),
            error: None,
        }
    }
}

/// Central orchestrator for Chromium profile lifecycles, proxy relays, CDP attestation,
/// survivor reconciliation, and persistent (`keep_open`) profiles.
pub struct Launcher {
    store: Arc<Store>,
    data_dir: PathBuf,
    geo_cache: Arc<GeoIpCache>,
    running: Arc<RwLock<HashMap<String, RunningProfileHandle>>>,
    reserved_ports: Arc<StdMutex<HashSet<u16>>>,
    profile_locks: Arc<StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>>,
    cache_clears: Arc<StdMutex<HashMap<String, watch::Receiver<bool>>>>,
    status_tx: broadcast::Sender<ProfileRuntimeView>,
}

impl Launcher {
    /// Creates a new `Launcher` backed by `store` and storing profiles/runtimes under `data_dir`.
    pub fn new(store: Arc<Store>, data_dir: PathBuf) -> Self {
        let (status_tx, _) = broadcast::channel(256);
        Self {
            store,
            data_dir,
            geo_cache: Arc::new(GeoIpCache::new()),
            running: Arc::new(RwLock::new(HashMap::new())),
            reserved_ports: Arc::new(StdMutex::new(HashSet::new())),
            profile_locks: Arc::new(StdMutex::new(HashMap::new())),
            cache_clears: Arc::new(StdMutex::new(HashMap::new())),
            status_tx,
        }
    }

    /// Returns a reference to the backing [`Store`].
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Returns the root application data directory.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the `<data_dir>/profiles` directory path.
    pub fn profiles_root(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }

    /// Returns a reference to the shared GeoIP cache.
    pub fn geo_cache(&self) -> &Arc<GeoIpCache> {
        &self.geo_cache
    }

    /// Subscribes to live [`ProfileRuntimeView`] lifecycle transitions.
    pub fn subscribe_status(&self) -> broadcast::Receiver<ProfileRuntimeView> {
        self.status_tx.subscribe()
    }

    /// Starts a profile (or attaches to an already-running instance respecting `keep_open`).
    pub async fn start_profile(
        &self,
        profile_id: &str,
        options: LaunchOptions,
    ) -> Result<LaunchOutcome, LauncherError> {
        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;

        let mut profile = self
            .store
            .get_profile(profile_id)?
            .ok_or_else(|| LauncherError::ProfileNotFound(profile_id.to_owned()))?;

        if profile.trashed_at > 0 {
            return Err(LauncherError::ProfileTrashed(profile_id.to_owned()));
        }
        if let Some(ref reason) = profile.proxy_error {
            return Err(LauncherError::ProxyQuarantined {
                profile_id: profile_id.to_owned(),
                reason: reason.clone(),
            });
        }

        // Check whether this profile is already running and still alive.
        if let Some(existing_outcome) = self
            .check_existing_running(&profile, options)
            .await?
        {
            return Ok(existing_outcome);
        }

        // Wait for any previous post-stop cache cleanup to complete before touching user_data_dir.
        self.wait_for_cache_clear(profile_id).await;

        let profiles_root = self.profiles_root();
        std::fs::create_dir_all(&profiles_root)?;
        let user_data_dir = resolve_profile_dir(&profiles_root, profile_id)?;
        std::fs::create_dir_all(&user_data_dir)?;
        let user_data_dir = canonicalize_or_abs(&user_data_dir);

        // Reap any orphan Chromium processes holding this exact --user-data-dir.
        reap_orphan_holders(&user_data_dir).await;

        // Resolve active Chromium runtime from settings.
        let data_dir_str = self.data_dir.to_string_lossy().into_owned();
        let settings = self.store.get_settings(&data_dir_str)?;
        let runtime = resolve_active_runtime(&self.data_dir, &settings)?;

        let effective_headless = if profile.keep_open {
            false
        } else {
            options.headless
        };

        // Start loopback proxy relay if profile has a proxy.
        let relay = if let Some(ref proxy_spec) = profile.proxy {
            Some(ProxyRelayHandle::start(proxy_spec.clone(), 0).await?)
        } else {
            None
        };
        let relay_port = relay.as_ref().map(ProxyRelayHandle::port);

        // Preserve previously resolved exit_ip so instant subsequent launches still pass `--fingerprint-webrtc-ip`.
        let mut exit_ip: Option<String> = profile
            .last_proxy_check
            .as_ref()
            .and_then(|c| c.exit_ip.clone())
            .filter(|ip| !ip.trim().is_empty());

        // Smart GeoIP synchronization on first launch (or after proxy change / explicit request).
        if should_auto_sync_geoip(&profile, &options) {
            if let (Some(ref proxy_spec), Some(ref relay_handle)) = (&profile.proxy, &relay) {
                let cache_key = proxy_identity_key(proxy_spec);
                let local_url = relay_handle.local_proxy_url();
                let geo_opt = tokio::time::timeout(
                    GEOIP_LAUNCH_TIMEOUT,
                    lookup_exit_geoip(
                        Some(&local_url),
                        Some(&cache_key),
                        Some(&self.geo_cache),
                        &GeoIpEndpoints::default(),
                    ),
                )
                .await
                .ok()
                .flatten();

                if let Some(mut geo) = geo_opt {
                    let locale_missing = geo
                        .locale
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty();
                    if locale_missing {
                        geo.locale = Some(locale::locale_for_country_or_tz(
                            geo.country_code.as_deref(),
                            geo.timezone.as_deref(),
                        ));
                    }

                    exit_ip = Some(geo.ip.clone());

                    if !profile.fingerprint.timezone_manual {
                        if let Some(tz) = geo
                            .timezone
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let mut updated_fp = profile.fingerprint.clone();
                            updated_fp.timezone = tz.to_owned();
                            let new_locale = locale::locale_for_country_or_tz(
                                geo.country_code.as_deref(),
                                Some(tz),
                            );
                            updated_fp.locale = new_locale.clone();
                            updated_fp.languages = locale::languages_for_locale(&new_locale);

                            let geo_is_manual = updated_fp
                                .geolocation
                                .as_ref()
                                .is_some_and(|g| g.manual);
                            if !geo_is_manual {
                                if let (Some(lat), Some(lon)) = (geo.latitude, geo.longitude) {
                                    updated_fp.geolocation = Some(GeolocationConfig {
                                        latitude: lat,
                                        longitude: lon,
                                        accuracy: 100.0,
                                        manual: false,
                                    });
                                } else if let Some((lat, lon)) =
                                    locale::approx_coordinates_for_timezone(tz)
                                {
                                    updated_fp.geolocation = Some(GeolocationConfig {
                                        latitude: lat,
                                        longitude: lon,
                                        accuracy: 100.0,
                                        manual: false,
                                    });
                                }
                            }

                            if let Ok(updated) = self.store.update_profile(
                                profile_id,
                                ProfileUpdateInput {
                                    fingerprint: Some(updated_fp),
                                    ..ProfileUpdateInput::default()
                                },
                            ) {
                                profile = updated;
                            }
                        }
                    }

                    let needs_saved_check = match profile.last_proxy_check.as_ref() {
                        None => true,
                        Some(existing) => {
                            let has_ip = existing
                                .exit_ip
                                .as_deref()
                                .map(str::trim)
                                .is_some_and(|s| !s.is_empty());
                            let has_tz = existing
                                .geo
                                .as_ref()
                                .and_then(|g| g.timezone.as_deref())
                                .map(str::trim)
                                .is_some_and(|s| !s.is_empty());
                            !has_ip || !has_tz
                        }
                    };
                    if needs_saved_check {
                        let check = ProxyCheckResult {
                            status: ProxyStatus::Working,
                            failure_reason: None,
                            diagnostic_message: "Автоматически определено при запуске".to_owned(),
                            exit_ip: Some(geo.ip.clone()),
                            direct_ip: None,
                            rotating: false,
                            latency_ms: None,
                            geo: Some(geo),
                            attempts: Vec::new(),
                            checked_at: Utc::now().timestamp_millis(),
                        };
                        if let Ok(updated) = self.store.save_proxy_check(profile_id, &check) {
                            profile = updated;
                        }
                    }
                }
            }
        }

        let effective_webrtc = effective_webrtc_policy(&profile);

        // Prepare Default/Preferences atomically (repairs corrupt prefs, cleans Singleton*, disables browser sign-in).
        prepare_profile_preferences(
            &user_data_dir,
            effective_webrtc,
            &profile.fingerprint.languages,
            true,
        )?;

        // Generate built-in MV3 stealth & WebRTC privacy shield extension.
        let builtin_ext_dir = user_data_dir.join("_antidebrowser_stealth");
        generate_stealth_extension(
            &builtin_ext_dir,
            &profile.fingerprint,
            effective_webrtc,
            runtime.capabilities.supports_native_fingerprint_flags,
        )?;

        let extension_dirs = resolve_extension_load_dirs(
            &self.store,
            &profile.extensions,
            Some(&builtin_ext_dir),
        );

        let debug_port = self.allocate_debug_port()?;
        let has_session = has_restorable_session(&user_data_dir);
        let host_cores = host_logical_cores();

        let spec = build_chromium_command_spec(
            &runtime,
            &profile,
            &user_data_dir,
            debug_port,
            relay_port,
            &extension_dirs,
            effective_headless,
            has_session,
            exit_ip.as_deref(),
            host_cores,
        );

        let binary_sha256 = runtime
            .sha256
            .clone()
            .or_else(|| compute_file_sha256(&spec.program).ok())
            .unwrap_or_default();
        let persona_digest = compute_persona_digest(
            &profile.fingerprint,
            profile.proxy.as_ref(),
            profile.webrtc_policy,
        );
        let persona_json = serde_json::to_string(&profile.fingerprint).unwrap_or_default();
        let started_at = Utc::now().timestamp_millis();

        // Persist provisional launch record BEFORE Command::spawn() so crash recovery can always adopt/reap it.
        let provisional = LaunchRecord {
            profile_id: profile_id.to_owned(),
            pid: 0,
            debug_port,
            relay_port,
            ws_url: String::new(),
            started_at,
            binary_path: spec.program.to_string_lossy().into_owned(),
            binary_sha256: binary_sha256.clone(),
            user_data_dir: user_data_dir.to_string_lossy().into_owned(),
            persona_digest: persona_digest.clone(),
            persona_json: persona_json.clone(),
            headless: effective_headless,
        };
        if let Err(err) = self.store.upsert_launch(&provisional) {
            self.release_debug_port(debug_port);
            if let Some(r) = relay {
                r.close();
            }
            return Err(LauncherError::Store(err));
        }

        self.broadcast_status(ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state: ProfileLifecycleState::Starting,
            pid: None,
            debug_port: Some(debug_port),
            relay_port,
            needs_restart: false,
            keep_open: profile.keep_open,
            started_at: Some(started_at),
            error: None,
        });

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for key in &spec.env_remove {
            cmd.env_remove(key);
        }
        for (k, v) in &spec.env_set {
            cmd.env(k, v);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = self.store.delete_launch(profile_id);
                self.release_debug_port(debug_port);
                if let Some(r) = relay {
                    r.close();
                }
                self.broadcast_error(profile_id, profile.keep_open, format!("spawn failed: {err}"));
                return Err(LauncherError::LaunchFailed(format!(
                    "failed to spawn Chromium '{}': {err}",
                    spec.program.display()
                )));
            }
        };

        let pid = child.id().unwrap_or(0);

        // Wait for Chromium CDP endpoint to become ready (immediately aborts if child dies).
        let cdp_res = wait_for_cdp_ready(debug_port, CDP_READY_TIMEOUT, || {
            matches!(child.try_wait(), Ok(None))
        })
        .await;

        let cdp_info = match cdp_res {
            Ok(info) => info,
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = self.store.delete_launch(profile_id);
                self.release_debug_port(debug_port);
                if let Some(r) = relay {
                    r.close();
                }
                self.broadcast_error(profile_id, profile.keep_open, err.to_string());
                return Err(LauncherError::Cdp(err));
            }
        };

        // Update persisted launch record with actual PID and browser WebSocket URL.
        let final_record = LaunchRecord {
            pid,
            ws_url: cdp_info.web_socket_debugger_url.clone(),
            ..provisional
        };
        let _ = self.store.upsert_launch(&final_record);
        let _ = self.store.touch_last_open(profile_id);

        // Shared cancellation token for aux background tasks (window_fit + external Cmd+Q watcher).
        let cancel_token = CancellationToken::new();

        // Spawn stealth browser-level window_fit watcher for windowed launches.
        let window_fit_task = if !effective_headless {
            Some(spawn_window_fit_watcher(
                debug_port,
                profile.fingerprint.avail_width,
                profile.fingerprint.avail_height,
                cancel_token.clone(),
            ))
        } else {
            None
        };

        let exit_watcher_task = Some(self.spawn_external_exit_watcher(
            profile_id.to_owned(),
            started_at,
            debug_port,
            spec.program.clone(),
            user_data_dir.clone(),
            cancel_token.clone(),
        ));

        let handle = RunningProfileHandle {
            profile_id: profile_id.to_owned(),
            pid,
            debug_port,
            relay_port,
            ws_url: cdp_info.web_socket_debugger_url,
            started_at,
            binary_path: spec.program,
            user_data_dir,
            persona_digest: persona_digest.clone(),
            headless: effective_headless,
            keep_open: profile.keep_open,
            child: Some(child),
            relay,
            cancel_token,
            window_fit_task,
            exit_watcher_task,
        };

        let view = handle.to_view(Some(&persona_digest));
        {
            let mut map = self.running.write().await;
            map.insert(profile_id.to_owned(), handle);
        }
        self.broadcast_status(view.clone());

        Ok(LaunchOutcome {
            runtime: view,
            already_open: false,
            owned_by_connection: options.automation_client && !profile.keep_open,
            keep_open: profile.keep_open,
        })
    }

    /// Stops a running profile cleanly via CDP `Browser.close`, falling back to verified `SIGKILL`
    /// only after timeout, and launches background rebuildable cache cleanup.
    ///
    /// When `from_automation == true` and `profile.keep_open == true`, the browser is left running
    /// and `CloseOutcome { closed: false, kept_open: true, keep_open: true }` is returned.
    pub async fn stop_profile(
        &self,
        profile_id: &str,
        from_automation: bool,
    ) -> Result<CloseOutcome, LauncherError> {
        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;

        let profile_opt = self.store.get_profile(profile_id)?;
        let keep_open = profile_opt.as_ref().is_some_and(|p| p.keep_open);

        if from_automation && keep_open {
            return Ok(CloseOutcome {
                closed: false,
                kept_open: true,
                keep_open: true,
            });
        }

        let handle_opt = {
            let mut map = self.running.write().await;
            map.remove(profile_id)
        };
        let launch_opt = self.store.get_launch(profile_id)?;

        let (debug_port, binary_path, user_data_dir, mut handle_opt) =
            if let Some(handle) = handle_opt {
                (
                    handle.debug_port,
                    handle.binary_path.clone(),
                    handle.user_data_dir.clone(),
                    Some(handle),
                )
            } else if let Some(launch) = launch_opt {
                (
                    launch.debug_port,
                    PathBuf::from(launch.binary_path),
                    PathBuf::from(launch.user_data_dir),
                    None,
                )
            } else {
                return Ok(CloseOutcome {
                    closed: false,
                    kept_open: false,
                    keep_open,
                });
            };

        self.broadcast_status(ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state: ProfileLifecycleState::Stopping,
            pid: handle_opt.as_ref().map(|h| h.pid),
            debug_port: Some(debug_port),
            relay_port: handle_opt.as_ref().and_then(|h| h.relay_port),
            needs_restart: false,
            keep_open,
            started_at: handle_opt.as_ref().map(|h| h.started_at),
            error: None,
        });

        // 1. Graceful shutdown via CDP Browser.close so cookies/sessions flush cleanly to disk.
        let _ = graceful_browser_close(debug_port, Duration::from_secs(3)).await;

        // 2. Poll until child exits / CDP port closes / OS confirms process gone (up to 5s).
        let graceful_deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
        let mut exited_cleanly = false;
        while Instant::now() < graceful_deadline {
            if let Some(ref mut h) = handle_opt {
                if let Some(ref mut child) = h.child {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        // Also confirm no lingering holders on user_data_dir.
                        if !has_live_owner(&binary_path, debug_port, &user_data_dir) {
                            exited_cleanly = true;
                            break;
                        }
                    }
                }
            }

            match fetch_cdp_version(debug_port, Duration::from_millis(400)).await {
                Ok(_) => {
                    // Still responding on CDP port; keep waiting.
                }
                Err(CdpError::Timeout(_)) => {
                    // Port busy/slow; do NOT assume dead yet.
                }
                Err(_) => {
                    // Connection refused / reset: verify via native macOS process scan.
                    if !has_live_owner(&binary_path, debug_port, &user_data_dir) {
                        exited_cleanly = true;
                        break;
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        // 3. Force-kill fallback ONLY for OS-verified PIDs of this exact launch.
        if !exited_cleanly {
            if let Ok(Some(owner)) = verify_launch_owner(&binary_path, debug_port, &user_data_dir) {
                let _ = send_sigkill(owner.pid);
            }
            if let Ok(holders) = find_profile_dir_holders(&user_data_dir) {
                for proc_info in holders {
                    let _ = send_sigkill(proc_info.pid);
                }
            }

            let kill_deadline = Instant::now() + TEARDOWN_KILL_TIMEOUT;
            while Instant::now() < kill_deadline {
                if let Some(ref mut h) = handle_opt {
                    if let Some(ref mut child) = h.child {
                        let _ = child.try_wait();
                    }
                }
                if !has_live_owner(&binary_path, debug_port, &user_data_dir) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        // Reap child handle if we spawned it.
        if let Some(ref mut h) = handle_opt {
            if let Some(ref mut child) = h.child {
                let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            }
            h.shutdown_aux_tasks(true);
        }

        // 4. Clean persisted launch row and release debug port.
        let _ = self.store.delete_launch(profile_id);
        self.release_debug_port(debug_port);

        // 5. Spawn background post-stop cache cleanup with a completion barrier in `cache_clears`.
        self.spawn_post_stop_cache_clear(profile_id.to_owned(), user_data_dir);

        self.broadcast_status(ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state: ProfileLifecycleState::Stopped,
            pid: None,
            debug_port: None,
            relay_port: None,
            needs_restart: false,
            keep_open,
            started_at: None,
            error: None,
        });

        Ok(CloseOutcome {
            closed: true,
            kept_open: false,
            keep_open,
        })
    }

    /// Raises and focuses the browser window of a running profile (only for explicit user action).
    /// If the browser process has already exited externally (e.g. Cmd+Q), cleans up its state and
    /// returns `LauncherError::BrowserAlreadyClosed`.
    pub async fn focus_profile(&self, profile_id: &str) -> Result<(), LauncherError> {
        let running_meta = {
            let map = self.running.read().await;
            map.get(profile_id).map(|h| {
                (
                    h.debug_port,
                    Some(h.pid),
                    Some(h.started_at),
                    h.binary_path.clone(),
                    h.user_data_dir.clone(),
                )
            })
        };

        let (debug_port, pid, started_at_opt, binary_path, user_data_dir) =
            if let Some(meta) = running_meta {
                meta
            } else if let Some(launch) = self.store.get_launch(profile_id).ok().flatten() {
                (
                    launch.debug_port,
                    (launch.pid > 0).then_some(launch.pid),
                    None,
                    PathBuf::from(launch.binary_path),
                    PathBuf::from(launch.user_data_dir),
                )
            } else {
                return Err(LauncherError::NotRunning(profile_id.to_owned()));
            };

        let bin_check = binary_path.clone();
        let dir_check = user_data_dir.clone();
        let alive = tokio::task::spawn_blocking(move || {
            has_live_owner(&bin_check, debug_port, &dir_check)
        })
        .await
        .unwrap_or(true);

        if !alive {
            if let Some(started_at) = started_at_opt {
                self.handle_external_exit(profile_id, started_at, debug_port)
                    .await;
            } else {
                let _ = self.store.delete_launch(profile_id);
                self.release_debug_port(debug_port);
            }
            return Err(LauncherError::BrowserAlreadyClosed(profile_id.to_owned()));
        }

        match raise_browser_window(debug_port, pid).await {
            Ok(()) => Ok(()),
            Err(err) => {
                let bin_recheck = binary_path;
                let dir_recheck = user_data_dir;
                let still_alive = tokio::task::spawn_blocking(move || {
                    has_live_owner(&bin_recheck, debug_port, &dir_recheck)
                })
                .await
                .unwrap_or(true);
                if !still_alive {
                    if let Some(started_at) = started_at_opt {
                        self.handle_external_exit(profile_id, started_at, debug_port)
                            .await;
                    } else {
                        let _ = self.store.delete_launch(profile_id);
                        self.release_debug_port(debug_port);
                    }
                    return Err(LauncherError::BrowserAlreadyClosed(profile_id.to_owned()));
                }
                Err(LauncherError::Cdp(err))
            }
        }
    }

    /// Captures a live 23-field fingerprint inside an isolated Secure Context background tab,
    /// compares it against `profile.fp_expected` (or establishes `fp_expected` on first capture),
    /// persists the result in SQLite, and returns `(ObservedFingerprint, FingerprintVerdict)`.
    pub async fn capture_and_attest_fingerprint(
        &self,
        profile_id: &str,
    ) -> Result<(ObservedFingerprint, FingerprintVerdict), LauncherError> {
        let debug_port = self
            .resolve_running_debug_port(profile_id)
            .await
            .ok_or_else(|| LauncherError::NotRunning(profile_id.to_owned()))?;

        let observed = capture_fingerprint_via_cdp(debug_port, Duration::from_secs(20)).await?;
        let profile = self
            .store
            .get_profile(profile_id)?
            .ok_or_else(|| LauncherError::ProfileNotFound(profile_id.to_owned()))?;

        let expected = profile
            .fp_expected
            .clone()
            .unwrap_or_else(|| observed.clone());
        let verdict = evaluate_attestation(&expected, &observed);

        self.store.save_fingerprint_attestation(
            profile_id,
            Some(&expected),
            Some(&observed),
            Some(&verdict),
        )?;

        Ok((observed, verdict))
    }

    /// Reconciles persisted `launches` records after an AntiDebrowser restart.
    ///
    /// - For each verified live Chromium survivor: restores its handle in memory, re-binds its
    ///   [`ProxyRelayHandle`] on the exact saved `relay_port`, and restarts `window_fit` if windowed.
    /// - For dead entries: deletes stale `launches` rows.
    /// - If the OS process scan fails: quarantines the port reservation rather than assuming death.
    pub async fn reconcile_survivors(&self) -> Result<Vec<ProfileRuntimeView>, LauncherError> {
        let launches = self.store.list_launches()?;
        let mut recovered = Vec::new();

        for launch in launches {
            let bin_path = PathBuf::from(&launch.binary_path);
            let data_dir = PathBuf::from(&launch.user_data_dir);

            match verify_launch_owner(&bin_path, launch.debug_port, &data_dir) {
                Ok(Some(proc_info)) => {
                    let profile_opt = self.store.get_profile(&launch.profile_id)?;
                    let keep_open = profile_opt.as_ref().is_some_and(|p| p.keep_open);

                    // Re-bind proxy relay on the exact saved relay_port so the surviving Chromium keeps working.
                    let relay = if let (Some(ref prof), Some(rp)) = (&profile_opt, launch.relay_port)
                    {
                        if let Some(ref proxy_spec) = prof.proxy {
                            match ProxyRelayHandle::start(proxy_spec.clone(), rp).await {
                                Ok(r) => Some(r),
                                Err(err) => {
                                    tracing::warn!(
                                        profile_id = %launch.profile_id,
                                        relay_port = rp,
                                        error = %err,
                                        "failed to re-bind survivor proxy relay"
                                    );
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let ws_url = fetch_cdp_version(launch.debug_port, Duration::from_secs(2))
                        .await
                        .map(|v| v.web_socket_debugger_url)
                        .unwrap_or_else(|_| launch.ws_url.clone());

                    let updated_launch = LaunchRecord {
                        pid: proc_info.pid,
                        ws_url: ws_url.clone(),
                        ..launch.clone()
                    };
                    let _ = self.store.upsert_launch(&updated_launch);

                    let cancel_token = CancellationToken::new();

                    let window_fit_task = if !launch.headless {
                        profile_opt.as_ref().map(|prof| {
                            spawn_window_fit_watcher(
                                launch.debug_port,
                                prof.fingerprint.avail_width,
                                prof.fingerprint.avail_height,
                                cancel_token.clone(),
                            )
                        })
                    } else {
                        None
                    };

                    self.reserve_explicit_port(launch.debug_port);

                    let current_digest = profile_opt.as_ref().map(|p| {
                        compute_persona_digest(&p.fingerprint, p.proxy.as_ref(), p.webrtc_policy)
                    });

                    let exit_watcher_task = Some(self.spawn_external_exit_watcher(
                        launch.profile_id.clone(),
                        launch.started_at,
                        launch.debug_port,
                        bin_path.clone(),
                        data_dir.clone(),
                        cancel_token.clone(),
                    ));

                    let handle = RunningProfileHandle {
                        profile_id: launch.profile_id.clone(),
                        pid: proc_info.pid,
                        debug_port: launch.debug_port,
                        relay_port: launch.relay_port,
                        ws_url,
                        started_at: launch.started_at,
                        binary_path: bin_path,
                        user_data_dir: data_dir,
                        persona_digest: launch.persona_digest.clone(),
                        headless: launch.headless,
                        keep_open,
                        child: None,
                        relay,
                        cancel_token,
                        window_fit_task,
                        exit_watcher_task,
                    };

                    let view = handle.to_view(current_digest.as_deref());
                    {
                        let mut map = self.running.write().await;
                        map.insert(launch.profile_id.clone(), handle);
                    }
                    self.broadcast_status(view.clone());
                    recovered.push(view);
                }
                Ok(None) => {
                    let _ = self.store.delete_launch(&launch.profile_id);
                    self.release_debug_port(launch.debug_port);
                }
                Err(err) => {
                    tracing::warn!(
                        profile_id = %launch.profile_id,
                        debug_port = launch.debug_port,
                        error = %err,
                        "OS process scan failed during survivor reconciliation; quarantining port"
                    );
                    self.reserve_explicit_port(launch.debug_port);
                }
            }
        }

        Ok(recovered)
    }

    /// Starts all non-trashed `keep_open` profiles in windowed mode (`headless = false`),
    /// skipping already-running survivors and continuing if any individual profile fails to launch.
    pub async fn auto_start_persistent_profiles(
        &self,
        cancel: CancellationToken,
    ) -> Vec<(String, Result<LaunchOutcome, LauncherError>)> {
        let profiles = match self.store.list_keep_open_profiles() {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(error = %err, "failed to list keep_open profiles for auto-start");
                return Vec::new();
            }
        };

        let mut results = Vec::new();
        for profile in profiles {
            if cancel.is_cancelled() {
                break;
            }
            if profile.trashed_at > 0 || profile.proxy_error.is_some() {
                continue;
            }
            let res = self
                .start_profile(
                    &profile.id,
                    LaunchOptions {
                        headless: false,
                        automation_client: false,
                        sync_geoip: false,
                    },
                )
                .await;
            if let Err(ref err) = res {
                tracing::warn!(
                    profile_id = %profile.id,
                    error = %err,
                    "auto-start of keep_open profile failed; continuing with remaining profiles"
                );
            }
            results.push((profile.id, res));
        }

        results
    }

    /// Gracefully stops ALL active profiles (including `keep_open` profiles) on normal app exit.
    pub async fn stop_all_graceful(&self) {
        let mut ids: HashSet<String> = {
            let map = self.running.read().await;
            map.keys().cloned().collect()
        };
        if let Ok(launches) = self.store.list_launches() {
            for l in launches {
                ids.insert(l.profile_id);
            }
        }

        for id in ids {
            if let Err(err) = self.stop_profile(&id, false).await {
                tracing::warn!(profile_id = %id, error = %err, "error stopping profile during shutdown");
            }
        }
    }

    /// Returns current runtime status views for all running profiles (including `needs_restart`).
    pub async fn runtime_views(&self) -> Vec<ProfileRuntimeView> {
        let map = self.running.read().await;
        let mut views = Vec::with_capacity(map.len());
        for (id, handle) in map.iter() {
            let current_digest = self
                .store
                .get_profile(id)
                .ok()
                .flatten()
                .map(|p| compute_persona_digest(&p.fingerprint, p.proxy.as_ref(), p.webrtc_policy));
            views.push(handle.to_view(current_digest.as_deref()));
        }
        views
    }

    /// Returns the runtime view for a single profile if currently tracked as running.
    pub async fn runtime_view(&self, profile_id: &str) -> Option<ProfileRuntimeView> {
        let map = self.running.read().await;
        let handle = map.get(profile_id)?;
        let current_digest = self
            .store
            .get_profile(profile_id)
            .ok()
            .flatten()
            .map(|p| compute_persona_digest(&p.fingerprint, p.proxy.as_ref(), p.webrtc_policy));
        Some(handle.to_view(current_digest.as_deref()))
    }

    /// Returns `true` if `profile_id` is currently running, has a persisted launch record,
    /// or has an unfinished post-stop cache cleanup task.
    ///
    /// Used to guard `Store::purge_profile` and `Store::clone_profile(WithSessionData)`.
    pub async fn is_profile_busy(&self, profile_id: &str) -> bool {
        if self.running.read().await.contains_key(profile_id) {
            return true;
        }
        if self.store.get_launch(profile_id).ok().flatten().is_some() {
            return true;
        }
        if let Ok(clears) = self.cache_clears.lock() {
            if let Some(rx) = clears.get(profile_id) {
                if !*rx.borrow() {
                    return true;
                }
            }
        }
        false
    }

    /// Waits for any in-flight background post-stop cache cleanup for `profile_id` to finish.
    pub async fn wait_for_cache_clear(&self, profile_id: &str) {
        let rx_opt = self
            .cache_clears
            .lock()
            .ok()
            .and_then(|map| map.get(profile_id).cloned());
        if let Some(mut rx) = rx_opt {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    /// Returns the active browser-level CDP WebSocket URL for a running profile, if available.
    pub async fn ws_url(&self, profile_id: &str) -> Option<String> {
        let map = self.running.read().await;
        map.get(profile_id).map(|h| h.ws_url.clone())
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    fn get_profile_lock(&self, profile_id: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.profile_locks.lock().expect("profile_locks mutex");
        locks
            .entry(profile_id.to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    async fn resolve_running_debug_port(&self, profile_id: &str) -> Option<u16> {
        if let Some(port) = self.running.read().await.get(profile_id).map(|h| h.debug_port) {
            return Some(port);
        }
        self.store
            .get_launch(profile_id)
            .ok()
            .flatten()
            .map(|l| l.debug_port)
    }

    async fn check_existing_running(
        &self,
        profile: &Profile,
        options: LaunchOptions,
    ) -> Result<Option<LaunchOutcome>, LauncherError> {
        let mut is_alive = false;
        let mut stale_info: Option<(u16, RunningProfileHandle)> = None;

        {
            let mut map = self.running.write().await;
            if let Some(handle) = map.get_mut(&profile.id) {
                let child_exited = handle
                    .child
                    .as_mut()
                    .and_then(|c| c.try_wait().ok().flatten())
                    .is_some();

                if !child_exited {
                    if fetch_cdp_version(handle.debug_port, Duration::from_millis(600))
                        .await
                        .is_ok()
                    {
                        is_alive = true;
                    }
                }

                if is_alive {
                    handle.keep_open = profile.keep_open;
                    let current_digest = compute_persona_digest(
                        &profile.fingerprint,
                        profile.proxy.as_ref(),
                        profile.webrtc_policy,
                    );
                    let view = handle.to_view(Some(&current_digest));

                    if profile.keep_open {
                        // keep_open contract: never emit mode_conflict, always attach with owned_by_connection=false.
                        return Ok(Some(LaunchOutcome {
                            runtime: view,
                            already_open: true,
                            owned_by_connection: false,
                            keep_open: true,
                        }));
                    }

                    if handle.headless != options.headless {
                        return Err(LauncherError::ModeConflict {
                            profile_id: profile.id.clone(),
                            running_headless: handle.headless,
                            requested_headless: options.headless,
                        });
                    }

                    return Ok(Some(LaunchOutcome {
                        runtime: view,
                        already_open: true,
                        owned_by_connection: false,
                        keep_open: false,
                    }));
                } else if let Some(removed) = map.remove(&profile.id) {
                    stale_info = Some((removed.debug_port, removed));
                }
            }
        }

        if let Some((port, mut dead)) = stale_info {
            dead.shutdown_aux_tasks(true);
            let _ = self.store.delete_launch(&profile.id);
            self.release_debug_port(port);
        }

        Ok(None)
    }

    fn allocate_debug_port(&self) -> Result<u16, LauncherError> {
        let mut reserved = self.reserved_ports.lock().expect("reserved_ports mutex");
        if let Ok(launches) = self.store.list_launches() {
            for l in launches {
                reserved.insert(l.debug_port);
            }
        }

        let span = (DEBUG_PORT_MAX - DEBUG_PORT_MIN + 1) as usize;
        let start_offset = rand::thread_rng().gen_range(0..span);

        for i in 0..span {
            let port = DEBUG_PORT_MIN + ((start_offset + i) % span) as u16;
            if reserved.contains(&port) {
                continue;
            }
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                drop(listener);
                reserved.insert(port);
                return Ok(port);
            }
        }

        Err(LauncherError::NoFreeDebugPort)
    }

    fn reserve_explicit_port(&self, port: u16) {
        if let Ok(mut reserved) = self.reserved_ports.lock() {
            reserved.insert(port);
        }
    }

    fn release_debug_port(&self, port: u16) {
        if let Ok(mut reserved) = self.reserved_ports.lock() {
            reserved.remove(&port);
        }
    }

    fn spawn_post_stop_cache_clear(&self, profile_id: String, user_data_dir: PathBuf) {
        let (tx, rx) = watch::channel(false);
        if let Ok(mut map) = self.cache_clears.lock() {
            map.insert(profile_id.clone(), rx);
        }
        let clears_ref = self.cache_clears.clone();
        tokio::task::spawn_blocking(move || {
            clean_post_stop_caches(&user_data_dir);
            let _ = tx.send(true);
            if let Ok(mut map) = clears_ref.lock() {
                map.remove(&profile_id);
            }
        });
    }

    fn clone_internal(&self) -> Self {
        Self {
            store: self.store.clone(),
            data_dir: self.data_dir.clone(),
            geo_cache: self.geo_cache.clone(),
            running: self.running.clone(),
            reserved_ports: self.reserved_ports.clone(),
            profile_locks: self.profile_locks.clone(),
            cache_clears: self.cache_clears.clone(),
            status_tx: self.status_tx.clone(),
        }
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
        const POLL_INTERVAL: Duration = Duration::from_secs(2);
        let launcher = self.clone_internal();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(POLL_INTERVAL) => {}
                }
                if cancel.is_cancelled() {
                    break;
                }

                let bin = binary_path.clone();
                let dir = user_data_dir.clone();
                let alive = tokio::task::spawn_blocking(move || {
                    has_live_owner(&bin, debug_port, &dir)
                })
                .await
                .unwrap_or(true);

                if !alive {
                    if !cancel.is_cancelled() {
                        tracing::info!(
                            profile_id = %profile_id,
                            debug_port,
                            "detected external browser exit; cleaning up profile runtime state"
                        );
                        launcher
                            .handle_external_exit(&profile_id, started_at, debug_port)
                            .await;
                    }
                    break;
                }
            }
        })
    }

    async fn handle_external_exit(
        &self,
        profile_id: &str,
        expected_started_at: i64,
        expected_debug_port: u16,
    ) -> bool {
        let lock = self.get_profile_lock(profile_id);
        let _guard = lock.lock().await;

        let mut handle = {
            let mut map = self.running.write().await;
            let matches_launch = map.get(profile_id).is_some_and(|h| {
                h.started_at == expected_started_at && h.debug_port == expected_debug_port
            });
            if !matches_launch {
                return false;
            }
            match map.remove(profile_id) {
                Some(h) => h,
                None => return false,
            }
        };

        if let Some(ref mut child) = handle.child {
            let _ = child.try_wait();
        }
        handle.shutdown_aux_tasks(false);

        let _ = self.store.delete_launch(profile_id);
        self.release_debug_port(handle.debug_port);

        self.spawn_post_stop_cache_clear(profile_id.to_owned(), handle.user_data_dir);

        let keep_open = self
            .store
            .get_profile(profile_id)
            .ok()
            .flatten()
            .map(|p| p.keep_open)
            .unwrap_or(handle.keep_open);

        self.broadcast_status(ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state: ProfileLifecycleState::Stopped,
            pid: None,
            debug_port: None,
            relay_port: None,
            needs_restart: false,
            keep_open,
            started_at: None,
            error: None,
        });

        true
    }

    fn broadcast_status(&self, view: ProfileRuntimeView) {
        let _ = self.status_tx.send(view);
    }

    fn broadcast_error(&self, profile_id: &str, keep_open: bool, error: String) {
        self.broadcast_status(ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state: ProfileLifecycleState::Error,
            pid: None,
            debug_port: None,
            relay_port: None,
            needs_restart: false,
            keep_open,
            started_at: None,
            error: Some(error),
        });
    }
}

fn effective_webrtc_policy(profile: &Profile) -> WebRtcPolicy {
    if profile.proxy.is_some() {
        WebRtcPolicy::DisableNonProxiedUdp
    } else {
        profile.webrtc_policy
    }
}

fn locale_to_utf8_env(locale_tag: &str) -> String {
    let trimmed = locale_tag.trim();
    if trimmed.is_empty() {
        return "en_US.UTF-8".to_owned();
    }
    if trimmed.contains(".UTF-8") || trimmed.contains(".utf8") {
        return trimmed.replace('-', "_");
    }
    let normalized = trimmed.replace('-', "_");
    if normalized.contains('_') {
        format!("{normalized}.UTF-8")
    } else {
        let full = locale::locale_for_country(&normalized.to_uppercase()).unwrap_or("en-US");
        format!("{}.UTF-8", full.replace('-', "_"))
    }
}

fn host_logical_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8)
}

fn has_live_owner(binary_path: &Path, debug_port: u16, user_data_dir: &Path) -> bool {
    if let Ok(Some(_)) = verify_launch_owner(binary_path, debug_port, user_data_dir) {
        return true;
    }
    if let Ok(holders) = find_profile_dir_holders(user_data_dir) {
        return !holders.is_empty();
    }
    false
}

async fn reap_orphan_holders(user_data_dir: &Path) {
    let Ok(holders) = find_profile_dir_holders(user_data_dir) else {
        return;
    };
    if holders.is_empty() {
        return;
    }

    for proc_info in &holders {
        tracing::warn!(
            pid = proc_info.pid,
            dir = %user_data_dir.display(),
            "reaping orphan process holding profile user-data-dir"
        );
        let _ = send_sigkill(proc_info.pid);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match find_profile_dir_holders(user_data_dir) {
            Ok(remaining) if remaining.is_empty() => break,
            _ => tokio::time::sleep(Duration::from_millis(80)).await,
        }
    }
}

// ============================================================================
// Unit & Live Chrome for Testing Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::get_browser_histogram_sum;
    use crate::models::{
        AppSettings, PlatformOs, ProfileCreateInput, ProxyScheme, ProxySpec, RedactedString,
        RuntimeCapabilities, RuntimeKind,
    };
    use crate::process_macos::inspect_process;
    use crate::runtime::discover_runtimes;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-launcher-{prefix}-{}",
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            // Emergency cleanup: kill any Chromium processes still referencing this temp directory,
            // even if a test panicked midway!
            if let Ok(entries) = std::fs::read_dir(self.0.join("profiles")) {
                for entry in entries.flatten() {
                    let pdir = entry.path();
                    if let Ok(holders) = find_profile_dir_holders(&pdir) {
                        for h in holders {
                            let _ = send_sigkill(h.pid);
                        }
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn build_chromium_command_spec_enforces_google_session_and_security_invariants() {
        let store = Store::open_in_memory().unwrap();
        let profile = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_spec_test01".to_owned()),
                    name: "Spec Profile".to_owned(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Socks5,
                        host: "proxy.example.net".to_owned(),
                        port: 1080,
                        username: "secret_user".to_owned(),
                        password: RedactedString::new("super_secret_password_999"),
                    }),
                    platform_os: Some(PlatformOs::MacOs),
                    webrtc_policy: Some(WebRtcPolicy::DefaultPublicInterfaceOnly),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let stock_rt = RuntimeInfo {
            id: "cft".to_owned(),
            name: "CfT".to_owned(),
            version: "136.0.0.0".to_owned(),
            kind: RuntimeKind::ChromeForTesting,
            executable_path: "/opt/cft/Google Chrome for Testing".to_owned(),
            sha256: None,
            capabilities: RuntimeCapabilities {
                supports_load_extension: true,
                supports_native_fingerprint_flags: false,
                supports_native_webrtc_ip: false,
                supports_native_window_label: false,
                supports_keep_alive: false,
            },
            managed: false,
            installed: true,
        };

        let user_dir = PathBuf::from("/tmp/antidebrowser/profiles/p_spec_test01");
        let ext_dirs = vec![PathBuf::from("/tmp/antidebrowser/ext1")];

        let spec = build_chromium_command_spec(
            &stock_rt,
            &profile,
            &user_dir,
            9455,
            Some(51234),
            &ext_dirs,
            false,
            true,
            None,
            8,
        );

        // Google session environment invariants
        assert!(spec
            .env_set
            .iter()
            .any(|(k, v)| k == "GOOGLE_API_KEY" && v == "no"));
        assert!(spec
            .env_set
            .iter()
            .any(|(k, v)| k == "TZ" && v == &profile.fingerprint.timezone));
        assert!(spec.env_remove.contains(&"GOOGLE_DEFAULT_CLIENT_ID".to_owned()));
        assert!(spec
            .env_remove
            .contains(&"GOOGLE_DEFAULT_CLIENT_SECRET".to_owned()));

        // Exactly ONE --disable-features flag containing DBSC flags
        let disable_features_flags: Vec<_> = spec
            .args
            .iter()
            .filter(|a| a.starts_with("--disable-features="))
            .collect();
        assert_eq!(disable_features_flags.len(), 1);
        assert_eq!(
            disable_features_flags[0],
            "--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials"
        );

        // macOS Keychain isolation
        if cfg!(target_os = "macos") {
            assert!(spec.args.contains(&"--use-mock-keychain".to_owned()));
        }

        // Proxy routed through local relay, zero credentials in argv
        assert!(spec
            .args
            .contains(&"--proxy-server=http://127.0.0.1:51234".to_owned()));
        assert!(
            !spec
                .args
                .iter()
                .any(|a| a.contains("secret_user") || a.contains("super_secret_password_999")),
            "proxy credentials must NEVER appear in argv"
        );

        // WebRTC forced to disable_non_proxied_udp when proxy is configured
        assert!(spec
            .args
            .contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned()));

        // Session restore & extension flags
        assert!(spec.args.contains(&"--restore-last-session".to_owned()));
        assert!(spec
            .args
            .contains(&"--load-extension=/tmp/antidebrowser/ext1".to_owned()));
        assert!(spec
            .args
            .contains(&"--disable-extensions-except=/tmp/antidebrowser/ext1".to_owned()));

        // Headless omitted when false, never --headless=false
        assert!(!spec.args.iter().any(|a| a.starts_with("--headless")));

        // Windowed mode MUST NOT pass --disable-blink-features=AutomationControlled (prevents infobar)
        assert!(
            !spec
                .args
                .contains(&"--disable-blink-features=AutomationControlled".to_owned()),
            "windowed mode must not emit --disable-blink-features=AutomationControlled"
        );

        // Headless mode on Stock/CfT Chromium MUST emit --disable-blink-features=AutomationControlled
        let stock_headless_spec = build_chromium_command_spec(
            &stock_rt,
            &profile,
            &user_dir,
            9455,
            Some(51234),
            &ext_dirs,
            true,
            false,
            None,
            8,
        );
        assert!(stock_headless_spec
            .args
            .contains(&"--headless=new".to_owned()));
        assert!(
            stock_headless_spec
                .args
                .contains(&"--disable-blink-features=AutomationControlled".to_owned()),
            "headless stock/CfT mode must emit --disable-blink-features=AutomationControlled"
        );

        // Forbidden automation / infobar / timer flags must NEVER appear
        for forbidden in [
            "--enable-automation",
            "--no-sandbox",
            "--disable-background-timer-throttling",
            "--disable-window-occlusion",
            "--remote-debugging-port=0",
        ] {
            assert!(
                !spec.args.iter().any(|a| a == forbidden),
                "forbidden flag '{forbidden}' must never be emitted"
            );
        }

        // Patched runtime adds native C++ fingerprint flags and NEVER emits AutomationControlled
        let mut patched_rt = stock_rt;
        patched_rt.kind = RuntimeKind::PatchedChromium;
        patched_rt.capabilities.supports_native_fingerprint_flags = true;
        patched_rt.capabilities.supports_native_webrtc_ip = true;
        patched_rt.capabilities.supports_native_window_label = true;

        let mut high_core_profile = profile.clone();
        high_core_profile.fingerprint.hardware_concurrency = 16;

        let patched_spec = build_chromium_command_spec(
            &patched_rt,
            &high_core_profile,
            &user_dir,
            9456,
            Some(51234),
            &ext_dirs,
            true,
            false,
            Some("203.0.113.42"),
            4,
        );
        assert!(patched_spec.args.contains(&"--headless=new".to_owned()));
        assert!(
            !patched_spec
                .args
                .contains(&"--disable-blink-features=AutomationControlled".to_owned()),
            "PatchedChromium must never emit --disable-blink-features=AutomationControlled"
        );
        assert!(!patched_spec
            .args
            .contains(&"--restore-last-session".to_owned()));
        assert!(patched_spec.args.contains(&"--fingerprint-noise".to_owned()));
        assert!(patched_spec
            .args
            .contains(&"--fingerprint-webrtc-ip=203.0.113.42".to_owned()));
        assert!(patched_spec
            .args
            .contains(&"--fingerprint-hardware-concurrency=4".to_owned()));
        assert!(patched_spec
            .args
            .contains(&"--aliasmode-window-label=Spec Profile".to_owned()));

        let patched_windowed_spec = build_chromium_command_spec(
            &patched_rt,
            &high_core_profile,
            &user_dir,
            9457,
            None,
            &ext_dirs,
            false,
            false,
            None,
            8,
        );
        assert!(
            !patched_windowed_spec
                .args
                .contains(&"--disable-blink-features=AutomationControlled".to_owned()),
            "windowed PatchedChromium must never emit --disable-blink-features=AutomationControlled"
        );
        assert!(patched_windowed_spec
            .args
            .contains(&"--fingerprint-hardware-concurrency=8".to_owned()));
    }

    #[tokio::test]
    async fn live_chromium_integration_signin_histogram_fingerprints_keep_open_and_proxy_relay() {
        let tmp = TempDirGuard::new("live-cft");
        let runtimes = discover_runtimes(tmp.path(), None);
        if runtimes.is_empty() {
            eprintln!("SKIPPING live Chromium test: no Chrome for Testing binary discovered");
            return;
        }
        let chosen_rt = &runtimes[0];
        eprintln!(
            "Running live Chromium integration test with {} ({})",
            chosen_rt.name, chosen_rt.executable_path
        );

        let store = Arc::new(Store::open(&tmp.path().join("antidebrowser.sqlite")).unwrap());
        store
            .save_settings(&AppSettings {
                active_runtime_id: Some(chosen_rt.id.clone()),
                data_dir: tmp.path().to_string_lossy().into_owned(),
                ..AppSettings::default()
            })
            .unwrap();
        let launcher = Launcher::new(store.clone(), tmp.path().to_path_buf());

        // --------------------------------------------------------------------
        // 1. Create two distinct profiles with different seeds, timezones, locales,
        //    hardware_concurrency, and screens.
        // --------------------------------------------------------------------
        let mut fp_a = crate::fingerprint::generate_fingerprint(
            "p_live_alpha01",
            PlatformOs::MacOs,
            136,
            8,
            Some("Asia/Tokyo"),
            Some("ja-JP"),
        );
        fp_a.hardware_concurrency = 4;
        fp_a.screen_width = 1440;
        fp_a.screen_height = 900;
        fp_a.avail_width = 1440;
        fp_a.avail_height = 875;

        let mut fp_b = crate::fingerprint::generate_fingerprint(
            "p_live_beta02",
            PlatformOs::MacOs,
            136,
            8,
            Some("Europe/Berlin"),
            Some("de-DE"),
        );
        fp_b.hardware_concurrency = 8;
        fp_b.screen_width = 1920;
        fp_b.screen_height = 1080;
        fp_b.avail_width = 1920;
        fp_b.avail_height = 1055;

        let prof_a = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_live_alpha01".to_owned()),
                    name: "Live Alpha".to_owned(),
                    fingerprint: Some(fp_a.clone()),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let prof_b = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_live_beta02".to_owned()),
                    name: "Live Beta".to_owned(),
                    fingerprint: Some(fp_b.clone()),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let launch_a = launcher
            .start_profile(
                &prof_a.id,
                LaunchOptions {
                    headless: true,
                    automation_client: true,
                    sync_geoip: false,
                },
            )
            .await
            .expect("start profile A");
        let launch_b = launcher
            .start_profile(
                &prof_b.id,
                LaunchOptions {
                    headless: true,
                    automation_client: true,
                    sync_geoip: false,
                },
            )
            .await
            .expect("start profile B");

        let port_a = launch_a.runtime.debug_port.expect("debug port A");
        let port_b = launch_b.runtime.debug_port.expect("debug port B");
        assert_ne!(port_a, port_b);

        // Verify Signin.SigninAllowed == 0 via CDP Browser.getHistograms!
        let signin_sum = get_browser_histogram_sum(port_a, "Signin.SigninAllowed")
            .await
            .expect("query Signin.SigninAllowed");
        assert_eq!(
            signin_sum.unwrap_or(0),
            0,
            "Signin.SigninAllowed histogram sum must be 0 (got {signin_sum:?})"
        );

        // Capture and attest fingerprints on both profiles!
        let (obs_a, verdict_a) = launcher
            .capture_and_attest_fingerprint(&prof_a.id)
            .await
            .expect("capture fp A");
        let (obs_b, verdict_b) = launcher
            .capture_and_attest_fingerprint(&prof_b.id)
            .await
            .expect("capture fp B");

        assert!(verdict_a.matched, "first attestation A must establish baseline and match");
        assert!(verdict_b.matched, "first attestation B must establish baseline and match");

        // Second capture on profile A must stay deterministic and match baseline!
        let (obs_a2, verdict_a2) = launcher
            .capture_and_attest_fingerprint(&prof_a.id)
            .await
            .expect("re-capture fp A");
        assert!(
            verdict_a2.matched,
            "second capture on profile A must match baseline: {:?}",
            verdict_a2.mismatches
        );
        assert_eq!(obs_a.canvas, obs_a2.canvas, "canvas hash must be deterministic");
        assert_eq!(obs_a.audio, obs_a2.audio, "audio hash must be deterministic");

        // Verify anti-detect properties across A and B
        assert_eq!(obs_a.webdriver, Some(false), "profile A webdriver must be false");
        assert_eq!(obs_b.webdriver, Some(false), "profile B webdriver must be false");
        assert!(obs_a.canvas.is_some() && obs_b.canvas.is_some());
        assert!(obs_a.audio.is_some() && obs_b.audio.is_some());
        assert_ne!(
            obs_a.canvas, obs_b.canvas,
            "different profile seeds must yield different canvas hashes"
        );
        assert_ne!(
            obs_a.audio, obs_b.audio,
            "different profile seeds must yield different audio hashes"
        );
        assert_eq!(obs_a.timezone.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(obs_b.timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(obs_a.languages, fp_a.languages);
        assert_eq!(obs_b.languages, fp_b.languages);
        assert_eq!(obs_a.hardware_concurrency, Some(4));
        assert_eq!(obs_b.hardware_concurrency, Some(8));
        assert_eq!(obs_a.screen.as_deref(), Some("1440x900"));
        assert_eq!(obs_b.screen.as_deref(), Some("1920x1080"));

        // Stop A and B cleanly
        let stop_a = launcher.stop_profile(&prof_a.id, false).await.expect("stop A");
        let stop_b = launcher.stop_profile(&prof_b.id, false).await.expect("stop B");
        assert!(stop_a.closed);
        assert!(stop_b.closed);

        // --------------------------------------------------------------------
        // 2. Verify keep_open contract + post-stop cache cleanup preserving Default/Preferences
        // --------------------------------------------------------------------
        let prof_keep = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_live_keep03".to_owned()),
                    name: "Keep Open Agent".to_owned(),
                    keep_open: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        // Requesting headless=true on keep_open still starts windowed (headless=false) and owned_by_connection=false
        let keep_launch = launcher
            .start_profile(
                &prof_keep.id,
                LaunchOptions {
                    headless: true,
                    automation_client: true,
                    sync_geoip: false,
                },
            )
            .await
            .expect("start keep_open profile");
        assert!(!keep_launch.owned_by_connection);
        assert!(keep_launch.keep_open);
        let keep_port = keep_launch.runtime.debug_port.unwrap();

        // Second start with headless=true must NOT throw ModeConflict
        let keep_reattach = launcher
            .start_profile(
                &prof_keep.id,
                LaunchOptions {
                    headless: true,
                    automation_client: true,
                    sync_geoip: false,
                },
            )
            .await
            .expect("reattach keep_open profile without mode conflict");
        assert!(keep_reattach.already_open);
        assert!(!keep_reattach.owned_by_connection);

        // Automation stop MUST leave keep_open alive!
        let auto_stop = launcher
            .stop_profile(&prof_keep.id, true)
            .await
            .expect("automation stop keep_open");
        assert!(!auto_stop.closed);
        assert!(auto_stop.kept_open);
        assert!(auto_stop.keep_open);
        assert!(
            fetch_cdp_version(keep_port, Duration::from_secs(2))
                .await
                .is_ok(),
            "keep_open browser must still be alive after automation stop"
        );

        // Seed a rebuildable cache file inside user_data_dir to verify post-stop cleanup
        let keep_dir = resolve_profile_dir(&launcher.profiles_root(), &prof_keep.id).unwrap();
        let gpu_cache_marker = keep_dir.join("Default/GPUCache/test_marker.bin");
        std::fs::create_dir_all(gpu_cache_marker.parent().unwrap()).unwrap();
        std::fs::write(&gpu_cache_marker, b"cache-data").unwrap();

        // Manual stop MUST cleanly close keep_open via Browser.close and clean caches without deleting Preferences!
        let manual_stop = launcher
            .stop_profile(&prof_keep.id, false)
            .await
            .expect("manual stop keep_open");
        assert!(manual_stop.closed);
        assert!(!manual_stop.kept_open);
        launcher.wait_for_cache_clear(&prof_keep.id).await;

        assert!(
            !keep_dir.join("Default/GPUCache").exists(),
            "post-stop cache cleanup must remove Default/GPUCache"
        );
        assert!(
            keep_dir.join("Default/Preferences").is_file(),
            "Default/Preferences must be preserved after stop and cache cleanup"
        );

        // --------------------------------------------------------------------
        // 3. Verify local Rust Proxy Relay + real Chromium with authenticated mock HTTP proxy
        // --------------------------------------------------------------------
        let auth_seen = Arc::new(AtomicBool::new(false));
        let expected_auth = format!(
            "Basic {}",
            BASE64_STANDARD.encode("relayuser:relaypass:42")
        );
        let mock_listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_cancel = CancellationToken::new();
        let mock_cancel_bg = mock_cancel.clone();
        let auth_seen_bg = auth_seen.clone();
        let expected_auth_bg = expected_auth.clone();

        let mock_server = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = mock_cancel_bg.cancelled() => break,
                    res = mock_listener.accept() => {
                        let Ok((mut sock, _)) = res else { break };
                        let auth_flag = auth_seen_bg.clone();
                        let exp_auth = expected_auth_bg.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            let Ok(n) = sock.read(&mut buf).await else { return };
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let has_auth = req.lines().any(|line| {
                                line.to_ascii_lowercase()
                                    .starts_with("proxy-authorization:")
                                    && line.contains(&exp_auth)
                            });
                            if has_auth {
                                auth_flag.store(true, Ordering::SeqCst);
                                let body = "<!doctype html><html><body>ANTIDEBROWSER_PROXY_OK_200</body></html>";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        });
                    }
                }
            }
        });

        let prof_proxy = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_live_proxy04".to_owned()),
                    name: "Proxy Relay Test".to_owned(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "127.0.0.1".to_owned(),
                        port: mock_port,
                        username: "relayuser".to_owned(),
                        password: RedactedString::new("relaypass:42"),
                    }),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let proxy_launch = launcher
            .start_profile(
                &prof_proxy.id,
                LaunchOptions {
                    headless: true,
                    automation_client: true,
                    sync_geoip: false,
                },
            )
            .await
            .expect("start proxied profile");

        let proxy_pid = proxy_launch.runtime.pid.expect("proxy chromium pid");
        let proxy_debug_port = proxy_launch.runtime.debug_port.expect("proxy debug port");
        let relay_port = proxy_launch.runtime.relay_port.expect("relay port");

        // Confirm via native macOS process inspector that proxy credentials are NOT in Chromium argv!
        #[cfg(target_os = "macos")]
        {
            let pinfo = inspect_process(proxy_pid).expect("inspect proxy chromium process");
            assert!(
                pinfo
                    .argv
                    .iter()
                    .any(|a| a == &format!("--proxy-server=http://127.0.0.1:{relay_port}")),
                "Chromium must point to local Rust relay port"
            );
            assert!(
                !pinfo
                    .argv
                    .iter()
                    .any(|a| a.contains("relayuser") || a.contains("relaypass")),
                "Proxy credentials must NEVER leak into Chromium process argv"
            );
        }

        // Navigate Chromium via CDP to an HTTP URL routed through the Rust relay -> authenticated mock proxy
        let page_text = fetch_page_body_via_cdp(
            proxy_debug_port,
            "http://proxycheck.antidebrowser.invalid/ping",
        )
        .await
        .expect("navigate through Rust proxy relay");

        assert!(
            page_text.contains("ANTIDEBROWSER_PROXY_OK_200"),
            "expected proxied body from mock HTTP proxy, got: {page_text:?}"
        );
        assert!(
            auth_seen.load(Ordering::SeqCst),
            "mock upstream HTTP proxy must receive injected Proxy-Authorization header"
        );

        let _ = launcher.stop_profile(&prof_proxy.id, false).await;
        mock_cancel.cancel();
        mock_server.abort();
    }

    async fn fetch_page_body_via_cdp(debug_port: u16, url: &str) -> Result<String, CdpError> {
        let ver = fetch_cdp_version(debug_port, Duration::from_secs(3)).await?;
        let (mut ws, _) = connect_async(&ver.web_socket_debugger_url)
            .await
            .map_err(|e| CdpError::WebSocket(e.to_string()))?;

        let mut next_id = 1u64;
        async fn rpc(
            ws: &mut tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            next_id: &mut u64,
            method: &str,
            params: Value,
            session_id: Option<&str>,
        ) -> Result<Value, CdpError> {
            let id = *next_id;
            *next_id += 1;
            let mut payload = json!({ "id": id, "method": method, "params": params });
            if let Some(s) = session_id {
                payload["sessionId"] = Value::String(s.to_owned());
            }
            ws.send(Message::Text(payload.to_string().into()))
                .await
                .map_err(|e| CdpError::WebSocket(e.to_string()))?;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                let frame = tokio::time::timeout(rem, ws.next())
                    .await
                    .map_err(|_| CdpError::Timeout(method.to_owned()))?;
                if let Some(Ok(Message::Text(txt))) = frame {
                    let v: Value = serde_json::from_str(txt.as_ref())?;
                    if v.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = v.get("error") {
                            return Err(CdpError::Protocol {
                                method: method.to_owned(),
                                message: err.to_string(),
                            });
                        }
                        return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
            }
        }

        let created = rpc(
            &mut ws,
            &mut next_id,
            "Target.createTarget",
            json!({ "url": "about:blank", "background": true }),
            None,
        )
        .await?;
        let target_id = created["targetId"].as_str().unwrap().to_owned();
        let attached = rpc(
            &mut ws,
            &mut next_id,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            None,
        )
        .await?;
        let session_id = attached["sessionId"].as_str().unwrap().to_owned();

        let _ = rpc(&mut ws, &mut next_id, "Page.enable", json!({}), Some(&session_id)).await?;
        let _ = rpc(
            &mut ws,
            &mut next_id,
            "Page.navigate",
            json!({ "url": url }),
            Some(&session_id),
        )
        .await?;

        // Poll document.body.innerText briefly until loaded
        let mut body = String::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let eval = rpc(
                &mut ws,
                &mut next_id,
                "Runtime.evaluate",
                json!({
                    "expression": "document.body ? document.body.innerText : ''",
                    "returnByValue": true
                }),
                Some(&session_id),
            )
            .await?;
            if let Some(txt) = eval.pointer("/result/value").and_then(Value::as_str) {
                if !txt.is_empty() {
                    body = txt.to_owned();
                    break;
                }
            }
        }

        let _ = rpc(
            &mut ws,
            &mut next_id,
            "Target.closeTarget",
            json!({ "targetId": target_id }),
            None,
        )
        .await;

        Ok(body)
    }

    #[test]
    fn should_auto_sync_geoip_handles_first_launch_cached_manual_loopback_and_explicit_sync() {
        use crate::models::GeoIpInfo;

        let store = Store::open_in_memory().unwrap();
        let default_opts = LaunchOptions::default();
        let explicit_opts = LaunchOptions {
            sync_geoip: true,
            ..LaunchOptions::default()
        };

        // 1. No proxy -> always false, even if explicit sync_geoip = true.
        let p_direct = store
            .create_profile(
                ProfileCreateInput {
                    name: "Direct".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert!(!should_auto_sync_geoip(&p_direct, &default_opts));
        assert!(!should_auto_sync_geoip(&p_direct, &explicit_opts));

        // 2. External proxy without last_proxy_check -> true on first launch.
        let p_external = store
            .create_profile(
                ProfileCreateInput {
                    name: "External".to_owned(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Socks5,
                        host: "de-edge.proxynode.io".to_owned(),
                        port: 1080,
                        username: "u".to_owned(),
                        password: RedactedString::new("p"),
                    }),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert!(should_auto_sync_geoip(&p_external, &default_opts));

        // 3. External proxy with saved last_proxy_check containing exit_ip + geo.timezone -> false (instant!).
        let mut p_checked = p_external.clone();
        p_checked.last_proxy_check = Some(ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".to_owned(),
            exit_ip: Some("91.64.218.73".to_owned()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(50),
            geo: Some(GeoIpInfo {
                ip: "91.64.218.73".to_owned(),
                country_code: Some("DE".to_owned()),
                country_name: Some("Germany".to_owned()),
                region: Some("Berlin".to_owned()),
                city: Some("Berlin".to_owned()),
                timezone: Some("Europe/Berlin".to_owned()),
                locale: Some("de-DE".to_owned()),
                isp: None,
                latitude: Some(52.52),
                longitude: Some(13.405),
                source: "geojs".to_owned(),
            }),
            attempts: vec![],
            checked_at: 1_700_000_000_000,
        });
        assert!(!should_auto_sync_geoip(&p_checked, &default_opts));

        // Explicit sync_geoip = true still forces sync even when already checked.
        assert!(should_auto_sync_geoip(&p_checked, &explicit_opts));

        // 4. timezone_manual = true with known exit_ip (even without geo.timezone) -> false!
        let mut p_manual = p_external.clone();
        p_manual.fingerprint.timezone_manual = true;
        p_manual.last_proxy_check = Some(ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".to_owned(),
            exit_ip: Some("91.64.218.73".to_owned()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(50),
            geo: None,
            attempts: vec![],
            checked_at: 1_700_000_000_000,
        });
        assert!(!should_auto_sync_geoip(&p_manual, &default_opts));

        // 5. Loopback proxy hosts (127.0.0.1, ::1, localhost) without explicit sync_geoip -> false;
        //    with explicit sync_geoip = true -> true.
        for host in ["127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"] {
            let mut p_loop = p_external.clone();
            p_loop.proxy.as_mut().unwrap().host = host.to_owned();
            assert!(
                !should_auto_sync_geoip(&p_loop, &default_opts),
                "loopback host {host} should not auto-sync implicitly"
            );
            assert!(
                should_auto_sync_geoip(&p_loop, &explicit_opts),
                "loopback host {host} should sync when explicitly requested"
            );
        }
    }
}
