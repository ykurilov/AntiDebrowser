//! Shared domain models and security redaction types for AntiDebrowser.

use std::fmt;

use serde::{Deserialize, Serialize};

// ============================================================================
// Security: RedactedString
// ============================================================================

/// Secret string wrapper that always masks its value in `Debug` and `Display`
/// so credentials (such as proxy passwords) never leak into logs, tracing, or panics.
#[derive(Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedString(String);

impl RedactedString {
    /// Creates a new `RedactedString` from any string-like value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly exposes the underlying secret string slice.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for RedactedString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RedactedString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// ============================================================================
// Proxy & Diagnostics
// ============================================================================

/// Supported upstream proxy protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    Http,
    Https,
    Socks5,
}

impl ProxyScheme {
    /// Canonical lowercase scheme string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical upstream proxy specification with redacted password handling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxySpec {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: RedactedString,
}

impl ProxySpec {
    /// Formats `host:port`, wrapping bare IPv6 addresses in `[...]`.
    pub fn host_port(&self) -> String {
        if self.host.starts_with('[') && self.host.ends_with(']') {
            format!("{}:{}", self.host, self.port)
        } else if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns `true` when username or password is set.
    pub fn has_auth(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }

    /// Produces a credential-free summary safe for UI lists, logs, and diagnostics.
    pub fn to_safe_summary(&self) -> ProxySummary {
        ProxySummary {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            has_auth: self.has_auth(),
            display: format!("{}://{}", self.scheme, self.host_port()),
        }
    }
}

/// Safe proxy representation without username or password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySummary {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    pub display: String,
}

/// Overall health verdict of a proxy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyStatus {
    Working,
    Unstable,
    Failed,
    Unavailable,
}

/// Typed proxy failure reasons for accurate UI diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFailureReason {
    /// HTTP 407 Proxy Authentication Required / SOCKS5 auth failure.
    AuthenticationFailed,
    /// HTTP 402 Payment Required.
    PaymentRequired,
    /// HTTP 403 Forbidden / SOCKS5 REP 0x02 (ruleset denied).
    ForbiddenByProxy,
    /// Connection, handshake, or read timeout.
    Timeout,
    /// DNS resolution failure for proxy host or target.
    DnsFailed,
    /// TCP connection refused or SOCKS5 REP 0x05.
    ConnectionRefused,
    /// Network/host unreachable or SOCKS5 REP 0x03/0x04.
    NetworkUnreachable,
    /// TLS handshake or certificate error with HTTPS upstream proxy.
    TlsError,
    /// Exit IP matches host direct IP (traffic bypassed proxy).
    ProxyBypassed,
    /// Mixed successful and failed attempts.
    Intermittent,
    /// External IP check services or direct host internet are unavailable.
    CheckUnavailable,
    /// Generic connection reset, EOF, or SOCKS5 general failure.
    ConnectionFailed,
}

impl ProxyFailureReason {
    /// Human-readable Russian diagnostic message for the user interface.
    pub fn user_message_ru(&self) -> &'static str {
        match self {
            Self::AuthenticationFailed => {
                "Ошибка авторизации прокси: проверьте логин и пароль (HTTP 407 / SOCKS5)"
            }
            Self::PaymentRequired => {
                "Прокси требует оплаты или продления тарифа (HTTP 402)"
            }
            Self::ForbiddenByProxy => {
                "Прокси отклонил подключение: проверьте белый список IP или ограничения (HTTP 403 / SOCKS5)"
            }
            Self::Timeout => "Превышено время ожидания ответа от прокси",
            Self::DnsFailed => "Не удалось разрешить доменное имя прокси (ошибка DNS)",
            Self::ConnectionRefused => {
                "Прокси отклонил подключение: проверьте хост и порт"
            }
            Self::NetworkUnreachable => "Сервер прокси недоступен по сети",
            Self::TlsError => "Ошибка TLS-соединения с HTTPS-прокси",
            Self::ProxyBypassed => {
                "Обнаружена утечка IP: трафик идёт мимо прокси (выходной IP совпал с прямым)"
            }
            Self::Intermittent => {
                "Прокси работает нестабильно: часть проверок завершилась с ошибкой"
            }
            Self::CheckUnavailable => {
                "Сервис проверки недоступен или отсутствует прямое подключение к интернету"
            }
            Self::ConnectionFailed => "Не удалось установить соединение через прокси",
        }
    }
}

/// Outcome of a single probe attempt during a proxy check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCheckAttempt {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub latency_ms: Option<u64>,
    pub failure_reason: Option<ProxyFailureReason>,
    pub http_status: Option<u16>,
    pub error_detail: Option<String>,
}

/// GeoIP metadata resolved for an exit IP address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoIpInfo {
    pub ip: String,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub isp: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub source: String,
}

/// Aggregated result of a multi-attempt proxy health check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyCheckResult {
    pub status: ProxyStatus,
    pub failure_reason: Option<ProxyFailureReason>,
    pub diagnostic_message: String,
    pub exit_ip: Option<String>,
    pub direct_ip: Option<String>,
    pub rotating: bool,
    pub latency_ms: Option<u64>,
    pub geo: Option<GeoIpInfo>,
    pub attempts: Vec<ProxyCheckAttempt>,
    pub checked_at: i64,
}

// ============================================================================
// Fingerprint & WebRTC
// ============================================================================

/// Desktop operating system emulated/declared by a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlatformOs {
    #[default]
    MacOs,
    Windows,
    Linux,
}

impl PlatformOs {
    /// Canonical lowercase platform identifier (`"macos"`, `"windows"`, `"linux"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}

impl fmt::Display for PlatformOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// WebRTC IP handling policy applied to Chromium CLI flags, preferences, and MV3 privacy API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcPolicy {
    #[default]
    DisableNonProxiedUdp,
    DefaultPublicInterfaceOnly,
    Disabled,
}

impl WebRtcPolicy {
    /// Value for Chromium's `--force-webrtc-ip-handling-policy` flag and `webrtc.ip_handling_policy` pref.
    pub fn as_chromium_flag_value(&self) -> &'static str {
        match self {
            Self::DisableNonProxiedUdp => "disable_non_proxied_udp",
            Self::DefaultPublicInterfaceOnly => "default_public_interface_only",
            Self::Disabled => "disable_non_proxied_udp",
        }
    }
}

/// Single brand/version pair for User-Agent Client Hints (`Sec-CH-UA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UaChBrand {
    pub brand: String,
    pub version: String,
}

/// Geolocation override coordinates for a profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeolocationConfig {
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy: f64,
    pub manual: bool,
}

/// Immutable-by-default fingerprint specification generated when a profile is created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FingerprintConfig {
    pub seed: u32,
    pub platform_os: PlatformOs,
    pub user_agent: String,
    pub ua_ch_platform: String,
    pub ua_ch_platform_version: String,
    pub ua_ch_brands: Vec<UaChBrand>,
    pub screen_width: u32,
    pub screen_height: u32,
    pub avail_width: u32,
    pub avail_height: u32,
    pub device_pixel_ratio: f64,
    pub color_depth: u32,
    pub webgl_vendor: String,
    pub webgl_renderer: String,
    pub canvas_noise: bool,
    pub audio_noise: bool,
    pub webgl_noise: bool,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
    pub timezone: String,
    pub timezone_manual: bool,
    pub locale: String,
    pub languages: Vec<String>,
    pub geolocation: Option<GeolocationConfig>,
    pub stealth_extension_enabled: bool,
}

/// Fingerprint values observed inside an isolated Secure Context probe tab via CDP.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObservedFingerprint {
    #[serde(default)]
    pub ua: Option<String>,
    #[serde(default)]
    pub chrome: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub hardware_concurrency: Option<u32>,
    #[serde(default)]
    pub device_memory: Option<f64>,
    #[serde(default)]
    pub webgl_vendor: Option<String>,
    #[serde(default)]
    pub webgl_renderer: Option<String>,
    #[serde(default)]
    pub canvas: Option<String>,
    #[serde(default)]
    pub audio: Option<String>,
    #[serde(default)]
    pub screen: Option<String>,
    #[serde(default)]
    pub available_screen: Option<String>,
    #[serde(default)]
    pub color_depth: Option<u32>,
    #[serde(default)]
    pub device_pixel_ratio: Option<f64>,
    #[serde(default)]
    pub ua_ch_platform: Option<String>,
    #[serde(default)]
    pub ua_ch_platform_version: Option<String>,
    #[serde(default)]
    pub ua_ch_brands: Vec<UaChBrand>,
    #[serde(default)]
    pub ua_ch_full_version_list: Vec<UaChBrand>,
    #[serde(default)]
    pub webrtc: Option<String>,
    #[serde(default)]
    pub webdriver: Option<bool>,
    #[serde(default)]
    pub geolocation: Option<String>,
    #[serde(default)]
    pub captured_at: i64,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Single field discrepancy between expected and observed fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintMismatch {
    pub field: String,
    pub expected: String,
    pub observed: String,
}

/// Attestation verdict comparing expected and observed fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintVerdict {
    pub matched: bool,
    pub mismatches: Vec<FingerprintMismatch>,
    pub checked_at: i64,
}

// ============================================================================
// Profiles, Groups, Launches, Extensions, Runtimes, Settings
// ============================================================================

/// Per-profile policy controlling which browser data is deleted after a confirmed stop.
/// By default every flag is `false` so all session data is preserved.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloseCleanupPolicy {
    #[serde(default)]
    pub clear_history: bool,
    #[serde(default)]
    pub clear_tabs: bool,
    #[serde(default)]
    pub clear_cookies: bool,
    #[serde(default)]
    pub clear_site_storage: bool,
}

impl CloseCleanupPolicy {
    /// Returns `true` when at least one post-close cleanup category is enabled.
    pub fn is_any_enabled(&self) -> bool {
        self.clear_history
            || self.clear_tabs
            || self.clear_cookies
            || self.clear_site_storage
    }
}

/// Full persisted browser profile record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub serial: i64,
    pub custom_no: Option<String>,
    pub name: String,
    pub group_name: String,
    pub tags: Vec<String>,
    pub notes: String,
    pub proxy: Option<ProxySpec>,
    pub proxy_error: Option<String>,
    pub last_proxy_check: Option<ProxyCheckResult>,
    pub fingerprint: FingerprintConfig,
    pub fp_expected: Option<ObservedFingerprint>,
    pub fp_observed: Option<ObservedFingerprint>,
    pub fp_verdict: Option<FingerprintVerdict>,
    pub webrtc_policy: WebRtcPolicy,
    pub keep_open: bool,
    #[serde(default)]
    pub block_agent_access: bool,
    #[serde(default)]
    pub close_cleanup: CloseCleanupPolicy,
    pub extensions: Vec<String>,
    pub trashed_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_open_at: Option<i64>,
}

/// Input payload for creating a new profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileCreateInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub custom_no: Option<String>,
    pub name: String,
    #[serde(default)]
    pub group_name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub proxy: Option<ProxySpec>,
    #[serde(default)]
    pub platform_os: Option<PlatformOs>,
    #[serde(default)]
    pub fingerprint: Option<FingerprintConfig>,
    #[serde(default)]
    pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)]
    pub keep_open: bool,
    #[serde(default)]
    pub block_agent_access: bool,
    #[serde(default)]
    pub close_cleanup: Option<CloseCleanupPolicy>,
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Proxy check result already performed for `proxy` (saved atomically with the new profile).
    #[serde(default)]
    pub last_proxy_check: Option<ProxyCheckResult>,
}

/// Partial update payload for editing an existing profile over Tauri IPC.
/// Explicit `clear_*` flags avoid ambiguous `null` vs omitted JSON fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileUpdateInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub custom_no: Option<String>,
    #[serde(default)]
    pub clear_custom_no: bool,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub proxy: Option<ProxySpec>,
    #[serde(default)]
    pub clear_proxy: bool,
    #[serde(default)]
    pub proxy_error: Option<String>,
    #[serde(default)]
    pub clear_proxy_error: bool,
    #[serde(default)]
    pub fingerprint: Option<FingerprintConfig>,
    #[serde(default)]
    pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)]
    pub keep_open: Option<bool>,
    #[serde(default)]
    pub block_agent_access: Option<bool>,
    #[serde(default)]
    pub close_cleanup: Option<CloseCleanupPolicy>,
    #[serde(default)]
    pub extensions: Option<Vec<String>>,
    /// Proxy check result for the resulting proxy; saved after proxy changes in the same transaction.
    #[serde(default)]
    pub last_proxy_check: Option<ProxyCheckResult>,
}

/// Mode used when cloning a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneMode {
    #[default]
    SettingsOnly,
    WithSessionData,
}

/// Hierarchical profile folder / group record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    pub name: String,
    pub parent_name: Option<String>,
    pub label: String,
    pub extension_defaults: Vec<String>,
    pub created_at: i64,
}

/// Persisted active or provisional launch record for a running Chromium instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchRecord {
    pub profile_id: String,
    pub pid: u32,
    pub debug_port: u16,
    pub relay_port: Option<u16>,
    pub ws_url: String,
    pub started_at: i64,
    pub binary_path: String,
    pub binary_sha256: String,
    pub user_data_dir: String,
    pub persona_digest: String,
    pub persona_json: String,
    pub headless: bool,
}

/// Lifecycle state of a profile's browser process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileLifecycleState {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

/// Runtime status view sent to the UI for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRuntimeView {
    pub profile_id: String,
    pub state: ProfileLifecycleState,
    pub pid: Option<u32>,
    pub debug_port: Option<u16>,
    pub relay_port: Option<u16>,
    pub needs_restart: bool,
    pub keep_open: bool,
    pub started_at: Option<i64>,
    pub error: Option<String>,
}

/// Installed Chromium extension metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionRecord {
    pub id: String,
    pub name: String,
    pub extension_id: String,
    pub load_dir: String,
    pub source: String,
    pub created_at: i64,
}

/// Supported Chromium engine flavors (strictly Chromium-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    ChromeForTesting,
    StockChromium,
    PatchedChromium,
}

/// Feature matrix declaring what a Chromium runtime natively supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub supports_load_extension: bool,
    pub supports_native_fingerprint_flags: bool,
    pub supports_native_webrtc_ip: bool,
    pub supports_native_window_label: bool,
    pub supports_keep_alive: bool,
}

/// Registered Chromium runtime binary description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: RuntimeKind,
    pub executable_path: String,
    pub sha256: Option<String>,
    pub capabilities: RuntimeCapabilities,
    pub managed: bool,
    pub installed: bool,
}

/// Application color theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

/// Human-like action pacing mode for MCP browser automation.
///
/// Ordered from least strict to most strict (`Fast < Normal < Careful`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacingMode {
    Fast,
    Normal,
    Careful,
}

impl Default for PacingMode {
    fn default() -> Self {
        Self::Normal
    }
}

impl PacingMode {
    /// Canonical lowercase snake_case string (`"fast"`, `"normal"`, `"careful"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Normal => "normal",
            Self::Careful => "careful",
        }
    }
}

impl fmt::Display for PacingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-domain pacing rule applied to matching hosts and their subdomains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainPacingRule {
    pub domain: String,
    pub mode: PacingMode,
}

fn default_pacing_mode() -> PacingMode {
    PacingMode::Normal
}

fn default_domain_pacing_rules() -> Vec<DomainPacingRule> {
    vec![DomainPacingRule {
        domain: "suno.com".to_owned(),
        mode: PacingMode::Careful,
    }]
}

/// Global and per-domain pacing configuration for agent browser actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacingConfig {
    #[serde(default = "default_pacing_mode")]
    pub default_mode: PacingMode,
    #[serde(default = "default_domain_pacing_rules")]
    pub domain_rules: Vec<DomainPacingRule>,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            default_mode: default_pacing_mode(),
            domain_rules: default_domain_pacing_rules(),
        }
    }
}

impl PacingConfig {
    /// Computes the effective pacing mode for `page_url` given an optional `session_override`.
    ///
    /// Security rule:
    /// - Domain rules are matched via [`crate::credentials::origin_matches_pattern`] (exact host or
    ///   proper subdomain; lookalikes such as `evil-suno.com` never match `suno.com`).
    /// - If multiple domain rules match, the strictest one (`max`) applies.
    /// - If an explicit domain rule matches (`rule_mode`), `session_override` may ONLY slow down
    ///   (`rule_mode.max(override_mode)`) and can NEVER speed up weaker than `rule_mode`.
    /// - If no domain rule matches, `session_override.unwrap_or(self.default_mode)` is used.
    pub fn effective_mode_for_url(
        &self,
        page_url: Option<&str>,
        session_override: Option<PacingMode>,
    ) -> PacingMode {
        let matched_rule_mode = page_url
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .and_then(|url| {
                self.domain_rules
                    .iter()
                    .filter(|rule| crate::credentials::origin_matches_pattern(url, &rule.domain))
                    .map(|rule| rule.mode)
                    .max()
            });

        match matched_rule_mode {
            Some(rule_mode) => match session_override {
                Some(override_mode) => rule_mode.max(override_mode),
                None => rule_mode,
            },
            None => session_override.unwrap_or(self.default_mode),
        }
    }
}

/// Global AntiDebrowser application settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: ThemePreference,
    pub active_runtime_id: Option<String>,
    pub custom_chromium_path: Option<String>,
    pub auto_start_keep_open: bool,
    pub default_webrtc_policy: WebRtcPolicy,
    pub data_dir: String,
    #[serde(default)]
    pub default_agent_profile_id: Option<String>,
    #[serde(default)]
    pub pacing: PacingConfig,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System,
            active_runtime_id: None,
            custom_chromium_path: None,
            auto_start_keep_open: true,
            default_webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            data_dir: String::new(),
            default_agent_profile_id: None,
            pacing: PacingConfig::default(),
        }
    }
}

// ============================================================================
// Profile Credentials (password never exposed to agents / Local API / MCP)
// ============================================================================

/// Safe metadata summary of a saved profile credential (strictly WITHOUT password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub id: String,
    pub profile_id: String,
    pub label: String,
    pub origin_pattern: String,
    pub username: String,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Internal core credential record including the redacted password.
///
/// Intentionally does NOT implement `Serialize` so it can never be accidentally
/// serialized into MCP, LocalApi, or Tauri responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    pub id: String,
    pub profile_id: String,
    pub label: String,
    pub origin_pattern: String,
    pub username: String,
    pub password: RedactedString,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl CredentialRecord {
    /// Projects this internal record into a password-free [`CredentialSummary`].
    pub fn to_summary(&self) -> CredentialSummary {
        CredentialSummary {
            id: self.id.clone(),
            profile_id: self.profile_id.clone(),
            label: self.label.clone(),
            origin_pattern: self.origin_pattern.clone(),
            username: self.username.clone(),
            notes: self.notes.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Input payload for creating a saved credential on a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialCreateInput {
    pub label: String,
    pub origin_pattern: String,
    pub username: String,
    pub password: RedactedString,
    #[serde(default)]
    pub notes: String,
}

/// Partial update payload for editing a saved credential.
/// When `password` is `None` or empty, the existing password is preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialUpdateInput {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub origin_pattern: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<RedactedString>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Safe outcome of a direct CDP credential autofill operation (strictly WITHOUT password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialFillResult {
    pub filled: bool,
    pub username_filled: bool,
    pub password_filled: bool,
    pub submitted: bool,
    pub origin: String,
    pub label: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_string_masks_debug_and_display_but_preserves_expose_and_serde() {
        let secret = RedactedString::new("s3cr3t-p@ssw0rd!");
        assert!(!secret.is_empty());
        assert_eq!(secret.expose(), "s3cr3t-p@ssw0rd!");

        let debug_output = format!("{secret:?}");
        let display_output = format!("{secret}");
        assert_eq!(debug_output, "[REDACTED]");
        assert_eq!(display_output, "[REDACTED]");
        assert!(!debug_output.contains("s3cr3t"));
        assert!(!display_output.contains("s3cr3t"));

        let json = serde_json::to_string(&secret).expect("serialize RedactedString");
        assert_eq!(json, "\"s3cr3t-p@ssw0rd!\"");
        let parsed: RedactedString =
            serde_json::from_str(&json).expect("deserialize RedactedString");
        assert_eq!(parsed, secret);
        assert_eq!(parsed.expose(), "s3cr3t-p@ssw0rd!");

        let empty = RedactedString::default();
        assert!(empty.is_empty());
        assert_eq!(format!("{empty:?}"), "[REDACTED]");
        assert_eq!(format!("{empty}"), "[REDACTED]");
    }

    #[test]
    fn proxy_spec_host_port_and_safe_summary_handle_ipv4_domain_and_ipv6() {
        let ipv4 = ProxySpec {
            scheme: ProxyScheme::Http,
            host: "203.0.113.10".to_string(),
            port: 8080,
            username: "alice".to_string(),
            password: RedactedString::new("top-secret"),
        };
        assert_eq!(ipv4.host_port(), "203.0.113.10:8080");
        assert!(ipv4.has_auth());
        let summary = ipv4.to_safe_summary();
        assert_eq!(summary.display, "http://203.0.113.10:8080");
        assert!(summary.has_auth);
        assert!(!summary.display.contains("alice"));
        assert!(!summary.display.contains("top-secret"));
        assert!(!format!("{ipv4:?}").contains("top-secret"));

        let domain = ProxySpec {
            scheme: ProxyScheme::Https,
            host: "proxy.example.com".to_string(),
            port: 8443,
            username: String::new(),
            password: RedactedString::default(),
        };
        assert_eq!(domain.host_port(), "proxy.example.com:8443");
        assert!(!domain.has_auth());
        assert_eq!(domain.to_safe_summary().display, "https://proxy.example.com:8443");

        let ipv6_bare = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "2001:db8::1".to_string(),
            port: 1080,
            username: "bob".to_string(),
            password: RedactedString::new("pw"),
        };
        assert_eq!(ipv6_bare.host_port(), "[2001:db8::1]:1080");
        assert_eq!(ipv6_bare.to_safe_summary().display, "socks5://[2001:db8::1]:1080");

        let ipv6_bracketed = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "[::1]".to_string(),
            port: 1080,
            username: String::new(),
            password: RedactedString::default(),
        };
        assert_eq!(ipv6_bracketed.host_port(), "[::1]:1080");
    }

    #[test]
    fn webrtc_policy_and_proxy_failure_reason_mappings_work() {
        assert_eq!(
            WebRtcPolicy::DisableNonProxiedUdp.as_chromium_flag_value(),
            "disable_non_proxied_udp"
        );
        assert_eq!(
            WebRtcPolicy::DefaultPublicInterfaceOnly.as_chromium_flag_value(),
            "default_public_interface_only"
        );
        assert_eq!(
            WebRtcPolicy::Disabled.as_chromium_flag_value(),
            "disable_non_proxied_udp"
        );

        let all_reasons = [
            ProxyFailureReason::AuthenticationFailed,
            ProxyFailureReason::PaymentRequired,
            ProxyFailureReason::ForbiddenByProxy,
            ProxyFailureReason::Timeout,
            ProxyFailureReason::DnsFailed,
            ProxyFailureReason::ConnectionRefused,
            ProxyFailureReason::NetworkUnreachable,
            ProxyFailureReason::TlsError,
            ProxyFailureReason::ProxyBypassed,
            ProxyFailureReason::Intermittent,
            ProxyFailureReason::CheckUnavailable,
            ProxyFailureReason::ConnectionFailed,
        ];

        for reason in all_reasons {
            let msg = reason.user_message_ru();
            assert!(!msg.trim().is_empty(), "empty message for {reason:?}");
            let serialized = serde_json::to_string(&reason).expect("serialize reason");
            let roundtrip: ProxyFailureReason =
                serde_json::from_str(&serialized).expect("deserialize reason");
            assert_eq!(roundtrip, reason);
        }
    }

    #[test]
    fn profile_and_app_settings_json_round_trip() {
        let profile = Profile {
            id: "prof_01".to_string(),
            serial: 1,
            custom_no: Some("A-100".to_string()),
            name: "Main Workspace".to_string(),
            group_name: "Clients".to_string(),
            tags: vec!["google".to_string(), "warm".to_string()],
            notes: "Test notes".to_string(),
            proxy: Some(ProxySpec {
                scheme: ProxyScheme::Socks5,
                host: "198.51.100.7".to_string(),
                port: 1080,
                username: "user1".to_string(),
                password: RedactedString::new("pass:with:colons"),
            }),
            proxy_error: None,
            last_proxy_check: Some(ProxyCheckResult {
                status: ProxyStatus::Working,
                failure_reason: None,
                diagnostic_message: "OK".to_string(),
                exit_ip: Some("198.51.100.7".to_string()),
                direct_ip: Some("203.0.113.5".to_string()),
                rotating: false,
                latency_ms: Some(142),
                geo: Some(GeoIpInfo {
                    ip: "198.51.100.7".to_string(),
                    country_code: Some("DE".to_string()),
                    country_name: Some("Germany".to_string()),
                    region: Some("Berlin".to_string()),
                    city: Some("Berlin".to_string()),
                    timezone: Some("Europe/Berlin".to_string()),
                    locale: Some("de-DE".to_string()),
                    isp: Some("Example ISP".to_string()),
                    latitude: Some(52.52),
                    longitude: Some(13.405),
                    source: "geojs".to_string(),
                }),
                attempts: vec![ProxyCheckAttempt {
                    ok: true,
                    exit_ip: Some("198.51.100.7".to_string()),
                    latency_ms: Some(142),
                    failure_reason: None,
                    http_status: Some(200),
                    error_detail: None,
                }],
                checked_at: 1_760_000_000,
            }),
            fingerprint: FingerprintConfig {
                seed: 123_456_789,
                platform_os: PlatformOs::MacOs,
                user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)".to_string(),
                ua_ch_platform: "macOS".to_string(),
                ua_ch_platform_version: "15.2.0".to_string(),
                ua_ch_brands: vec![UaChBrand {
                    brand: "Chromium".to_string(),
                    version: "136".to_string(),
                }],
                screen_width: 1920,
                screen_height: 1080,
                avail_width: 1920,
                avail_height: 1055,
                device_pixel_ratio: 2.0,
                color_depth: 24,
                webgl_vendor: "Google Inc. (Apple)".to_string(),
                webgl_renderer: "ANGLE (Apple, Apple M2, OpenGL 4.1)".to_string(),
                canvas_noise: true,
                audio_noise: true,
                webgl_noise: false,
                hardware_concurrency: 8,
                device_memory: 8,
                timezone: "Europe/Berlin".to_string(),
                timezone_manual: false,
                locale: "de-DE".to_string(),
                languages: vec!["de-DE".to_string(), "en-US".to_string()],
                geolocation: Some(GeolocationConfig {
                    latitude: 52.52,
                    longitude: 13.405,
                    accuracy: 50.0,
                    manual: false,
                }),
                stealth_extension_enabled: true,
            },
            fp_expected: Some(ObservedFingerprint {
                platform: Some("MacIntel".to_string()),
                languages: vec!["de-DE".to_string(), "en-US".to_string()],
                hardware_concurrency: Some(8),
                device_memory: Some(8.0),
                screen: Some("1920x1080".to_string()),
                webdriver: Some(false),
                captured_at: 1_760_000_010,
                ..Default::default()
            }),
            fp_observed: None,
            fp_verdict: Some(FingerprintVerdict {
                matched: true,
                mismatches: vec![],
                checked_at: 1_760_000_020,
            }),
            webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            keep_open: true,
            block_agent_access: true,
            close_cleanup: CloseCleanupPolicy {
                clear_history: true,
                clear_tabs: false,
                clear_cookies: false,
                clear_site_storage: false,
            },
            extensions: vec!["ext_stealth".to_string()],
            trashed_at: 0,
            created_at: 1_760_000_000,
            updated_at: 1_760_000_020,
            last_open_at: Some(1_760_000_015),
        };

        let profile_json = serde_json::to_string(&profile).expect("serialize Profile");
        let parsed_profile: Profile =
            serde_json::from_str(&profile_json).expect("deserialize Profile");
        assert_eq!(parsed_profile, profile);
        assert_eq!(
            parsed_profile.proxy.as_ref().unwrap().password.expose(),
            "pass:with:colons"
        );

        let settings = AppSettings {
            theme: ThemePreference::Dark,
            active_runtime_id: Some("cft-136".to_string()),
            custom_chromium_path: None,
            auto_start_keep_open: true,
            default_webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly,
            data_dir: "/Users/test/Library/Application Support/com.antidebrowser.desktop"
                .to_string(),
            default_agent_profile_id: Some("p_abc123def456".to_string()),
            pacing: PacingConfig::default(),
        };

        let settings_json = serde_json::to_string(&settings).expect("serialize AppSettings");
        let parsed_settings: AppSettings =
            serde_json::from_str(&settings_json).expect("deserialize AppSettings");
        assert_eq!(parsed_settings, settings);

        // CredentialRecord masks password in Debug and projects cleanly to CredentialSummary.
        let cred = CredentialRecord {
            id: "c_0123456789ab".to_string(),
            profile_id: "p_abc123def456".to_string(),
            label: "Suno".to_string(),
            origin_pattern: "suno.com".to_string(),
            username: "user@example.com".to_string(),
            password: RedactedString::new("super-secret-pw-999"),
            notes: "Main account".to_string(),
            created_at: 100,
            updated_at: 200,
        };
        let debug_str = format!("{cred:?}");
        assert!(!debug_str.contains("super-secret-pw-999"));
        assert!(debug_str.contains("[REDACTED]"));

        let summary_json = serde_json::to_string(&cred.to_summary()).expect("serialize summary");
        assert!(!summary_json.contains("super-secret-pw-999"));
        assert!(!summary_json.contains("\"password\""));
        assert!(summary_json.contains("\"origin_pattern\":\"suno.com\""));

        let fill_result = CredentialFillResult {
            filled: true,
            username_filled: true,
            password_filled: true,
            submitted: false,
            origin: "https://suno.com".to_string(),
            label: "Suno".to_string(),
        };
        let fill_json = serde_json::to_string(&fill_result).expect("serialize fill result");
        assert!(fill_json.contains("\"username_filled\":true"));
        assert!(fill_json.contains("\"password_filled\":true"));
        assert!(!fill_json.contains("password\""));
    }

    #[test]
    fn pacing_config_ordering_defaults_and_security_precedence() {
        assert!(PacingMode::Fast < PacingMode::Normal);
        assert!(PacingMode::Normal < PacingMode::Careful);

        let default_cfg = PacingConfig::default();
        assert_eq!(default_cfg.default_mode, PacingMode::Normal);
        assert_eq!(
            default_cfg.domain_rules,
            vec![DomainPacingRule {
                domain: "suno.com".to_owned(),
                mode: PacingMode::Careful,
            }]
        );

        // Domain rule matches root & subdomains, never lookalikes.
        assert_eq!(
            default_cfg.effective_mode_for_url(Some("https://suno.com/create"), None),
            PacingMode::Careful
        );
        assert_eq!(
            default_cfg.effective_mode_for_url(Some("https://app.suno.com/me"), None),
            PacingMode::Careful
        );
        assert_eq!(
            default_cfg.effective_mode_for_url(Some("https://evil-suno.com/"), None),
            PacingMode::Normal
        );
        assert_eq!(
            default_cfg.effective_mode_for_url(Some("https://suno.com.evil.com/"), None),
            PacingMode::Normal
        );

        // Security invariant: session override can NEVER speed up past a domain rule.
        assert_eq!(
            default_cfg
                .effective_mode_for_url(Some("https://suno.com/create"), Some(PacingMode::Fast)),
            PacingMode::Careful
        );
        assert_eq!(
            default_cfg.effective_mode_for_url(
                Some("https://app.suno.com/create"),
                Some(PacingMode::Normal)
            ),
            PacingMode::Careful
        );

        // Session override CAN slow down a less strict domain rule and overrides default_mode when unmatched.
        let custom_cfg = PacingConfig {
            default_mode: PacingMode::Normal,
            domain_rules: vec![
                DomainPacingRule {
                    domain: "example.com".to_owned(),
                    mode: PacingMode::Normal,
                },
                DomainPacingRule {
                    domain: "strict.example.com".to_owned(),
                    mode: PacingMode::Careful,
                },
            ],
        };
        assert_eq!(
            custom_cfg.effective_mode_for_url(
                Some("https://example.com/"),
                Some(PacingMode::Careful)
            ),
            PacingMode::Careful
        );
        assert_eq!(
            custom_cfg
                .effective_mode_for_url(Some("https://example.com/"), Some(PacingMode::Fast)),
            PacingMode::Normal
        );
        // Multiple matched rules -> strictest (max).
        assert_eq!(
            custom_cfg.effective_mode_for_url(Some("https://strict.example.com/"), None),
            PacingMode::Careful
        );
        // Unmatched URL -> session_override wins over default_mode.
        assert_eq!(
            custom_cfg
                .effective_mode_for_url(Some("https://other.test/"), Some(PacingMode::Fast)),
            PacingMode::Fast
        );
        assert_eq!(
            custom_cfg.effective_mode_for_url(None, Some(PacingMode::Careful)),
            PacingMode::Careful
        );
        assert_eq!(
            custom_cfg.effective_mode_for_url(Some("about:blank"), None),
            PacingMode::Normal
        );

        // Legacy AppSettings JSON without `pacing` deserializes with PacingConfig::default().
        let legacy_json = r#"{
            "theme": "system",
            "active_runtime_id": null,
            "custom_chromium_path": null,
            "auto_start_keep_open": true,
            "default_webrtc_policy": "disable_non_proxied_udp",
            "data_dir": "/tmp/test"
        }"#;
        let parsed: AppSettings = serde_json::from_str(legacy_json).expect("legacy AppSettings");
        assert_eq!(parsed.pacing, PacingConfig::default());
    }
}
