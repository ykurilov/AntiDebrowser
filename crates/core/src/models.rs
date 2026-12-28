//! Shared domain models and security redaction types for AntiDebrowser.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

macro_rules! impl_display_as_str {
    ($($t:ty),+) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
    )+};
}

/// Secret string wrapper that always renders as `[REDACTED]` in `Debug` and `Display`.
#[derive(Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedString(String);

impl RedactedString {
    pub fn new(value: impl Into<String>) -> Self { Self(value.into()) }
    pub fn expose(&self) -> &str { &self.0 }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
}
impl Drop for RedactedString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for RedactedString {}
impl From<String> for RedactedString { fn from(v: String) -> Self { Self(v) } }
impl From<&str> for RedactedString { fn from(v: &str) -> Self { Self(v.to_owned()) } }
impl fmt::Debug for RedactedString { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[REDACTED]") } }
impl fmt::Display for RedactedString { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[REDACTED]") } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme { Http, Https, Socks5 }

impl ProxyScheme {
    pub fn as_str(&self) -> &'static str {
        match self { Self::Http => "http", Self::Https => "https", Self::Socks5 => "socks5" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxySpec {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: RedactedString,
    #[serde(default)] pub has_password: bool,
}

impl ProxySpec {
    pub fn host_port(&self) -> String {
        if !(self.host.starts_with('[') && self.host.ends_with(']')) && self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn has_auth(&self) -> bool { !self.username.is_empty() || !self.password.is_empty() || self.has_password }
    pub fn to_safe_summary(&self) -> ProxySummary {
        ProxySummary {
            scheme: self.scheme, host: self.host.clone(), port: self.port,
            has_auth: self.has_auth(), display: format!("{}://{}", self.scheme, self.host_port()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySummary {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub has_auth: bool,
    pub display: String,
}

/// Internal saved proxy record in the shared library. Intentionally NOT `Serialize`
/// so real host/port/username/password cannot accidentally leak across IPC boundaries.
#[derive(Debug, Clone, PartialEq)]
pub struct SavedProxy {
    pub id: String,
    pub name: String,
    pub spec: ProxySpec,
    pub note: String,
    pub last_check: Option<ProxyCheckResult>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl SavedProxy {
    pub fn masked_endpoint(&self) -> String {
        format!("{}://•••", self.spec.scheme)
    }

    pub fn to_view(&self, usage_count: usize) -> SavedProxyView {
        SavedProxyView {
            id: self.id.clone(),
            name: self.name.clone(),
            scheme: self.spec.scheme,
            masked_endpoint: self.masked_endpoint(),
            has_auth: self.spec.has_auth(),
            has_password: !self.spec.password.is_empty() || self.spec.has_password,
            note: self.note.clone(),
            last_check: self.last_check.clone(),
            usage_count,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    pub fn to_reveal(&self) -> SavedProxyReveal {
        SavedProxyReveal {
            id: self.id.clone(),
            scheme: self.spec.scheme,
            host: self.spec.host.clone(),
            port: self.spec.port,
            username: self.spec.username.clone(),
            has_password: !self.spec.password.is_empty() || self.spec.has_password,
        }
    }
}

/// Safe UI projection of a saved proxy for lists and selectors:
/// strictly WITHOUT `host`, `port`, `username`, or `password`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedProxyView {
    pub id: String,
    pub name: String,
    pub scheme: ProxyScheme,
    pub masked_endpoint: String,
    pub has_auth: bool,
    pub has_password: bool,
    pub note: String,
    pub last_check: Option<ProxyCheckResult>,
    pub usage_count: usize,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Explicit reveal payload for editing a saved proxy:
/// includes `host`, `port`, `username`, and `has_password`, strictly WITHOUT `password`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProxyReveal {
    pub id: String,
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub has_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProxyCreateInput {
    pub name: String,
    pub spec: ProxySpec,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedProxyUpdateInput {
    pub name: Option<String>,
    pub spec: Option<ProxySpec>,
    pub keep_existing_password: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSavedProxyResult {
    pub deleted: bool,
    pub affected_profiles: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyStatus { Working, Unstable, Failed, Unavailable }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFailureReason {
    AuthenticationFailed, PaymentRequired, ForbiddenByProxy, Timeout, DnsFailed,
    ConnectionRefused, NetworkUnreachable, TlsError, ProxyBypassed, Intermittent,
    CheckUnavailable, ConnectionFailed,
}

impl ProxyFailureReason {
    pub fn user_message_ru(&self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "Ошибка авторизации прокси: проверьте логин и пароль (HTTP 407 / SOCKS5)",
            Self::PaymentRequired => "Прокси требует оплаты или продления тарифа (HTTP 402)",
            Self::ForbiddenByProxy => "Прокси отклонил подключение: проверьте белый список IP или ограничения (HTTP 403 / SOCKS5)",
            Self::Timeout => "Превышено время ожидания ответа от прокси",
            Self::DnsFailed => "Не удалось разрешить доменное имя прокси (ошибка DNS)",
            Self::ConnectionRefused => "Прокси отклонил подключение: проверьте хост и порт",
            Self::NetworkUnreachable => "Сервер прокси недоступен по сети",
            Self::TlsError => "Ошибка TLS у HTTPS-прокси — попробуйте переключить протокол на HTTP или SOCKS5 (обычный HTTP-прокси тоже открывает HTTPS-сайты)",
            Self::ProxyBypassed => "Обнаружена утечка IP: трафик идёт мимо прокси (выходной IP совпал с прямым)",
            Self::Intermittent => "Прокси работает нестабильно: часть проверок завершилась с ошибкой",
            Self::CheckUnavailable => "Сервис проверки недоступен или отсутствует прямое подключение к интернету",
            Self::ConnectionFailed => "Не удалось установить соединение через прокси",
        }
    }
}

/// Returns `true` only for fatal proxy failures that must quarantine profile launch:
/// authentication, payment, forbidden, or IP leak (`ProxyBypassed`).
/// Transient network errors (`Timeout`, `DnsFailed`, `ConnectionFailed`, etc.) are not fatal.
pub fn is_fatal_proxy_failure(reason: Option<ProxyFailureReason>) -> bool {
    matches!(
        reason,
        Some(
            ProxyFailureReason::AuthenticationFailed
            | ProxyFailureReason::PaymentRequired
            | ProxyFailureReason::ForbiddenByProxy
            | ProxyFailureReason::ProxyBypassed
        )
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCheckAttempt {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub latency_ms: Option<u64>,
    pub failure_reason: Option<ProxyFailureReason>,
    pub http_status: Option<u16>,
    pub error_detail: Option<String>,
}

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
    #[serde(default)]
    pub udp_supported: Option<bool>,
    #[serde(default)]
    pub region_changed_from: Option<String>,
    #[serde(default)]
    pub last_known_country_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlatformOs { #[default] MacOs, Windows, Linux }

impl PlatformOs {
    pub fn host() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self { Self::MacOs => "macos", Self::Windows => "windows", Self::Linux => "linux" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcPolicy { #[default] DisableNonProxiedUdp, DefaultPublicInterfaceOnly, Disabled }

impl WebRtcPolicy {
    pub fn as_chromium_flag_value(&self) -> &'static str {
        match self {
            Self::DisableNonProxiedUdp | Self::Disabled => "disable_non_proxied_udp",
            Self::DefaultPublicInterfaceOnly => "default_public_interface_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UaChBrand {
    pub brand: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeolocationConfig {
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy: f64,
    pub manual: bool,
}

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
    #[serde(default)]
    pub screen_override: bool,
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservedFingerprint {
    pub ua: Option<String>,
    pub chrome: Option<String>,
    pub platform: Option<String>,
    pub language: Option<String>,
    pub languages: Vec<String>,
    pub timezone: Option<String>,
    pub hardware_concurrency: Option<u32>,
    pub device_memory: Option<f64>,
    pub webgl_vendor: Option<String>,
    pub webgl_renderer: Option<String>,
    pub canvas: Option<String>,
    pub audio: Option<String>,
    pub screen: Option<String>,
    pub available_screen: Option<String>,
    pub color_depth: Option<u32>,
    pub device_pixel_ratio: Option<f64>,
    pub ua_ch_platform: Option<String>,
    pub ua_ch_platform_version: Option<String>,
    pub ua_ch_brands: Vec<UaChBrand>,
    pub ua_ch_full_version_list: Vec<UaChBrand>,
    pub webrtc: Option<String>,
    pub webdriver: Option<bool>,
    pub geolocation: Option<String>,
    pub captured_at: i64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintMismatch {
    pub field: String,
    pub expected: String,
    pub observed: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintVerdict {
    pub matched: bool,
    pub mismatches: Vec<FingerprintMismatch>,
    pub checked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CloseCleanupPolicy {
    pub clear_history: bool,
    pub clear_tabs: bool,
    pub clear_cookies: bool,
    pub clear_site_storage: bool,
}

impl CloseCleanupPolicy {
    pub fn is_any_enabled(&self) -> bool {
        self.clear_history || self.clear_tabs || self.clear_cookies || self.clear_site_storage
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub serial: i64,
    pub custom_no: Option<String>,
    pub name: String,
    pub group_name: String,
    pub tags: Vec<String>,
    pub notes: String,
    #[serde(default)] pub proxy_id: Option<String>,
    pub proxy: Option<ProxySpec>,
    pub proxy_error: Option<String>,
    pub last_proxy_check: Option<ProxyCheckResult>,
    pub fingerprint: FingerprintConfig,
    pub fp_expected: Option<ObservedFingerprint>,
    pub fp_observed: Option<ObservedFingerprint>,
    pub fp_verdict: Option<FingerprintVerdict>,
    pub webrtc_policy: WebRtcPolicy,
    pub keep_open: bool,
    #[serde(default)] pub block_agent_access: bool,
    #[serde(default)] pub close_cleanup: CloseCleanupPolicy,
    pub extensions: Vec<String>,
    pub trashed_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_open_at: Option<i64>,
}

impl Profile {
    /// Returns a UI-safe clone with any proxy password cleared while preserving `has_password`.
    pub fn redacted_for_ui(&self) -> Self {
        let mut cloned = self.clone();
        if let Some(ref mut proxy) = cloned.proxy {
            proxy.has_password = !proxy.password.is_empty() || proxy.has_password;
            proxy.password = RedactedString::default();
        }
        cloned
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileCreateInput {
    #[serde(default)] pub id: Option<String>,
    #[serde(default)] pub custom_no: Option<String>,
    pub name: String,
    #[serde(default)] pub group_name: String,
    #[serde(default)] pub tags: Vec<String>,
    #[serde(default)] pub notes: String,
    #[serde(default)] pub proxy_id: Option<String>,
    #[serde(default)] pub proxy: Option<ProxySpec>,
    #[serde(default)] pub platform_os: Option<PlatformOs>,
    #[serde(default)] pub fingerprint: Option<FingerprintConfig>,
    #[serde(default)] pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)] pub keep_open: bool,
    #[serde(default)] pub block_agent_access: bool,
    #[serde(default)] pub close_cleanup: Option<CloseCleanupPolicy>,
    #[serde(default)] pub extensions: Vec<String>,
    #[serde(default)] pub last_proxy_check: Option<ProxyCheckResult>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileUpdateInput {
    pub name: Option<String>,
    pub custom_no: Option<String>,
    pub clear_custom_no: bool,
    pub group_name: Option<String>,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    pub proxy_id: Option<String>,
    pub clear_proxy_id: bool,
    pub proxy: Option<ProxySpec>,
    pub clear_proxy: bool,
    pub proxy_error: Option<String>,
    pub clear_proxy_error: bool,
    pub fingerprint: Option<FingerprintConfig>,
    pub webrtc_policy: Option<WebRtcPolicy>,
    pub keep_open: Option<bool>,
    pub block_agent_access: Option<bool>,
    pub close_cleanup: Option<CloseCleanupPolicy>,
    pub extensions: Option<Vec<String>>,
    pub last_proxy_check: Option<ProxyCheckResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneMode { #[default] SettingsOnly, WithSessionData }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    pub name: String,
    pub parent_name: Option<String>,
    pub label: String,
    pub extension_defaults: Vec<String>,
    pub created_at: i64,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileLifecycleState { #[default] Stopped, Starting, Running, Stopping, Error }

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionRecord {
    pub id: String,
    pub name: String,
    pub extension_id: String,
    pub load_dir: String,
    pub source: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind { ChromeForTesting, StockChromium, PatchedChromium }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub supports_load_extension: bool,
    pub supports_native_fingerprint_flags: bool,
    pub supports_native_webrtc_ip: bool,
    pub supports_native_window_label: bool,
    pub supports_keep_alive: bool,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference { #[default] System, Light, Dark }

/// Ordered from least strict to most strict (`Fast < Normal < Careful`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacingMode { Fast, #[default] Normal, Careful }

impl PacingMode {
    pub fn as_str(&self) -> &'static str {
        match self { Self::Fast => "fast", Self::Normal => "normal", Self::Careful => "careful" }
    }
}

impl_display_as_str!(ProxyScheme, PlatformOs, PacingMode);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainPacingRule {
    pub domain: String,
    pub mode: PacingMode,
}

fn default_pacing_mode() -> PacingMode { PacingMode::Normal }
fn default_domain_pacing_rules() -> Vec<DomainPacingRule> {
    vec![DomainPacingRule { domain: "suno.com".to_owned(), mode: PacingMode::Careful }]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacingConfig {
    #[serde(default = "default_pacing_mode")] pub default_mode: PacingMode,
    #[serde(default = "default_domain_pacing_rules")] pub domain_rules: Vec<DomainPacingRule>,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self { default_mode: default_pacing_mode(), domain_rules: default_domain_pacing_rules() }
    }
}

impl PacingConfig {
    /// Computes effective pacing mode for `page_url`; `session_override` can only slow down
    /// (never weaken) an explicit matching domain rule or the global `default_mode`.
    pub fn effective_mode_for_url(&self, page_url: Option<&str>, session_override: Option<PacingMode>) -> PacingMode {
        let matched = page_url
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .and_then(|url| {
                self.domain_rules
                    .iter()
                    .filter(|r| crate::credentials::origin_matches_pattern(url, &r.domain))
                    .map(|r| r.mode)
                    .max()
            });
        match matched {
            Some(rule_mode) => session_override.map_or(rule_mode, |ov| rule_mode.max(ov)),
            None => session_override.map_or(self.default_mode, |ov| self.default_mode.max(ov)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: ThemePreference,
    pub active_runtime_id: Option<String>,
    pub custom_chromium_path: Option<String>,
    pub auto_start_keep_open: bool,
    pub default_webrtc_policy: WebRtcPolicy,
    pub data_dir: String,
    #[serde(default)] pub default_agent_profile_id: Option<String>,
    #[serde(default)] pub pacing: PacingConfig,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System, active_runtime_id: None, custom_chromium_path: None,
            auto_start_keep_open: true, default_webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            data_dir: String::new(), default_agent_profile_id: None, pacing: PacingConfig::default(),
        }
    }
}

fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettingsPatch {
    pub theme: Option<ThemePreference>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub active_runtime_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub custom_chromium_path: Option<Option<String>>,
    pub auto_start_keep_open: Option<bool>,
    pub default_webrtc_policy: Option<WebRtcPolicy>,
    pub data_dir: Option<String>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub default_agent_profile_id: Option<Option<String>>,
    pub pacing: Option<PacingConfig>,
}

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

/// Internal credential record including redacted password. Intentionally NOT `Serialize`.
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
    pub fn to_summary(&self) -> CredentialSummary {
        CredentialSummary {
            id: self.id.clone(), profile_id: self.profile_id.clone(), label: self.label.clone(),
            origin_pattern: self.origin_pattern.clone(), username: self.username.clone(),
            notes: self.notes.clone(), created_at: self.created_at, updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialCreateInput {
    pub label: String,
    pub origin_pattern: String,
    pub username: String,
    pub password: RedactedString,
    #[serde(default)] pub notes: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CredentialUpdateInput {
    pub label: Option<String>,
    pub origin_pattern: Option<String>,
    pub username: Option<String>,
    pub password: Option<RedactedString>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialFillMode {
    #[default]
    Auto,
    UsernameOnly,
    PasswordOnly,
    Both,
}

impl CredentialFillMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::UsernameOnly => "username_only",
            Self::PasswordOnly => "password_only",
            Self::Both => "both",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "username_only" => Ok(Self::UsernameOnly),
            "password_only" => Ok(Self::PasswordOnly),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "invalid credential fill mode '{other}'; expected auto, username_only, password_only, or both"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialFillResult {
    pub filled: bool,
    pub username_filled: bool,
    pub password_filled: bool,
    pub submitted: bool,
    pub origin: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_string_proxy_spec_webrtc_and_failure_reasons() {
        let secret = RedactedString::new("s3cr3t-p@ssw0rd!");
        assert!(!secret.is_empty() && secret.expose() == "s3cr3t-p@ssw0rd!");
        assert_eq!((format!("{secret:?}").as_str(), format!("{secret}").as_str()), ("[REDACTED]", "[REDACTED]"));
        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(serde_json::from_str::<RedactedString>(&json).unwrap(), secret);
        assert!(RedactedString::default().is_empty());

        for (spec, hp, disp, auth) in [
            (ProxySpec { scheme: ProxyScheme::Http, host: "203.0.113.10".into(), port: 8080, username: "alice".into(), password: RedactedString::new("top-secret"), has_password: true }, "203.0.113.10:8080", "http://203.0.113.10:8080", true),
            (ProxySpec { scheme: ProxyScheme::Https, host: "proxy.example.com".into(), port: 8443, username: String::new(), password: RedactedString::default(), has_password: false }, "proxy.example.com:8443", "https://proxy.example.com:8443", false),
            (ProxySpec { scheme: ProxyScheme::Socks5, host: "2001:db8::1".into(), port: 1080, username: "bob".into(), password: RedactedString::new("pw"), has_password: true }, "[2001:db8::1]:1080", "socks5://[2001:db8::1]:1080", true),
            (ProxySpec { scheme: ProxyScheme::Socks5, host: "[::1]".into(), port: 1080, username: String::new(), password: RedactedString::default(), has_password: false }, "[::1]:1080", "socks5://[::1]:1080", false),
        ] {
            assert_eq!((spec.host_port().as_str(), spec.has_auth(), spec.to_safe_summary().display.as_str()), (hp, auth, disp));
            assert!(!spec.to_safe_summary().display.contains("top-secret") && !format!("{spec:?}").contains("top-secret"));
        }

        assert_eq!(WebRtcPolicy::DisableNonProxiedUdp.as_chromium_flag_value(), "disable_non_proxied_udp");
        assert_eq!(WebRtcPolicy::DefaultPublicInterfaceOnly.as_chromium_flag_value(), "default_public_interface_only");
        assert_eq!(WebRtcPolicy::Disabled.as_chromium_flag_value(), "disable_non_proxied_udp");

        for r in [
            ProxyFailureReason::AuthenticationFailed, ProxyFailureReason::PaymentRequired,
            ProxyFailureReason::ForbiddenByProxy, ProxyFailureReason::Timeout,
            ProxyFailureReason::DnsFailed, ProxyFailureReason::ConnectionRefused,
            ProxyFailureReason::NetworkUnreachable, ProxyFailureReason::TlsError,
            ProxyFailureReason::ProxyBypassed, ProxyFailureReason::Intermittent,
            ProxyFailureReason::CheckUnavailable, ProxyFailureReason::ConnectionFailed,
        ] {
            assert!(!r.user_message_ru().trim().is_empty());
            assert_eq!(serde_json::from_str::<ProxyFailureReason>(&serde_json::to_string(&r).unwrap()).unwrap(), r);
        }
        assert_eq!(
            ProxyFailureReason::TlsError.user_message_ru(),
            "Ошибка TLS у HTTPS-прокси — попробуйте переключить протокол на HTTP или SOCKS5 (обычный HTTP-прокси тоже открывает HTTPS-сайты)",
        );
    }

    #[test]
    fn profile_settings_credentials_and_pacing_round_trip() {
        let profile = Profile {
            id: "prof_01".into(), serial: 1, custom_no: Some("A-100".into()),
            name: "Main Workspace".into(), group_name: "Clients".into(),
            tags: vec!["google".into(), "warm".into()], notes: "Test notes".into(),
            proxy_id: Some("px_0123456789ab".into()),
            proxy: Some(ProxySpec { scheme: ProxyScheme::Socks5, host: "198.51.100.7".into(), port: 1080, username: "user1".into(), password: RedactedString::new("pass:with:colons"), has_password: true }),
            proxy_error: None,
            last_proxy_check: Some(ProxyCheckResult {
                status: ProxyStatus::Working, failure_reason: None, diagnostic_message: "OK".into(),
                exit_ip: Some("198.51.100.7".into()), direct_ip: Some("203.0.113.5".into()),
                rotating: false, latency_ms: Some(142),
                geo: Some(GeoIpInfo { ip: "198.51.100.7".into(), country_code: Some("DE".into()), country_name: Some("Germany".into()), region: Some("Berlin".into()), city: Some("Berlin".into()), timezone: Some("Europe/Berlin".into()), locale: Some("de-DE".into()), isp: Some("ISP".into()), latitude: Some(52.52), longitude: Some(13.405), source: "geojs".into() }),
                attempts: vec![ProxyCheckAttempt { ok: true, exit_ip: Some("198.51.100.7".into()), latency_ms: Some(142), failure_reason: None, http_status: Some(200), error_detail: None }],
                checked_at: 1_760_000_000,
                udp_supported: None,
                region_changed_from: None,
                last_known_country_code: None,
            }),
            fingerprint: FingerprintConfig {
                seed: 123_456_789, platform_os: PlatformOs::MacOs, user_agent: "Mozilla/5.0".into(),
                ua_ch_platform: "macOS".into(), ua_ch_platform_version: "15.2.0".into(),
                ua_ch_brands: vec![UaChBrand { brand: "Chromium".into(), version: "136".into() }],
                screen_width: 1920, screen_height: 1080, screen_override: false, avail_width: 1920, avail_height: 1055,
                device_pixel_ratio: 2.0, color_depth: 24, webgl_vendor: "Google Inc. (Apple)".into(),
                webgl_renderer: "ANGLE".into(), canvas_noise: true, audio_noise: true, webgl_noise: false,
                hardware_concurrency: 8, device_memory: 8, timezone: "Europe/Berlin".into(),
                timezone_manual: false, locale: "de-DE".into(), languages: vec!["de-DE".into(), "en-US".into()],
                geolocation: Some(GeolocationConfig { latitude: 52.52, longitude: 13.405, accuracy: 50.0, manual: false }),
                stealth_extension_enabled: true,
            },
            fp_expected: Some(ObservedFingerprint { platform: Some("MacIntel".into()), languages: vec!["de-DE".into()], hardware_concurrency: Some(8), device_memory: Some(8.0), screen: Some("1920x1080".into()), webdriver: Some(false), captured_at: 10, ..Default::default() }),
            fp_observed: None,
            fp_verdict: Some(FingerprintVerdict { matched: true, mismatches: vec![], checked_at: 20 }),
            webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp, keep_open: true, block_agent_access: true,
            close_cleanup: CloseCleanupPolicy { clear_history: true, ..Default::default() },
            extensions: vec!["ext_stealth".into()], trashed_at: 0, created_at: 1, updated_at: 2, last_open_at: Some(3),
        };
        let parsed: Profile = serde_json::from_str(&serde_json::to_string(&profile).unwrap()).unwrap();
        assert_eq!(parsed, profile);
        assert_eq!(parsed.proxy.as_ref().unwrap().password.expose(), "pass:with:colons");
        let redacted = profile.redacted_for_ui();
        let redacted_proxy = redacted.proxy.as_ref().unwrap();
        assert!(redacted_proxy.has_password);
        assert!(redacted_proxy.password.is_empty());
        assert!(redacted_proxy.has_auth());
        let redacted_json = serde_json::to_string(&redacted).unwrap();
        assert!(!redacted_json.contains("pass:with:colons"));
        assert!(redacted_json.contains("\"has_password\":true"));
        assert_eq!(redacted.proxy_id.as_deref(), Some("px_0123456789ab"));

        let saved_proxy = SavedProxy {
            id: "px_abcdef012345".into(),
            name: "Нидерланды — основной".into(),
            spec: ProxySpec {
                scheme: ProxyScheme::Socks5,
                host: "198.51.100.42".into(),
                port: 1080,
                username: "secret_user_nl".into(),
                password: RedactedString::new("ultra_secret_pw"),
                has_password: true,
            },
            note: "Для эфиров".into(),
            last_check: None,
            created_at: 100,
            updated_at: 200,
        };
        assert!(!format!("{saved_proxy:?}").contains("ultra_secret_pw"));
        let view = saved_proxy.to_view(3);
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains("198.51.100.42"));
        assert!(!view_json.contains("1080"));
        assert!(!view_json.contains("secret_user_nl"));
        assert!(!view_json.contains("ultra_secret_pw"));
        assert!(!view_json.contains("\"host\""));
        assert!(!view_json.contains("\"port\""));
        assert!(!view_json.contains("\"username\""));
        assert!(!view_json.contains("\"password\""));
        assert_eq!(view.masked_endpoint, "socks5://•••");
        assert_eq!(view.usage_count, 3);
        assert!(view.has_auth && view.has_password);

        let reveal = saved_proxy.to_reveal();
        let reveal_json = serde_json::to_string(&reveal).unwrap();
        assert!(reveal_json.contains("198.51.100.42"));
        assert!(reveal_json.contains("1080"));
        assert!(reveal_json.contains("secret_user_nl"));
        assert!(!reveal_json.contains("ultra_secret_pw"));
        assert!(!reveal_json.contains("\"password\""));
        assert!(reveal.has_password);

        let settings = AppSettings { theme: ThemePreference::Dark, active_runtime_id: Some("cft-136".into()), data_dir: "/tmp/app".into(), default_agent_profile_id: Some("p_abc".into()), ..Default::default() };
        assert_eq!(serde_json::from_str::<AppSettings>(&serde_json::to_string(&settings).unwrap()).unwrap(), settings);

        let cred = CredentialRecord {
            id: "c_0123456789ab".into(), profile_id: "p_abc".into(), label: "Suno".into(),
            origin_pattern: "suno.com".into(), username: "user@example.com".into(),
            password: RedactedString::new("super-secret-pw-999"), notes: "Main".into(), created_at: 1, updated_at: 2,
        };
        assert!(!format!("{cred:?}").contains("super-secret-pw-999") && format!("{cred:?}").contains("[REDACTED]"));
        let sum_json = serde_json::to_string(&cred.to_summary()).unwrap();
        assert!(!sum_json.contains("super-secret-pw-999") && !sum_json.contains("\"password\""));
        let fill_json = serde_json::to_string(&CredentialFillResult { filled: true, username_filled: true, password_filled: true, submitted: false, origin: "https://suno.com".into(), label: "Suno".into(), step: None, next_step: None }).unwrap();
        assert!(fill_json.contains("\"username_filled\":true") && !fill_json.contains("\"password\""));

        assert!(PacingMode::Fast < PacingMode::Normal && PacingMode::Normal < PacingMode::Careful);
        let default_cfg = PacingConfig::default();
        for (url, ov, exp) in [
            (Some("https://suno.com/create"), None, PacingMode::Careful),
            (Some("https://app.suno.com/me"), None, PacingMode::Careful),
            (Some("https://evil-suno.com/"), None, PacingMode::Normal),
            (Some("https://suno.com.evil.com/"), None, PacingMode::Normal),
            (Some("https://suno.com/create"), Some(PacingMode::Fast), PacingMode::Careful),
            (Some("https://app.suno.com/create"), Some(PacingMode::Normal), PacingMode::Careful),
        ] {
            assert_eq!(default_cfg.effective_mode_for_url(url, ov), exp);
        }
        let custom = PacingConfig {
            default_mode: PacingMode::Normal,
            domain_rules: vec![
                DomainPacingRule { domain: "example.com".into(), mode: PacingMode::Normal },
                DomainPacingRule { domain: "strict.example.com".into(), mode: PacingMode::Careful },
            ],
        };
        for (url, ov, exp) in [
            (Some("https://example.com/"), Some(PacingMode::Careful), PacingMode::Careful),
            (Some("https://example.com/"), Some(PacingMode::Fast), PacingMode::Normal),
            (Some("https://strict.example.com/"), None, PacingMode::Careful),
            (Some("https://other.test/"), Some(PacingMode::Fast), PacingMode::Normal),
            (None, Some(PacingMode::Careful), PacingMode::Careful),
            (Some("about:blank"), None, PacingMode::Normal),
        ] {
            assert_eq!(custom.effective_mode_for_url(url, ov), exp);
        }
        let careful_default = PacingConfig { default_mode: PacingMode::Careful, domain_rules: vec![] };
        assert_eq!(careful_default.effective_mode_for_url(Some("https://other.test/"), Some(PacingMode::Fast)), PacingMode::Careful);
        assert_eq!(careful_default.effective_mode_for_url(Some("https://other.test/"), Some(PacingMode::Normal)), PacingMode::Careful);
        assert_eq!(careful_default.effective_mode_for_url(None, Some(PacingMode::Fast)), PacingMode::Careful);
        let fast_default = PacingConfig { default_mode: PacingMode::Fast, domain_rules: vec![] };
        assert_eq!(fast_default.effective_mode_for_url(Some("https://other.test/"), Some(PacingMode::Careful)), PacingMode::Careful);
        assert_eq!(fast_default.effective_mode_for_url(Some("https://other.test/"), Some(PacingMode::Normal)), PacingMode::Normal);
        let legacy: AppSettings = serde_json::from_str(r#"{"theme":"system","active_runtime_id":null,"custom_chromium_path":null,"auto_start_keep_open":true,"default_webrtc_policy":"disable_non_proxied_udp","data_dir":"/tmp/test"}"#).unwrap();
        assert_eq!(legacy.pacing, PacingConfig::default());
    }

    #[test]
    fn audit11_is_fatal_proxy_failure_classification() {
        for fatal in [
            ProxyFailureReason::AuthenticationFailed,
            ProxyFailureReason::PaymentRequired,
            ProxyFailureReason::ForbiddenByProxy,
            ProxyFailureReason::ProxyBypassed,
        ] {
            assert!(is_fatal_proxy_failure(Some(fatal)), "{fatal:?} must be fatal");
        }
        assert!(!is_fatal_proxy_failure(None));
        for transient in [
            ProxyFailureReason::Timeout,
            ProxyFailureReason::DnsFailed,
            ProxyFailureReason::ConnectionRefused,
            ProxyFailureReason::NetworkUnreachable,
            ProxyFailureReason::TlsError,
            ProxyFailureReason::Intermittent,
            ProxyFailureReason::CheckUnavailable,
            ProxyFailureReason::ConnectionFailed,
        ] {
            assert!(!is_fatal_proxy_failure(Some(transient)), "{transient:?} must NOT be fatal");
        }
    }

    #[test]
    fn platform_os_host_matches_compile_target() {
        let host = PlatformOs::host();
        if cfg!(target_os = "macos") {
            assert_eq!(host, PlatformOs::MacOs);
        } else if cfg!(target_os = "windows") {
            assert_eq!(host, PlatformOs::Windows);
        } else {
            assert_eq!(host, PlatformOs::Linux);
        }
    }
}
