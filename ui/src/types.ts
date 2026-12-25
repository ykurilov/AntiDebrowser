// 1-to-1 TypeScript mirror of crates/core/src/models.rs and related IPC payloads.

export type ProxyScheme = "http" | "https" | "socks5";
export type ProxyStatus = "working" | "unstable" | "failed" | "unavailable";
export type PlatformOs = "macos" | "windows" | "linux";
export type WebRtcPolicy = "disable_non_proxied_udp" | "default_public_interface_only" | "disabled";
export type CloneMode = "settings_only" | "with_session_data";
export type BackupKind = "auto" | "manual" | "pre_restore";

export interface ProfileBackupInfo {
  id: string;
  profile_id: string;
  kind: BackupKind;
  note: string;
  created_at: number;
  size_bytes: number;
  files_count: number;
  has_cookies: boolean;
  has_logins: boolean;
  has_sessions: boolean;
  skipped_paths?: string[];
}

export interface RestoreBackupResult {
  restored_backup_id: string;
  safety_backup_id: string | null;
  stopped_running_profile: boolean;
}
export type ProfileLifecycleState = "stopped" | "starting" | "running" | "stopping" | "error";
export type RuntimeKind = "chrome_for_testing" | "stock_chromium" | "patched_chromium";
export type ThemePreference = "system" | "light" | "dark";
export type PacingMode = "fast" | "normal" | "careful";
export type McpClientId = "claude" | "codex" | "antigravity";

export type ProxyFailureReason =
  | "authentication_failed" | "payment_required" | "forbidden_by_proxy"
  | "timeout" | "dns_failed" | "connection_refused" | "network_unreachable"
  | "tls_error" | "proxy_bypassed" | "intermittent" | "check_unavailable" | "connection_failed";

export interface ProxySpec {
  scheme: ProxyScheme; host: string; port: number; username: string; password?: string | null;
  has_password?: boolean;
}

export interface ProxySummary {
  scheme: ProxyScheme; host: string; port: number; has_auth: boolean; display: string;
}

export interface SavedProxyView {
  id: string;
  name: string;
  scheme: ProxyScheme;
  masked_endpoint: string;
  has_auth: boolean;
  has_password: boolean;
  note: string;
  last_check: ProxyCheckResult | null;
  usage_count: number;
  created_at: number;
  updated_at: number;
}

export interface SavedProxyReveal {
  id: string;
  scheme: ProxyScheme;
  host: string;
  port: number;
  username: string;
  has_password: boolean;
}

export interface SavedProxyCreateInput {
  name: string;
  proxy_input?: string | null;
  default_scheme?: ProxyScheme | null;
  spec?: ProxySpec | null;
  scheme?: ProxyScheme | null;
  host?: string | null;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  note?: string;
}

export interface SavedProxyUpdateInput {
  name?: string | null;
  proxy_input?: string | null;
  default_scheme?: ProxyScheme | null;
  spec?: ProxySpec | null;
  scheme?: ProxyScheme | null;
  host?: string | null;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  keep_existing_password?: boolean;
  note?: string | null;
}

export interface DeleteSavedProxyResult {
  deleted: boolean;
  affected_profiles: number;
}

export interface ProxyCheckAttempt {
  ok: boolean; exit_ip: string | null; latency_ms: number | null;
  failure_reason: ProxyFailureReason | null; http_status: number | null; error_detail: string | null;
}

export interface GeoIpInfo {
  ip: string; country_code: string | null; country_name: string | null;
  region: string | null; city: string | null; timezone: string | null;
  locale: string | null; isp: string | null;
  latitude: number | null; longitude: number | null; source: string;
}

export interface ProxyCheckResult {
  status: ProxyStatus; failure_reason: ProxyFailureReason | null; diagnostic_message: string;
  exit_ip: string | null; direct_ip: string | null; rotating: boolean;
  latency_ms: number | null; geo: GeoIpInfo | null;
  attempts: ProxyCheckAttempt[]; checked_at: number;
  udp_supported?: boolean | null;
  region_changed_from?: string | null;
}

export interface ProxyCheckCommandResponse extends ProxyCheckResult {
  persisted: boolean;
}

export interface UaChBrand { brand: string; version: string; }
export interface GeolocationConfig { latitude: number; longitude: number; accuracy: number; manual: boolean; }

export interface FingerprintConfig {
  seed: number; platform_os: PlatformOs; user_agent: string;
  ua_ch_platform: string; ua_ch_platform_version: string; ua_ch_brands: UaChBrand[];
  screen_width: number; screen_height: number; screen_override?: boolean; avail_width: number; avail_height: number;
  device_pixel_ratio: number; color_depth: number;
  webgl_vendor: string; webgl_renderer: string;
  canvas_noise: boolean; audio_noise: boolean; webgl_noise: boolean;
  hardware_concurrency: number; device_memory: number;
  timezone: string; timezone_manual: boolean; locale: string; languages: string[];
  geolocation: GeolocationConfig | null; stealth_extension_enabled: boolean;
}

export interface ObservedFingerprint {
  ua: string | null; chrome: string | null; platform: string | null;
  language: string | null; languages: string[]; timezone: string | null;
  hardware_concurrency: number | null; device_memory: number | null;
  webgl_vendor: string | null; webgl_renderer: string | null;
  canvas: string | null; audio: string | null;
  screen: string | null; available_screen: string | null;
  color_depth: number | null; device_pixel_ratio: number | null;
  ua_ch_platform: string | null; ua_ch_platform_version: string | null;
  ua_ch_brands: UaChBrand[]; ua_ch_full_version_list: UaChBrand[];
  webrtc: string | null; webdriver: boolean | null; geolocation: string | null;
  captured_at: number; errors: string[];
}

export interface FingerprintMismatch { field: string; expected: string; observed: string; }
export interface FingerprintVerdict { matched: boolean; mismatches: FingerprintMismatch[]; checked_at: number; }

export interface CloseCleanupPolicy {
  clear_history: boolean; clear_tabs: boolean; clear_cookies: boolean; clear_site_storage: boolean;
}

export interface Profile {
  id: string; serial: number; custom_no: string | null;
  name: string; group_name: string; tags: string[]; notes: string;
  proxy_id?: string | null;
  proxy: ProxySpec | null; proxy_error: string | null; last_proxy_check: ProxyCheckResult | null;
  fingerprint: FingerprintConfig;
  fp_expected: ObservedFingerprint | null; fp_observed: ObservedFingerprint | null; fp_verdict: FingerprintVerdict | null;
  webrtc_policy: WebRtcPolicy; keep_open: boolean; block_agent_access: boolean;
  close_cleanup: CloseCleanupPolicy; extensions: string[];
  trashed_at: number; created_at: number; updated_at: number; last_open_at: number | null;
}

export interface ProfileCreateInput {
  id?: string | null; custom_no?: string | null; name: string;
  group_name?: string; tags?: string[]; notes?: string;
  proxy_id?: string | null;
  proxy?: ProxySpec | null; last_proxy_check?: ProxyCheckResult | null;
  platform_os?: PlatformOs | null; fingerprint?: FingerprintConfig | null;
  webrtc_policy?: WebRtcPolicy | null; keep_open?: boolean; block_agent_access?: boolean;
  close_cleanup?: CloseCleanupPolicy | null; extensions?: string[];
}

export interface ProfileUpdateInput {
  name?: string | null; custom_no?: string | null; clear_custom_no?: boolean;
  group_name?: string | null; tags?: string[] | null; notes?: string | null;
  proxy_id?: string | null; clear_proxy_id?: boolean;
  proxy?: ProxySpec | null; clear_proxy?: boolean; last_proxy_check?: ProxyCheckResult | null;
  proxy_error?: string | null; clear_proxy_error?: boolean;
  fingerprint?: FingerprintConfig | null; webrtc_policy?: WebRtcPolicy | null;
  keep_open?: boolean | null; block_agent_access?: boolean | null;
  close_cleanup?: CloseCleanupPolicy | null; extensions?: string[] | null;
}

export interface ProfileListFilter {
  query?: string | null; group_name?: string | null; tag?: string | null;
  keep_open_only?: boolean; trashed_only?: boolean; include_trashed?: boolean;
}

export interface GroupRecord {
  name: string; parent_name: string | null; label: string; extension_defaults: string[]; created_at: number;
}

export interface ProfileRuntimeView {
  profile_id: string; state: ProfileLifecycleState;
  pid: number | null; debug_port: number | null; relay_port: number | null;
  needs_restart: boolean; keep_open: boolean; started_at: number | null; error: string | null;
}

export interface LaunchOutcome {
  runtime: ProfileRuntimeView; already_open: boolean; owned_by_connection: boolean;
  keep_open: boolean; warning: string | null;
}

export interface ExtensionRecord {
  id: string; name: string; extension_id: string; load_dir: string; source: string; created_at: number;
}

export interface RuntimeCapabilities {
  supports_load_extension: boolean; supports_native_fingerprint_flags: boolean;
  supports_native_webrtc_ip: boolean; supports_native_window_label: boolean; supports_keep_alive: boolean;
}

export interface RuntimeInfo {
  id: string; name: string; version: string; kind: RuntimeKind; executable_path: string;
  sha256: string | null; capabilities: RuntimeCapabilities; managed: boolean; installed: boolean;
}

export interface RuntimeDownloadProgress {
  runtime_id: string; downloaded_bytes: number; total_bytes: number | null; stage: string;
}

export interface DomainPacingRule { domain: string; mode: PacingMode; }
export interface PacingConfig { default_mode: PacingMode; domain_rules: DomainPacingRule[]; }

export interface AppSettings {
  theme: ThemePreference; active_runtime_id: string | null; custom_chromium_path: string | null;
  auto_start_keep_open: boolean; default_webrtc_policy: WebRtcPolicy;
  data_dir: string; default_agent_profile_id: string | null; pacing: PacingConfig;
}

export interface CredentialSummary {
  id: string; profile_id: string; label: string; origin_pattern: string;
  username: string; notes: string; created_at: number; updated_at: number;
}

export interface CredentialCreateInput {
  label: string; origin_pattern: string; username: string; password: string; notes?: string;
}

export type CredentialUpdateInput = Partial<CredentialCreateInput>;

export interface McpClientInstallStatus {
  id: McpClientId; name: string; config_path: string; config_exists: boolean;
  installed: boolean; command_matches: boolean; current_command: string | null;
}

export interface CoreHealth { app_id: string; version: string; engine: string; }
export interface PingResponse { ok: boolean; appName: string; core: CoreHealth; }

export interface BootstrapPayload {
  profiles: Profile[]; groups: GroupRecord[]; extensions: ExtensionRecord[];
  saved_proxies: SavedProxyView[];
  runtimes: RuntimeInfo[]; runtime_views: ProfileRuntimeView[]; settings: AppSettings;
  core?: CoreHealth;
}

export interface CaptureFingerprintResult {
  profile: Profile | null; observed: ObservedFingerprint | null; verdict: FingerprintVerdict | null;
}

export interface McpStatusPayload {
  ready: boolean; port: number | null; binary_path: string;
  runtime_file: string; tools_count: number; config_json: string;
}

export interface UpdateCheckResult {
  available: boolean;
  current_version: string;
  version: string | null;
  notes: string | null;
  pub_date: string | null;
}

export type UpdaterStage = "downloading" | "closing_profiles" | "installing";

export interface UpdaterProgressEvent {
  stage: UpdaterStage;
  downloaded_bytes: number;
  total_bytes: number | null;
}

export type NavSection = "all" | "running" | "keep_open" | "proxies" | "extensions" | "trash";
export type ViewMode = "cards" | "table";
export type ProfileModalTab = "general" | "proxy" | "fingerprint" | "credentials" | "session";
export type SettingsTab = "runtime" | "mcp" | "general";

export interface ToastMessage {
  id: string; kind: "success" | "error" | "warning" | "info"; title: string; description?: string;
}
