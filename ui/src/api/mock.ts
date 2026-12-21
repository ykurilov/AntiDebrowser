import type {
  AppSettings,
  BootstrapPayload,
  CaptureFingerprintResult,
  CloneMode,
  CloseCleanupPolicy,
  CredentialCreateInput,
  CredentialSummary,
  CredentialUpdateInput,
  ExtensionRecord,
  FingerprintConfig,
  GroupRecord,
  LaunchOutcome,
  McpClientId,
  McpClientInstallStatus,
  McpStatusPayload,
  ObservedFingerprint,
  PingResponse,
  PlatformOs,
  Profile,
  ProfileCreateInput,
  ProfileListFilter,
  ProfileRuntimeView,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  RuntimeDownloadProgress,
  RuntimeInfo,
} from "../types";
import { languagesForLocale } from "../utils/format";

type StatusListener = (view: ProfileRuntimeView) => void;
type ProgressListener = (progress: RuntimeDownloadProgress) => void;

const statusListeners = new Set<StatusListener>();
const progressListeners = new Set<ProgressListener>();

const NOW = Math.floor(Date.now() / 1000);

function emitStatus(view: ProfileRuntimeView) {
  for (const fn of statusListeners) fn(view);
}

function emitProgress(progress: RuntimeDownloadProgress) {
  for (const fn of progressListeners) fn(progress);
}

function systemTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "America/New_York";
  } catch {
    return "America/New_York";
  }
}

function makeFingerprint(
  os: PlatformOs,
  seed: number,
  timezone = systemTimezone(),
  locale = "en-US",
): FingerprintConfig {
  if (os === "windows") {
    return {
      seed,
      platform_os: "windows",
      user_agent:
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
      ua_ch_platform: "Windows",
      ua_ch_platform_version: "15.0.0",
      ua_ch_brands: [
        { brand: "Chromium", version: "136" },
        { brand: "Google Chrome", version: "136" },
        { brand: "Not.A/Brand", version: "99" },
      ],
      screen_width: 1920,
      screen_height: 1080,
      avail_width: 1920,
      avail_height: 1040,
      device_pixel_ratio: 1.25,
      color_depth: 24,
      webgl_vendor: "Google Inc. (NVIDIA)",
      webgl_renderer:
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
      canvas_noise: true,
      audio_noise: true,
      webgl_noise: false,
      hardware_concurrency: 12,
      device_memory: 8,
      timezone,
      timezone_manual: false,
      locale,
      languages: languagesForLocale(locale),
      geolocation: {
        latitude: 40.7128,
        longitude: -74.006,
        accuracy: 35,
        manual: false,
      },
      stealth_extension_enabled: true,
    };
  }
  if (os === "linux") {
    return {
      seed,
      platform_os: "linux",
      user_agent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
      ua_ch_platform: "Linux",
      ua_ch_platform_version: "6.8.0",
      ua_ch_brands: [
        { brand: "Chromium", version: "136" },
        { brand: "Not.A/Brand", version: "99" },
      ],
      screen_width: 2560,
      screen_height: 1440,
      avail_width: 2560,
      avail_height: 1408,
      device_pixel_ratio: 1.0,
      color_depth: 24,
      webgl_vendor: "Google Inc. (AMD)",
      webgl_renderer:
        "ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 18.1.3), OpenGL 4.6)",
      canvas_noise: true,
      audio_noise: false,
      webgl_noise: false,
      hardware_concurrency: 8,
      device_memory: 8,
      timezone,
      timezone_manual: false,
      locale,
      languages: languagesForLocale(locale),
      geolocation: {
        latitude: 35.6762,
        longitude: 139.6503,
        accuracy: 40,
        manual: false,
      },
      stealth_extension_enabled: true,
    };
  }
  return {
    seed,
    platform_os: "macos",
    user_agent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    ua_ch_platform: "macOS",
    ua_ch_platform_version: "15.4.0",
    ua_ch_brands: [
      { brand: "Chromium", version: "136" },
      { brand: "Google Chrome", version: "136" },
      { brand: "Not.A/Brand", version: "99" },
    ],
    screen_width: 1512,
    screen_height: 982,
    avail_width: 1512,
    avail_height: 944,
    device_pixel_ratio: 2.0,
    color_depth: 24,
    webgl_vendor: "Google Inc. (Apple)",
    webgl_renderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)",
    canvas_noise: true,
    audio_noise: true,
    webgl_noise: false,
    hardware_concurrency: 10,
    device_memory: 8,
    timezone,
    timezone_manual: false,
    locale,
    languages: languagesForLocale(locale),
    geolocation: {
      latitude: 1.3521,
      longitude: 103.8198,
      accuracy: 25,
      manual: false,
    },
    stealth_extension_enabled: true,
  };
}

let mockGroups: GroupRecord[] = [
  {
    name: "Агенты",
    parent_name: null,
    label: "Автономные профили и постоянные сессии",
    extension_defaults: ["ext-stealth-guard"],
    created_at: NOW - 86400 * 14,
  },
  {
    name: "Клиенты",
    parent_name: null,
    label: "Рекламные кабинеты и магазины",
    extension_defaults: ["ext-stealth-guard", "ext-ublock-lite"],
    created_at: NOW - 86400 * 10,
  },
];

let mockExtensions: ExtensionRecord[] = [
  {
    id: "ext-cookie-editor",
    name: "Cookie-Editor",
    extension_id: "hlkenndednhfkekhgcdicdfddnkalmdm",
    load_dir:
      "~/Library/Application Support/com.antidebrowser.desktop/extensions/hlkenndednhfkekhgcdicdfddnkalmdm",
    source: "webstore:hlkenndednhfkekhgcdicdfddnkalmdm",
    created_at: NOW - 86400 * 3,
  },
  {
    id: "ext-ublock-lite",
    name: "uBlock Origin Lite",
    extension_id: "ddkjiahejlhfcafbddmgiahcphecmpfh",
    load_dir:
      "~/Library/Application Support/com.antidebrowser.desktop/extensions/ublock-lite",
    source: "archive:uBOLite_2025.zip",
    created_at: NOW - 86400 * 5,
  },
  {
    id: "ext-stealth-guard",
    name: "Stealth Guard MV3",
    extension_id: "gldkpebphjmnkacfnlhoefabdcjmklpo",
    load_dir:
      "~/Library/Application Support/com.antidebrowser.desktop/extensions/stealth-guard",
    source: "builtin:mv3",
    created_at: NOW - 86400 * 20,
  },
];

let mockRuntimes: RuntimeInfo[] = [
  {
    id: "cft-136.0.7103.92",
    name: "Chrome for Testing 136",
    version: "136.0.7103.92",
    kind: "chrome_for_testing",
    executable_path:
      "~/Library/Application Support/com.antidebrowser.desktop/runtimes/cft-136.0.7103.92/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    sha256: "e7f90c3a6721f04c9a8b1362a9d4147e92c5c813f22b4b1a0c92d8f7e4b2a109",
    capabilities: {
      supports_load_extension: true,
      supports_native_fingerprint_flags: false,
      supports_native_webrtc_ip: false,
      supports_native_window_label: false,
      supports_keep_alive: false,
    },
    managed: true,
    installed: true,
  },
];

let mockSettings: AppSettings = {
  theme: "system",
  active_runtime_id: "cft-136.0.7103.92",
  custom_chromium_path: null,
  auto_start_keep_open: true,
  default_webrtc_policy: "disable_non_proxied_udp",
  data_dir: "~/Library/Application Support/com.antidebrowser.desktop",
  default_agent_profile_id: "prof-agents-sg",
  pacing: {
    default_mode: "normal",
    domain_rules: [{ domain: "suno.com", mode: "careful" }],
  },
};

const MOCK_MCP_BINARY =
  "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";

let mockCredentials: CredentialSummary[] = [
  {
    id: "c_a1b2c3d4e5f6",
    profile_id: "prof-agents-sg",
    label: "Suno",
    origin_pattern: "suno.com",
    username: "studio@kurilov.cloud",
    notes: "Рабочий аккаунт для генерации треков",
    created_at: (NOW - 86400 * 5) * 1000,
    updated_at: (NOW - 86400 * 2) * 1000,
  },
  {
    id: "c_112233445566",
    profile_id: "prof-agents-sg",
    label: "GitHub",
    origin_pattern: "github.com",
    username: "ykurilov",
    notes: "",
    created_at: (NOW - 86400 * 3) * 1000,
    updated_at: (NOW - 86400 * 3) * 1000,
  },
];

let mockMcpClients: McpClientInstallStatus[] = [
  {
    id: "claude",
    name: "Claude Code",
    config_path: "~/.claude.json",
    config_exists: true,
    installed: true,
    command_matches: true,
    current_command: MOCK_MCP_BINARY,
  },
  {
    id: "codex",
    name: "Codex",
    config_path: "~/.codex/config.toml",
    config_exists: true,
    installed: false,
    command_matches: false,
    current_command: null,
  },
  {
    id: "antigravity",
    name: "Antigravity",
    config_path: "~/.gemini/config/mcp_config.json",
    config_exists: true,
    installed: false,
    command_matches: false,
    current_command: null,
  },
];

const DEFAULT_CLOSE_CLEANUP: CloseCleanupPolicy = {
  clear_history: false,
  clear_tabs: false,
  clear_cookies: false,
  clear_site_storage: false,
};

const agentFp = makeFingerprint("macos", 482910441, "Asia/Singapore", "en-SG");
const berlinFp = makeFingerprint("macos", 901274512, "Europe/Berlin", "de-DE");
berlinFp.geolocation = {
  latitude: 52.52,
  longitude: 13.405,
  accuracy: 30,
  manual: false,
};
const nyFp = makeFingerprint("windows", 314159265, "America/New_York", "en-US");
const tokyoFp = makeFingerprint("linux", 772910884, "Asia/Tokyo", "ja-JP");
const localFp = makeFingerprint("macos", 198407021, "Asia/Makassar", "ru-RU");

let mockProfiles: Profile[] = [
  {
    id: "prof-agents-sg",
    serial: 1,
    custom_no: null,
    name: "Профиль для агентов",
    group_name: "Агенты",
    tags: ["ai", "keep-open", "sg"],
    notes: "Постоянный рабочий браузер для MCP-агентов. Авторизованы Google, GitHub, Suno и StreamYard.",
    proxy: {
      scheme: "socks5",
      host: "sg-edge-04.proxynode.io",
      port: 1080,
      username: "agent_sg_01",
      password: "mock-secret-password-sg",
    },
    proxy_error: null,
    last_proxy_check: {
      status: "working",
      failure_reason: null,
      diagnostic_message: "Прокси стабилен (3/3 успешных пробы, без утечек)",
      exit_ip: "103.214.112.48",
      direct_ip: "182.253.14.91",
      rotating: false,
      latency_ms: 48,
      geo: {
        ip: "103.214.112.48",
        country_code: "SG",
        country_name: "Singapore",
        region: "Central Singapore",
        city: "Singapore",
        timezone: "Asia/Singapore",
        locale: "en-SG",
        isp: "Singtel Fiber Business",
        latitude: 1.3521,
        longitude: 103.8198,
        source: "geojs",
      },
      attempts: [
        { ok: true, exit_ip: "103.214.112.48", latency_ms: 46, failure_reason: null, http_status: 200, error_detail: null },
        { ok: true, exit_ip: "103.214.112.48", latency_ms: 48, failure_reason: null, http_status: 200, error_detail: null },
        { ok: true, exit_ip: "103.214.112.48", latency_ms: 51, failure_reason: null, http_status: 200, error_detail: null },
      ],
      checked_at: NOW - 180,
    },
    fingerprint: agentFp,
    fp_expected: null,
    fp_observed: {
      ua: agentFp.user_agent,
      chrome: "136.0.7103.92",
      platform: "MacIntel",
      language: "en-SG",
      languages: ["en-SG", "en"],
      timezone: "Asia/Singapore",
      hardware_concurrency: 10,
      device_memory: 8,
      webgl_vendor: agentFp.webgl_vendor,
      webgl_renderer: agentFp.webgl_renderer,
      canvas: "c9a4e10b77f8d302",
      audio: "a71b50e94c01ff12",
      screen: "1512x982",
      available_screen: "1512x944",
      color_depth: 24,
      device_pixel_ratio: 2,
      ua_ch_platform: "macOS",
      ua_ch_platform_version: "15.4.0",
      ua_ch_brands: agentFp.ua_ch_brands,
      ua_ch_full_version_list: agentFp.ua_ch_brands,
      webrtc: "disable_non_proxied_udp",
      webdriver: false,
      geolocation: "1.3521, 103.8198",
      captured_at: NOW - 300,
      errors: [],
    },
    fp_verdict: {
      matched: true,
      mismatches: [],
      checked_at: NOW - 300,
    },
    webrtc_policy: "disable_non_proxied_udp",
    keep_open: true,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: ["ext-cookie-editor", "ext-stealth-guard"],
    trashed_at: 0,
    created_at: NOW - 86400 * 12,
    updated_at: NOW - 180,
    last_open_at: NOW - 3600,
  },
  {
    id: "prof-berlin-ads",
    serial: 2,
    custom_no: null,
    name: "EU Реклама · Берлин",
    group_name: "Клиенты",
    tags: ["ads", "de", "mobile-proxy"],
    notes: "Резидентный ротационный прокси Германии для проверки рекламных кампаний.",
    proxy: {
      scheme: "socks5",
      host: "de-ber-res.fastproxy.net",
      port: 10808,
      username: "eu_ads_berlin",
      password: "mock-secret-password-de",
    },
    proxy_error: null,
    last_proxy_check: {
      status: "working",
      failure_reason: null,
      diagnostic_message: "Прокси работает (обнаружена ротация IP между попытками)",
      exit_ip: "91.64.218.73",
      direct_ip: "182.253.14.91",
      rotating: true,
      latency_ms: 84,
      geo: {
        ip: "91.64.218.73",
        country_code: "DE",
        country_name: "Germany",
        region: "Berlin",
        city: "Berlin",
        timezone: "Europe/Berlin",
        locale: "de-DE",
        isp: "Vodafone Kabel Deutschland",
        latitude: 52.52,
        longitude: 13.405,
        source: "geojs",
      },
      attempts: [
        { ok: true, exit_ip: "91.64.218.73", latency_ms: 81, failure_reason: null, http_status: 200, error_detail: null },
        { ok: true, exit_ip: "91.64.219.14", latency_ms: 88, failure_reason: null, http_status: 200, error_detail: null },
        { ok: true, exit_ip: "91.64.218.73", latency_ms: 83, failure_reason: null, http_status: 200, error_detail: null },
      ],
      checked_at: NOW - 920,
    },
    fingerprint: berlinFp,
    fp_expected: null,
    fp_observed: null,
    fp_verdict: null,
    webrtc_policy: "disable_non_proxied_udp",
    keep_open: false,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: ["ext-cookie-editor", "ext-stealth-guard", "ext-ublock-lite"],
    trashed_at: 0,
    created_at: NOW - 86400 * 9,
    updated_at: NOW - 920,
    last_open_at: NOW - 86400,
  },
  {
    id: "prof-us-store",
    serial: 3,
    custom_no: null,
    name: "US Магазин · Нью-Йорк",
    group_name: "Клиенты",
    tags: ["ecom", "us"],
    notes: "Основной аккаунт американского магазина. Необходимо пополнить прокси-баланс.",
    proxy: {
      scheme: "http",
      host: "us-ny-02.brightgate.io",
      port: 8080,
      username: "store_ny_42",
      password: "mock-secret-password-us",
    },
    proxy_error: "Прокси требует оплаты или продления тарифа (HTTP 402)",
    last_proxy_check: {
      status: "failed",
      failure_reason: "payment_required",
      diagnostic_message: "Прокси требует оплаты или продления тарифа (HTTP 402): закончился предоплаченный трафик на аккаунте провайдера.",
      exit_ip: null,
      direct_ip: "182.253.14.91",
      rotating: false,
      latency_ms: 112,
      geo: null,
      attempts: [
        { ok: false, exit_ip: null, latency_ms: 112, failure_reason: "payment_required", http_status: 402, error_detail: "402 Payment Required: bandwidth quota exceeded" },
        { ok: false, exit_ip: null, latency_ms: 109, failure_reason: "payment_required", http_status: 402, error_detail: "402 Payment Required: bandwidth quota exceeded" },
      ],
      checked_at: NOW - 410,
    },
    fingerprint: nyFp,
    fp_expected: null,
    fp_observed: null,
    fp_verdict: null,
    webrtc_policy: "disable_non_proxied_udp",
    keep_open: false,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: ["ext-stealth-guard"],
    trashed_at: 0,
    created_at: NOW - 86400 * 7,
    updated_at: NOW - 410,
    last_open_at: NOW - 86400 * 2,
  },
  {
    id: "prof-jp-research",
    serial: 4,
    custom_no: null,
    name: "JP Парсинг · Токио",
    group_name: "Агенты",
    tags: ["jp", "research"],
    notes: "Японский профиль для сбора данных. После ротации пароля требуется обновить учётку прокси.",
    proxy: {
      scheme: "https",
      host: "jp-tyo.edgeproxy.jp",
      port: 8443,
      username: "tyo_worker",
      password: "expired-password-407",
    },
    proxy_error: "Ошибка авторизации прокси: проверьте логин и пароль (HTTP 407 / SOCKS5)",
    last_proxy_check: {
      status: "failed",
      failure_reason: "authentication_failed",
      diagnostic_message: "Ошибка авторизации прокси (HTTP 407): сервер отклонил логин/пароль. Проверьте актуальный пароль в панели провайдера.",
      exit_ip: null,
      direct_ip: "182.253.14.91",
      rotating: false,
      latency_ms: 95,
      geo: null,
      attempts: [
        { ok: false, exit_ip: null, latency_ms: 95, failure_reason: "authentication_failed", http_status: 407, error_detail: "407 Proxy Authentication Required" },
      ],
      checked_at: NOW - 640,
    },
    fingerprint: tokyoFp,
    fp_expected: null,
    fp_observed: null,
    fp_verdict: null,
    webrtc_policy: "disable_non_proxied_udp",
    keep_open: false,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: [],
    trashed_at: 0,
    created_at: NOW - 86400 * 4,
    updated_at: NOW - 640,
    last_open_at: null,
  },
  {
    id: "prof-local-dev",
    serial: 5,
    custom_no: null,
    name: "Локальный тест · Прямой IP",
    group_name: "",
    tags: ["dev", "local"],
    notes: "Прямой выход через локальную сеть без прокси для отладки лендингов.",
    proxy: null,
    proxy_error: null,
    last_proxy_check: null,
    fingerprint: localFp,
    fp_expected: null,
    fp_observed: null,
    fp_verdict: null,
    webrtc_policy: "default_public_interface_only",
    keep_open: false,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: ["ext-stealth-guard"],
    trashed_at: 0,
    created_at: NOW - 86400 * 2,
    updated_at: NOW - 60,
    last_open_at: NOW - 1200,
  },
  {
    id: "prof-trashed-old",
    serial: 6,
    custom_no: null,
    name: "Старый аккаунт · Архив",
    group_name: "Клиенты",
    tags: ["archive"],
    notes: "Перенесён в корзину после завершения запуска. Файлы профиля сохранены на диске до окончательного удаления.",
    proxy: null,
    proxy_error: null,
    last_proxy_check: null,
    fingerprint: makeFingerprint("macos", 55019283, "Europe/London", "en-GB"),
    fp_expected: null,
    fp_observed: null,
    fp_verdict: null,
    webrtc_policy: "disable_non_proxied_udp",
    keep_open: false,
    block_agent_access: false,
    close_cleanup: { ...DEFAULT_CLOSE_CLEANUP },
    extensions: [],
    trashed_at: NOW - 86400,
    created_at: NOW - 86400 * 30,
    updated_at: NOW - 86400,
    last_open_at: NOW - 86400 * 15,
  },
];

let mockRuntimeViews: Record<string, ProfileRuntimeView> = {
  "prof-agents-sg": {
    profile_id: "prof-agents-sg",
    state: "running",
    pid: 48219,
    debug_port: 49211,
    relay_port: 51842,
    needs_restart: false,
    keep_open: true,
    started_at: NOW - 3600,
    error: null,
  },
  "prof-local-dev": {
    profile_id: "prof-local-dev",
    state: "running",
    pid: 49104,
    debug_port: 49302,
    relay_port: null,
    needs_restart: true,
    keep_open: false,
    started_at: NOW - 1200,
    error: null,
  },
};

let nextSerial = 7;

function delay(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getOrStoppedRuntime(profile: Profile): ProfileRuntimeView {
  return (
    mockRuntimeViews[profile.id] ?? {
      profile_id: profile.id,
      state: "stopped",
      pid: null,
      debug_port: null,
      relay_port: null,
      needs_restart: false,
      keep_open: profile.keep_open,
      started_at: null,
      error: null,
    }
  );
}

export const mockApi = {
  subscribeProfileStatus(fn: StatusListener): () => void {
    statusListeners.add(fn);
    return () => statusListeners.delete(fn);
  },

  subscribeDownloadProgress(fn: ProgressListener): () => void {
    progressListeners.add(fn);
    return () => progressListeners.delete(fn);
  },

  async ping(): Promise<PingResponse> {
    return {
      ok: true,
      appName: "AntiDebrowser",
      core: {
        app_id: "com.antidebrowser.desktop",
        version: "0.1.0-preview",
        engine: "chromium",
      },
    };
  },

  async getBootstrap(): Promise<BootstrapPayload> {
    return {
      profiles: structuredClone(mockProfiles),
      groups: structuredClone(mockGroups),
      extensions: structuredClone(mockExtensions),
      runtimes: structuredClone(mockRuntimes),
      runtime_views: mockProfiles.map((p) => structuredClone(getOrStoppedRuntime(p))),
      settings: structuredClone(mockSettings),
    };
  },

  async listProfiles(filter?: ProfileListFilter): Promise<Profile[]> {
    return mockProfiles
      .filter((p) => {
        if (filter?.trashed_only) return p.trashed_at > 0;
        if (!filter?.include_trashed && p.trashed_at > 0) return false;
        if (filter?.keep_open_only && !p.keep_open) return false;
        if (filter?.group_name && p.group_name !== filter.group_name) return false;
        if (filter?.tag && !p.tags.includes(filter.tag)) return false;
        if (filter?.query) {
          const q = filter.query.toLowerCase();
          const hit =
            p.name.toLowerCase().includes(q) ||
            p.notes.toLowerCase().includes(q) ||
            p.group_name.toLowerCase().includes(q) ||
            p.tags.some((t) => t.toLowerCase().includes(q)) ||
            (p.proxy?.host.toLowerCase().includes(q) ?? false);
          if (!hit) return false;
        }
        return true;
      })
      .map((p) => structuredClone(p));
  },

  async createProfile(input: ProfileCreateInput): Promise<Profile> {
    await delay(120);
    const now = Math.floor(Date.now() / 1000);
    const seed =
      input.fingerprint?.seed ?? Math.floor(100_000_000 + Math.random() * 899_999_999);
    const os: PlatformOs = input.platform_os ?? input.fingerprint?.platform_os ?? "macos";
    const fp = input.fingerprint ?? makeFingerprint(os, seed);
    const created: Profile = {
      id: input.id?.trim() || `prof_${now}_${nextSerial}`,
      serial: nextSerial++,
      custom_no: input.custom_no ?? null,
      name: input.name.trim() || `Профиль #${nextSerial}`,
      group_name: input.group_name ?? "",
      tags: input.tags ?? [],
      notes: input.notes ?? "",
      proxy: input.proxy ?? null,
      proxy_error: null,
      last_proxy_check: null,
      fingerprint: fp,
      fp_expected: null,
      fp_observed: null,
      fp_verdict: null,
      webrtc_policy: input.webrtc_policy ?? mockSettings.default_webrtc_policy,
      keep_open: Boolean(input.keep_open),
      block_agent_access: Boolean(input.block_agent_access),
      close_cleanup: input.close_cleanup
        ? { ...input.close_cleanup }
        : { ...DEFAULT_CLOSE_CLEANUP },
      extensions: input.extensions ?? ["ext-stealth-guard"],
      trashed_at: 0,
      created_at: now,
      updated_at: now,
      last_open_at: null,
    };
    mockProfiles = [created, ...mockProfiles];
    return structuredClone(created);
  },

  async updateProfile(profileId: string, patch: ProfileUpdateInput): Promise<Profile> {
    const idx = mockProfiles.findIndex((p) => p.id === profileId);
    if (idx === -1) throw new Error(`Профиль ${profileId} не найден`);
    const current = mockProfiles[idx]!;
    const updated: Profile = {
      ...current,
      name: patch.name !== undefined && patch.name !== null ? patch.name : current.name,
      custom_no: patch.clear_custom_no
        ? null
        : patch.custom_no !== undefined
          ? patch.custom_no
          : current.custom_no,
      group_name:
        patch.group_name !== undefined && patch.group_name !== null
          ? patch.group_name
          : current.group_name,
      tags: patch.tags !== undefined && patch.tags !== null ? patch.tags : current.tags,
      notes: patch.notes !== undefined && patch.notes !== null ? patch.notes : current.notes,
      proxy: patch.clear_proxy
        ? null
        : patch.proxy !== undefined
          ? patch.proxy
          : current.proxy,
      proxy_error: patch.clear_proxy_error || patch.clear_proxy
        ? null
        : patch.proxy_error !== undefined
          ? patch.proxy_error
          : current.proxy_error,
      last_proxy_check: patch.clear_proxy ? null : current.last_proxy_check,
      fingerprint:
        patch.fingerprint ??
        (patch.clear_proxy && !current.fingerprint.timezone_manual
          ? { ...current.fingerprint, timezone: systemTimezone() }
          : current.fingerprint),
      webrtc_policy: patch.webrtc_policy ?? current.webrtc_policy,
      keep_open:
        patch.keep_open !== undefined && patch.keep_open !== null
          ? patch.keep_open
          : current.keep_open,
      block_agent_access:
        patch.block_agent_access !== undefined && patch.block_agent_access !== null
          ? patch.block_agent_access
          : current.block_agent_access,
      close_cleanup:
        patch.close_cleanup !== undefined && patch.close_cleanup !== null
          ? { ...patch.close_cleanup }
          : current.close_cleanup,
      extensions:
        patch.extensions !== undefined && patch.extensions !== null
          ? patch.extensions
          : current.extensions,
      updated_at: Math.floor(Date.now() / 1000),
    };
    mockProfiles[idx] = updated;
    if (
      updated.block_agent_access &&
      mockSettings.default_agent_profile_id === profileId
    ) {
      mockSettings.default_agent_profile_id = null;
    }

    const rt = mockRuntimeViews[profileId];
    if (
      rt &&
      rt.state === "running" &&
      (patch.proxy !== undefined ||
        patch.clear_proxy ||
        patch.fingerprint !== undefined ||
        patch.webrtc_policy !== undefined ||
        patch.extensions !== undefined)
    ) {
      rt.needs_restart = true;
      rt.keep_open = updated.keep_open;
      emitStatus(structuredClone(rt));
    }

    return structuredClone(updated);
  },

  async trashProfile(profileId: string): Promise<Profile> {
    const idx = mockProfiles.findIndex((p) => p.id === profileId);
    if (idx === -1) throw new Error("Профиль не найден");
    if (mockRuntimeViews[profileId]?.state === "running") {
      throw new Error("Остановите профиль перед перемещением в корзину");
    }
    const updated: Profile = {
      ...mockProfiles[idx]!,
      keep_open: false,
      trashed_at: Math.floor(Date.now() / 1000),
    };
    mockProfiles[idx] = updated;
    if (mockSettings.default_agent_profile_id === profileId) {
      mockSettings.default_agent_profile_id = null;
    }
    return structuredClone(updated);
  },

  async restoreProfile(profileId: string): Promise<Profile> {
    const idx = mockProfiles.findIndex((p) => p.id === profileId);
    if (idx === -1) throw new Error("Профиль не найден");
    const updated: Profile = {
      ...mockProfiles[idx]!,
      trashed_at: 0,
    };
    mockProfiles[idx] = updated;
    return structuredClone(updated);
  },

  async purgeProfile(profileId: string): Promise<void> {
    mockProfiles = mockProfiles.filter((p) => p.id !== profileId);
    delete mockRuntimeViews[profileId];
  },

  async cloneProfile(
    profileId: string,
    newName: string,
    mode: CloneMode,
  ): Promise<Profile> {
    await delay(180);
    const source = mockProfiles.find((p) => p.id === profileId);
    if (!source) throw new Error("Исходный профиль не найден");
    if (mode === "with_session_data" && mockRuntimeViews[profileId]?.state === "running") {
      throw new Error("Остановите профиль для клонирования cookies и сессии");
    }
    const now = Math.floor(Date.now() / 1000);
    const newSeed = Math.floor(100_000_000 + Math.random() * 899_999_999);
    const cloned: Profile = {
      ...structuredClone(source),
      id: `prof_clone_${now}_${nextSerial}`,
      serial: nextSerial++,
      name: newName.trim() || `${source.name} (копия)`,
      fingerprint: {
        ...structuredClone(source.fingerprint),
        seed: newSeed,
      },
      fp_observed: null,
      fp_verdict: null,
      keep_open: false,
      trashed_at: 0,
      created_at: now,
      updated_at: now,
      last_open_at: null,
    };
    mockProfiles = [cloned, ...mockProfiles];
    return structuredClone(cloned);
  },

  async setKeepOpen(profileId: string, keepOpen: boolean): Promise<Profile> {
    return mockApi.updateProfile(profileId, { keep_open: keepOpen });
  },

  async startProfile(profileId: string): Promise<LaunchOutcome> {
    const profile = mockProfiles.find((p) => p.id === profileId);
    if (!profile) throw new Error("Профиль не найден");
    if (profile.proxy_error) {
      throw new Error(`Запуск заблокирован из-за ошибки прокси: ${profile.proxy_error}`);
    }
    const starting: ProfileRuntimeView = {
      profile_id: profileId,
      state: "starting",
      pid: null,
      debug_port: null,
      relay_port: null,
      needs_restart: false,
      keep_open: profile.keep_open,
      started_at: null,
      error: null,
    };
    mockRuntimeViews[profileId] = starting;
    emitStatus(structuredClone(starting));
    await delay(420);

    const running: ProfileRuntimeView = {
      profile_id: profileId,
      state: "running",
      pid: Math.floor(41000 + Math.random() * 19000),
      debug_port: Math.floor(49100 + Math.random() * 800),
      relay_port: profile.proxy ? Math.floor(51000 + Math.random() * 900) : null,
      needs_restart: false,
      keep_open: profile.keep_open,
      started_at: Math.floor(Date.now() / 1000),
      error: null,
    };
    mockRuntimeViews[profileId] = running;
    profile.last_open_at = running.started_at;
    emitStatus(structuredClone(running));
    return {
      runtime: structuredClone(running),
      already_open: false,
      owned_by_connection: false,
      keep_open: profile.keep_open,
      warning: null,
    };
  },

  async stopProfile(profileId: string): Promise<ProfileRuntimeView> {
    const profile = mockProfiles.find((p) => p.id === profileId);
    const current = mockRuntimeViews[profileId];
    const stopping: ProfileRuntimeView = {
      profile_id: profileId,
      state: "stopping",
      pid: current?.pid ?? null,
      debug_port: current?.debug_port ?? null,
      relay_port: current?.relay_port ?? null,
      needs_restart: false,
      keep_open: profile?.keep_open ?? false,
      started_at: current?.started_at ?? null,
      error: null,
    };
    mockRuntimeViews[profileId] = stopping;
    emitStatus(structuredClone(stopping));
    await delay(280);

    const stopped: ProfileRuntimeView = {
      profile_id: profileId,
      state: "stopped",
      pid: null,
      debug_port: null,
      relay_port: null,
      needs_restart: false,
      keep_open: profile?.keep_open ?? false,
      started_at: null,
      error: null,
    };
    mockRuntimeViews[profileId] = stopped;
    emitStatus(structuredClone(stopped));
    return structuredClone(stopped);
  },

  async focusProfile(_profileId: string): Promise<void> {
    await delay(60);
  },

  async getRuntimeViews(): Promise<ProfileRuntimeView[]> {
    return mockProfiles.map((p) => structuredClone(getOrStoppedRuntime(p)));
  },

  async generateFingerprintPreview(
    platformOs: PlatformOs,
    timezone?: string | null,
    locale?: string | null,
  ): Promise<FingerprintConfig> {
    const seed = Math.floor(100_000_000 + Math.random() * 899_999_999);
    const tz = timezone?.trim() || systemTimezone();
    const loc = locale?.trim() || "en-US";
    return makeFingerprint(platformOs, seed, tz, loc);
  },

  async captureProfileFingerprint(
    profileId: string,
  ): Promise<CaptureFingerprintResult> {
    await delay(520);
    const profile = mockProfiles.find((p) => p.id === profileId);
    if (!profile) throw new Error("Профиль не найден");
    const fp = profile.fingerprint;
    const now = Math.floor(Date.now() / 1000);
    const observed: ObservedFingerprint = {
      ua: fp.user_agent,
      chrome: "136.0.7103.92",
      platform:
        fp.platform_os === "macos"
          ? "MacIntel"
          : fp.platform_os === "windows"
            ? "Win32"
            : "Linux x86_64",
      language: fp.locale,
      languages: fp.languages,
      timezone: fp.timezone,
      hardware_concurrency: fp.hardware_concurrency,
      device_memory: fp.device_memory,
      webgl_vendor: fp.webgl_vendor,
      webgl_renderer: fp.webgl_renderer,
      canvas: (fp.seed ^ 0x5f3759df).toString(16).padStart(12, "0"),
      audio: (fp.seed ^ 0x2c1b3c6d).toString(16).padStart(12, "0"),
      screen: `${fp.screen_width}x${fp.screen_height}`,
      available_screen: `${fp.avail_width}x${fp.avail_height}`,
      color_depth: fp.color_depth,
      device_pixel_ratio: fp.device_pixel_ratio,
      ua_ch_platform: fp.ua_ch_platform,
      ua_ch_platform_version: fp.ua_ch_platform_version,
      ua_ch_brands: fp.ua_ch_brands,
      ua_ch_full_version_list: fp.ua_ch_brands,
      webrtc: profile.webrtc_policy,
      webdriver: false,
      geolocation: fp.geolocation
        ? `${fp.geolocation.latitude.toFixed(4)}, ${fp.geolocation.longitude.toFixed(4)}`
        : null,
      captured_at: now,
      errors: [],
    };
    const verdict = {
      matched: true,
      mismatches: [],
      checked_at: now,
    };
    profile.fp_observed = observed;
    profile.fp_verdict = verdict;
    return {
      profile: structuredClone(profile),
      observed,
      verdict,
    };
  },

  async parseProxyInput(
    raw: string,
    defaultScheme: ProxyScheme = "socks5",
  ): Promise<ProxySpec> {
    const trimmed = raw.trim();
    if (!trimmed) throw new Error("Введите адрес прокси");

    // URL form: scheme://[user[:pass]@]host:port
    const schemeMatch = trimmed.match(/^(https?|socks5h?):\/\/(.+)$/i);
    if (schemeMatch) {
      const rawScheme = schemeMatch[1]!.toLowerCase();
      const scheme: ProxyScheme = rawScheme.startsWith("socks5")
        ? "socks5"
        : rawScheme === "https"
          ? "https"
          : "http";
      const rest = schemeMatch[2]!.replace(/\/+$/, "");
      let authPart = "";
      let hostPortPart = rest;
      const atIdx = rest.lastIndexOf("@");
      if (atIdx !== -1) {
        authPart = rest.slice(0, atIdx);
        hostPortPart = rest.slice(atIdx + 1);
      }
      let username = "";
      let password = "";
      if (authPart) {
        const colonIdx = authPart.indexOf(":");
        if (colonIdx === -1) {
          username = decodeURIComponent(authPart);
        } else {
          username = decodeURIComponent(authPart.slice(0, colonIdx));
          password = decodeURIComponent(authPart.slice(colonIdx + 1));
        }
      }
      const { host, port } = splitHostPort(hostPortPart);
      return { scheme, host, port, username, password };
    }

    // Legacy user:pass@host:port
    if (trimmed.includes("@")) {
      const atIdx = trimmed.lastIndexOf("@");
      const auth = trimmed.slice(0, atIdx);
      const hp = trimmed.slice(atIdx + 1);
      const colonIdx = auth.indexOf(":");
      const username = colonIdx === -1 ? auth : auth.slice(0, colonIdx);
      const password = colonIdx === -1 ? "" : auth.slice(colonIdx + 1);
      const { host, port } = splitHostPort(hp);
      return { scheme: defaultScheme, host, port, username, password };
    }

    // Bracketed IPv6: [2001:db8::1]:1080[:user:pass]
    if (trimmed.startsWith("[")) {
      const endBracket = trimmed.indexOf("]");
      if (endBracket === -1) throw new Error("Незакрытая скобка IPv6");
      const host = trimmed.slice(1, endBracket);
      const after = trimmed.slice(endBracket + 1);
      if (!after.startsWith(":")) throw new Error("Укажите порт после IPv6");
      const parts = after.slice(1).split(":");
      const port = parsePort(parts[0] ?? "");
      return {
        scheme: defaultScheme,
        host,
        port,
        username: parts[1] ?? "",
        password: parts.slice(2).join(":"),
      };
    }

    // host:port or host:port:user:pass
    const parts = trimmed.split(":");
    if (parts.length < 2) {
      throw new Error("Формат: host:port[:user:pass] или socks5://user:pass@host:port");
    }
    const host = parts[0]!.trim();
    const port = parsePort(parts[1] ?? "");
    const username = parts[2] ?? "";
    const password = parts.slice(3).join(":");
    if (!host) throw new Error("Не указан хост прокси");
    return { scheme: defaultScheme, host, port, username, password };
  },

  async checkProxySpec(
    proxy: ProxySpec,
    profileId?: string | null,
  ): Promise<ProxyCheckResult> {
    await delay(550);
    const now = Math.floor(Date.now() / 1000);
    const hostLower = proxy.host.toLowerCase();

    let result: ProxyCheckResult;

    if (hostLower.includes("402") || hostLower.includes("brightgate")) {
      result = {
        status: "failed",
        failure_reason: "payment_required",
        diagnostic_message:
          "Прокси требует оплаты или продления тарифа (HTTP 402): закончился баланс трафика.",
        exit_ip: null,
        direct_ip: "182.253.14.91",
        rotating: false,
        latency_ms: 118,
        geo: null,
        attempts: [
          {
            ok: false,
            exit_ip: null,
            latency_ms: 118,
            failure_reason: "payment_required",
            http_status: 402,
            error_detail: "HTTP 402 Payment Required",
          },
        ],
        checked_at: now,
      };
    } else if (
      hostLower.includes("407") ||
      proxy.password.includes("expired") ||
      proxy.password === "wrong"
    ) {
      result = {
        status: "failed",
        failure_reason: "authentication_failed",
        diagnostic_message:
          "Ошибка авторизации прокси (HTTP 407 / SOCKS5): неверный логин или пароль.",
        exit_ip: null,
        direct_ip: "182.253.14.91",
        rotating: false,
        latency_ms: 92,
        geo: null,
        attempts: [
          {
            ok: false,
            exit_ip: null,
            latency_ms: 92,
            failure_reason: "authentication_failed",
            http_status: 407,
            error_detail: "HTTP 407 Proxy Authentication Required",
          },
        ],
        checked_at: now,
      };
    } else if (hostLower.includes("leak")) {
      result = {
        status: "failed",
        failure_reason: "proxy_bypassed",
        diagnostic_message:
          "Обнаружена утечка IP: трафик идёт мимо прокси (выходной IP совпал с прямым).",
        exit_ip: "182.253.14.91",
        direct_ip: "182.253.14.91",
        rotating: false,
        latency_ms: 21,
        geo: null,
        attempts: [
          {
            ok: false,
            exit_ip: "182.253.14.91",
            latency_ms: 21,
            failure_reason: "proxy_bypassed",
            http_status: 200,
            error_detail: "exit_ip equals direct_ip",
          },
        ],
        checked_at: now,
      };
    } else {
      const isDe = hostLower.includes("de") || hostLower.includes("ber");
      const isJp = hostLower.includes("jp") || hostLower.includes("tyo");
      const isUs = hostLower.includes("us") || hostLower.includes("ny");
      const geo = isDe
        ? {
            ip: "91.64.218.73",
            country_code: "DE",
            country_name: "Germany",
            region: "Berlin",
            city: "Berlin",
            timezone: "Europe/Berlin",
            locale: "de-DE",
            isp: "Vodafone Kabel Deutschland",
            latitude: 52.52,
            longitude: 13.405,
            source: "geojs",
          }
        : isJp
          ? {
              ip: "126.158.42.19",
              country_code: "JP",
              country_name: "Japan",
              region: "Tokyo",
              city: "Tokyo",
              timezone: "Asia/Tokyo",
              locale: "ja-JP",
              isp: "SoftBank BB Corp.",
              latitude: 35.6762,
              longitude: 139.6503,
              source: "geojs",
            }
          : isUs
            ? {
                ip: "198.51.100.42",
                country_code: "US",
                country_name: "United States",
                region: "New York",
                city: "New York",
                timezone: "America/New_York",
                locale: "en-US",
                isp: "Verizon Fios Business",
                latitude: 40.7128,
                longitude: -74.006,
                source: "geojs",
              }
            : {
                ip: "103.214.112.48",
                country_code: "SG",
                country_name: "Singapore",
                region: "Central Singapore",
                city: "Singapore",
                timezone: "Asia/Singapore",
                locale: "en-SG",
                isp: "Singtel Fiber Business",
                latitude: 1.3521,
                longitude: 103.8198,
                source: "geojs",
              };
      const rotating = hostLower.includes("res") || hostLower.includes("rot");
      const latency = isDe ? 82 : isJp ? 64 : isUs ? 134 : 46;
      result = {
        status: "working",
        failure_reason: null,
        diagnostic_message: rotating
          ? "Прокси работает (обнаружена ротация IP между попытками)"
          : "Прокси стабилен (3/3 успешных пробы, без утечек)",
        exit_ip: geo.ip,
        direct_ip: "182.253.14.91",
        rotating,
        latency_ms: latency,
        geo,
        attempts: [
          { ok: true, exit_ip: geo.ip, latency_ms: latency - 3, failure_reason: null, http_status: 200, error_detail: null },
          { ok: true, exit_ip: rotating ? "91.64.219.14" : geo.ip, latency_ms: latency + 4, failure_reason: null, http_status: 200, error_detail: null },
          { ok: true, exit_ip: geo.ip, latency_ms: latency, failure_reason: null, http_status: 200, error_detail: null },
        ],
        checked_at: now,
      };
    }

    if (profileId) {
      const p = mockProfiles.find((item) => item.id === profileId);
      if (p) {
        p.last_proxy_check = result;
        p.proxy_error = result.status === "working" ? null : result.diagnostic_message;
      }
    }
    return structuredClone(result);
  },

  async checkLocaleTimezoneMismatch(
    locale: string,
    timezone: string,
  ): Promise<string | null> {
    const locCountry = locale.split("-")[1]?.toUpperCase();
    if (!locCountry) return null;
    const tzMap: Record<string, string> = {
      "Asia/Singapore": "SG",
      "Europe/Berlin": "DE",
      "America/New_York": "US",
      "Asia/Tokyo": "JP",
      "Asia/Makassar": "ID",
      "Europe/Moscow": "RU",
      "Europe/London": "GB",
    };
    const tzCountry = tzMap[timezone];
    if (tzCountry && tzCountry !== locCountry) {
      return `Язык ${locale} (${locCountry}) не совпадает с часовым поясом ${timezone} (${tzCountry}). Антифрод может заметить расхождение.`;
    }
    return null;
  },

  async listGroups(): Promise<GroupRecord[]> {
    return structuredClone(mockGroups);
  },

  async createGroup(
    name: string,
    parentName?: string | null,
    label?: string | null,
  ): Promise<GroupRecord> {
    const clean = name.trim();
    if (!clean) throw new Error("Введите название папки");
    if (mockGroups.some((g) => g.name.toLowerCase() === clean.toLowerCase())) {
      throw new Error("Папка с таким названием уже существует");
    }
    const created: GroupRecord = {
      name: clean,
      parent_name: parentName ?? null,
      label: label?.trim() ?? "",
      extension_defaults: [],
      created_at: Math.floor(Date.now() / 1000),
    };
    mockGroups = [...mockGroups, created];
    return structuredClone(created);
  },

  async renameGroup(
    oldName: string,
    newName: string,
    label?: string | null,
  ): Promise<void> {
    const clean = newName.trim();
    if (!clean) throw new Error("Введите новое название папки");
    mockGroups = mockGroups.map((g) =>
      g.name === oldName
        ? { ...g, name: clean, label: label !== undefined && label !== null ? label : g.label }
        : g,
    );
    mockProfiles = mockProfiles.map((p) =>
      p.group_name === oldName ? { ...p, group_name: clean } : p,
    );
  },

  async deleteGroup(name: string): Promise<void> {
    mockGroups = mockGroups.filter((g) => g.name !== name);
    mockProfiles = mockProfiles.map((p) =>
      p.group_name === name ? { ...p, group_name: "" } : p,
    );
  },

  async listExtensions(): Promise<ExtensionRecord[]> {
    return structuredClone(mockExtensions);
  },

  async installExtension(path: string): Promise<ExtensionRecord> {
    await delay(260);
    const basename = path.split("/").pop() || "Custom Extension";
    const cleanName = basename.replace(/\.(zip|crx)$/i, "");
    const lower = basename.toLowerCase();
    const sourcePrefix = lower.endsWith(".crx")
      ? "crx"
      : lower.endsWith(".zip")
        ? "zip"
        : "dir";
    const record: ExtensionRecord = {
      id: `ext-${Date.now()}`,
      name: cleanName,
      extension_id: Math.random().toString(36).slice(2).padEnd(32, "a").slice(0, 32),
      load_dir: `~/Library/Application Support/com.antidebrowser.desktop/extensions/${cleanName}`,
      source: `${sourcePrefix}:${path}`,
      created_at: Math.floor(Date.now() / 1000),
    };
    mockExtensions = [...mockExtensions, record];
    return structuredClone(record);
  },

  async installExtensionFromWebstore(input: string): Promise<ExtensionRecord> {
    await delay(420);
    const trimmed = input.trim();
    const idRe = /^[a-pA-P]{32}$/;
    let extId: string | null = null;
    let slug: string | null = null;

    if (idRe.test(trimmed)) {
      extId = trimmed.toLowerCase();
    } else {
      try {
        const u = new URL(trimmed);
        if (u.protocol === "https:" || u.protocol === "http:") {
          const host = u.hostname.toLowerCase();
          const segments = u.pathname
            .replace(/\/+$/, "")
            .replace(/^\/+/, "")
            .split("/")
            .filter((s) => s.length > 0);
          if (host === "chromewebstore.google.com") {
            if (segments.length === 2 && segments[0] === "detail" && idRe.test(segments[1]!)) {
              extId = segments[1]!.toLowerCase();
            } else if (
              segments.length === 3 &&
              segments[0] === "detail" &&
              idRe.test(segments[2]!)
            ) {
              slug = segments[1]!;
              extId = segments[2]!.toLowerCase();
            }
          } else if (host === "chrome.google.com") {
            if (
              segments.length === 3 &&
              segments[0] === "webstore" &&
              segments[1] === "detail" &&
              idRe.test(segments[2]!)
            ) {
              extId = segments[2]!.toLowerCase();
            } else if (
              segments.length === 4 &&
              segments[0] === "webstore" &&
              segments[1] === "detail" &&
              idRe.test(segments[3]!)
            ) {
              slug = segments[2]!;
              extId = segments[3]!.toLowerCase();
            }
          }
        }
      } catch {
        // Handled below
      }
    }

    if (!extId) {
      throw new Error(
        "Некорректная ссылка или ID Chrome Web Store: введите ссылку chromewebstore.google.com или 32-символьный ID из букв a–p",
      );
    }

    const displayName = slug
      ? decodeURIComponent(slug)
          .replace(/[-_]+/g, " ")
          .replace(/\b\w/g, (ch) => ch.toUpperCase())
      : `Web Store Extension (${extId.slice(0, 8)})`;

    const record: ExtensionRecord = {
      id: extId,
      name: displayName,
      extension_id: extId,
      load_dir: `~/Library/Application Support/com.antidebrowser.desktop/extensions/${extId}`,
      source: `webstore:${extId}`,
      created_at: Math.floor(Date.now() / 1000),
    };
    mockExtensions = [
      record,
      ...mockExtensions.filter((e) => e.id !== record.id && e.extension_id !== record.extension_id),
    ];
    return structuredClone(record);
  },

  async deleteExtension(id: string): Promise<void> {
    mockExtensions = mockExtensions.filter((e) => e.id !== id);
    mockProfiles = mockProfiles.map((p) => ({
      ...p,
      extensions: p.extensions.filter((extId) => extId !== id),
    }));
  },

  async listRuntimes(): Promise<RuntimeInfo[]> {
    return structuredClone(mockRuntimes);
  },

  async downloadCftRuntime(): Promise<RuntimeInfo> {
    const runtimeId = "cft-137.0.7151.55";
    const total = 164 * 1024 * 1024;
    const steps = [
      { pct: 0.15, stage: "Загрузка манифеста Chrome for Testing…" },
      { pct: 0.42, stage: "Скачивание архива Chromium…" },
      { pct: 0.74, stage: "Скачивание архива Chromium…" },
      { pct: 0.92, stage: "Проверка SHA-256 и распаковка ditto…" },
      { pct: 1.0, stage: "Готово" },
    ];
    for (const s of steps) {
      emitProgress({
        runtime_id: runtimeId,
        downloaded_bytes: Math.round(total * s.pct),
        total_bytes: total,
        stage: s.stage,
      });
      await delay(260);
    }

    const installed: RuntimeInfo = {
      id: runtimeId,
      name: "Chrome for Testing 137",
      version: "137.0.7151.55",
      kind: "chrome_for_testing",
      executable_path:
        "~/Library/Application Support/com.antidebrowser.desktop/runtimes/cft-137.0.7151.55/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
      sha256: "a91f48e2c7d61b904411ff922e73a551c09b311e2a7d9b8421a8e0f1c54a7820",
      capabilities: {
        supports_load_extension: true,
        supports_native_fingerprint_flags: false,
        supports_native_webrtc_ip: false,
        supports_native_window_label: false,
        supports_keep_alive: false,
      },
      managed: true,
      installed: true,
    };
    mockRuntimes = [
      installed,
      ...mockRuntimes.filter((r) => r.id !== installed.id),
    ];
    mockSettings.active_runtime_id = installed.id;
    return structuredClone(installed);
  },

  async downloadPatchedChromiumRuntime(): Promise<RuntimeInfo> {
    const runtimeId = "managed-patched-chromium-155.0.8059.85";
    const total = 159_506_881;
    const steps = [
      { pct: 0.2, stage: "downloading" },
      { pct: 0.55, stage: "downloading" },
      { pct: 0.85, stage: "verifying_archive" },
      { pct: 0.94, stage: "extracting" },
      { pct: 0.98, stage: "verifying" },
      { pct: 1.0, stage: "ready" },
    ];
    for (const s of steps) {
      emitProgress({
        runtime_id: runtimeId,
        downloaded_bytes: Math.round(total * s.pct),
        total_bytes: total,
        stage: s.stage,
      });
      await delay(220);
    }

    const installed: RuntimeInfo = {
      id: runtimeId,
      name: "Patched Chromium 155 (C++ антидетект)",
      version: "Chromium 155.0.8059.85",
      kind: "patched_chromium",
      executable_path:
        "~/Library/Application Support/com.antidebrowser.desktop/runtimes/patched-chromium-155.0.8059.85/Chromium.app/Contents/MacOS/Chromium",
      sha256: "cb03f4622ea0dbbcb4fc0a5b8a2a3d63ed2e59f427230d4dcb6d494fdabf1744",
      capabilities: {
        supports_load_extension: true,
        supports_native_fingerprint_flags: true,
        supports_native_webrtc_ip: true,
        supports_native_window_label: true,
        supports_keep_alive: true,
      },
      managed: true,
      installed: true,
    };
    mockRuntimes = [
      installed,
      ...mockRuntimes.filter((r) => r.id !== installed.id),
    ];
    mockSettings.active_runtime_id = installed.id;
    return structuredClone(installed);
  },

  async getSettings(): Promise<AppSettings> {
    return structuredClone(mockSettings);
  },

  async saveSettings(settings: AppSettings): Promise<AppSettings> {
    const normalizedRules: AppSettings["pacing"]["domain_rules"] = [];
    for (const rule of settings.pacing?.domain_rules ?? []) {
      const cleaned = normalizeMockDomain(rule.domain);
      const existing = normalizedRules.find((r) => r.domain === cleaned);
      if (existing) {
        existing.mode = rule.mode;
      } else {
        normalizedRules.push({ domain: cleaned, mode: rule.mode });
      }
    }
    mockSettings = structuredClone({
      ...settings,
      pacing: {
        default_mode: settings.pacing?.default_mode ?? "normal",
        domain_rules: normalizedRules,
      },
    });
    return structuredClone(mockSettings);
  },

  async getMcpStatus(): Promise<McpStatusPayload> {
    const binaryPath = MOCK_MCP_BINARY;
    const configJson = JSON.stringify(
      {
        mcpServers: {
          antidebrowser: {
            command: binaryPath,
            args: [],
          },
        },
      },
      null,
      2,
    );
    return {
      ready: true,
      port: 49152,
      binary_path: binaryPath,
      runtime_file:
        "~/Library/Application Support/com.antidebrowser.desktop/agent-runtime.json",
      tools_count: 29,
      config_json: configJson,
    };
  },

  async listProfileCredentials(profileId: string): Promise<CredentialSummary[]> {
    return mockCredentials
      .filter((c) => c.profile_id === profileId)
      .map((c) => structuredClone(c));
  },

  async createProfileCredential(
    profileId: string,
    input: CredentialCreateInput,
  ): Promise<CredentialSummary> {
    await delay(80);
    const label = input.label.trim();
    const origin_pattern = input.origin_pattern.trim();
    const username = input.username.trim();
    if (!label) throw new Error("Укажите название доступа");
    if (!origin_pattern) throw new Error("Укажите домен сайта");
    if (!username) throw new Error("Укажите логин");
    if (!input.password) throw new Error("Укажите пароль");
    const nowMs = Date.now();
    const created: CredentialSummary = {
      id: `c_${Math.random().toString(16).slice(2, 14)}`,
      profile_id: profileId,
      label,
      origin_pattern,
      username,
      notes: input.notes ?? "",
      created_at: nowMs,
      updated_at: nowMs,
    };
    mockCredentials = [...mockCredentials, created];
    return structuredClone(created);
  },

  async updateProfileCredential(
    credentialId: string,
    input: CredentialUpdateInput,
  ): Promise<CredentialSummary> {
    await delay(80);
    const idx = mockCredentials.findIndex((c) => c.id === credentialId);
    if (idx === -1) throw new Error("Доступ не найден");
    const current = mockCredentials[idx]!;
    const updated: CredentialSummary = {
      ...current,
      label: input.label !== undefined ? input.label.trim() : current.label,
      origin_pattern:
        input.origin_pattern !== undefined
          ? input.origin_pattern.trim()
          : current.origin_pattern,
      username:
        input.username !== undefined ? input.username.trim() : current.username,
      notes: input.notes !== undefined ? input.notes : current.notes,
      updated_at: Date.now(),
    };
    if (!updated.label) throw new Error("Укажите название доступа");
    if (!updated.origin_pattern) throw new Error("Укажите домен сайта");
    if (!updated.username) throw new Error("Укажите логин");
    mockCredentials[idx] = updated;
    return structuredClone(updated);
  },

  async deleteProfileCredential(credentialId: string): Promise<boolean> {
    await delay(60);
    const before = mockCredentials.length;
    mockCredentials = mockCredentials.filter((c) => c.id !== credentialId);
    return mockCredentials.length < before;
  },

  async getMcpClientsStatus(): Promise<McpClientInstallStatus[]> {
    return structuredClone(mockMcpClients);
  },

  async installMcpForClient(
    clientId: McpClientId,
  ): Promise<McpClientInstallStatus> {
    await delay(140);
    const idx = mockMcpClients.findIndex((c) => c.id === clientId);
    if (idx === -1) throw new Error(`Неизвестный MCP-клиент: ${clientId}`);
    const updated: McpClientInstallStatus = {
      ...mockMcpClients[idx]!,
      config_exists: true,
      installed: true,
      command_matches: true,
      current_command: MOCK_MCP_BINARY,
    };
    mockMcpClients[idx] = updated;
    return structuredClone(updated);
  },

  async uninstallMcpForClient(
    clientId: McpClientId,
  ): Promise<McpClientInstallStatus> {
    await delay(120);
    const idx = mockMcpClients.findIndex((c) => c.id === clientId);
    if (idx === -1) throw new Error(`Неизвестный MCP-клиент: ${clientId}`);
    const updated: McpClientInstallStatus = {
      ...mockMcpClients[idx]!,
      installed: false,
      command_matches: false,
      current_command: null,
    };
    mockMcpClients[idx] = updated;
    return structuredClone(updated);
  },
};

function parsePort(raw: string): number {
  const num = Number(raw.trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new Error("Некорректный порт прокси (1–65535)");
  }
  return num;
}

function splitHostPort(hp: string): { host: string; port: number } {
  if (hp.startsWith("[")) {
    const end = hp.indexOf("]");
    if (end === -1) throw new Error("Незакрытая скобка IPv6");
    const host = hp.slice(1, end);
    const rest = hp.slice(end + 1);
    if (!rest.startsWith(":")) throw new Error("Не указан порт");
    return { host, port: parsePort(rest.slice(1)) };
  }
  const idx = hp.lastIndexOf(":");
  if (idx === -1) throw new Error("Укажите хост и порт через двоеточие");
  const host = hp.slice(0, idx).trim();
  const port = parsePort(hp.slice(idx + 1));
  if (!host) throw new Error("Не указан хост прокси");
  return { host, port };
}

function normalizeMockDomain(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    throw new Error("Укажите корректный домен, например instagram.com");
  }
  const hasScheme = trimmed.includes("://");
  let candidate = trimmed;
  if (hasScheme) {
    const [scheme, rest] = trimmed.split("://", 2);
    if (scheme?.toLowerCase() !== "http" && scheme?.toLowerCase() !== "https") {
      throw new Error("Домен должен быть http/https адресом или именем сайта");
    }
    candidate = `${scheme.toLowerCase()}://${(rest ?? "").replace(/^\*\./, "")}`;
  } else {
    candidate = `https://${trimmed.replace(/^\*\./, "")}`;
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Некорректный домен: ${trimmed}`);
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host.includes("*") || (host !== "localhost" && !host.includes("."))) {
    throw new Error(`Укажите полный домен сайта (например suno.com), а не «${trimmed}»`);
  }
  return host;
}
