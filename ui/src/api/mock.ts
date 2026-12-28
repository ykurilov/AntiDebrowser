import type * as T from "../types";
import { hostPlatformOs, languagesForLocale } from "../utils/format";

const nowSec = () => Math.floor(Date.now() / 1000);
const NOW = nowSec();
const DATA_DIR = "~/Library/Application Support/com.antidebrowser.desktop";
const MCP_BIN = "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";
const CLEAN_CLOSE: T.CloseCleanupPolicy = { clear_history: false, clear_tabs: false, clear_cookies: false, clear_site_storage: false };
const BRANDS: T.UaChBrand[] = [{ brand: "Chromium", version: "136" }, { brand: "Google Chrome", version: "136" }, { brand: "Not.A/Brand", version: "99" }];

const statusSubs = new Set<(v: T.ProfileRuntimeView) => void>();
const progressSubs = new Set<(p: T.RuntimeDownloadProgress) => void>();
const clone = <V>(v: V): V => structuredClone(v);
const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));
const randSeed = () => Math.floor(100_000_000 + Math.random() * 899_999_999);

const OS_PRESETS = {
  macos: {
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    plat: "macOS", ver: "15.4.0", w: 1512, h: 982, ah: 944, dpr: 2, cores: 10,
    vendor: "Google Inc. (Apple)", renderer: "ANGLE (Apple, Apple M3 Pro)",
  },
  windows: {
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    plat: "Windows", ver: "15.0.0", w: 1920, h: 1080, ah: 1040, dpr: 1.25, cores: 12,
    vendor: "Google Inc. (NVIDIA)", renderer: "ANGLE (NVIDIA, RTX 4060, D3D11)",
  },
  linux: {
    ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    plat: "Linux", ver: "6.8.0", w: 2560, h: 1440, ah: 1408, dpr: 1, cores: 8,
    vendor: "Google Inc. (AMD)", renderer: "ANGLE (AMD, RX 6700 XT, OpenGL 4.6)",
  },
};

function makeFp(os: T.PlatformOs, seed: number, timezone = "Asia/Singapore", locale = "en-SG"): T.FingerprintConfig {
  const p = OS_PRESETS[os];
  return {
    seed, platform_os: os, user_agent: p.ua, ua_ch_platform: p.plat, ua_ch_platform_version: p.ver, ua_ch_brands: BRANDS,
    screen_width: p.w, screen_height: p.h, avail_width: p.w, avail_height: p.ah, device_pixel_ratio: p.dpr, color_depth: 24,
    webgl_vendor: p.vendor, webgl_renderer: p.renderer, canvas_noise: true, audio_noise: true, webgl_noise: false,
    hardware_concurrency: p.cores, device_memory: 8, timezone, timezone_manual: false, locale,
    languages: languagesForLocale(locale), geolocation: { latitude: 1.3521, longitude: 103.8198, accuracy: 25, manual: false },
    stealth_extension_enabled: true,
  };
}

function makeObserved(p: T.Profile): T.ObservedFingerprint {
  const f = p.fingerprint;
  return {
    ua: f.user_agent, chrome: "136.0.7103.92", platform: f.platform_os === "macos" ? "MacIntel" : f.platform_os === "windows" ? "Win32" : "Linux x86_64",
    language: f.locale, languages: f.languages, timezone: f.timezone, hardware_concurrency: f.hardware_concurrency, device_memory: f.device_memory,
    webgl_vendor: f.webgl_vendor, webgl_renderer: f.webgl_renderer,
    canvas: (f.seed ^ 0x5f3759df).toString(16).padStart(12, "0"), audio: (f.seed ^ 0x2c1b3c6d).toString(16).padStart(12, "0"),
    screen: `${f.screen_width}x${f.screen_height}`, available_screen: `${f.avail_width}x${f.avail_height}`,
    color_depth: f.color_depth, device_pixel_ratio: f.device_pixel_ratio,
    ua_ch_platform: f.ua_ch_platform, ua_ch_platform_version: f.ua_ch_platform_version, ua_ch_brands: f.ua_ch_brands, ua_ch_full_version_list: f.ua_ch_brands,
    webrtc: p.webrtc_policy, webdriver: false, geolocation: f.geolocation ? `${f.geolocation.latitude.toFixed(4)}, ${f.geolocation.longitude.toFixed(4)}` : null,
    captured_at: nowSec(), errors: [],
  };
}

const mkGeo = (ip: string, cc: string, cn: string, city: string, tz: string, loc: string, isp: string, lat: number, lon: number): T.GeoIpInfo =>
  ({ ip, country_code: cc, country_name: cn, region: city, city, timezone: tz, locale: loc, isp, latitude: lat, longitude: lon, source: "geojs" });

const mkCheckOk = (geo: T.GeoIpInfo, ms: number, rotating = false): T.ProxyCheckResult => ({
  status: "working", failure_reason: null, diagnostic_message: rotating ? "Прокси работает (ротация IP)" : "Прокси стабилен (3/3)",
  exit_ip: geo.ip, direct_ip: "182.253.14.91", rotating, latency_ms: ms, geo, checked_at: NOW - 240,
  attempts: [{ ok: true, exit_ip: geo.ip, latency_ms: ms, failure_reason: null, http_status: 200, error_detail: null }],
});

const mkProfile = (over: Partial<T.Profile> & Pick<T.Profile, "id" | "serial" | "name" | "fingerprint">): T.Profile => ({
  custom_no: null, group_name: "", tags: [], notes: "", proxy: null, proxy_error: null, last_proxy_check: null,
  fp_expected: null, fp_observed: null, fp_verdict: null, webrtc_policy: "disable_non_proxied_udp",
  keep_open: false, block_agent_access: false, close_cleanup: { ...CLEAN_CLOSE }, extensions: ["ext-stealth-guard"],
  trashed_at: 0, created_at: NOW - 86400 * 5, updated_at: NOW - 300, last_open_at: null, ...over,
});

let groups: T.GroupRecord[] = [
  { name: "Агенты", parent_name: null, label: "Постоянные сессии", extension_defaults: ["ext-stealth-guard"], created_at: NOW - 86400 * 14 },
  { name: "Клиенты", parent_name: null, label: "Рекламные кабинеты", extension_defaults: ["ext-stealth-guard"], created_at: NOW - 86400 * 10 },
];

const mkExt = (id: string, name: string, extId: string, dir: string, source: string, daysAgo: number): T.ExtensionRecord => ({
  id, name, extension_id: extId, load_dir: `${DATA_DIR}/extensions/${dir}`, source, created_at: NOW - 86400 * daysAgo,
});

let extensions: T.ExtensionRecord[] = [
  mkExt("ext-cookie-editor", "Cookie-Editor", "hlkenndednhfkekhgcdicdfddnkalmdm", "cookie-editor", "webstore:hlkenndednhfkekhgcdicdfddnkalmdm", 3),
  mkExt("ext-ublock-lite", "uBlock Origin Lite", "ddkjiahejlhfcafbddmgiahcphecmpfh", "ublock-lite", "archive:uBOLite_2025.zip", 5),
  mkExt("ext-stealth-guard", "Stealth Guard MV3", "gldkpebphjmnkacfnlhoefabdcjmklpo", "stealth-guard", "builtin:mv3", 20),
];

let runtimes: T.RuntimeInfo[] = [{
  id: "cft-136.0.7103.92", name: "Chrome for Testing 136", version: "136.0.7103.92", kind: "chrome_for_testing",
  executable_path: `${DATA_DIR}/runtimes/cft-136/Google Chrome for Testing`, sha256: null, managed: true, installed: true,
  capabilities: { supports_load_extension: true, supports_native_fingerprint_flags: false, supports_native_webrtc_ip: false, supports_native_window_label: false, supports_keep_alive: false },
}];

let settings: T.AppSettings = {
  theme: "system", active_runtime_id: "cft-136.0.7103.92", custom_chromium_path: null,
  auto_start_keep_open: true, default_webrtc_policy: "disable_non_proxied_udp", data_dir: DATA_DIR,
  default_agent_profile_id: "prof-agents-sg", pacing: { default_mode: "normal", domain_rules: [{ domain: "suno.com", mode: "careful" }] },
};

let credentials: T.CredentialSummary[] = [
  {
    id: "c_suno", profile_id: "prof-agents-sg", label: "Suno", origin_pattern: "suno.com",
    username: "studio@example.com", notes: "Рабочий аккаунт",
    created_at: (NOW - 86400 * 5) * 1000, updated_at: (NOW - 86400 * 2) * 1000,
  },
  {
    id: "c_github", profile_id: "prof-agents-sg", label: "GitHub", origin_pattern: "github.com",
    username: "demo-user", notes: "",
    created_at: (NOW - 86400 * 3) * 1000, updated_at: (NOW - 86400 * 3) * 1000,
  },
];

let profileBackups: T.ProfileBackupInfo[] = [
  {
    id: "bk_20261224_100000_000_a1b2c3d4",
    profile_id: "prof-agents-sg",
    kind: "auto",
    note: "",
    created_at: (NOW - 86400) * 1000,
    size_bytes: 2_450_000,
    files_count: 18,
    has_cookies: true,
    has_logins: true,
    has_sessions: true,
  },
  {
    id: "bk_20261225_083000_000_e5f60718",
    profile_id: "prof-agents-sg",
    kind: "manual",
    note: "После входа в Google и Suno",
    created_at: (NOW - 7200) * 1000,
    size_bytes: 2_610_000,
    files_count: 19,
    has_cookies: true,
    has_logins: true,
    has_sessions: true,
  },
];

let mcpClients: T.McpClientInstallStatus[] = [
  { id: "claude", name: "Claude Code", config_path: "~/.claude.json", config_exists: true, installed: true, command_matches: true, current_command: MCP_BIN },
  { id: "codex", name: "Codex", config_path: "~/.codex/config.toml", config_exists: true, installed: false, command_matches: false, current_command: null },
  { id: "antigravity", name: "Antigravity", config_path: "~/.gemini/config/mcp_config.json", config_exists: true, installed: false, command_matches: false, current_command: null },
];

const sgGeo = mkGeo("103.214.112.48", "SG", "Singapore", "Singapore", "Asia/Singapore", "en-SG", "Singtel Fiber", 1.3521, 103.8198);
const deGeo = mkGeo("91.64.218.73", "DE", "Germany", "Berlin", "Europe/Berlin", "de-DE", "Vodafone DE", 52.52, 13.405);

const sgProfile = mkProfile({
  id: "prof-agents-sg", serial: 1, name: "Профиль для агентов", group_name: "Агенты", tags: ["ai", "keep-open", "sg"],
  notes: "Постоянный рабочий браузер для MCP-агентов.", keep_open: true, extensions: ["ext-cookie-editor", "ext-stealth-guard"],
  proxy: { scheme: "socks5", host: "sg-edge-04.proxynode.io", port: 1080, username: "agent_sg_01", password: "mock-password" },
  last_proxy_check: mkCheckOk(sgGeo, 48), fingerprint: makeFp("macos", 482910441, "Asia/Singapore", "en-SG"), last_open_at: NOW - 3600,
});
sgProfile.fp_observed = makeObserved(sgProfile);
sgProfile.fp_verdict = { matched: true, mismatches: [], checked_at: NOW - 300 };

let profiles: T.Profile[] = [
  sgProfile,
  mkProfile({
    id: "prof-berlin-ads", serial: 2, name: "EU Реклама · Берлин", group_name: "Клиенты", tags: ["ads", "de"],
    notes: "Резидентный ротационный прокси Германии.", extensions: ["ext-cookie-editor", "ext-stealth-guard", "ext-ublock-lite"],
    proxy: { scheme: "socks5", host: "de-ber-res.fastproxy.net", port: 10808, username: "eu_ads_berlin", password: "mock-password-de" },
    last_proxy_check: mkCheckOk(deGeo, 84, true), fingerprint: makeFp("macos", 901274512, "Europe/Berlin", "de-DE"), last_open_at: NOW - 86400,
  }),
  mkProfile({
    id: "prof-us-store", serial: 3, name: "US Магазин · Нью-Йорк", group_name: "Клиенты", tags: ["ecom", "us"],
    notes: "Нужно пополнить баланс прокси.", proxy: { scheme: "http", host: "us-ny-02.brightgate.io", port: 8080, username: "store_ny_42", password: "mock-password-us" },
    proxy_error: "Прокси требует оплаты или продления тарифа (HTTP 402)",
    last_proxy_check: {
      status: "failed", failure_reason: "payment_required", diagnostic_message: "HTTP 402: закончился баланс трафика.",
      exit_ip: null, direct_ip: "182.253.14.91", rotating: false, latency_ms: 112, geo: null, checked_at: NOW - 410,
      attempts: [{ ok: false, exit_ip: null, latency_ms: 112, failure_reason: "payment_required", http_status: 402, error_detail: "402" }],
    },
    fingerprint: makeFp("windows", 314159265, "America/New_York", "en-US"),
  }),
  mkProfile({
    id: "prof-local-dev", serial: 4, name: "Локальный тест · Прямой IP", tags: ["dev"],
    notes: "Прямой выход без прокси.", webrtc_policy: "default_public_interface_only",
    fingerprint: makeFp("macos", 198407021, "Asia/Makassar", "ru-RU"), last_open_at: NOW - 1200,
  }),
  mkProfile({
    id: "prof-trashed", serial: 5, name: "Старый аккаунт · Архив", group_name: "Клиенты", tags: ["archive"],
    extensions: [], trashed_at: NOW - 86400, fingerprint: makeFp("linux", 55019283, "Europe/London", "en-GB"),
  }),
];

let nextSerial = 6;
const views: Record<string, T.ProfileRuntimeView> = {
  "prof-agents-sg": { profile_id: "prof-agents-sg", state: "running", pid: 48219, debug_port: 49211, relay_port: 51842, needs_restart: false, keep_open: true, started_at: NOW - 3600, error: null },
  "prof-local-dev": { profile_id: "prof-local-dev", state: "running", pid: 49104, debug_port: 49302, relay_port: null, needs_restart: true, keep_open: false, started_at: NOW - 1200, error: null },
};

const viewOf = (p: T.Profile): T.ProfileRuntimeView =>
  views[p.id] ?? { profile_id: p.id, state: "stopped", pid: null, debug_port: null, relay_port: null, needs_restart: false, keep_open: p.keep_open, started_at: null, error: null };

const byId = (id: string) => {
  const idx = profiles.findIndex((p) => p.id === id);
  if (idx === -1) throw new Error(`Профиль ${id} не найден`);
  return idx;
};

interface MockSavedProxyRecord {
  id: string;
  name: string;
  spec: T.ProxySpec;
  note: string;
  last_check: T.ProxyCheckResult | null;
  created_at: number;
  updated_at: number;
}

let savedProxies: MockSavedProxyRecord[] = [
  {
    id: "px_nl_main0001",
    name: "Нидерланды — основной",
    spec: { scheme: "socks5", host: "nl.example.invalid", port: 1080, username: "demo", password: "secret", has_password: true },
    note: "Основной для эфиров",
    last_check: mkCheckOk(sgGeo, 52),
    created_at: nowSec() - 86400,
    updated_at: nowSec() - 3600,
  },
];

const toSavedProxyView = (rec: MockSavedProxyRecord): T.SavedProxyView => ({
  id: rec.id,
  name: rec.name,
  scheme: rec.spec.scheme,
  masked_endpoint: `${rec.spec.scheme}://•••`,
  has_auth: Boolean(rec.spec.username || rec.spec.password || rec.spec.has_password),
  has_password: Boolean(rec.spec.password || rec.spec.has_password),
  note: rec.note,
  last_check: rec.last_check,
  usage_count: profiles.filter((p) => p.trashed_at === 0 && p.proxy_id === rec.id).length,
  created_at: rec.created_at,
  updated_at: rec.updated_at,
});

export const mockApi = {
  subscribeProfileStatus: (fn: (v: T.ProfileRuntimeView) => void) => { statusSubs.add(fn); return () => statusSubs.delete(fn); },
  subscribeDownloadProgress: (fn: (p: T.RuntimeDownloadProgress) => void) => { progressSubs.add(fn); return () => progressSubs.delete(fn); },
  ping: async (): Promise<T.PingResponse> => ({ ok: true, appName: "AntiDebrowser", core: { app_id: "com.antidebrowser.desktop", version: "0.1.0-preview", engine: "chromium" } }),
  getBootstrap: async (): Promise<T.BootstrapPayload> =>
    clone({
      profiles,
      groups,
      extensions,
      saved_proxies: savedProxies.map(toSavedProxyView),
      runtimes,
      settings,
      runtime_views: profiles.map(viewOf),
    }),
  listProfiles: async (f?: T.ProfileListFilter) => clone(profiles.filter((p) => (f?.trashed_only ? p.trashed_at > 0 : f?.include_trashed || p.trashed_at === 0))),

  async createProfile(input: T.ProfileCreateInput): Promise<T.Profile> {
    const now = nowSec();
    const os: T.PlatformOs = input.platform_os ?? input.fingerprint?.platform_os ?? hostPlatformOs();
    const created = mkProfile({
      id: input.id?.trim() || `prof_${now}_${nextSerial}`, serial: nextSerial++, custom_no: input.custom_no ?? null,
      name: input.name.trim() || `Профиль #${nextSerial}`, group_name: input.group_name ?? "", tags: input.tags ?? [],
      notes: input.notes ?? "", proxy_id: input.proxy_id ?? null, proxy: input.proxy_id ? null : (input.proxy ?? null), last_proxy_check: input.last_proxy_check ?? null,
      fingerprint: input.fingerprint ?? makeFp(os, randSeed()), webrtc_policy: input.webrtc_policy ?? settings.default_webrtc_policy,
      keep_open: Boolean(input.keep_open), block_agent_access: Boolean(input.block_agent_access),
      close_cleanup: input.close_cleanup ? { ...input.close_cleanup } : { ...CLEAN_CLOSE },
      extensions: input.extensions ?? ["ext-stealth-guard"], created_at: now, updated_at: now,
    });
    profiles = [created, ...profiles];
    return clone(created);
  },

  async updateProfile(id: string, patch: T.ProfileUpdateInput): Promise<T.Profile> {
    const idx = byId(id);
    const cur = profiles[idx]!;
    const updated: T.Profile = {
      ...cur, name: patch.name ?? cur.name, group_name: patch.group_name ?? cur.group_name,
      tags: patch.tags ?? cur.tags, notes: patch.notes ?? cur.notes,
      proxy_id: patch.clear_proxy_id ? null : patch.proxy_id !== undefined ? patch.proxy_id : cur.proxy_id,
      proxy: patch.clear_proxy ? null : patch.proxy !== undefined ? patch.proxy : cur.proxy,
      proxy_error: patch.clear_proxy_error || patch.clear_proxy ? null : patch.proxy_error !== undefined ? patch.proxy_error : cur.proxy_error,
      last_proxy_check: patch.clear_proxy ? null : patch.last_proxy_check !== undefined ? patch.last_proxy_check : cur.last_proxy_check,
      fingerprint: patch.fingerprint ?? cur.fingerprint, webrtc_policy: patch.webrtc_policy ?? cur.webrtc_policy,
      keep_open: patch.keep_open ?? cur.keep_open, block_agent_access: patch.block_agent_access ?? cur.block_agent_access,
      close_cleanup: patch.close_cleanup ? { ...patch.close_cleanup } : cur.close_cleanup,
      extensions: patch.extensions ?? cur.extensions, updated_at: nowSec(),
    };
    profiles[idx] = updated;
    if (updated.block_agent_access && settings.default_agent_profile_id === id) settings.default_agent_profile_id = null;
    const rt = views[id];
    if (rt?.state === "running" && (patch.proxy !== undefined || patch.clear_proxy || patch.fingerprint || patch.webrtc_policy || patch.extensions)) {
      rt.needs_restart = true;
      statusSubs.forEach((fn) => fn(clone(rt)));
    }
    return clone(updated);
  },

  async trashProfile(id: string): Promise<T.Profile> {
    const idx = byId(id);
    if (views[id]?.state === "running") throw new Error("Остановите профиль перед перемещением в корзину");
    profiles[idx] = { ...profiles[idx]!, keep_open: false, trashed_at: nowSec() };
    if (settings.default_agent_profile_id === id) settings.default_agent_profile_id = null;
    return clone(profiles[idx]!);
  },
  async restoreProfile(id: string): Promise<T.Profile> {
    const idx = byId(id);
    profiles[idx] = { ...profiles[idx]!, trashed_at: 0 };
    return clone(profiles[idx]!);
  },
  async purgeProfile(id: string) {
    profiles = profiles.filter((p) => p.id !== id);
    delete views[id];
    profileBackups = profileBackups.filter((b) => b.profile_id !== id);
  },

  async listProfileBackups(profileId: string): Promise<T.ProfileBackupInfo[]> {
    return clone(
      profileBackups
        .filter((b) => b.profile_id === profileId)
        .sort((a, b) => b.created_at - a.created_at || b.id.localeCompare(a.id)),
    );
  },
  async createProfileBackup(profileId: string, note?: string | null): Promise<T.ProfileBackupInfo> {
    byId(profileId);
    await delay(150);
    const now = Date.now();
    const info: T.ProfileBackupInfo = {
      id: `bk_${now}_${Math.random().toString(16).slice(2, 10)}`,
      profile_id: profileId,
      kind: "manual",
      note: note?.trim() ?? "",
      created_at: now,
      size_bytes: 2_380_000,
      files_count: 17,
      has_cookies: true,
      has_logins: true,
      has_sessions: true,
    };
    profileBackups = [info, ...profileBackups];
    return clone(info);
  },
  async restoreProfileBackup(profileId: string, backupId: string): Promise<T.RestoreBackupResult> {
    byId(profileId);
    const target = profileBackups.find((b) => b.profile_id === profileId && b.id === backupId);
    if (!target) throw new Error(`Снимок '${backupId}' не найден`);
    let stopped = false;
    if (views[profileId]?.state === "running") {
      await mockApi.stopProfile(profileId);
      stopped = true;
    }
    await delay(180);
    const now = Date.now();
    const safety: T.ProfileBackupInfo = {
      id: `bk_${now}_pre_${Math.random().toString(16).slice(2, 8)}`,
      profile_id: profileId,
      kind: "pre_restore",
      note: `Автоснимок до отката к ${backupId}`,
      created_at: now,
      size_bytes: 2_410_000,
      files_count: 18,
      has_cookies: true,
      has_logins: true,
      has_sessions: true,
    };
    profileBackups = [safety, ...profileBackups];
    return {
      restored_backup_id: backupId,
      safety_backup_id: safety.id,
      stopped_running_profile: stopped,
    };
  },
  async deleteProfileBackup(profileId: string, backupId: string): Promise<boolean> {
    const before = profileBackups.length;
    profileBackups = profileBackups.filter((b) => !(b.profile_id === profileId && b.id === backupId));
    return profileBackups.length < before;
  },

  async cloneProfile(id: string, newName: string, mode: T.CloneMode): Promise<T.Profile> {
    const src = profiles[byId(id)]!;
    if (mode === "with_session_data" && views[id]?.state === "running") throw new Error("Остановите профиль для клонирования сессии");
    const now = nowSec();
    const copy: T.Profile = {
      ...clone(src), id: `prof_clone_${now}_${nextSerial}`, serial: nextSerial++, name: newName.trim() || `${src.name} (копия)`,
      fingerprint: { ...clone(src.fingerprint), seed: randSeed() }, fp_observed: null, fp_verdict: null,
      keep_open: false, trashed_at: 0, created_at: now, updated_at: now, last_open_at: null,
    };
    profiles = [copy, ...profiles];
    return clone(copy);
  },
  setKeepOpen: (id: string, keep_open: boolean) => mockApi.updateProfile(id, { keep_open }),

  async startProfile(id: string): Promise<T.LaunchOutcome> {
    const p = profiles[byId(id)]!;
    if (p.proxy_error) throw new Error(`Запуск заблокирован: ${p.proxy_error}`);
    await delay(200);
    const v: T.ProfileRuntimeView = {
      profile_id: id, state: "running", pid: 45000 + nextSerial, debug_port: 49200,
      relay_port: p.proxy ? 51200 : null, needs_restart: false,
      keep_open: p.keep_open, started_at: nowSec(), error: null,
    };
    views[id] = v;
    p.last_open_at = v.started_at;
    statusSubs.forEach((fn) => fn(clone(v)));
    return { runtime: clone(v), already_open: false, owned_by_connection: false, keep_open: p.keep_open, warning: null };
  },
  async stopProfile(id: string): Promise<T.ProfileRuntimeView> {
    await delay(120);
    const p = profiles.find((x) => x.id === id);
    const v: T.ProfileRuntimeView = {
      profile_id: id, state: "stopped", pid: null, debug_port: null, relay_port: null,
      needs_restart: false, keep_open: p?.keep_open ?? false, started_at: null, error: null,
    };
    views[id] = v;
    statusSubs.forEach((fn) => fn(clone(v)));
    return clone(v);
  },
  focusProfile: async (_id: string) => {},
  getRuntimeViews: async () => clone(profiles.map(viewOf)),

  generateFingerprintPreview: async (os: T.PlatformOs, tz?: string | null, loc?: string | null) =>
    makeFp(os, randSeed(), tz?.trim() || "Asia/Singapore", loc?.trim() || "en-SG"),

  async captureProfileFingerprint(id: string): Promise<T.CaptureFingerprintResult> {
    await delay(220);
    const p = profiles[byId(id)]!;
    p.fp_observed = makeObserved(p);
    p.fp_verdict = { matched: true, mismatches: [], checked_at: nowSec() };
    return clone({ profile: p, observed: p.fp_observed, verdict: p.fp_verdict });
  },

  async parseProxyInput(raw: string, defaultScheme: T.ProxyScheme = "socks5"): Promise<T.ProxySpec> {
    const trimmed = raw.trim();
    if (!trimmed) throw new Error("Формат: user:pass@host:port, host:port[:user:pass] или socks5://user:pass@host:port");

    const parseHostPort = (hpRaw: string, allowSlash: boolean): { host: string; port: number } | null => {
      let hp = hpRaw.trim();
      if (allowSlash && hp.endsWith("/")) hp = hp.slice(0, -1);
      const m = hp.match(/^(\[[^\]]+\]|[^:@\s/\\?#%]+):(\d+)$/);
      if (!m) return null;
      const port = Number(m[2]);
      if (port < 1 || port > 65535) return null;
      return { host: m[1]!.replace(/^\[|\]$/g, ""), port };
    };

    const splitUserPass = (auth: string, decode: boolean): { username: string; password: string } => {
      const idx = auth.indexOf(":");
      const rawUser = idx === -1 ? auth : auth.slice(0, idx);
      const rawPass = idx === -1 ? "" : auth.slice(idx + 1);
      const username = (decode ? decodeURIComponent(rawUser) : rawUser).trim();
      const password = decode ? decodeURIComponent(rawPass) : rawPass;
      if (!username && password) throw new Error("Пароль прокси указан без логина");
      return { username, password };
    };

    const schemeMatch = trimmed.match(/^(https?|socks5|socks):\/\/(.+)$/i);
    if (schemeMatch) {
      const rawScheme = schemeMatch[1]!.toLowerCase();
      const scheme: T.ProxyScheme = rawScheme === "socks" ? "socks5" : (rawScheme as T.ProxyScheme);
      const rest = schemeMatch[2]!;
      const atIdx = rest.lastIndexOf("@");
      const authPart = atIdx === -1 ? "" : rest.slice(0, atIdx);
      const hpPart = atIdx === -1 ? rest : rest.slice(atIdx + 1);
      const hp = parseHostPort(hpPart, true);
      if (!hp) throw new Error("Некорректный адрес или порт прокси (1–65535)");
      const auth = authPart ? splitUserPass(authPart, true) : { username: "", password: "" };
      return { scheme, host: hp.host, port: hp.port, ...auth };
    }

    // Legacy host:port[:user[:pass]] (including bracketed IPv6 and '@' in password)
    const legacyMatch = trimmed.match(/^(\[[^\]]+\]|[^:@\s/\\?#%]+):(\d+)(?::([^:]*)(?::(.*))?)?\/?$/);
    if (legacyMatch && (!legacyMatch[0].endsWith("/") || legacyMatch[3] === undefined)) {
      const port = Number(legacyMatch[2]);
      if (port < 1 || port > 65535) throw new Error("Некорректный порт (1–65535)");
      const username = (legacyMatch[3] ?? "").trim();
      const password = legacyMatch[4] ?? "";
      if (!username && password) throw new Error("Пароль прокси указан без логина");
      return { scheme: defaultScheme, host: legacyMatch[1]!.replace(/^\[|\]$/g, ""), port, username, password };
    }

    if (trimmed.includes("@")) {
      const lastAt = trimmed.lastIndexOf("@");
      const rightHp = parseHostPort(trimmed.slice(lastAt + 1), true);
      if (rightHp) {
        const leftAuth = trimmed.slice(0, lastAt);
        if (!leftAuth.trim()) throw new Error("Не указаны учётные данные до '@'");
        return { scheme: defaultScheme, host: rightHp.host, port: rightHp.port, ...splitUserPass(leftAuth, false) };
      }
      const firstAt = trimmed.indexOf("@");
      const leftHp = parseHostPort(trimmed.slice(0, firstAt), false);
      if (leftHp) {
        const rightAuth = trimmed.slice(firstAt + 1);
        if (!rightAuth.trim()) throw new Error("Не указаны учётные данные после '@'");
        return { scheme: defaultScheme, host: leftHp.host, port: leftHp.port, ...splitUserPass(rightAuth, false) };
      }
    }

    throw new Error("Формат: user:pass@host:port, host:port[:user:pass] или socks5://user:pass@host:port");
  },

  async checkProxySpec(proxy: T.ProxySpec | null, profileId?: string | null, savedProxyId?: string | null): Promise<T.ProxyCheckCommandResponse> {
    await delay(220);
    if (savedProxyId) {
      const rec = savedProxies.find((x) => x.id === savedProxyId);
      if (!rec) throw new Error("Прокси не найден");
      const res = mkCheckOk(sgGeo, 48);
      rec.last_check = res;
      return clone({ ...res, persisted: true });
    }
    const p = profileId ? profiles.find((x) => x.id === profileId) : undefined;
    const effective = proxy ?? p?.proxy ?? null;
    if (!effective) throw new Error("Укажите адрес прокси или профиль для проверки");
    const fail = effective.host.includes("402") || effective.host.includes("brightgate");
    const res: T.ProxyCheckResult = fail
      ? {
          status: "failed", failure_reason: "payment_required", diagnostic_message: "HTTP 402: закончился баланс трафика.",
          exit_ip: null, direct_ip: "182.253.14.91", rotating: false, latency_ms: 112, geo: null, checked_at: nowSec(),
          attempts: [{ ok: false, exit_ip: null, latency_ms: 112, failure_reason: "payment_required", http_status: 402, error_detail: "402" }],
        }
      : mkCheckOk(sgGeo, 48);
    const matches = Boolean(
      p?.proxy &&
      p.proxy.scheme === effective.scheme &&
      p.proxy.host === effective.host &&
      p.proxy.port === effective.port &&
      p.proxy.username === effective.username &&
      (p.proxy.password ?? "") === (effective.password ?? ""),
    );
    if (p && matches) { p.last_proxy_check = res; p.proxy_error = fail ? res.diagnostic_message : null; }
    return clone({ ...res, persisted: matches });
  },

  listSavedProxies: async (): Promise<T.SavedProxyView[]> => clone(savedProxies.map(toSavedProxyView)),
  async revealSavedProxy(id: string): Promise<T.SavedProxyReveal> {
    const rec = savedProxies.find((x) => x.id === id);
    if (!rec) throw new Error("Прокси не найден");
    return clone({
      id: rec.id,
      scheme: rec.spec.scheme,
      host: rec.spec.host,
      port: rec.spec.port,
      username: rec.spec.username,
      has_password: Boolean(rec.spec.password || rec.spec.has_password),
    });
  },
  async createSavedProxy(input: T.SavedProxyCreateInput): Promise<T.SavedProxyView> {
    const now = Date.now();
    const spec = input.spec
      ?? (input.proxy_input ? await mockApi.parseProxyInput(input.proxy_input, input.default_scheme ?? "socks5") : null)
      ?? (input.host && input.port
        ? { scheme: input.scheme ?? "socks5", host: input.host, port: input.port, username: input.username ?? "", password: input.password ?? "", has_password: Boolean(input.password) }
        : null);
    if (!spec) throw new Error("Введите адрес прокси");
    const rec: MockSavedProxyRecord = {
      id: `px_${Math.random().toString(16).slice(2, 14)}`,
      name: input.name.trim(),
      spec,
      note: input.note ?? "",
      last_check: null,
      created_at: now,
      updated_at: now,
    };
    savedProxies = [...savedProxies, rec];
    return clone(toSavedProxyView(rec));
  },
  async updateSavedProxy(id: string, input: T.SavedProxyUpdateInput): Promise<T.SavedProxyView> {
    const rec = savedProxies.find((x) => x.id === id);
    if (!rec) throw new Error("Прокси не найден");
    if (input.name) rec.name = input.name.trim();
    if (input.note !== undefined && input.note !== null) rec.note = input.note;
    if (input.spec) {
      const pw = input.spec.password || (input.keep_existing_password ? rec.spec.password : "");
      rec.spec = { ...input.spec, password: pw, has_password: Boolean(pw) };
    } else if (input.proxy_input) {
      const parsed = await mockApi.parseProxyInput(input.proxy_input, input.default_scheme ?? rec.spec.scheme);
      const pw = parsed.password || (input.keep_existing_password ? rec.spec.password : "");
      rec.spec = { ...parsed, password: pw, has_password: Boolean(pw) };
    } else if (input.host && input.port) {
      const pw = input.password || (input.keep_existing_password ? rec.spec.password : "");
      rec.spec = { scheme: input.scheme ?? rec.spec.scheme, host: input.host, port: input.port, username: input.username ?? "", password: pw, has_password: Boolean(pw) };
    }
    rec.updated_at = Date.now();
    return clone(toSavedProxyView(rec));
  },
  async deleteSavedProxy(id: string): Promise<T.DeleteSavedProxyResult> {
    let affected = 0;
    profiles = profiles.map((p) => {
      if (p.proxy_id === id) { affected += 1; return { ...p, proxy_id: null }; }
      return p;
    });
    const before = savedProxies.length;
    savedProxies = savedProxies.filter((x) => x.id !== id);
    return { deleted: savedProxies.length < before, affected_profiles: affected };
  },
  async checkSavedProxy(id: string): Promise<T.SavedProxyView> {
    await delay(200);
    const rec = savedProxies.find((x) => x.id === id);
    if (!rec) throw new Error("Прокси не найден");
    rec.last_check = mkCheckOk(sgGeo, 46);
    rec.updated_at = Date.now();
    return clone(toSavedProxyView(rec));
  },
  async checkAllSavedProxies(): Promise<T.SavedProxyView[]> {
    await delay(250);
    savedProxies.forEach((rec) => { rec.last_check = mkCheckOk(sgGeo, 50); rec.updated_at = Date.now(); });
    return clone(savedProxies.map(toSavedProxyView));
  },
  checkLocaleTimezoneMismatch: async (_locale: string, _timezone: string) => null,

  listGroups: async () => clone(groups),
  async createGroup(name: string, parentName?: string | null, label?: string | null): Promise<T.GroupRecord> {
    const clean = name.trim();
    if (!clean) throw new Error("Введите название папки");
    const g: T.GroupRecord = { name: clean, parent_name: parentName ?? null, label: label ?? "", extension_defaults: [], created_at: nowSec() };
    groups = [...groups, g];
    return clone(g);
  },
  async renameGroup(oldName: string, newName: string, _label?: string | null) {
    groups = groups.map((g) => (g.name === oldName ? { ...g, name: newName.trim() } : g));
    profiles = profiles.map((p) => (p.group_name === oldName ? { ...p, group_name: newName.trim() } : p));
  },
  async deleteGroup(name: string) {
    groups = groups.filter((g) => g.name !== name);
    profiles = profiles.map((p) => (p.group_name === name ? { ...p, group_name: "" } : p));
  },

  listExtensions: async () => clone(extensions),
  async installExtension(path: string): Promise<T.ExtensionRecord> {
    const name = (path.split("/").pop() || "Extension").replace(/\.(zip|crx)$/i, "");
    const rec = mkExt(`ext-${Date.now()}`, name, "abcdefghijklmnopabcdefghijklmnop", name, `dir:${path}`, 0);
    extensions = [...extensions, rec];
    return clone(rec);
  },
  async installExtensionFromWebstore(input: string): Promise<T.ExtensionRecord> {
    const m = input.trim().match(/([a-p]{32})/i);
    if (!m) throw new Error("Введите ссылку Chrome Web Store или 32-символьный ID (a–p)");
    const id = m[1]!.toLowerCase();
    const rec: T.ExtensionRecord = { id, name: `Web Store (${id.slice(0, 8)})`, extension_id: id, load_dir: `${DATA_DIR}/extensions/${id}`, source: `webstore:${id}`, created_at: nowSec() };
    extensions = [rec, ...extensions.filter((e) => e.id !== id)];
    return clone(rec);
  },
  async deleteExtension(id: string) {
    extensions = extensions.filter((e) => e.id !== id);
    profiles = profiles.map((p) => ({ ...p, extensions: p.extensions.filter((x) => x !== id) }));
  },

  listRuntimes: async () => clone(runtimes),
  async downloadCftRuntime(): Promise<T.RuntimeInfo> {
    const rt: T.RuntimeInfo = { ...runtimes[0]!, id: "cft-137", name: "Chrome for Testing 137", version: "137.0.7151.55" };
    progressSubs.forEach((fn) => fn({ runtime_id: rt.id, downloaded_bytes: 164_000_000, total_bytes: 164_000_000, stage: "ready" }));
    runtimes = [rt, ...runtimes.filter((r) => r.id !== rt.id)];
    settings.active_runtime_id = rt.id;
    return clone(rt);
  },
  async downloadPatchedChromiumRuntime(): Promise<T.RuntimeInfo> {
    const rt: T.RuntimeInfo = {
      id: "managed-patched-chromium-159.0.8154.34", name: "Patched Chromium 159 (C++ антидетект)", version: "159.0.8154.34",
      kind: "patched_chromium", executable_path: `${DATA_DIR}/runtimes/patched-chromium-159.0.8154.34/Chromium`, sha256: null, managed: true, installed: true,
      capabilities: { supports_load_extension: true, supports_native_fingerprint_flags: true, supports_native_webrtc_ip: true, supports_native_window_label: true, supports_keep_alive: true },
    };
    progressSubs.forEach((fn) => fn({ runtime_id: rt.id, downloaded_bytes: 168_000_000, total_bytes: 168_000_000, stage: "ready" }));
    runtimes = [rt, ...runtimes.filter((r) => r.id !== rt.id)];
    settings.active_runtime_id = rt.id;
    return clone(rt);
  },
  async setCustomChromiumPath(path: string | null): Promise<T.RuntimeInfo | null> {
    const trimmed = path?.trim() ?? "";
    if (!trimmed) {
      settings.custom_chromium_path = null;
      runtimes = runtimes.filter((r) => r.id !== "custom");
      return null;
    }
    const rt: T.RuntimeInfo = {
      id: "custom",
      name: "Chromium 136",
      version: "136.0.7103.92",
      kind: "stock_chromium",
      executable_path: trimmed,
      sha256: null,
      managed: false,
      installed: true,
      capabilities: {
        supports_load_extension: true,
        supports_native_fingerprint_flags: false,
        supports_native_webrtc_ip: false,
        supports_native_window_label: false,
        supports_keep_alive: false,
      },
    };
    settings.custom_chromium_path = rt.executable_path;
    runtimes = [...runtimes.filter((r) => r.id !== "custom"), rt];
    return clone(rt);
  },

  getSettings: async () => clone(settings),
  saveSettings: async (next: T.AppSettings) => { settings = clone(next); return clone(settings); },
  patchSettings: async (patch: Partial<T.AppSettings>) => { settings = clone({ ...settings, ...patch }); return clone(settings); },
  getMcpStatus: async (): Promise<T.McpStatusPayload> => ({
    ready: true, port: 49152, binary_path: MCP_BIN, runtime_file: `${DATA_DIR}/agent-runtime.json`, tools_count: 29,
    config_json: JSON.stringify({ mcpServers: { antidebrowser: { command: MCP_BIN, args: ["serve"] } } }, null, 2),
  }),

  listProfileCredentials: async (profileId: string) => clone(credentials.filter((c) => c.profile_id === profileId)),
  async createProfileCredential(profileId: string, input: T.CredentialCreateInput): Promise<T.CredentialSummary> {
    const now = Date.now();
    const c: T.CredentialSummary = {
      id: `c_${now}`, profile_id: profileId, label: input.label.trim(),
      origin_pattern: input.origin_pattern.trim(), username: input.username.trim(),
      notes: input.notes ?? "", created_at: now, updated_at: now,
    };
    credentials = [...credentials, c];
    return clone(c);
  },
  async updateProfileCredential(id: string, input: T.CredentialUpdateInput): Promise<T.CredentialSummary> {
    const idx = credentials.findIndex((c) => c.id === id);
    if (idx === -1) throw new Error("Доступ не найден");
    const cur = credentials[idx]!;
    credentials[idx] = {
      ...cur,
      label: input.label?.trim() ?? cur.label,
      origin_pattern: input.origin_pattern?.trim() ?? cur.origin_pattern,
      username: input.username?.trim() ?? cur.username,
      notes: input.notes ?? cur.notes,
      updated_at: Date.now(),
    };
    return clone(credentials[idx]!);
  },
  async deleteProfileCredential(id: string) { const n = credentials.length; credentials = credentials.filter((c) => c.id !== id); return credentials.length < n; },

  getMcpClientsStatus: async () => clone(mcpClients),
  async installMcpForClient(id: T.McpClientId): Promise<T.McpClientInstallStatus> {
    mcpClients = mcpClients.map((c) => (c.id === id ? { ...c, config_exists: true, installed: true, command_matches: true, current_command: MCP_BIN } : c));
    return clone(mcpClients.find((c) => c.id === id)!);
  },
  async uninstallMcpForClient(id: T.McpClientId): Promise<T.McpClientInstallStatus> {
    mcpClients = mcpClients.map((c) => (c.id === id ? { ...c, installed: false, command_matches: false, current_command: null } : c));
    return clone(mcpClients.find((c) => c.id === id)!);
  },

  async checkForUpdate(): Promise<T.UpdateCheckResult> {
    return { available: false, current_version: "0.1.0", version: null, notes: null, pub_date: null };
  },
  async installAvailableUpdate(_expectedVersion?: string | null): Promise<void> {
    throw new Error("Обновление уже не требуется");
  },
};
