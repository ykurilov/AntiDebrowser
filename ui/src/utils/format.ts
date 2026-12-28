import type {
  PlatformOs,
  Profile,
  ProxyFailureReason,
  ProxySpec,
  RuntimeKind,
  SavedProxyView,
  WebRtcPolicy,
} from "../types";

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return true;
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ??
    navigator.platform ??
    navigator.userAgent ??
    "";
  return /mac/i.test(platform) || /macintosh|mac os x/i.test(navigator.userAgent ?? "");
}

export function hostPlatformOs(): PlatformOs {
  if (typeof navigator === "undefined") return "macos";
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ??
    navigator.platform ??
    navigator.userAgent ??
    "";
  if (/mac/i.test(platform) || /macintosh|mac os x/i.test(navigator.userAgent ?? "")) return "macos";
  if (/win/i.test(platform) || /windows/i.test(navigator.userAgent ?? "")) return "windows";
  return "linux";
}

export interface AvatarPalette {
  from: string;
  to: string;
  shadow: string;
}

const AVATAR_PALETTES: AvatarPalette[] = [
  { from: "#2BA89C", to: "#2B77AD", shadow: "rgba(43, 119, 173, 0.20)" },
  { from: "#3B82F6", to: "#5A67D8", shadow: "rgba(59, 130, 246, 0.20)" },
  { from: "#38B27A", to: "#2B8EB8", shadow: "rgba(43, 142, 184, 0.20)" },
  { from: "#E88C38", to: "#D9664A", shadow: "rgba(217, 102, 74, 0.20)" },
  { from: "#9A67D6", to: "#6060C8", shadow: "rgba(96, 96, 200, 0.20)" },
  { from: "#3699D8", to: "#3C6CE0", shadow: "rgba(60, 108, 224, 0.20)" },
  { from: "#D46394", to: "#8662D4", shadow: "rgba(134, 98, 212, 0.20)" },
  { from: "#2EA89E", to: "#2B74B8", shadow: "rgba(43, 116, 184, 0.20)" },
];

export const avatarPaletteFromSeed = (seed: number): AvatarPalette =>
  AVATAR_PALETTES[Math.abs(seed >>> 0) % AVATAR_PALETTES.length]!;

export function profileInitials(name: string): string {
  const words = name
    .replace(/[·•\-_/|]+/g, " ")
    .trim()
    .split(/\s+/)
    .map((w) => w.match(/[\p{L}\p{N}]+/gu)?.join("") ?? "")
    .filter(Boolean);
  if (words.length === 0) return "PR";
  if (words.length === 1) return Array.from(words[0]!).slice(0, 2).join("").toUpperCase();
  return (Array.from(words[0]!)[0]! + Array.from(words[1]!)[0]!).toUpperCase();
}

export function countryCodeToFlag(code: string | null | undefined): string {
  const upper = code?.trim().toUpperCase() ?? "";
  if (!/^[A-Z]{2}$/.test(upper)) return "🌐";
  return String.fromCodePoint(0x1f1e6 + upper.charCodeAt(0) - 65, 0x1f1e6 + upper.charCodeAt(1) - 65);
}

export function formatHostPortSafe(proxy: ProxySpec): string {
  const host = proxy.host.includes(":") && !proxy.host.startsWith("[") ? `[${proxy.host}]` : proxy.host;
  return `${host}:${proxy.port}`;
}

export const formatSerial = (serial: number, customNo: string | null): string =>
  customNo?.trim() ? customNo.trim() : `#${String(serial).padStart(2, "0")}`;

const PLATFORM_LABELS: Record<PlatformOs, string> = {
  macos: "macOS",
  windows: "Windows",
  linux: "Linux",
};
export const platformLabel = (os: PlatformOs): string => PLATFORM_LABELS[os];

const WEBRTC_SHORT: Record<WebRtcPolicy, string> = {
  disable_non_proxied_udp: "Без утечек",
  default_public_interface_only: "Публичный IP",
  disabled: "Через прокси",
};
export const webrtcShortLabel = (policy: WebRtcPolicy): string => WEBRTC_SHORT[policy];

const WEBRTC_FULL: Record<WebRtcPolicy, string> = {
  disable_non_proxied_udp: "Только через прокси (рекомендуется)",
  default_public_interface_only: "Только публичный интерфейс",
  disabled: "Устаревшее значение (работает как «Только через прокси»)",
};
export const webrtcFullLabel = (policy: WebRtcPolicy): string => WEBRTC_FULL[policy];

const RUNTIME_KIND_META: Record<RuntimeKind, { label: string; tone: "accent" | "success" | "neutral" }> = {
  chrome_for_testing: { label: "Chrome for Testing", tone: "accent" },
  patched_chromium: { label: "Patched C++", tone: "success" },
  stock_chromium: { label: "Stock", tone: "neutral" },
};
export const runtimeKindMeta = (kind: RuntimeKind) => RUNTIME_KIND_META[kind];

type FailureMeta = { short: string; title: string; tone: "danger" | "warning" };
const FAILURE_META: Record<ProxyFailureReason, FailureMeta> = {
  payment_required: { short: "402 Баланс", title: "HTTP 402 — Закончился баланс/трафик", tone: "danger" },
  authentication_failed: { short: "407 Пароль", title: "HTTP 407 — Неверный логин или пароль", tone: "danger" },
  forbidden_by_proxy: { short: "403 Доступ", title: "HTTP 403 — Доступ запрещён (белый список IP)", tone: "danger" },
  proxy_bypassed: { short: "Утечка IP", title: "Утечка реального IP — трафик идёт мимо прокси", tone: "danger" },
  timeout: { short: "Таймаут", title: "Таймаут — прокси не ответил вовремя", tone: "warning" },
  dns_failed: { short: "DNS ошибка", title: "Ошибка DNS — домен прокси не найден", tone: "danger" },
  connection_refused: { short: "Порт закрыт", title: "Порт закрыт — соединение отклонено сервером", tone: "danger" },
  network_unreachable: { short: "Нет сети", title: "Сеть недоступна — сервер прокси не отвечает", tone: "danger" },
  tls_error: { short: "TLS ошибка", title: "Ошибка TLS у HTTPS-прокси — попробуйте переключить протокол на HTTP или SOCKS5 (обычный HTTP-прокси тоже открывает HTTPS-сайты)", tone: "danger" },
  intermittent: { short: "Нестабильно", title: "Нестабильный прокси — часть проверок сорвалась", tone: "warning" },
  check_unavailable: { short: "Нет интернета", title: "Нет интернета или сервис проверки недоступен", tone: "warning" },
  connection_failed: { short: "Ошибка", title: "Не удалось подключиться через прокси", tone: "danger" },
};

export const proxyFailureBadge = (reason: ProxyFailureReason | null): FailureMeta =>
  (reason && FAILURE_META[reason]) || FAILURE_META.connection_failed;

export interface ProxyCapsulePresentation {
  isDirect: boolean;
  flag: string;
  endpoint: string;
  scheme: string | null;
  latencyMs: number | null;
  badgeText: string;
  tone: "success" | "warning" | "danger" | "neutral";
  rotating: boolean;
}

export function getProxyCapsule(profile: Profile, savedProxy?: SavedProxyView | null): ProxyCapsulePresentation {
  if (profile.proxy_id) {
    const label = savedProxy?.name ?? "Прокси из библиотеки";
    const scheme = savedProxy ? savedProxy.scheme.toUpperCase() : null;
    const check = savedProxy?.last_check ?? profile.last_proxy_check;
    if (check) {
      const flag = countryCodeToFlag(check.geo?.country_code);
      if (check.status === "working" && !profile.proxy_error) {
        return {
          isDirect: false, flag, endpoint: label, scheme, latencyMs: check.latency_ms,
          badgeText: check.rotating ? "Ротация" : "OK", tone: "success", rotating: check.rotating,
        };
      }
      if (check.status === "unstable") {
        const fb = proxyFailureBadge(check.failure_reason ?? "intermittent");
        return {
          isDirect: false, flag, endpoint: label, scheme, latencyMs: check.latency_ms,
          badgeText: fb.short, tone: "warning", rotating: check.rotating,
        };
      }
      const fb = proxyFailureBadge(check.failure_reason);
      return {
        isDirect: false, flag: check.geo?.country_code ? flag : "⚠️", endpoint: label,
        scheme, latencyMs: check.latency_ms, badgeText: fb.short, tone: fb.tone, rotating: false,
      };
    }
    return profile.proxy_error
      ? {
          isDirect: false, flag: "⚠️", endpoint: label, scheme,
          latencyMs: null, badgeText: "Ошибка", tone: "danger", rotating: false,
        }
      : {
          isDirect: false, flag: "🔌", endpoint: label, scheme,
          latencyMs: null, badgeText: "Не проверен", tone: "neutral", rotating: false,
        };
  }
  if (!profile.proxy) {
    return {
      isDirect: true, flag: "🌐", endpoint: "Прямой IP", scheme: null,
      latencyMs: null, badgeText: "Прямой IP", tone: "neutral", rotating: false,
    };
  }
  const check = profile.last_proxy_check;
  const scheme = profile.proxy.scheme.toUpperCase();
  const safeHostPort = formatHostPortSafe(profile.proxy);

  if (check) {
    const flag = countryCodeToFlag(check.geo?.country_code);
    const endpoint = check.exit_ip ?? safeHostPort;
    if (check.status === "working" && !profile.proxy_error) {
      return {
        isDirect: false, flag, endpoint, scheme, latencyMs: check.latency_ms,
        badgeText: check.rotating ? "Ротация" : "OK", tone: "success", rotating: check.rotating,
      };
    }
    if (check.status === "unstable") {
      const fb = proxyFailureBadge(check.failure_reason ?? "intermittent");
      return {
        isDirect: false, flag, endpoint, scheme, latencyMs: check.latency_ms,
        badgeText: fb.short, tone: "warning", rotating: check.rotating,
      };
    }
    const fb = proxyFailureBadge(check.failure_reason);
    return {
      isDirect: false, flag: check.geo?.country_code ? flag : "⚠️", endpoint: safeHostPort,
      scheme, latencyMs: check.latency_ms, badgeText: fb.short, tone: fb.tone, rotating: false,
    };
  }

  return profile.proxy_error
    ? {
        isDirect: false, flag: "⚠️", endpoint: safeHostPort, scheme,
        latencyMs: null, badgeText: "Ошибка", tone: "danger", rotating: false,
      }
    : {
        isDirect: false, flag: "🔌", endpoint: safeHostPort, scheme,
        latencyMs: null, badgeText: "Не проверен", tone: "neutral", rotating: false,
      };
}

export function formatTimestamp(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "—";
  const date = new Date(ts < 10_000_000_000 ? ts * 1000 : ts);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit",
  }).format(date);
}

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function matchesSavedProxyQuery(px: SavedProxyView, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const geo = px.last_check?.geo;
  return (
    px.name.toLowerCase().includes(q) ||
    px.scheme.toLowerCase().includes(q) ||
    px.note.toLowerCase().includes(q) ||
    (geo?.country_name?.toLowerCase().includes(q) ?? false) ||
    (geo?.country_code?.toLowerCase().includes(q) ?? false) ||
    (geo?.city?.toLowerCase().includes(q) ?? false) ||
    (geo?.timezone?.toLowerCase().includes(q) ?? false)
  );
}

export function languagesForLocale(locale: string): string[] {
  const clean = locale.trim().replace(/_/g, "-");
  if (!clean) return ["en-US", "en"];
  const primary = (clean.split("-")[0] ?? "en").toLowerCase();
  if (primary === "en") return clean.toLowerCase() === "en" ? ["en-US", "en"] : [clean, "en"];
  const out = [clean];
  if (primary && !out.includes(primary)) out.push(primary);
  return [...out, "en-US", "en"];
}
