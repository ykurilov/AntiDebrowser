import type {
  PlatformOs,
  Profile,
  ProxyFailureReason,
  ProxySpec,
  RuntimeKind,
  WebRtcPolicy,
} from "../types";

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

export function avatarPaletteFromSeed(seed: number): AvatarPalette {
  const index = Math.abs(seed >>> 0) % AVATAR_PALETTES.length;
  return AVATAR_PALETTES[index]!;
}

export function profileInitials(name: string): string {
  const words = name
    .replace(/[·•\-_/|]+/g, " ")
    .trim()
    .split(/\s+/)
    .map((word) => word.match(/[\p{L}\p{N}]+/gu)?.join("") ?? "")
    .filter(Boolean);
  if (words.length === 0) return "PR";
  if (words.length === 1) return Array.from(words[0]!).slice(0, 2).join("").toUpperCase();
  return (Array.from(words[0]!)[0]! + Array.from(words[1]!)[0]!).toUpperCase();
}

export function countryCodeToFlag(code: string | null | undefined): string {
  if (!code) return "🌐";
  const upper = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return "🌐";
  const base = 0x1f1e6;
  return String.fromCodePoint(
    base + (upper.charCodeAt(0) - 65),
    base + (upper.charCodeAt(1) - 65),
  );
}

export function formatHostPortSafe(proxy: ProxySpec): string {
  const host =
    proxy.host.includes(":") && !proxy.host.startsWith("[")
      ? `[${proxy.host}]`
      : proxy.host;
  return `${host}:${proxy.port}`;
}

export function formatSerial(serial: number, customNo: string | null): string {
  if (customNo && customNo.trim().length > 0) return customNo.trim();
  return `#${String(serial).padStart(2, "0")}`;
}

export function platformLabel(os: PlatformOs): string {
  switch (os) {
    case "macos":
      return "macOS";
    case "windows":
      return "Windows";
    case "linux":
      return "Linux";
  }
}

export function webrtcShortLabel(policy: WebRtcPolicy): string {
  switch (policy) {
    case "disable_non_proxied_udp":
      return "Без утечек";
    case "default_public_interface_only":
      return "Публичный IP";
    case "disabled":
      return "Через прокси";
  }
}

export function webrtcFullLabel(policy: WebRtcPolicy): string {
  switch (policy) {
    case "disable_non_proxied_udp":
      return "Только через прокси (рекомендуется)";
    case "default_public_interface_only":
      return "Только публичный интерфейс";
    case "disabled":
      return "Устаревшее значение (работает как «Только через прокси»)";
  }
}

export function runtimeKindMeta(kind: RuntimeKind): {
  label: string;
  tone: "accent" | "success" | "neutral";
} {
  switch (kind) {
    case "chrome_for_testing":
      return { label: "Chrome for Testing", tone: "accent" };
    case "patched_chromium":
      return { label: "Patched C++", tone: "success" };
    case "stock_chromium":
      return { label: "Stock", tone: "neutral" };
  }
}

export function proxyFailureBadge(reason: ProxyFailureReason | null): {
  short: string;
  title: string;
  tone: "danger" | "warning";
} {
  switch (reason) {
    case "payment_required":
      return {
        short: "402 Баланс",
        title: "HTTP 402 — Закончился баланс/трафик",
        tone: "danger",
      };
    case "authentication_failed":
      return {
        short: "407 Пароль",
        title: "HTTP 407 — Неверный логин или пароль",
        tone: "danger",
      };
    case "forbidden_by_proxy":
      return {
        short: "403 Доступ",
        title: "HTTP 403 — Доступ запрещён (белый список IP)",
        tone: "danger",
      };
    case "proxy_bypassed":
      return {
        short: "Утечка IP",
        title: "Утечка реального IP — трафик идёт мимо прокси",
        tone: "danger",
      };
    case "timeout":
      return {
        short: "Таймаут",
        title: "Таймаут — прокси не ответил вовремя",
        tone: "warning",
      };
    case "dns_failed":
      return {
        short: "DNS ошибка",
        title: "Ошибка DNS — домен прокси не найден",
        tone: "danger",
      };
    case "connection_refused":
      return {
        short: "Порт закрыт",
        title: "Порт закрыт — соединение отклонено сервером",
        tone: "danger",
      };
    case "network_unreachable":
      return {
        short: "Нет сети",
        title: "Сеть недоступна — сервер прокси не отвечает",
        tone: "danger",
      };
    case "tls_error":
      return {
        short: "TLS ошибка",
        title: "Ошибка TLS — сертификат HTTPS-прокси не прошёл проверку",
        tone: "danger",
      };
    case "intermittent":
      return {
        short: "Нестабильно",
        title: "Нестабильный прокси — часть проверок сорвалась",
        tone: "warning",
      };
    case "check_unavailable":
      return {
        short: "Нет интернета",
        title: "Нет интернета или сервис проверки недоступен",
        tone: "warning",
      };
    case "connection_failed":
    default:
      return {
        short: "Ошибка",
        title: "Не удалось подключиться через прокси",
        tone: "danger",
      };
  }
}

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

export function getProxyCapsule(profile: Profile): ProxyCapsulePresentation {
  if (!profile.proxy) {
    return {
      isDirect: true,
      flag: "🌐",
      endpoint: "Прямой IP",
      scheme: null,
      latencyMs: null,
      badgeText: "Прямой IP",
      tone: "neutral",
      rotating: false,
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
        isDirect: false,
        flag,
        endpoint,
        scheme,
        latencyMs: check.latency_ms,
        badgeText: check.rotating ? "Ротация" : "OK",
        tone: "success",
        rotating: check.rotating,
      };
    }

    if (check.status === "unstable") {
      const fb = proxyFailureBadge(check.failure_reason ?? "intermittent");
      return {
        isDirect: false,
        flag,
        endpoint,
        scheme,
        latencyMs: check.latency_ms,
        badgeText: fb.short,
        tone: "warning",
        rotating: check.rotating,
      };
    }

    const fb = proxyFailureBadge(check.failure_reason);
    return {
      isDirect: false,
      flag: check.geo?.country_code ? flag : "⚠️",
      endpoint: safeHostPort,
      scheme,
      latencyMs: check.latency_ms,
      badgeText: fb.short,
      tone: fb.tone,
      rotating: false,
    };
  }

  if (profile.proxy_error) {
    return {
      isDirect: false,
      flag: "⚠️",
      endpoint: safeHostPort,
      scheme,
      latencyMs: null,
      badgeText: "Ошибка",
      tone: "danger",
      rotating: false,
    };
  }

  return {
    isDirect: false,
    flag: "🔌",
    endpoint: safeHostPort,
    scheme,
    latencyMs: null,
    badgeText: "Не проверен",
    tone: "neutral",
    rotating: false,
  };
}

export function formatTimestamp(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "—";
  // Core timestamps may be in seconds or milliseconds; normalize gracefully.
  const ms = ts < 10_000_000_000 ? ts * 1000 : ts;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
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

export function languagesForLocale(locale: string): string[] {
  const clean = locale.trim().replace(/_/g, "-");
  if (!clean) return ["en-US", "en"];
  const primary = (clean.split("-")[0] ?? "en").toLowerCase();
  if (primary === "en") {
    return clean.toLowerCase() === "en" ? ["en-US", "en"] : [clean, "en"];
  }
  const out = [clean];
  if (primary && !out.includes(primary)) out.push(primary);
  out.push("en-US", "en");
  return out;
}
