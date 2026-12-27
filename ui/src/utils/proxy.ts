import type {
  FingerprintConfig,
  GeoIpInfo,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyFailureReason,
  ProxyScheme,
  ProxySpec,
} from "../types";
import { formatHostPortSafe, languagesForLocale } from "./format";

const FATAL_PROXY_FAILURE_REASONS = new Set<ProxyFailureReason>([
  "authentication_failed",
  "payment_required",
  "forbidden_by_proxy",
  "proxy_bypassed",
]);

export function isFatalProxyFailure(reason: ProxyFailureReason | null | undefined): boolean {
  return Boolean(reason && FATAL_PROXY_FAILURE_REASONS.has(reason));
}

export function proxyErrorFromCheck(result: ProxyCheckResult): string | null {
  if (result.status !== "failed" || !isFatalProxyFailure(result.failure_reason)) {
    return null;
  }
  const msg = result.diagnostic_message.trim();
  return msg || "Ошибка проверки прокси";
}

export const isRedactedSavedProxy = (proxy: ProxySpec | null | undefined): boolean =>
  Boolean(proxy && proxy.has_password && !proxy.password);

export const proxyHasPassword = (proxy: ProxySpec | null | undefined): boolean =>
  Boolean(proxy && (proxy.has_password || (proxy.password && proxy.password.length > 0)));

export function serializeProxyForInput(proxy: ProxySpec | null): string {
  if (!proxy) return "";
  if (isRedactedSavedProxy(proxy)) return "";
  const hostPort = formatHostPortSafe(proxy);
  const pwd = proxy.password ?? "";
  return proxy.username || pwd
    ? `${proxy.scheme}://${encodeURIComponent(proxy.username)}:${encodeURIComponent(pwd)}@${hostPort}`
    : `${proxy.scheme}://${hostPort}`;
}

export function maskProxyForDisplay(proxy: ProxySpec): string {
  const hostPort = formatHostPortSafe(proxy);
  const hasPwd = proxyHasPassword(proxy);
  if (!proxy.username && !hasPwd) return `${proxy.scheme}://${hostPort}`;
  return `${proxy.scheme}://${encodeURIComponent(proxy.username)}:${hasPwd ? "••••••" : ""}@${hostPort}`;
}

export function proxiesEqual(a: ProxySpec | null, b: ProxySpec | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.scheme === b.scheme &&
    a.host === b.host &&
    a.port === b.port &&
    a.username === b.username &&
    (a.password ?? "") === (b.password ?? "") &&
    Boolean(a.has_password) === Boolean(b.has_password)
  );
}

export const proxyInputKey = (raw: string, defaultScheme: ProxyScheme): string =>
  `${defaultScheme}\n${raw.trim()}`;

/** Only a fatal `failed` check marks the proxy as broken; transient failures and `unstable`/`unavailable` never block launch. */
export function proxyCheckPersistence(
  result: ProxyCheckResult,
): Pick<ProfileUpdateInput, "last_proxy_check" | "proxy_error" | "clear_proxy_error"> {
  const err = proxyErrorFromCheck(result);
  return err !== null
    ? { last_proxy_check: result, proxy_error: err }
    : { last_proxy_check: result, proxy_error: null, clear_proxy_error: true };
}

/**
 * Pure helper applying proxy GeoIP metadata to auto-managed fingerprint fields.
 * Respects `timezone_manual` and `geolocation.manual` unless `force` is true (explicit button click).
 * Returns the original `fp` reference if nothing changed.
 */
export function applyGeoToFingerprint(
  fp: FingerprintConfig,
  geo: GeoIpInfo,
  options?: { force?: boolean },
): FingerprintConfig {
  const force = Boolean(options?.force);
  if (!force && fp.timezone_manual) {
    return fp;
  }
  const nextTz = geo.timezone?.trim() || fp.timezone;
  const nextLocale = geo.locale?.trim() || fp.locale;
  const nextLanguages = nextLocale !== fp.locale || force ? languagesForLocale(nextLocale) : fp.languages;
  const languagesChanged =
    nextLanguages.length !== fp.languages.length ||
    nextLanguages.some((lang, i) => lang !== fp.languages[i]);

  let nextGeolocation = fp.geolocation;
  if ((!fp.geolocation?.manual || force) && geo.latitude !== null && geo.longitude !== null) {
    const candidate = {
      latitude: geo.latitude,
      longitude: geo.longitude,
      accuracy: 100,
      manual: false,
    };
    if (
      !fp.geolocation ||
      fp.geolocation.manual !== candidate.manual ||
      fp.geolocation.latitude !== candidate.latitude ||
      fp.geolocation.longitude !== candidate.longitude ||
      fp.geolocation.accuracy !== candidate.accuracy
    ) {
      nextGeolocation = candidate;
    }
  }

  const nextTzManual = force ? false : fp.timezone_manual;
  if (
    nextTz === fp.timezone &&
    nextTzManual === fp.timezone_manual &&
    nextLocale === fp.locale &&
    !languagesChanged &&
    nextGeolocation === fp.geolocation
  ) {
    return fp;
  }

  return {
    ...fp,
    timezone: nextTz,
    timezone_manual: nextTzManual,
    locale: nextLocale,
    languages: nextLanguages,
    geolocation: nextGeolocation,
  };
}
