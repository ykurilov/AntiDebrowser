import type { ProfileUpdateInput, ProxyCheckResult, ProxyFailureReason, ProxyScheme, ProxySpec } from "../types";
import { formatHostPortSafe } from "./format";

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
