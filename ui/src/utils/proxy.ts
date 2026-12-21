import type { ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec } from "../types";
import { formatHostPortSafe } from "./format";

export function serializeProxyForInput(proxy: ProxySpec | null): string {
  if (!proxy) return "";
  const hostPort = formatHostPortSafe(proxy);
  return proxy.username || proxy.password
    ? `${proxy.scheme}://${encodeURIComponent(proxy.username)}:${encodeURIComponent(proxy.password)}@${hostPort}`
    : `${proxy.scheme}://${hostPort}`;
}

export function maskProxyForDisplay(proxy: ProxySpec): string {
  const hostPort = formatHostPortSafe(proxy);
  if (!proxy.username && !proxy.password) return `${proxy.scheme}://${hostPort}`;
  return `${proxy.scheme}://${encodeURIComponent(proxy.username)}:${proxy.password ? "••••••" : ""}@${hostPort}`;
}

export function proxiesEqual(a: ProxySpec | null, b: ProxySpec | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.scheme === b.scheme &&
    a.host === b.host &&
    a.port === b.port &&
    a.username === b.username &&
    a.password === b.password
  );
}

export const proxyInputKey = (raw: string, defaultScheme: ProxyScheme): string =>
  `${defaultScheme}\n${raw.trim()}`;

/** Only a hard `failed` check marks the proxy as broken; `unstable`/`unavailable` never block launch. */
export function proxyCheckPersistence(
  result: ProxyCheckResult,
): Pick<ProfileUpdateInput, "last_proxy_check" | "proxy_error" | "clear_proxy_error"> {
  return result.status === "failed"
    ? { last_proxy_check: result, proxy_error: result.diagnostic_message }
    : { last_proxy_check: result, proxy_error: null, clear_proxy_error: true };
}
