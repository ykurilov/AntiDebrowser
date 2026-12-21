import type {
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
} from "../types";
import { formatHostPortSafe } from "./format";

/** Text form of a proxy as the user would paste it, with credentials URL-encoded. */
export function serializeProxyForInput(proxy: ProxySpec | null): string {
  if (!proxy) return "";
  const hostPort = formatHostPortSafe(proxy);
  if (proxy.username || proxy.password) {
    return `${proxy.scheme}://${encodeURIComponent(proxy.username)}:${encodeURIComponent(proxy.password)}@${hostPort}`;
  }
  return `${proxy.scheme}://${hostPort}`;
}

/** Same address as {@link serializeProxyForInput}, but the password is replaced with dots. */
export function maskProxyForDisplay(proxy: ProxySpec): string {
  const hostPort = formatHostPortSafe(proxy);
  if (!proxy.username && !proxy.password) {
    return `${proxy.scheme}://${hostPort}`;
  }
  const user = encodeURIComponent(proxy.username);
  const password = proxy.password ? "••••••" : "";
  return `${proxy.scheme}://${user}:${password}@${hostPort}`;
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

/** Identity of one proxy input: the same text with another default scheme parses differently. */
export function proxyInputKey(raw: string, defaultScheme: ProxyScheme): string {
  return `${defaultScheme}\n${raw.trim()}`;
}

/**
 * Fields that persist a proxy check next to the proxy itself.
 * Only a hard `failed` check marks the proxy as broken; `unstable` and `unavailable`
 * (for example a temporary ipinfo.io outage) must never block launching a working profile.
 */
export function proxyCheckPersistence(
  result: ProxyCheckResult,
): Pick<
  ProfileUpdateInput,
  "last_proxy_check" | "proxy_error" | "clear_proxy_error"
> {
  if (result.status === "failed") {
    return {
      last_proxy_check: result,
      proxy_error: result.diagnostic_message,
    };
  }
  return {
    last_proxy_check: result,
    proxy_error: null,
    clear_proxy_error: true,
  };
}
