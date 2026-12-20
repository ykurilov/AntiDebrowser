import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Globe,
  Laptop,
  Loader2,
  Pin,
  Plus,
  RefreshCw,
  Shield,
  Wifi,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  FingerprintConfig,
  GroupRecord,
  PlatformOs,
  ProfileCreateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  WebRtcPolicy,
} from "../types";
import {
  countryCodeToFlag,
  formatHostPortSafe,
  languagesForLocale,
  platformLabel,
  proxyFailureBadge,
  webrtcFullLabel,
} from "../utils/format";
import { AppleSwitch } from "./AppleSwitch";

interface CreateProfileModalProps {
  groups: GroupRecord[];
  defaultGroupName?: string;
  defaultWebRtcPolicy: WebRtcPolicy;
  onClose: () => void;
  onCreate: (input: ProfileCreateInput) => Promise<void>;
}

export function CreateProfileModal({
  groups,
  defaultGroupName = "",
  defaultWebRtcPolicy,
  onClose,
  onCreate,
}: CreateProfileModalProps) {
  const [name, setName] = useState("");
  const [groupName, setGroupName] = useState(defaultGroupName);
  const [platformOs, setPlatformOs] = useState<PlatformOs>("macos");
  const [webrtcPolicy, setWebrtcPolicy] =
    useState<WebRtcPolicy>(defaultWebRtcPolicy);
  const [keepOpen, setKeepOpen] = useState(false);
  const [tagsText, setTagsText] = useState("");
  const [notes, setNotes] = useState("");

  // Proxy
  const [proxyRaw, setProxyRaw] = useState("");
  const [defaultScheme, setDefaultScheme] = useState<ProxyScheme>("socks5");
  const [parsedProxy, setParsedProxy] = useState<ProxySpec | null>(null);
  const [proxyParseErr, setProxyParseErr] = useState<string | null>(null);
  const [checkingProxy, setCheckingProxy] = useState(false);
  const [proxyResult, setProxyResult] = useState<ProxyCheckResult | null>(null);

  // Fingerprint preview
  const [fingerprint, setFingerprint] = useState<FingerprintConfig | null>(null);
  const [loadingFp, setLoadingFp] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadFingerprint = async (
    os: PlatformOs,
    tz?: string | null,
    loc?: string | null,
  ) => {
    setLoadingFp(true);
    try {
      const fp = await api.generateFingerprintPreview(os, tz, loc);
      setFingerprint(fp);
    } catch {
      // Keep existing preview if call fails
    } finally {
      setLoadingFp(false);
    }
  };

  useEffect(() => {
    void loadFingerprint(platformOs);
  }, [platformOs]);

  useEffect(() => {
    const trimmed = proxyRaw.trim();
    if (!trimmed) {
      setParsedProxy(null);
      setProxyParseErr(null);
      setProxyResult(null);
      return;
    }
    let cancelled = false;
    const t = window.setTimeout(() => {
      void api
        .parseProxyInput(trimmed, defaultScheme)
        .then((spec) => {
          if (!cancelled) {
            setParsedProxy(spec);
            setProxyParseErr(null);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setParsedProxy(null);
            setProxyParseErr(formatError(err));
          }
        });
    }, 150);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
    };
  }, [proxyRaw, defaultScheme]);

  const handleCheckProxy = async () => {
    if (!parsedProxy) return;
    setCheckingProxy(true);
    try {
      const res = await api.checkProxySpec(parsedProxy, null);
      setProxyResult(res);
      if (res.status === "working" && res.geo && fingerprint) {
        const nextLocale = res.geo.locale || fingerprint.locale;
        const nextTz = res.geo.timezone || fingerprint.timezone;
        setFingerprint({
          ...fingerprint,
          timezone: nextTz,
          locale: nextLocale,
          languages: languagesForLocale(nextLocale),
          geolocation:
            res.geo.latitude !== null && res.geo.longitude !== null
              ? {
                  latitude: res.geo.latitude,
                  longitude: res.geo.longitude,
                  accuracy: 35,
                  manual: false,
                }
              : fingerprint.geolocation,
        });
      }
    } catch (err) {
      setProxyParseErr(formatError(err));
    } finally {
      setCheckingProxy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setSubmitError("Укажите название профиля");
      return;
    }
    if (proxyRaw.trim() && !parsedProxy) {
      setSubmitError("Исправьте формат прокси или очистите поле");
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    try {
      const tags = tagsText
        .split(/[,\s]+/)
        .map((t) => t.trim().replace(/^#/, ""))
        .filter(Boolean);
      await onCreate({
        name: cleanName,
        group_name: groupName,
        tags,
        notes: notes.trim(),
        proxy: parsedProxy,
        platform_os: platformOs,
        fingerprint,
        webrtc_policy: webrtcPolicy,
        keep_open: keepOpen,
      });
      onClose();
    } catch (err) {
      setSubmitError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      style={{ backgroundColor: "var(--bg-backdrop)" }}
      className="fixed inset-0 z-40 flex items-center justify-center p-5 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <form
        onSubmit={(e) => void handleSubmit(e)}
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--bg-sheet)",
          boxShadow: "var(--shadow-sheet)",
        }}
        className="w-full max-w-[600px] max-h-[88vh] rounded-[18px] flex flex-col overflow-hidden backdrop-blur-2xl animate-sheet-in"
      >
        {/* Sheet Header */}
        <div
          style={{ borderBottom: "1px solid var(--border-hairline)" }}
          className="px-5 py-4 flex items-center justify-between shrink-0"
        >
          <div>
            <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
              Новый профиль Chromium
            </h2>
            <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
              Изолированная папка, собственный отпечаток и защита WebRTC
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Sheet Body */}
        <div className="flex-1 overflow-y-auto mac-scroll p-5 space-y-4">
          {submitError && (
            <div
              style={{
                backgroundColor: "var(--danger-soft)",
                border: "1px solid var(--danger-border)",
                color: "var(--danger-text)",
              }}
              className="rounded-[10px] px-3 py-2 text-[12px] font-medium flex items-center gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0" />
              {submitError}
            </div>
          )}

          {/* Name + Folder */}
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
            <div className="sm:col-span-3 space-y-1.5">
              <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Название профиля *
              </label>
              <input
                autoFocus
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Например: EU Реклама · Берлин"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
              />
            </div>
            <div className="sm:col-span-2 space-y-1.5">
              <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Папка
              </label>
              <select
                value={groupName}
                onChange={(e) => setGroupName(e.target.value)}
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
              >
                <option value="">Без папки</option>
                {groups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* OS Picker */}
          <div className="space-y-1.5">
            <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <Laptop className="w-3.5 h-3.5" />
              Операционная система профиля
            </label>
            <div
              style={{ backgroundColor: "var(--bg-segmented)" }}
              className="grid grid-cols-3 gap-1 p-[3px] rounded-[10px]"
            >
              {(["macos", "windows", "linux"] as PlatformOs[]).map((os) => {
                const active = platformOs === os;
                return (
                  <button
                    key={os}
                    type="button"
                    onClick={() => setPlatformOs(os)}
                    style={{
                      backgroundColor: active
                        ? "var(--bg-segmented-active)"
                        : "transparent",
                      boxShadow: active ? "var(--shadow-segmented)" : "none",
                      color: active
                        ? "var(--text-primary)"
                        : "var(--text-secondary)",
                    }}
                    className="py-1.5 px-2 rounded-[7.5px] text-[12.5px] font-semibold hig-transition cursor-pointer"
                  >
                    {platformLabel(os)}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Smart Proxy Input + Instant Check */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] p-3.5 space-y-2.5"
          >
            <div className="flex items-center justify-between gap-2">
              <label className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Globe className="w-3.5 h-3.5 text-[var(--accent)]" />
                Прокси (опционально)
              </label>
              <div
                style={{ backgroundColor: "var(--bg-segmented)" }}
                className="inline-flex p-[2px] rounded-[7px]"
              >
                {(["socks5", "http", "https"] as ProxyScheme[]).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setDefaultScheme(s)}
                    style={{
                      backgroundColor:
                        defaultScheme === s
                          ? "var(--bg-segmented-active)"
                          : "transparent",
                      color:
                        defaultScheme === s
                          ? "var(--text-primary)"
                          : "var(--text-tertiary)",
                      boxShadow:
                        defaultScheme === s
                          ? "var(--shadow-segmented)"
                          : "none",
                    }}
                    className="px-2 py-0.5 rounded-[5px] text-[10.5px] font-semibold uppercase cursor-pointer"
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <input
                type="text"
                value={proxyRaw}
                onChange={(e) => setProxyRaw(e.target.value)}
                placeholder="host:port:user:pass или socks5://user:pass@host:port"
                className="hig-input flex-1 rounded-[9px] px-3 py-1.5 text-[12.5px] font-mono-tabular"
              />
              <button
                type="button"
                disabled={!parsedProxy || checkingProxy}
                onClick={() => void handleCheckProxy()}
                style={{
                  backgroundColor: "var(--bg-card)",
                  border: "1px solid var(--border-strong)",
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[9px] text-[12px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-40 active:scale-[0.98] hig-transition cursor-pointer shrink-0"
              >
                {checkingProxy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Wifi className="w-3.5 h-3.5 text-[var(--accent)]" />
                )}
                Проверить
              </button>
            </div>

            {proxyParseErr && (
              <p
                className="text-[11.5px] font-medium"
                style={{ color: "var(--warning-text)" }}
              >
                {proxyParseErr}
              </p>
            )}

            {parsedProxy && !proxyResult && (
              <p className="text-[11.5px] text-[var(--text-secondary)] font-mono-tabular">
                Распознано: {parsedProxy.scheme.toUpperCase()} ·{" "}
                {formatHostPortSafe(parsedProxy)}
                {parsedProxy.username ? " · с авторизацией" : " · без пароля"}
              </p>
            )}

            {proxyResult && (
              <div
                style={{
                  backgroundColor:
                    proxyResult.status === "working"
                      ? "var(--success-soft)"
                      : "var(--danger-soft)",
                  color:
                    proxyResult.status === "working"
                      ? "var(--success-text)"
                      : "var(--danger-text)",
                }}
                className="rounded-[9px] px-3 py-2 text-[11.5px] flex items-center justify-between gap-2"
              >
                <span className="flex items-center gap-1.5 font-medium">
                  {proxyResult.status === "working" ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  {proxyResult.status === "working"
                    ? `${countryCodeToFlag(proxyResult.geo?.country_code)} ${proxyResult.exit_ip ?? ""} · ${proxyResult.geo?.city ?? proxyResult.geo?.country_name ?? "OK"}`
                    : proxyFailureBadge(proxyResult.failure_reason).title}
                </span>
                {proxyResult.latency_ms !== null && (
                  <span className="font-mono-tabular font-semibold shrink-0">
                    {proxyResult.latency_ms} мс
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Auto Fingerprint Preview */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] p-3.5 space-y-2.5"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Fingerprint className="w-3.5 h-3.5 text-[var(--accent)]" />
                Отпечаток устройства
              </div>
              <button
                type="button"
                disabled={loadingFp}
                onClick={() =>
                  void loadFingerprint(
                    platformOs,
                    fingerprint?.timezone,
                    fingerprint?.locale,
                  )
                }
                style={{ color: "var(--accent)" }}
                className="inline-flex items-center gap-1 text-[11.5px] font-semibold hover:underline cursor-pointer"
              >
                <RefreshCw
                  className={`w-3 h-3 ${loadingFp ? "animate-spin" : ""}`}
                />
                Перегенерировать
              </button>
            </div>

            {fingerprint && (
              <div className="grid grid-cols-2 gap-2 text-[11.5px] tabular-nums">
                <div>
                  <span className="text-[var(--text-tertiary)]">Экран: </span>
                  <span className="font-mono-tabular text-[var(--text-primary)]">
                    {fingerprint.screen_width}×{fingerprint.screen_height} (
                    {fingerprint.device_pixel_ratio}x)
                  </span>
                </div>
                <div>
                  <span className="text-[var(--text-tertiary)]">Ресурсы: </span>
                  <span className="font-mono-tabular text-[var(--text-primary)]">
                    {fingerprint.hardware_concurrency} ядер ·{" "}
                    {fingerprint.device_memory} ГБ
                  </span>
                </div>
                <div>
                  <span className="text-[var(--text-tertiary)]">Пояс / Язык: </span>
                  <span className="font-mono-tabular text-[var(--text-primary)]">
                    {fingerprint.timezone} · {fingerprint.locale}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--text-tertiary)]">Seed: </span>
                  <span className="font-mono-tabular text-[var(--text-primary)]">
                    #{fingerprint.seed}
                  </span>
                </div>
                <div className="col-span-2 truncate">
                  <span className="text-[var(--text-tertiary)]">GPU: </span>
                  <span className="text-[var(--text-secondary)]">
                    {fingerprint.webgl_renderer}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* WebRTC + Keep Open */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                <Shield className="w-3.5 h-3.5" />
                Политика WebRTC
              </label>
              <select
                value={webrtcPolicy}
                onChange={(e) =>
                  setWebrtcPolicy(e.target.value as WebRtcPolicy)
                }
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12px]"
              >
                <option value="disable_non_proxied_udp">
                  {webrtcFullLabel("disable_non_proxied_udp")}
                </option>
                <option value="default_public_interface_only">
                  {webrtcFullLabel("default_public_interface_only")}
                </option>
                <option value="disabled">
                  {webrtcFullLabel("disabled")}
                </option>
              </select>
            </div>

            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[10px] px-3 py-2 flex items-center justify-between gap-2 self-end"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[12px] font-semibold text-[var(--text-primary)]">
                  <Pin className="w-3 h-3 text-[var(--accent)]" />
                  Keep Open
                </div>
                <div className="text-[10.5px] text-[var(--text-tertiary)] truncate">
                  Постоянный автозапуск
                </div>
              </div>
              <AppleSwitch
                checked={keepOpen}
                onChange={setKeepOpen}
                ariaLabel="Постоянный профиль"
              />
            </div>
          </div>

          {/* Tags + Notes */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Теги (через запятую или пробел)
              </label>
              <input
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="ads, de, client"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px]"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Заметка
              </label>
              <input
                type="text"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Назначение или комментарий…"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px]"
              />
            </div>
          </div>
        </div>

        {/* Sheet Footer */}
        <div
          style={{ borderTop: "1px solid var(--border-hairline)" }}
          className="px-5 py-3.5 flex items-center justify-end gap-2.5 shrink-0"
        >
          <button
            type="button"
            onClick={onClose}
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
            }}
            className="px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer hig-transition"
          >
            Отмена
          </button>
          <button
            type="submit"
            disabled={submitting}
            style={{
              backgroundColor: "var(--accent)",
              boxShadow: "0 1px 3px rgba(0, 122, 255, 0.28)",
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
          >
            {submitting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Plus className="w-3.5 h-3.5 stroke-[2.5]" />
            )}
            Создать профиль
          </button>
        </div>
      </form>
    </div>
  );
}
