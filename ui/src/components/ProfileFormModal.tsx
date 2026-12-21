import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Eraser,
  Fingerprint,
  Globe,
  Laptop,
  Loader2,
  Pin,
  Plus,
  Puzzle,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldOff,
  Trash2,
  Wifi,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  CloseCleanupPolicy,
  ExtensionRecord,
  FingerprintConfig,
  GroupRecord,
  PlatformOs,
  Profile,
  ProfileCreateInput,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  WebRtcPolicy,
} from "../types";
import {
  countryCodeToFlag,
  formatHostPortSafe,
  formatSerial,
  languagesForLocale,
  platformLabel,
  proxyFailureBadge,
  webrtcFullLabel,
} from "../utils/format";
import {
  proxiesEqual,
  proxyCheckPersistence,
  proxyInputKey,
  serializeProxyForInput,
} from "../utils/proxy";
import { AppleSwitch } from "./AppleSwitch";
import { ProxyInput } from "./ProxyInput";

export interface ProfileFormModalProps {
  editingProfile?: Profile | null;
  isRunning?: boolean;
  groups: GroupRecord[];
  extensions: ExtensionRecord[];
  defaultGroupName?: string;
  defaultWebRtcPolicy: WebRtcPolicy;
  onClose: () => void;
  onCreate?: (input: ProfileCreateInput) => Promise<void>;
  onUpdate?: (
    profileId: string,
    patch: ProfileUpdateInput,
    meta: {
      personaChanged: boolean;
      checkedProxyResult?: ProxyCheckResult | null;
    },
  ) => Promise<void>;
}

const DEFAULT_CLOSE_CLEANUP: CloseCleanupPolicy = {
  clear_history: false,
  clear_tabs: false,
  clear_cookies: false,
  clear_site_storage: false,
};

const CLOSE_CLEANUP_ITEMS: Array<{
  key: keyof CloseCleanupPolicy;
  label: string;
}> = [
  { key: "clear_history", label: "История" },
  { key: "clear_tabs", label: "Вкладки" },
  { key: "clear_cookies", label: "Cookies и входы" },
  { key: "clear_site_storage", label: "Хранилище сайтов" },
];

function stringArraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((v, idx) => v === b[idx]);
}

export function ProfileFormModal({
  editingProfile = null,
  isRunning = false,
  groups,
  extensions,
  defaultGroupName = "",
  defaultWebRtcPolicy,
  onClose,
  onCreate,
  onUpdate,
}: ProfileFormModalProps) {
  const isEdit = Boolean(editingProfile);

  const [name, setName] = useState(() => editingProfile?.name ?? "");
  const [groupName, setGroupName] = useState(
    () => editingProfile?.group_name ?? defaultGroupName,
  );
  const [platformOs, setPlatformOs] = useState<PlatformOs>(
    () => editingProfile?.fingerprint.platform_os ?? "macos",
  );
  const [webrtcPolicy, setWebrtcPolicy] = useState<WebRtcPolicy>(
    () => editingProfile?.webrtc_policy ?? defaultWebRtcPolicy,
  );
  const [keepOpen, setKeepOpen] = useState(
    () => editingProfile?.keep_open ?? false,
  );
  const [blockAgentAccess, setBlockAgentAccess] = useState(
    () => editingProfile?.block_agent_access ?? false,
  );
  const [closeCleanup, setCloseCleanup] = useState<CloseCleanupPolicy>(() => ({
    ...DEFAULT_CLOSE_CLEANUP,
    ...(editingProfile?.close_cleanup ?? {}),
  }));
  const [selectedExtensions, setSelectedExtensions] = useState<string[]>(() =>
    editingProfile ? [...editingProfile.extensions] : [],
  );
  const [tagsText, setTagsText] = useState(() =>
    editingProfile ? editingProfile.tags.join(", ") : "",
  );
  const [notes, setNotes] = useState(() => editingProfile?.notes ?? "");

  // Proxy state
  const initialProxyRaw = useRef(
    serializeProxyForInput(editingProfile?.proxy ?? null),
  );
  const [proxyRaw, setProxyRaw] = useState(() => initialProxyRaw.current);
  const [defaultScheme, setDefaultScheme] = useState<ProxyScheme>(
    () => editingProfile?.proxy?.scheme ?? "socks5",
  );
  const [parsedProxy, setParsedProxy] = useState<ProxySpec | null>(
    () => editingProfile?.proxy ?? null,
  );
  const [proxyParseErr, setProxyParseErr] = useState<string | null>(null);
  const [checkingProxy, setCheckingProxy] = useState(false);
  const [proxyResult, setProxyResult] = useState<ProxyCheckResult | null>(
    () => editingProfile?.last_proxy_check ?? null,
  );
  const [proxyCheckedInModal, setProxyCheckedInModal] = useState(false);
  // Sequence numbers let late answers for an outdated input be ignored.
  const parseSeqRef = useRef(0);
  const checkSeqRef = useRef(0);
  // Key (text + default scheme) the current `parsedProxy` was produced from.
  const parsedProxyKeyRef = useRef<string | null>(
    editingProfile?.proxy
      ? proxyInputKey(initialProxyRaw.current, editingProfile.proxy.scheme)
      : null,
  );
  // Key of the proxy input that `proxyResult` was checked for in this modal.
  const checkedProxyKeyRef = useRef<string | null>(null);
  const fpSeqRef = useRef(0);

  // Fingerprint state
  const [fingerprint, setFingerprint] = useState<FingerprintConfig | null>(() =>
    editingProfile ? structuredClone(editingProfile.fingerprint) : null,
  );
  const [loadingFp, setLoadingFp] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadFingerprint = async (
    os: PlatformOs,
    tz?: string | null,
    loc?: string | null,
  ) => {
    const seq = ++fpSeqRef.current;
    setLoadingFp(true);
    try {
      const fp = await api.generateFingerprintPreview(os, tz, loc);
      // A newer request (fast OS switch) supersedes this answer.
      if (seq === fpSeqRef.current) setFingerprint(fp);
    } catch {
      // Keep existing preview if call fails
    } finally {
      if (seq === fpSeqRef.current) setLoadingFp(false);
    }
  };

  // In create mode, generate an initial fingerprint preview once on mount.
  // In edit mode, preserve editingProfile.fingerprint until the user switches OS or regenerates.
  useEffect(() => {
    if (!editingProfile) {
      void loadFingerprint("macos");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Debounced proxy parsing whenever proxyRaw or defaultScheme changes
  useEffect(() => {
    const trimmed = proxyRaw.trim();
    if (!trimmed) {
      parseSeqRef.current += 1;
      parsedProxyKeyRef.current = null;
      setParsedProxy(null);
      setProxyParseErr(null);
      return;
    }

    const key = proxyInputKey(trimmed, defaultScheme);

    // Avoid redundant parse on initial mount in edit mode when raw input matches original proxy
    if (
      editingProfile?.proxy &&
      trimmed === initialProxyRaw.current &&
      defaultScheme === editingProfile.proxy.scheme
    ) {
      parseSeqRef.current += 1;
      parsedProxyKeyRef.current = key;
      setParsedProxy(editingProfile.proxy);
      setProxyParseErr(null);
      return;
    }

    const seq = ++parseSeqRef.current;
    const t = window.setTimeout(() => {
      void api
        .parseProxyInput(trimmed, defaultScheme)
        .then((spec) => {
          if (seq !== parseSeqRef.current) return;
          parsedProxyKeyRef.current = key;
          setParsedProxy(spec);
          setProxyParseErr(null);
        })
        .catch((err) => {
          if (seq !== parseSeqRef.current) return;
          parsedProxyKeyRef.current = null;
          setParsedProxy(null);
          setProxyParseErr(formatError(err));
        });
    }, 150);
    return () => {
      window.clearTimeout(t);
    };
  }, [proxyRaw, defaultScheme, editingProfile]);

  /** Drops the proxy check of an input that no longer matches the field. */
  const invalidateProxyCheck = () => {
    checkSeqRef.current += 1;
    checkedProxyKeyRef.current = null;
    setCheckingProxy(false);
    setProxyResult(null);
    setProxyCheckedInModal(false);
  };

  /** Returns the proxy for the current field text, parsing it now if the debounced parse is behind. */
  const resolveCurrentProxy = async (): Promise<ProxySpec | null> => {
    const trimmed = proxyRaw.trim();
    if (!trimmed) return null;
    const key = proxyInputKey(trimmed, defaultScheme);
    if (parsedProxy && parsedProxyKeyRef.current === key) return parsedProxy;
    const seq = ++parseSeqRef.current;
    const spec = await api.parseProxyInput(trimmed, defaultScheme);
    if (seq === parseSeqRef.current) {
      parsedProxyKeyRef.current = key;
      setParsedProxy(spec);
      setProxyParseErr(null);
    }
    return spec;
  };

  const handleSelectOs = (os: PlatformOs) => {
    if (os === platformOs) return;
    setPlatformOs(os);
    void loadFingerprint(os, fingerprint?.timezone, fingerprint?.locale);
  };

  const handleProxyRawChange = (next: string) => {
    setProxyRaw(next);
    invalidateProxyCheck();
  };

  const handleSelectScheme = (scheme: ProxyScheme) => {
    if (scheme === defaultScheme) return;
    setDefaultScheme(scheme);
    const trimmed = proxyRaw.trim();
    if (/^(https?|socks5):\/\//i.test(trimmed)) {
      setProxyRaw(trimmed.replace(/^(https?|socks5):\/\//i, `${scheme}://`));
    }
    invalidateProxyCheck();
  };

  const handleClearProxy = () => {
    setProxyRaw("");
    parseSeqRef.current += 1;
    parsedProxyKeyRef.current = null;
    setParsedProxy(null);
    setProxyParseErr(null);
    invalidateProxyCheck();
  };

  const handleCheckProxy = async () => {
    if (!proxyRaw.trim()) return;
    const key = proxyInputKey(proxyRaw, defaultScheme);
    const seq = ++checkSeqRef.current;
    setCheckingProxy(true);
    setProxyParseErr(null);
    try {
      const spec = await resolveCurrentProxy();
      if (!spec || seq !== checkSeqRef.current) return;
      const isSavedProxy = proxiesEqual(spec, editingProfile?.proxy ?? null);
      const res = await api.checkProxySpec(
        spec,
        isSavedProxy ? (editingProfile?.id ?? null) : null,
      );
      // The field changed while the check was running: this answer is for another proxy.
      if (seq !== checkSeqRef.current) return;
      checkedProxyKeyRef.current = key;
      setProxyResult(res);
      setProxyCheckedInModal(true);
    } catch (err) {
      if (seq === checkSeqRef.current) setProxyParseErr(formatError(err));
    } finally {
      if (seq === checkSeqRef.current) setCheckingProxy(false);
    }
  };

  const handleApplyGeo = () => {
    const geo = proxyResult?.geo;
    if (!geo || !fingerprint) return;
    const nextLocale = geo.locale || fingerprint.locale;
    const nextTz = geo.timezone || fingerprint.timezone;
    setFingerprint({
      ...fingerprint,
      timezone: nextTz,
      timezone_manual: false,
      locale: nextLocale,
      languages: languagesForLocale(nextLocale),
      geolocation:
        geo.latitude !== null && geo.longitude !== null
          ? {
              latitude: geo.latitude,
              longitude: geo.longitude,
              accuracy: 35,
              manual: false,
            }
          : fingerprint.geolocation,
    });
  };

  const handleToggleExtension = (extId: string) => {
    setSelectedExtensions((prev) =>
      prev.includes(extId)
        ? prev.filter((id) => id !== extId)
        : [...prev, extId],
    );
  };

  const handleToggleCloseCleanup = (key: keyof CloseCleanupPolicy) => {
    setCloseCleanup((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loadingFp) return;
    const cleanName = name.trim();
    if (!cleanName) {
      setSubmitError("Укажите название профиля");
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    try {
      // Never trust the debounced parse: the field may have changed a moment ago.
      const proxyToSave = await resolveCurrentProxy();
      const checkedResult =
        proxyToSave &&
        proxyCheckedInModal &&
        proxyResult &&
        checkedProxyKeyRef.current === proxyInputKey(proxyRaw, defaultScheme)
          ? proxyResult
          : null;

      const tags = tagsText
        .split(/[,\s]+/)
        .map((t) => t.trim().replace(/^#/, ""))
        .filter(Boolean);

      if (editingProfile && onUpdate) {
        const patch: ProfileUpdateInput = {
          name: cleanName,
          group_name: groupName,
          tags,
          notes: notes.trim(),
          webrtc_policy: webrtcPolicy,
          keep_open: keepOpen,
          block_agent_access: blockAgentAccess,
          close_cleanup: closeCleanup,
          extensions: selectedExtensions,
        };

        let proxyChanged = false;
        if (!proxyToSave) {
          if (editingProfile.proxy !== null) {
            patch.clear_proxy = true;
            patch.clear_proxy_error = true;
            proxyChanged = true;
          }
        } else {
          proxyChanged = !proxiesEqual(proxyToSave, editingProfile.proxy);
          if (proxyChanged || checkedResult) {
            patch.proxy = proxyToSave;
            if (checkedResult) {
              Object.assign(patch, proxyCheckPersistence(checkedResult));
            } else {
              patch.clear_proxy_error = true;
            }
          }
        }

        const fpChanged = Boolean(
          fingerprint &&
            JSON.stringify(fingerprint) !==
              JSON.stringify(editingProfile.fingerprint),
        );
        if (fpChanged && fingerprint) {
          patch.fingerprint = fingerprint;
        }

        const webrtcChanged = webrtcPolicy !== editingProfile.webrtc_policy;
        const extChanged = !stringArraysEqual(
          selectedExtensions,
          editingProfile.extensions,
        );
        const personaChanged =
          proxyChanged || fpChanged || webrtcChanged || extChanged;

        await onUpdate(editingProfile.id, patch, {
          personaChanged,
          checkedProxyResult: checkedResult ?? undefined,
        });
        onClose();
      } else if (onCreate) {
        await onCreate({
          name: cleanName,
          group_name: groupName,
          tags,
          notes: notes.trim(),
          proxy: proxyToSave,
          last_proxy_check: checkedResult,
          platform_os: platformOs,
          fingerprint,
          webrtc_policy: webrtcPolicy,
          keep_open: keepOpen,
          block_agent_access: blockAgentAccess,
          close_cleanup: closeCleanup,
          extensions: selectedExtensions,
        });
        onClose();
      }
    } catch (err) {
      setSubmitError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const geoApplied = Boolean(
    proxyResult?.status === "working" &&
      proxyResult.geo &&
      fingerprint &&
      (!proxyResult.geo.timezone ||
        fingerprint.timezone === proxyResult.geo.timezone) &&
      (!proxyResult.geo.locale || fingerprint.locale === proxyResult.geo.locale),
  );

  const hasProxyValue = Boolean(proxyRaw.trim() || parsedProxy);

  // A dirty form must not vanish on a stray click on the backdrop.
  const formSnapshot = JSON.stringify({
    name,
    groupName,
    platformOs,
    webrtcPolicy,
    keepOpen,
    blockAgentAccess,
    closeCleanup,
    selectedExtensions,
    tagsText,
    notes,
    proxyRaw,
    defaultScheme,
    // In create mode the preview is generated on mount, so it is not user input.
    fingerprint: isEdit ? fingerprint : null,
  });
  const initialSnapshotRef = useRef<string | null>(null);
  if (initialSnapshotRef.current === null) {
    initialSnapshotRef.current = formSnapshot;
  }
  const isDirty = formSnapshot !== initialSnapshotRef.current;

  return (
    <div
      style={{ backgroundColor: "var(--bg-backdrop)" }}
      className="fixed inset-0 z-40 flex items-center justify-center p-5 backdrop-blur-sm animate-fade-in"
      onClick={() => {
        if (!isDirty) onClose();
      }}
    >
      <form
        onSubmit={(e) => void handleSubmit(e)}
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--bg-sheet)",
          boxShadow: "var(--shadow-sheet)",
        }}
        className="w-full max-w-[630px] max-h-[92vh] rounded-[18px] flex flex-col overflow-hidden backdrop-blur-2xl animate-sheet-in"
      >
        {/* Sheet Header */}
        <div
          style={{ borderBottom: "1px solid var(--border-hairline)" }}
          className="px-5 py-3.5 flex items-center justify-between gap-3 shrink-0"
        >
          <div className="min-w-0">
            <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
              {isEdit ? "Редактировать профиль" : "Новый профиль Chromium"}
            </h2>
            {isEdit && editingProfile ? (
              <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[var(--text-secondary)]">
                <span className="font-mono-tabular">
                  {formatSerial(editingProfile.serial, editingProfile.custom_no)}{" "}
                  · {editingProfile.id}
                </span>
                {isRunning && (
                  <span
                    style={{
                      backgroundColor: "var(--success-soft)",
                      color: "var(--success-text)",
                    }}
                    className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-full text-[10.5px] font-semibold"
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{ backgroundColor: "var(--success)" }}
                    />
                    Запущен
                  </span>
                )}
              </div>
            ) : (
              <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
                Изолированная папка, собственный отпечаток и защита WebRTC
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрыть окно"
            className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Sheet Body */}
        <div className="flex-1 overflow-y-auto mac-scroll px-5 py-3.5 space-y-3">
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

          {/* 1. Name + Folder */}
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

          {/* 2. OS Picker */}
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
                    onClick={() => handleSelectOs(os)}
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

          {/* 3. Smart Proxy Input + Instant Check + Diagnostic Card */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] p-3 space-y-2"
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <label className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Globe className="w-3.5 h-3.5 text-[var(--accent)]" />
                Прокси (опционально)
              </label>

              <div className="flex items-center gap-2">
                {hasProxyValue && (
                  <button
                    type="button"
                    onClick={handleClearProxy}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[7px] text-[11px] font-medium text-[var(--text-tertiary)] hover:text-[var(--danger-text)] hover:bg-[var(--danger-soft)] hig-transition cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" />
                    Очистить прокси
                  </button>
                )}
                <div
                  style={{ backgroundColor: "var(--bg-segmented)" }}
                  className="inline-flex p-[2px] rounded-[7px]"
                >
                  {(["socks5", "http", "https"] as ProxyScheme[]).map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => handleSelectScheme(s)}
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
            </div>

            <div className="flex items-center gap-2">
              <ProxyInput
                value={proxyRaw}
                onChange={handleProxyRawChange}
                savedProxy={editingProfile?.proxy ?? null}
                placeholder="host:port:user:pass или socks5://user:pass@host:port"
                className="hig-input rounded-[9px] px-3 py-1.5 text-[12.5px] font-mono-tabular"
              />
              <button
                type="button"
                disabled={!proxyRaw.trim() || checkingProxy}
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
              <ModalProxyDiagnosticCard
                result={proxyResult}
                geoApplied={geoApplied}
                onApplyGeo={handleApplyGeo}
              />
            )}
          </div>

          {/* 4. Fingerprint Preview */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] p-3 space-y-2"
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
                  <span className="text-[var(--text-tertiary)]">
                    Пояс / Язык:{" "}
                  </span>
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

          {/* 5. WebRTC + Keep Open */}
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
                {webrtcPolicy === "disabled" && (
                  <option value="disabled">{webrtcFullLabel("disabled")}</option>
                )}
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

          {/* 5a. Block Agent Access (MCP) */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] px-3 py-2.5 flex items-center justify-between gap-3"
          >
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <ShieldOff
                  className="w-3.5 h-3.5 shrink-0"
                  style={{
                    color: blockAgentAccess
                      ? "var(--warning-text)"
                      : "var(--text-secondary)",
                  }}
                />
                Запретить доступ агентам (MCP)
              </div>
              <p className="text-[11px] text-[var(--text-tertiary)]">
                Скрыть профиль от ИИ-агентов и запретить подключение через MCP
              </p>
            </div>
            <AppleSwitch
              checked={blockAgentAccess}
              onChange={setBlockAgentAccess}
              ariaLabel="Запретить доступ агентам (MCP)"
            />
          </div>

          {/* 5b. Close Cleanup Policy */}
          <div
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-hairline)",
            }}
            className="rounded-[12px] p-3 space-y-2"
          >
            <div className="space-y-0.5">
              <span className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Eraser className="w-3.5 h-3.5 text-[var(--accent)]" />
                Очистка при закрытии
              </span>
              <p className="text-[11px] text-[var(--text-tertiary)]">
                По умолчанию всё сохраняется. Отметьте, что удалять при закрытии профиля:
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {CLOSE_CLEANUP_ITEMS.map((item) => {
                const active = closeCleanup[item.key];
                return (
                  <button
                    key={item.key}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleToggleCloseCleanup(item.key)}
                    style={{
                      backgroundColor: active
                        ? "var(--accent-soft)"
                        : "var(--bg-card)",
                      border: `1px solid ${
                        active
                          ? "var(--accent-border)"
                          : "var(--border-hairline)"
                      }`,
                      color: active
                        ? "var(--accent)"
                        : "var(--text-secondary)",
                    }}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[12px] font-medium hover:border-[var(--border-strong)] active:scale-[0.97] hig-transition cursor-pointer"
                  >
                    <span
                      style={{
                        backgroundColor: active
                          ? "var(--accent)"
                          : "transparent",
                        border: active
                          ? "1px solid var(--accent)"
                          : "1px solid var(--border-strong)",
                      }}
                      className="w-3.5 h-3.5 rounded-[4px] inline-flex items-center justify-center shrink-0"
                    >
                      {active && (
                        <Check className="w-2.5 h-2.5 text-white stroke-[3]" />
                      )}
                    </span>
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 6. Profile Extensions Chips */}
          {extensions.length > 0 && (
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                  <Puzzle className="w-3.5 h-3.5 text-[var(--accent)]" />
                  Расширения профиля
                </span>
                <span className="text-[11px] font-semibold tabular-nums text-[var(--text-tertiary)]">
                  {selectedExtensions.length} из {extensions.length}
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {extensions.map((ext) => {
                  const active = selectedExtensions.includes(ext.id);
                  return (
                    <button
                      key={ext.id}
                      type="button"
                      onClick={() => handleToggleExtension(ext.id)}
                      style={{
                        backgroundColor: active
                          ? "var(--accent-soft)"
                          : "var(--bg-card)",
                        border: `1px solid ${
                          active
                            ? "var(--accent-border)"
                            : "var(--border-hairline)"
                        }`,
                        color: active
                          ? "var(--accent)"
                          : "var(--text-secondary)",
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[12px] font-medium hover:border-[var(--border-strong)] active:scale-[0.97] hig-transition cursor-pointer"
                    >
                      {active ? (
                        <Check className="w-3 h-3 stroke-[2.5] shrink-0" />
                      ) : (
                        <Puzzle className="w-3 h-3 opacity-65 shrink-0" />
                      )}
                      <span className="truncate max-w-[190px]">{ext.name}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* 7. Tags + Notes */}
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
          className="px-5 py-3 flex items-center justify-end gap-2.5 shrink-0"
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
            disabled={submitting || loadingFp}
            style={{
              backgroundColor: "var(--accent)",
              boxShadow: "0 1px 3px rgba(0, 122, 255, 0.28)",
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
          >
            {submitting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : isEdit ? (
              <Check className="w-3.5 h-3.5 stroke-[2.5]" />
            ) : (
              <Plus className="w-3.5 h-3.5 stroke-[2.5]" />
            )}
            {isEdit ? "Сохранить изменения" : "Создать профиль"}
          </button>
        </div>
      </form>
    </div>
  );
}

function ModalProxyDiagnosticCard({
  result,
  geoApplied,
  onApplyGeo,
}: {
  result: ProxyCheckResult;
  geoApplied: boolean;
  onApplyGeo: () => void;
}) {
  const isOk = result.status === "working";
  const failure = proxyFailureBadge(result.failure_reason);

  if (isOk) {
    return (
      <div
        style={{
          backgroundColor: "var(--success-soft)",
          border: "1px solid var(--success-border)",
        }}
        className="rounded-[10px] p-2.5 space-y-2 text-[11.5px]"
      >
        <div className="flex items-center justify-between gap-2">
          <span
            style={{ color: "var(--success-text)" }}
            className="inline-flex items-center gap-1.5 font-semibold min-w-0 truncate"
          >
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">
              OK · {countryCodeToFlag(result.geo?.country_code)}{" "}
              {result.exit_ip ?? ""}
              {result.geo?.city || result.geo?.country_name
                ? ` · ${[result.geo.city, result.geo.country_name].filter(Boolean).join(", ")}`
                : ""}
            </span>
          </span>
          <div className="flex items-center gap-1.5 shrink-0">
            {result.rotating && (
              <span
                style={{
                  backgroundColor: "var(--bg-card)",
                  color: "var(--accent)",
                }}
                className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
              >
                Ротация
              </span>
            )}
            {result.latency_ms !== null && (
              <span
                style={{ color: "var(--success-text)" }}
                className="font-mono-tabular font-semibold"
              >
                {result.latency_ms} мс
              </span>
            )}
          </div>
        </div>

        {result.geo && (
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="font-mono-tabular text-[11px] text-[var(--text-secondary)]">
              {result.geo.timezone ?? "—"} · {result.geo.locale ?? "—"}
            </span>
            <button
              type="button"
              onClick={onApplyGeo}
              style={{
                backgroundColor: "var(--bg-card)",
                border: "1px solid var(--success-border)",
                color: "var(--success-text)",
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[7px] text-[11px] font-semibold hover:brightness-98 active:scale-[0.98] hig-transition cursor-pointer"
            >
              {geoApplied ? (
                <>
                  <Check className="w-3 h-3 stroke-[2.5]" />
                  Пояс и язык применены
                </>
              ) : (
                <>
                  <Globe className="w-3 h-3" />
                  Применить пояс и язык
                </>
              )}
            </button>
          </div>
        )}
      </div>
    );
  }

  const isWarning = failure.tone === "warning";

  return (
    <div
      style={{
        backgroundColor: isWarning
          ? "var(--warning-soft)"
          : "var(--danger-soft)",
        border: `1px solid ${
          isWarning ? "var(--warning-border)" : "var(--danger-border)"
        }`,
      }}
      className="rounded-[10px] p-2.5 space-y-1 text-[11.5px]"
    >
      <div className="flex items-center justify-between gap-2">
        <span
          style={{
            color: isWarning ? "var(--warning-text)" : "var(--danger-text)",
          }}
          className="inline-flex items-center gap-1.5 font-semibold"
        >
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
          <span>{failure.title}</span>
        </span>
        <span
          style={{
            backgroundColor: "var(--bg-card)",
            color: isWarning ? "var(--warning-text)" : "var(--danger-text)",
          }}
          className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
        >
          {failure.short}
        </span>
      </div>
      {result.diagnostic_message && (
        <p className="text-[11px] leading-snug text-[var(--text-primary)]">
          {result.diagnostic_message}
        </p>
      )}
    </div>
  );
}
