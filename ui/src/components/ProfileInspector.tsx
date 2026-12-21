import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  AppWindow,
  Check,
  CheckCircle2,
  Copy,
  Eraser,
  Eye,
  EyeOff,
  Fingerprint,
  Folder,
  Globe,
  HardDrive,
  Info,
  Loader2,
  Pencil,
  Pin,
  Play,
  Plus,
  Puzzle,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldOff,
  Sparkles,
  Square,
  Trash2,
  Wifi,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  CloseCleanupPolicy,
  ExtensionRecord,
  GroupRecord,
  InspectorTab,
  Profile,
  ProfileRuntimeView,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  RuntimeInfo,
  WebRtcPolicy,
} from "../types";
import {
  avatarPaletteFromSeed,
  countryCodeToFlag,
  formatHostPortSafe,
  formatSerial,
  formatTimestamp,
  languagesForLocale,
  platformLabel,
  profileInitials,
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
import { ConfirmPurgeButton } from "./ConfirmPurgeButton";
import { ProxyInput } from "./ProxyInput";

interface ProfileInspectorProps {
  profile: Profile;
  runtime: ProfileRuntimeView | undefined;
  activeRuntime?: RuntimeInfo | null;
  groups: GroupRecord[];
  extensions: ExtensionRecord[];
  dataDir: string;
  onClose: () => void;
  onUpdateProfile: (
    profileId: string,
    patch: ProfileUpdateInput,
    silent?: boolean,
  ) => Promise<Profile | null>;
  onProfileReplaced: (profile: Profile) => void;
  onSetKeepOpen: (profileId: string, keepOpen: boolean) => Promise<void>;
  onStartProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onFocusProfile: (profileId: string) => void;
  onEditProfile: (profile: Profile) => void;
  onCloneProfile: (profile: Profile) => void;
  onTrashProfile: (profile: Profile) => void;
  onRestoreProfile: (profile: Profile) => void;
  onPurgeProfile: (profile: Profile) => void;
  onOpenExtensionsWorkspace: () => void;
  onNotify: (
    kind: "success" | "error" | "warning" | "info",
    title: string,
    description?: string,
  ) => void;
}

export function ProfileInspector({
  profile,
  runtime,
  activeRuntime = null,
  groups,
  extensions,
  dataDir,
  onClose,
  onUpdateProfile,
  onProfileReplaced,
  onSetKeepOpen,
  onStartProfile,
  onStopProfile,
  onFocusProfile,
  onEditProfile,
  onCloneProfile,
  onTrashProfile,
  onRestoreProfile,
  onPurgeProfile,
  onOpenExtensionsWorkspace,
  onNotify,
}: ProfileInspectorProps) {
  const [tab, setTab] = useState<InspectorTab>("overview");

  // Overview state
  const [notesDraft, setNotesDraft] = useState(profile.notes);
  // The draft only wins over the stored notes after the user actually typed in this field.
  const [notesDirty, setNotesDirty] = useState(false);
  const [savingNotes, setSavingNotes] = useState(false);
  const [tagInput, setTagInput] = useState("");
  const notesDraftRef = useRef(notesDraft);
  notesDraftRef.current = notesDraft;

  // Proxy state
  const savedProxyRaw = serializeProxyForInput(profile.proxy);
  const [proxyRaw, setProxyRaw] = useState(savedProxyRaw);
  const [defaultScheme, setDefaultScheme] = useState<ProxyScheme>(
    profile.proxy?.scheme ?? "socks5",
  );
  const [parsedProxy, setParsedProxy] = useState<ProxySpec | null>(profile.proxy);
  const [parseError, setParseError] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [checkingProxy, setCheckingProxy] = useState(false);
  const [savingProxy, setSavingProxy] = useState(false);
  // Result for an unsaved proxy text; tied to the exact input it was checked for.
  const [draftCheck, setDraftCheck] = useState<{
    key: string;
    result: ProxyCheckResult;
  } | null>(null);
  const parseSeqRef = useRef(0);
  const parsedProxyKeyRef = useRef<string | null>(
    profile.proxy ? proxyInputKey(savedProxyRaw, profile.proxy.scheme) : null,
  );
  const checkSeqRef = useRef(0);
  const profileIdRef = useRef(profile.id);
  profileIdRef.current = profile.id;
  const mountedRef = useRef(true);
  const lastSavedProxyRawRef = useRef(savedProxyRaw);

  // Fingerprint state
  const [mismatchWarning, setMismatchWarning] = useState<string | null>(null);
  const [regeneratingFp, setRegeneratingFp] = useState(false);
  const [capturingFp, setCapturingFp] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Notes edited elsewhere (edit modal, MCP) show up unless the user is typing here.
  useEffect(() => {
    if (!notesDirty) setNotesDraft(profile.notes);
  }, [profile.notes, notesDirty]);

  // Proxy changed elsewhere: follow it unless the user has an unsaved draft.
  useEffect(() => {
    const previous = lastSavedProxyRawRef.current;
    lastSavedProxyRawRef.current = savedProxyRaw;
    if (previous === savedProxyRaw) return;
    setProxyRaw((current) => (current === previous ? savedProxyRaw : current));
    setDraftCheck(null);
  }, [savedProxyRaw]);

  // Real-time parse proxy input
  useEffect(() => {
    const trimmed = proxyRaw.trim();
    if (!trimmed) {
      parseSeqRef.current += 1;
      parsedProxyKeyRef.current = null;
      setParsedProxy(null);
      setParseError(null);
      return;
    }
    const key = proxyInputKey(trimmed, defaultScheme);
    if (
      profile.proxy &&
      trimmed === savedProxyRaw &&
      defaultScheme === profile.proxy.scheme
    ) {
      parseSeqRef.current += 1;
      parsedProxyKeyRef.current = key;
      setParsedProxy(profile.proxy);
      setParseError(null);
      return;
    }
    const seq = ++parseSeqRef.current;
    const timer = window.setTimeout(() => {
      void api
        .parseProxyInput(trimmed, defaultScheme)
        .then((spec) => {
          if (seq !== parseSeqRef.current) return;
          parsedProxyKeyRef.current = key;
          setParsedProxy(spec);
          setParseError(null);
        })
        .catch((err) => {
          if (seq !== parseSeqRef.current) return;
          parsedProxyKeyRef.current = null;
          setParsedProxy(null);
          setParseError(formatError(err));
        });
    }, 140);

    return () => {
      window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [proxyRaw, defaultScheme, savedProxyRaw]);

  /** Proxy for the current field text, parsed right now if the debounced parse is behind. */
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
      setParseError(null);
    }
    return spec;
  };

  // Check locale / timezone mismatch
  useEffect(() => {
    let cancelled = false;
    void api
      .checkLocaleTimezoneMismatch(
        profile.fingerprint.locale,
        profile.fingerprint.timezone,
      )
      .then((warning) => {
        if (!cancelled) setMismatchWarning(warning);
      })
      .catch(() => {
        if (!cancelled) setMismatchWarning(null);
      });
    return () => {
      cancelled = true;
    };
  }, [profile.fingerprint.locale, profile.fingerprint.timezone]);

  const state = runtime?.state ?? "stopped";
  const isRunning = state === "running";
  const isBusy = state === "starting" || state === "stopping";
  const isTrashed = profile.trashed_at > 0;
  const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
  const draftKey = proxyInputKey(proxyRaw, defaultScheme);
  const currentDraftCheck =
    draftCheck && draftCheck.key === draftKey ? draftCheck.result : null;

  const draftIsSaved = proxiesEqual(parsedProxy, profile.proxy);
  // A fresh result for the unsaved text wins; otherwise show the stored one while the field matches it.
  const displayedProxyCheck =
    currentDraftCheck ?? (draftIsSaved ? profile.last_proxy_check : null);
  const isUnsavedProxyCheck = currentDraftCheck !== null && !draftIsSaved;

  const handleSaveNotes = async () => {
    const savedDraft = notesDraft;
    setSavingNotes(true);
    try {
      const updated = await onUpdateProfile(profile.id, { notes: savedDraft });
      // Keep the draft protected if the user kept typing while the save was running.
      if (updated && notesDraftRef.current === savedDraft) {
        setNotesDirty(false);
      }
    } finally {
      setSavingNotes(false);
    }
  };

  const handleAddTag = async () => {
    const clean = tagInput.trim().replace(/^#/, "");
    if (!clean) return;
    if (profile.tags.includes(clean)) {
      setTagInput("");
      return;
    }
    setTagInput("");
    await onUpdateProfile(profile.id, { tags: [...profile.tags, clean] }, true);
  };

  const handleRemoveTag = async (tag: string) => {
    await onUpdateProfile(
      profile.id,
      { tags: profile.tags.filter((t) => t !== tag) },
      true,
    );
  };

  const handleToggleExtension = async (extId: string) => {
    const exists = profile.extensions.includes(extId);
    const next = exists
      ? profile.extensions.filter((id) => id !== extId)
      : [...profile.extensions, extId];
    await onUpdateProfile(profile.id, { extensions: next }, true);
  };

  const handleSaveProxy = async () => {
    setSavingProxy(true);
    try {
      const spec = await resolveCurrentProxy();
      if (!spec) return;
      const patch: ProfileUpdateInput = { proxy: spec };
      if (currentDraftCheck) {
        Object.assign(patch, proxyCheckPersistence(currentDraftCheck));
      } else {
        patch.clear_proxy_error = true;
      }
      const updated = await onUpdateProfile(profile.id, patch, true);
      if (!updated) return;
      if (currentDraftCheck) {
        onProfileReplaced({ ...updated, last_proxy_check: currentDraftCheck });
      }
      setDraftCheck(null);
      setProxyRaw(serializeProxyForInput(updated.proxy));
      onNotify("success", "Прокси сохранён", formatHostPortSafe(spec));
    } catch (err) {
      onNotify("error", "Не удалось сохранить прокси", formatError(err));
    } finally {
      setSavingProxy(false);
    }
  };

  const handleClearProxy = async () => {
    setSavingProxy(true);
    try {
      const updated = await onUpdateProfile(
        profile.id,
        { clear_proxy: true, clear_proxy_error: true },
        true,
      );
      if (!updated) return;
      setProxyRaw("");
      setParsedProxy(null);
      setDraftCheck(null);
      onNotify("info", "Прокси удалён", "Профиль переведён на прямой IP");
    } finally {
      setSavingProxy(false);
    }
  };

  // Checks the text in the field without saving it into the profile.
  const handleCheckProxy = async () => {
    const activeProfileId = profile.id;
    const seq = ++checkSeqRef.current;
    const isActive = () =>
      mountedRef.current &&
      profileIdRef.current === activeProfileId &&
      seq === checkSeqRef.current;
    setCheckingProxy(true);
    try {
      const target = (await resolveCurrentProxy()) ?? profile.proxy;
      if (!target) {
        onNotify("warning", "Нет прокси для проверки", "Вставьте адрес прокси выше.");
        return;
      }
      const isSameAsSaved = proxiesEqual(target, profile.proxy);
      const checkedKey = draftKey;
      // For the saved proxy the backend stores the result next to the profile.
      const result = await api.checkProxySpec(
        target,
        isSameAsSaved ? activeProfileId : null,
      );

      if (isSameAsSaved) {
        const { proxy_error, clear_proxy_error } = proxyCheckPersistence(result);
        const updated = await onUpdateProfile(
          activeProfileId,
          { proxy_error, clear_proxy_error },
          true,
        );
        if (updated) {
          onProfileReplaced({ ...updated, last_proxy_check: result });
        }
      }
      if (!isActive()) return;
      setDraftCheck(isSameAsSaved ? null : { key: checkedKey, result });

      if (result.status === "working") {
        onNotify(
          "success",
          result.rotating ? "Прокси работает (ротация IP)" : "Прокси работает",
          result.exit_ip
            ? `${result.exit_ip}${result.latency_ms ? ` · ${result.latency_ms} мс` : ""}`
            : undefined,
        );
      } else {
        const fb = proxyFailureBadge(result.failure_reason);
        onNotify(
          result.status === "failed" ? "error" : "warning",
          fb.title,
          result.diagnostic_message,
        );
      }
    } catch (err) {
      if (isActive()) {
        onNotify("error", "Ошибка проверки прокси", formatError(err));
      }
    } finally {
      if (isActive()) setCheckingProxy(false);
    }
  };

  const handleApplyGeoToProfile = async () => {
    const geo = displayedProxyCheck?.geo;
    if (!geo) return;
    const nextLocale = geo.locale || profile.fingerprint.locale;
    const nextTz = geo.timezone || profile.fingerprint.timezone;
    const nextFp = {
      ...profile.fingerprint,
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
          : profile.fingerprint.geolocation,
    };
    const updated = await onUpdateProfile(profile.id, { fingerprint: nextFp });
    if (!updated) return;
    onNotify(
      "success",
      "Пояс и язык применены",
      `${nextTz} · ${nextLocale}`,
    );
  };

  const handleRegenerateFingerprint = async () => {
    setRegeneratingFp(true);
    try {
      const fresh = await api.generateFingerprintPreview(
        profile.fingerprint.platform_os,
        profile.fingerprint.timezone,
        profile.fingerprint.locale,
      );
      const updated = await onUpdateProfile(profile.id, { fingerprint: fresh });
      if (!updated) return;
      onNotify(
        "success",
        "Сгенерирован новый отпечаток",
        `Seed #${fresh.seed} · ${fresh.screen_width}×${fresh.screen_height}`,
      );
    } catch (err) {
      onNotify("error", "Не удалось обновить отпечаток", formatError(err));
    } finally {
      setRegeneratingFp(false);
    }
  };

  const handleCaptureFingerprint = async () => {
    setCapturingFp(true);
    try {
      const result = await api.captureProfileFingerprint(profile.id);
      if (result.profile) {
        onProfileReplaced(result.profile);
      } else {
        onProfileReplaced({
          ...profile,
          fp_observed: result.observed ?? profile.fp_observed,
          fp_verdict: result.verdict ?? profile.fp_verdict,
        });
      }
      if (result.verdict?.matched) {
        onNotify(
          "success",
          "Отпечаток подтверждён (9/9)",
          "Все контрольные поля совпали в изолированной вкладке CDP.",
        );
      } else {
        onNotify(
          "warning",
          "Найдены расхождения отпечатка",
          `Несовпадений: ${result.verdict?.mismatches.length ?? 0}`,
        );
      }
    } catch (err) {
      onNotify("error", "Ошибка проверки в браузере", formatError(err));
    } finally {
      setCapturingFp(false);
    }
  };

  const handleToggleFpFlag = async (
    key: "canvas_noise" | "audio_noise" | "webgl_noise" | "stealth_extension_enabled",
    val: boolean,
  ) => {
    await onUpdateProfile(
      profile.id,
      {
        fingerprint: {
          ...profile.fingerprint,
          [key]: val,
        },
      },
      true,
    );
  };

  const handleToggleCloseCleanup = async (
    key: keyof CloseCleanupPolicy,
    val: boolean,
  ) => {
    const current: CloseCleanupPolicy = {
      clear_history: profile.close_cleanup?.clear_history ?? false,
      clear_tabs: profile.close_cleanup?.clear_tabs ?? false,
      clear_cookies: profile.close_cleanup?.clear_cookies ?? false,
      clear_site_storage: profile.close_cleanup?.clear_site_storage ?? false,
    };
    await onUpdateProfile(
      profile.id,
      {
        close_cleanup: {
          ...current,
          [key]: val,
        },
      },
      true,
    );
  };

  const tabs: Array<{ id: InspectorTab; label: string }> = [
    { id: "overview", label: "Обзор" },
    { id: "proxy", label: "Прокси" },
    { id: "fingerprint", label: "Отпечаток" },
    { id: "session", label: "Сессия" },
  ];

  const webrtcOptions: Array<{
    value: WebRtcPolicy;
    label: string;
    hint: string;
  }> = [
    {
      value: "disable_non_proxied_udp",
      label: webrtcFullLabel("disable_non_proxied_udp"),
      hint: "Запрещает UDP в обход прокси. Основной режим защиты.",
    },
    {
      value: "default_public_interface_only",
      label: webrtcFullLabel("default_public_interface_only"),
      hint: "Подходит для прямого выхода и VPN, скрывает локальные LAN IP.",
    },
    ...(profile.webrtc_policy === "disabled"
      ? [
          {
            value: "disabled" as const,
            label: webrtcFullLabel("disabled"),
            hint: "Старое значение: Chromium применяет его так же, как «Только через прокси».",
          },
        ]
      : []),
  ];

  const isolationPath = dataDir
    ? `${dataDir.replace(/\/$/, "")}/profiles/${profile.id}`
    : `~/Library/Application Support/com.antidebrowser.desktop/profiles/${profile.id}`;

  const observed = profile.fp_observed;
  const hasObserved = observed !== null;
  const isPatchedRuntime = Boolean(
    activeRuntime?.capabilities.supports_native_fingerprint_flags ||
      activeRuntime?.kind === "patched_chromium",
  );
  const formatScreenDims = (
    raw: string | null | undefined,
    width: number,
    height: number,
  ) => (raw ? raw.replace(/x/gi, "×") : `${width}×${height}`);

  const displayUa = observed?.ua || profile.fingerprint.user_agent;
  const displayUaChBrands =
    observed && observed.ua_ch_brands.length > 0
      ? observed.ua_ch_brands
      : profile.fingerprint.ua_ch_brands;
  const displayPlatformMeta = [
    observed?.ua_ch_platform || profile.fingerprint.ua_ch_platform,
    observed?.ua_ch_platform_version ||
      profile.fingerprint.ua_ch_platform_version,
  ]
    .filter(Boolean)
    .join(" ");
  const displayScreen = `${formatScreenDims(
    observed?.screen,
    profile.fingerprint.screen_width,
    profile.fingerprint.screen_height,
  )} (доступно ${formatScreenDims(
    observed?.available_screen,
    profile.fingerprint.avail_width,
    profile.fingerprint.avail_height,
  )}) · ${observed?.device_pixel_ratio ?? profile.fingerprint.device_pixel_ratio}x`;
  const displayWebgl = `${observed?.webgl_vendor || profile.fingerprint.webgl_vendor} · ${observed?.webgl_renderer || profile.fingerprint.webgl_renderer}`;
  const displayResources = `${observed?.hardware_concurrency ?? profile.fingerprint.hardware_concurrency} ядер · ${observed?.device_memory ?? profile.fingerprint.device_memory} ГБ RAM`;
  const displayLocale =
    observed?.languages[0] || observed?.language || profile.fingerprint.locale;
  const displayTzAndLocale = `${observed?.timezone || profile.fingerprint.timezone} · ${displayLocale}`;

  return (
    <aside
      style={{
        width: 400,
        backgroundColor: "var(--bg-inspector)",
        borderLeft: "1px solid var(--border-hairline)",
      }}
      className="shrink-0 h-full flex flex-col animate-inspector-in select-none"
    >
      {/* Inspector Header */}
      <div
        data-tauri-drag-region
        style={{ borderBottom: "1px solid var(--border-hairline)" }}
        className="px-4 pt-4 pb-3 space-y-3 shrink-0"
      >
        <div
          data-tauri-drag-region
          className="flex items-start justify-between gap-2.5"
        >
          <div
            data-tauri-drag-region
            className="flex items-center gap-3 min-w-0 flex-1"
          >
            <div
              data-tauri-drag-region
              style={{
                background: `linear-gradient(135deg, ${palette.from}, ${palette.to})`,
                boxShadow: isRunning ? "var(--running-glow)" : undefined,
              }}
              className="w-10 h-10 rounded-[11px] flex items-center justify-center text-[13.5px] font-bold text-white shrink-0"
            >
              {profileInitials(profile.name)}
            </div>
            <div data-tauri-drag-region className="min-w-0 flex-1">
              <div
                data-tauri-drag-region
                className="flex items-center gap-1.5 min-w-0"
              >
                <h2 className="text-[14.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate pointer-events-none">
                  {profile.name}
                </h2>
                {!isTrashed && (
                  <button
                    type="button"
                    onClick={() => onEditProfile(profile)}
                    title="Редактировать профиль"
                    aria-label="Редактировать профиль"
                    className="p-1 rounded-md text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer shrink-0"
                  >
                    <Pencil className="w-3 h-3" />
                  </button>
                )}
              </div>

              <div
                data-tauri-drag-region
                className="flex items-center gap-2 mt-0.5 text-[11.5px]"
              >
                <span className="font-mono-tabular text-[var(--text-tertiary)]">
                  {formatSerial(profile.serial, profile.custom_no)}
                </span>
                <span
                  className="inline-flex items-center gap-1 font-medium"
                  style={{
                    color: isRunning
                      ? "var(--success-text)"
                      : isTrashed
                        ? "var(--danger-text)"
                        : "var(--text-secondary)",
                  }}
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full"
                    style={{
                      backgroundColor: isRunning
                        ? "var(--success)"
                        : isTrashed
                          ? "var(--danger)"
                          : "var(--text-tertiary)",
                    }}
                  />
                  {isTrashed
                    ? "В корзине"
                    : isRunning
                      ? "Запущен"
                      : isBusy
                        ? "Обработка…"
                        : "Остановлен"}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Закрыть инспектор"
            className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] hig-transition cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Quick launch / focus / stop bar */}
        <div className="flex items-center gap-2">
          {isTrashed ? (
            <>
              <button
                type="button"
                onClick={() => onRestoreProfile(profile)}
                style={{
                  backgroundColor: "var(--accent)",
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-[9px] text-[12.5px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Восстановить
              </button>
              <ConfirmPurgeButton
                onConfirm={() => onPurgeProfile(profile)}
                className="inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-[9px] text-[12.5px] font-semibold hover:brightness-95 active:scale-[0.98] hig-transition cursor-pointer"
              />
            </>
          ) : isBusy ? (
            <div
              style={{
                backgroundColor: "var(--bg-segmented)",
                color: "var(--text-secondary)",
              }}
              className="flex-1 inline-flex items-center justify-center gap-2 py-1.5 px-3 rounded-[9px] text-[12.5px] font-medium"
            >
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              {state === "starting" ? "Запуск Chromium…" : "Остановка…"}
            </div>
          ) : isRunning ? (
            <>
              <button
                type="button"
                onClick={() => onFocusProfile(profile.id)}
                style={{
                  backgroundColor: "var(--accent)",
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-[9px] text-[12.5px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
              >
                <AppWindow className="w-3.5 h-3.5" />
                Показать окно
              </button>
              <button
                type="button"
                onClick={() => onStopProfile(profile.id)}
                style={{
                  backgroundColor: "var(--danger-soft)",
                  color: "var(--danger-text)",
                }}
                className="inline-flex items-center justify-center gap-1.5 py-1.5 px-3.5 rounded-[9px] text-[12.5px] font-semibold hover:brightness-95 active:scale-[0.98] hig-transition cursor-pointer"
              >
                <Square className="w-3 h-3 fill-current" />
                Стоп
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => onStartProfile(profile.id)}
              style={{
                backgroundColor: "var(--accent)",
              }}
              className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-[9px] text-[12.5px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              Запустить профиль
            </button>
          )}
        </div>

        {/* Apple Segmented Control: 4 Tabs */}
        <div
          style={{ backgroundColor: "var(--bg-segmented)" }}
          className="grid grid-cols-4 gap-0.5 p-[3px] rounded-[10px]"
          role="tablist"
        >
          {tabs.map((t) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setTab(t.id)}
                style={{
                  backgroundColor: active
                    ? "var(--bg-segmented-active)"
                    : "transparent",
                  boxShadow: active ? "var(--shadow-segmented)" : "none",
                  color: active
                    ? "var(--text-primary)"
                    : "var(--text-secondary)",
                }}
                className="py-1.5 px-1 rounded-[7.5px] text-[11.5px] font-semibold hig-transition cursor-pointer truncate"
              >
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Scrollable Tab Content */}
      <div className="flex-1 overflow-y-auto mac-scroll p-4 space-y-4 select-text">
        {/* ======================== TAB: OVERVIEW ======================== */}
        {tab === "overview" && (
          <>
            {/* Keep Open Card */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 flex items-start justify-between gap-3"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
                  <Pin
                    className="w-3.5 h-3.5"
                    style={{ color: "var(--accent)" }}
                  />
                  Постоянный профиль (Keep Open)
                </div>
                <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                  Автоматически запускается вместе с AntiDebrowser и не закрывается при отключении внешних агентов.
                </p>
              </div>
              <AppleSwitch
                checked={profile.keep_open}
                disabled={isTrashed}
                ariaLabel="Постоянный профиль"
                onChange={(next) => void onSetKeepOpen(profile.id, next)}
              />
            </div>

            {/* Block Agent Access (MCP) Card */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 flex items-start justify-between gap-3"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
                  <ShieldOff
                    className="w-3.5 h-3.5 shrink-0"
                    style={{
                      color: profile.block_agent_access
                        ? "var(--warning-text)"
                        : "var(--text-secondary)",
                    }}
                  />
                  Запретить доступ агентам (MCP)
                </div>
                <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                  Скрыть профиль от ИИ-агентов и запретить подключение через MCP.
                </p>
              </div>
              <AppleSwitch
                checked={Boolean(profile.block_agent_access)}
                disabled={isTrashed}
                ariaLabel="Запретить доступ агентам (MCP)"
                onChange={(next) =>
                  void onUpdateProfile(
                    profile.id,
                    { block_agent_access: next },
                    true,
                  )
                }
              />
            </div>

            {/* Folder */}
            <div className="space-y-1.5">
              <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                <Folder className="w-3.5 h-3.5" />
                Папка
              </label>
              <select
                value={profile.group_name}
                disabled={isTrashed}
                onChange={(e) =>
                  void onUpdateProfile(
                    profile.id,
                    { group_name: e.target.value },
                    true,
                  )
                }
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px]"
              >
                <option value="">Без папки</option>
                {groups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Tags Editor */}
            <div className="space-y-2">
              <label className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Теги
              </label>
              <div className="flex flex-wrap gap-1.5">
                {profile.tags.map((tag) => (
                  <span
                    key={tag}
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      color: "var(--accent)",
                    }}
                    className="inline-flex items-center gap-1 pl-2.5 pr-1.5 py-1 rounded-full text-[11.5px] font-medium"
                  >
                    <span>#{tag}</span>
                    {!isTrashed && (
                      <button
                        type="button"
                        onClick={() => void handleRemoveTag(tag)}
                        className="p-0.5 rounded-full hover:bg-black/10 dark:hover:bg-white/15 cursor-pointer"
                        aria-label={`Удалить тег ${tag}`}
                      >
                        <X className="w-2.5 h-2.5" />
                      </button>
                    )}
                  </span>
                ))}
              </div>
              {!isTrashed && (
                <div className="flex items-center gap-1.5">
                  <input
                    type="text"
                    value={tagInput}
                    onChange={(e) => setTagInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleAddTag();
                      }
                    }}
                    placeholder="Добавить тег и нажать Enter…"
                    className="hig-input flex-1 rounded-[10px] px-3 py-1.5 text-[12.5px]"
                  />
                  <button
                    type="button"
                    onClick={() => void handleAddTag()}
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: "1px solid var(--border-strong)",
                    }}
                    className="p-2 rounded-[10px] text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer active:scale-[0.96]"
                    aria-label="Добавить тег"
                  >
                    <Plus className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            {/* Notes Editor */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  Заметки
                </label>
                {notesDirty && notesDraft !== profile.notes && !isTrashed && (
                  <button
                    type="button"
                    disabled={savingNotes}
                    onClick={() => void handleSaveNotes()}
                    style={{ color: "var(--accent)" }}
                    className="inline-flex items-center gap-1 text-[11.5px] font-semibold hover:underline cursor-pointer"
                  >
                    {savingNotes ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <Check className="w-3 h-3" />
                    )}
                    Сохранить
                  </button>
                )}
              </div>
              <textarea
                rows={3}
                disabled={isTrashed}
                value={notesDraft}
                onChange={(e) => {
                  setNotesDraft(e.target.value);
                  setNotesDirty(true);
                }}
                onBlur={() => {
                  if (notesDirty && notesDraft !== profile.notes && !isTrashed) {
                    void handleSaveNotes();
                  }
                }}
                placeholder="Логины, назначение аккаунта, рабочие пометки…"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] resize-none leading-relaxed"
              />
            </div>

            {/* Extensions */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  <Puzzle className="w-3.5 h-3.5" />
                  Расширения профиля
                </div>
                <button
                  type="button"
                  onClick={onOpenExtensionsWorkspace}
                  style={{ color: "var(--accent)" }}
                  className="inline-flex items-center gap-1 text-[11.5px] font-semibold hover:underline cursor-pointer shrink-0"
                >
                  <Plus className="w-3 h-3" />
                  Установить расширение…
                </button>
              </div>
              {extensions.length === 0 ? (
                <p className="text-[12px] text-[var(--text-tertiary)]">
                  Установленных расширений нет. Нажмите «Установить расширение…», чтобы добавить из Chrome Web Store или файла.
                </p>
              ) : (
                <div className="space-y-1.5">
                  {extensions.map((ext) => {
                    const enabled = profile.extensions.includes(ext.id);
                    return (
                      <label
                        key={ext.id}
                        style={{
                          backgroundColor: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                        }}
                        className="flex items-center justify-between gap-2.5 px-3 py-2 rounded-[10px] cursor-pointer hover:border-[var(--border-strong)] hig-transition"
                      >
                        <div className="min-w-0">
                          <div className="text-[12.5px] font-medium text-[var(--text-primary)] truncate">
                            {ext.name}
                          </div>
                          <div className="text-[10.5px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                            {ext.extension_id}
                          </div>
                        </div>
                        <input
                          type="checkbox"
                          disabled={isTrashed}
                          checked={enabled}
                          onChange={() => void handleToggleExtension(ext.id)}
                          className="w-4 h-4 accent-[#007AFF] rounded cursor-pointer"
                        />
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Quick actions */}
            {!isTrashed && (
              <div
                style={{ borderTop: "1px solid var(--border-hairline)" }}
                className="pt-3 flex items-center gap-2"
              >
                <button
                  type="button"
                  onClick={() => onCloneProfile(profile)}
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] active:scale-[0.98] hig-transition cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  Клонировать
                </button>
                <button
                  type="button"
                  disabled={isRunning || isBusy}
                  onClick={() => onTrashProfile(profile)}
                  style={{
                    backgroundColor: "var(--danger-soft)",
                    color: "var(--danger-text)",
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold hover:brightness-95 disabled:opacity-40 disabled:pointer-events-none active:scale-[0.98] hig-transition cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  В корзину
                </button>
              </div>
            )}
          </>
        )}

        {/* ======================== TAB: PROXY ======================== */}
        {tab === "proxy" && (
          <>
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  Быстрая вставка прокси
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
                      className="px-2 py-0.5 rounded-[5px] text-[10.5px] font-semibold uppercase cursor-pointer hig-transition"
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>

              <ProxyInput
                value={proxyRaw}
                onChange={setProxyRaw}
                savedProxy={profile.proxy}
                disabled={isTrashed}
                placeholder="host:port:user:pass или socks5://user:pass@host:port"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] font-mono-tabular"
              />
              <p className="text-[11px] text-[var(--text-tertiary)]">
                Поддерживает HTTP, HTTPS, SOCKS5, IPv6 и авто-разбор учётных данных. Пароль никогда не передаётся в аргументы Chromium.
              </p>

              {parseError && (
                <div
                  style={{
                    backgroundColor: "var(--warning-soft)",
                    border: "1px solid var(--warning-border)",
                    color: "var(--warning-text)",
                  }}
                  className="rounded-[10px] px-3 py-2 text-[11.5px] flex items-center gap-2"
                >
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>{parseError}</span>
                </div>
              )}

              {/* Live Parsed Preview */}
              {parsedProxy && (
                <div
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-hairline)",
                  }}
                  className="rounded-[11px] p-3 space-y-2 text-[12px]"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.03em] text-[var(--text-tertiary)]">
                      Распознанные параметры
                    </span>
                    <span
                      style={{
                        backgroundColor: "var(--accent-soft)",
                        color: "var(--accent)",
                      }}
                      className="px-2 py-0.5 rounded-md text-[10.5px] font-semibold uppercase"
                    >
                      {parsedProxy.scheme}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-y-1.5 text-[12px] tabular-nums">
                    <span className="text-[var(--text-tertiary)]">Хост</span>
                    <span className="text-right font-mono-tabular text-[var(--text-primary)] truncate">
                      {parsedProxy.host}
                    </span>
                    <span className="text-[var(--text-tertiary)]">Порт</span>
                    <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                      {parsedProxy.port}
                    </span>
                    <span className="text-[var(--text-tertiary)]">Авторизация</span>
                    <span className="text-right text-[var(--text-primary)] flex items-center justify-end gap-1.5">
                      {parsedProxy.username || parsedProxy.password ? (
                        <>
                          <span className="font-mono-tabular truncate max-w-[130px]">
                            {parsedProxy.username || "—"} :{" "}
                            {showPassword ? parsedProxy.password || "—" : "••••••"}
                          </span>
                          <button
                            type="button"
                            onClick={() => setShowPassword((v) => !v)}
                            className="p-0.5 rounded text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer"
                            title={showPassword ? "Скрыть пароль" : "Показать пароль"}
                          >
                            {showPassword ? (
                              <EyeOff className="w-3.5 h-3.5" />
                            ) : (
                              <Eye className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </>
                      ) : (
                        <span className="text-[var(--text-tertiary)]">Без пароля</span>
                      )}
                    </span>
                  </div>
                </div>
              )}

              {/* Action buttons */}
              <div className="flex items-center gap-2 pt-0.5">
                <button
                  type="button"
                  disabled={!proxyRaw.trim() || savingProxy || isTrashed}
                  onClick={() => void handleSaveProxy()}
                  style={{ backgroundColor: "var(--accent)" }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold text-white hover:brightness-105 disabled:opacity-40 active:scale-[0.98] hig-transition cursor-pointer"
                >
                  {savingProxy ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Check className="w-3.5 h-3.5" />
                  )}
                  Сохранить прокси
                </button>
                <button
                  type="button"
                  disabled={(!proxyRaw.trim() && !profile.proxy) || checkingProxy}
                  onClick={() => void handleCheckProxy()}
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-40 active:scale-[0.98] hig-transition cursor-pointer"
                >
                  {checkingProxy ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Wifi className="w-3.5 h-3.5" />
                  )}
                  Проверить
                </button>
              </div>

              {(profile.proxy || proxyRaw) && !isTrashed && (
                <button
                  type="button"
                  disabled={savingProxy}
                  onClick={() => void handleClearProxy()}
                  className="w-full py-1.5 rounded-[9px] text-[11.5px] font-medium text-[var(--text-tertiary)] hover:text-[var(--danger-text)] hover:bg-[var(--danger-soft)] hig-transition cursor-pointer"
                >
                  Убрать прокси (переключить на прямой IP)
                </button>
              )}
            </div>

            {/* Proxy Diagnostic Card */}
            {displayedProxyCheck && (
              <>
                {isUnsavedProxyCheck && (
                  <p className="text-[11.5px] text-[var(--text-secondary)]">
                    Это результат для нового, ещё не сохранённого прокси. Нажмите «Сохранить прокси», чтобы применить.
                  </p>
                )}
                <ProxyDiagnosticCard
                  result={displayedProxyCheck}
                  onApplyGeo={handleApplyGeoToProfile}
                  disabled={isTrashed || isUnsavedProxyCheck}
                />
              </>
            )}
          </>
        )}

        {/* ======================== TAB: FINGERPRINT ======================== */}
        {tab === "fingerprint" && (
          <>
            {mismatchWarning && (
              <div
                style={{
                  backgroundColor: "var(--warning-soft)",
                  border: "1px solid var(--warning-border)",
                  color: "var(--warning-text)",
                }}
                className="rounded-[11px] p-3 flex items-start gap-2 text-[11.5px] leading-snug"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{mismatchWarning}</span>
              </div>
            )}

            {/* Action buttons */}
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={regeneratingFp || isTrashed}
                onClick={() => void handleRegenerateFingerprint()}
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-strong)",
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-[10px] text-[11.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-45 active:scale-[0.98] hig-transition cursor-pointer whitespace-nowrap"
              >
                {regeneratingFp ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                ) : (
                  <Sparkles className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
                )}
                Новый отпечаток
              </button>
              <button
                type="button"
                disabled={!isRunning || capturingFp}
                title={
                  isRunning
                    ? "Снять реальный отпечаток через CDP"
                    : "Запустите профиль для проверки в браузере"
                }
                onClick={() => void handleCaptureFingerprint()}
                style={{
                  backgroundColor: isRunning
                    ? "var(--accent)"
                    : "var(--bg-segmented)",
                  color: isRunning ? "#FFFFFF" : "var(--text-tertiary)",
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-[10px] text-[11.5px] font-semibold hover:brightness-105 disabled:opacity-60 active:scale-[0.98] hig-transition cursor-pointer whitespace-nowrap"
              >
                {capturingFp ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                ) : (
                  <Fingerprint className="w-3.5 h-3.5 shrink-0" />
                )}
                Тест в браузере
              </button>
            </div>

            {/* Attestation Result */}
            {(profile.fp_verdict || profile.fp_observed) && (
              <div
                style={{
                  backgroundColor: profile.fp_verdict?.matched
                    ? "var(--success-soft)"
                    : "var(--warning-soft)",
                  border: `1px solid ${
                    profile.fp_verdict?.matched
                      ? "var(--success-border)"
                      : "var(--warning-border)"
                  }`,
                }}
                className="rounded-[12px] p-3.5 space-y-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <div
                    className="flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap min-w-0 truncate"
                    style={{
                      color: profile.fp_verdict?.matched
                        ? "var(--success-text)"
                        : "var(--warning-text)",
                    }}
                  >
                    {profile.fp_verdict?.matched ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                    )}
                    <span className="truncate">
                      {profile.fp_verdict?.matched
                        ? "Отпечаток подтверждён (9/9)"
                        : `Найдены расхождения (${profile.fp_verdict?.mismatches.length ?? 0})`}
                    </span>
                  </div>
                  {profile.fp_observed?.webdriver === false && (
                    <span
                      style={{
                        backgroundColor: "var(--bg-card)",
                        color: "var(--success-text)",
                      }}
                      className="px-2 py-0.5 rounded-full text-[10px] font-mono-tabular font-semibold whitespace-nowrap shrink-0"
                    >
                      webdriver: false
                    </span>
                  )}
                </div>

                {profile.fp_observed && (
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono-tabular">
                    <div
                      style={{ backgroundColor: "var(--bg-card)" }}
                      className="rounded-lg px-2.5 py-1.5"
                    >
                      <div className="text-[10px] text-[var(--text-tertiary)] font-sans">
                        Canvas хэш
                      </div>
                      <div className="text-[var(--text-primary)] truncate">
                        {profile.fp_observed.canvas ?? "—"}
                      </div>
                    </div>
                    <div
                      style={{ backgroundColor: "var(--bg-card)" }}
                      className="rounded-lg px-2.5 py-1.5"
                    >
                      <div className="text-[10px] text-[var(--text-tertiary)] font-sans">
                        Audio хэш
                      </div>
                      <div className="text-[var(--text-primary)] truncate">
                        {profile.fp_observed.audio ?? "—"}
                      </div>
                    </div>
                  </div>
                )}

                {profile.fp_verdict &&
                  profile.fp_verdict.mismatches.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      {profile.fp_verdict.mismatches.map((m) => (
                        <div
                          key={m.field}
                          style={{ backgroundColor: "var(--bg-card)" }}
                          className="rounded-lg p-2 text-[11px] font-mono-tabular space-y-0.5"
                        >
                          <div className="font-semibold text-[var(--text-primary)]">
                            {m.field}
                          </div>
                          <div className="text-[var(--text-secondary)]">
                            Ожидалось: {m.expected}
                          </div>
                          <div style={{ color: "var(--danger-text)" }}>
                            Получено: {m.observed}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
              </div>
            )}

            {/* PatchedChromium estimated-values notice before first attestation */}
            {!hasObserved && isPatchedRuntime && (
              <div
                style={{
                  backgroundColor: "var(--accent-soft)",
                  border: "1px solid var(--accent-border)",
                  color: "var(--text-secondary)",
                }}
                className="rounded-[11px] px-3 py-2.5 flex items-start gap-2 text-[11.5px] leading-snug"
              >
                <Info
                  className="w-3.5 h-3.5 shrink-0 mt-0.5"
                  style={{ color: "var(--accent)" }}
                />
                <span>
                  Ориентировочный — точный отпечаток движок выдаёт по Seed; нажмите «Тест в браузере» после запуска
                </span>
              </div>
            )}

            {/* Structured Fingerprint Parameters Table */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] divide-y divide-[var(--border-hairline)] text-[12px]"
            >
              {(hasObserved || isPatchedRuntime) && (
                <div className="px-3.5 py-2 flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold text-[var(--text-secondary)]">
                    Характеристики
                  </span>
                  {hasObserved ? (
                    <span
                      style={{
                        backgroundColor: "var(--success-soft)",
                        border: "1px solid var(--success-border)",
                        color: "var(--success-text)",
                      }}
                      className="px-2 py-0.5 rounded-full text-[10px] font-semibold whitespace-nowrap"
                    >
                      Фактический (из движка)
                    </span>
                  ) : (
                    <span
                      style={{
                        backgroundColor: "var(--accent-soft)",
                        border: "1px solid var(--accent-border)",
                        color: "var(--accent)",
                      }}
                      className="px-2 py-0.5 rounded-full text-[10px] font-semibold whitespace-nowrap"
                    >
                      Ориентировочный
                    </span>
                  )}
                </div>
              )}
              <FpRow
                label="ОС и платформа"
                value={`${platformLabel(profile.fingerprint.platform_os)} (${displayPlatformMeta})`}
              />
              <FpRow
                label="User-Agent"
                value={displayUa}
                mono
                stacked
              />
              <FpRow
                label="Client Hints (Sec-CH-UA)"
                value={displayUaChBrands
                  .map((b) => `"${b.brand}";v="${b.version}"`)
                  .join(", ")}
                mono
                stacked
              />
              <FpRow
                label="Экран и DPR"
                value={displayScreen}
                mono
              />
              <FpRow
                label="WebGL"
                value={displayWebgl}
                stacked
              />
              <FpRow
                label="Ресурсы"
                value={displayResources}
                mono
              />
              <FpRow
                label="Пояс и локаль"
                value={displayTzAndLocale}
                mono
              />
              <FpRow
                label="Геолокация"
                value={
                  profile.fingerprint.geolocation
                    ? `${profile.fingerprint.geolocation.latitude.toFixed(4)}, ${profile.fingerprint.geolocation.longitude.toFixed(4)}`
                    : "По IP"
                }
                mono
              />
              <FpRow
                label="Seed"
                value={`#${profile.fingerprint.seed}`}
                mono
              />
            </div>

            {/* Noise & Stealth Toggles */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 space-y-2.5"
            >
              <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                Шум и MV3-защита
              </div>
              <ToggleRow
                label="Шум Canvas"
                checked={profile.fingerprint.canvas_noise}
                disabled={isTrashed}
                onChange={(v) => void handleToggleFpFlag("canvas_noise", v)}
              />
              <ToggleRow
                label="Шум AudioContext"
                checked={profile.fingerprint.audio_noise}
                disabled={isTrashed}
                onChange={(v) => void handleToggleFpFlag("audio_noise", v)}
              />
              <ToggleRow
                label="Шум WebGL"
                checked={profile.fingerprint.webgl_noise}
                disabled={isTrashed}
                onChange={(v) => void handleToggleFpFlag("webgl_noise", v)}
              />
              <ToggleRow
                label="Встроенная MV3-защита (Stealth Guard)"
                checked={profile.fingerprint.stealth_extension_enabled}
                disabled={isTrashed}
                onChange={(v) =>
                  void handleToggleFpFlag("stealth_extension_enabled", v)
                }
              />
            </div>

            {/* WebRTC Policy */}
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                <Shield className="w-3.5 h-3.5" />
                Политика WebRTC
              </div>
              <div className="space-y-1.5">
                {webrtcOptions.map((opt) => {
                  const active = profile.webrtc_policy === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      disabled={isTrashed}
                      onClick={() =>
                        void onUpdateProfile(
                          profile.id,
                          { webrtc_policy: opt.value },
                          true,
                        )
                      }
                      style={{
                        backgroundColor: active
                          ? "var(--accent-soft)"
                          : "var(--bg-elevated)",
                        border: `1px solid ${
                          active ? "var(--accent-border)" : "var(--border-hairline)"
                        }`,
                      }}
                      className="w-full text-left rounded-[10px] px-3 py-2 hig-transition cursor-pointer"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className="text-[12px] font-semibold"
                          style={{
                            color: active
                              ? "var(--accent)"
                              : "var(--text-primary)",
                          }}
                        >
                          {opt.label}
                        </span>
                        {active && (
                          <Check
                            className="w-3.5 h-3.5 shrink-0"
                            style={{ color: "var(--accent)" }}
                          />
                        )}
                      </div>
                      <p className="text-[11px] text-[var(--text-tertiary)] mt-0.5">
                        {opt.hint}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {/* ======================== TAB: SESSION ======================== */}
        {tab === "session" && (
          <>
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 space-y-2.5"
            >
              <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Activity
                  className="w-3.5 h-3.5"
                  style={{
                    color: isRunning ? "var(--success)" : "var(--text-tertiary)",
                  }}
                />
                Состояние процесса
              </div>
              <div className="grid grid-cols-2 gap-y-2 text-[12px] tabular-nums">
                <span className="text-[var(--text-tertiary)]">Статус</span>
                <span className="text-right font-semibold text-[var(--text-primary)]">
                  {isRunning
                    ? "Запущен"
                    : state === "starting"
                      ? "Запускается"
                      : state === "stopping"
                        ? "Останавливается"
                        : state === "error"
                          ? "Ошибка"
                          : "Остановлен"}
                </span>

                <span className="text-[var(--text-tertiary)]">PID</span>
                <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                  {runtime?.pid ?? "—"}
                </span>

                <span className="text-[var(--text-tertiary)]">CDP порт</span>
                <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                  {runtime?.debug_port ? `127.0.0.1:${runtime.debug_port}` : "—"}
                </span>

                <span className="text-[var(--text-tertiary)]">
                  Локальный прокси-мост
                </span>
                <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                  {runtime?.relay_port ? `127.0.0.1:${runtime.relay_port}` : "—"}
                </span>
              </div>

              {runtime?.needs_restart && (
                <div
                  style={{
                    backgroundColor: "var(--warning-soft)",
                    color: "var(--warning-text)",
                  }}
                  className="rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium flex items-center gap-1.5"
                >
                  <RefreshCw className="w-3.5 h-3.5 shrink-0" />
                  Настройки изменены — перезапустите профиль для применения.
                </div>
              )}

              {runtime?.error && (
                <div
                  style={{
                    backgroundColor: "var(--danger-soft)",
                    color: "var(--danger-text)",
                  }}
                  className="rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium flex items-center gap-1.5"
                >
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  {runtime.error}
                </div>
              )}
            </div>

            {/* Close cleanup policy */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 space-y-3"
            >
              <div className="space-y-0.5">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                  <Eraser
                    className="w-3.5 h-3.5"
                    style={{ color: "var(--accent)" }}
                  />
                  Очистка при закрытии профиля
                </div>
                <p className="text-[11px] text-[var(--text-tertiary)]">
                  По умолчанию всё сохраняется. Выбранные данные удаляются после закрытия браузера.
                </p>
              </div>
              <div className="space-y-2.5">
                <CleanupToggleRow
                  label="История посещений"
                  hint="Удалять историю, посещённые ссылки и подсказки"
                  checked={Boolean(profile.close_cleanup?.clear_history)}
                  disabled={isTrashed}
                  onChange={(next) =>
                    void handleToggleCloseCleanup("clear_history", next)
                  }
                />
                <CleanupToggleRow
                  label="Открытые вкладки"
                  hint="Не восстанавливать вкладки при следующем запуске"
                  checked={Boolean(profile.close_cleanup?.clear_tabs)}
                  disabled={isTrashed}
                  onChange={(next) =>
                    void handleToggleCloseCleanup("clear_tabs", next)
                  }
                />
                <CleanupToggleRow
                  label="Cookies и входы"
                  hint="Сбрасывать авторизацию и cookies сайтов"
                  checked={Boolean(profile.close_cleanup?.clear_cookies)}
                  disabled={isTrashed}
                  onChange={(next) =>
                    void handleToggleCloseCleanup("clear_cookies", next)
                  }
                />
                <CleanupToggleRow
                  label="Хранилище сайтов"
                  hint="Очищать Local Storage, IndexedDB и Service Workers"
                  checked={Boolean(profile.close_cleanup?.clear_site_storage)}
                  disabled={isTrashed}
                  onChange={(next) =>
                    void handleToggleCloseCleanup("clear_site_storage", next)
                  }
                />
              </div>
            </div>

            {/* Isolation path */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] p-3.5 space-y-2"
            >
              <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <HardDrive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                Папка изоляции (--user-data-dir)
              </div>
              <p className="text-[11px] font-mono-tabular text-[var(--text-secondary)] break-all leading-relaxed">
                {isolationPath}
              </p>
            </div>

            {/* Timestamps */}
            <div
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-hairline)",
              }}
              className="rounded-[12px] divide-y divide-[var(--border-hairline)] text-[12px]"
            >
              <FpRow label="ID профиля" value={profile.id} mono />
              <FpRow label="Создан" value={formatTimestamp(profile.created_at)} mono />
              <FpRow label="Обновлён" value={formatTimestamp(profile.updated_at)} mono />
              <FpRow
                label="Последний запуск"
                value={formatTimestamp(profile.last_open_at)}
                mono
              />
            </div>

            {!isTrashed && (
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => onCloneProfile(profile)}
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] active:scale-[0.98] hig-transition cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  Клонировать
                </button>
                <button
                  type="button"
                  disabled={isRunning || isBusy}
                  onClick={() => onTrashProfile(profile)}
                  style={{
                    backgroundColor: "var(--danger-soft)",
                    color: "var(--danger-text)",
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[10px] text-[12px] font-semibold hover:brightness-95 disabled:opacity-40 disabled:pointer-events-none active:scale-[0.98] hig-transition cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  В корзину
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </aside>
  );
}

function ProxyDiagnosticCard({
  result,
  onApplyGeo,
  disabled,
}: {
  result: ProxyCheckResult;
  onApplyGeo: () => Promise<void>;
  disabled: boolean;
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
        className="rounded-[12px] p-3.5 space-y-3"
      >
        <div className="flex items-center justify-between gap-2">
          <div
            className="flex items-center gap-1.5 text-[13px] font-semibold"
            style={{ color: "var(--success-text)" }}
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            Прокси работает
          </div>
          {result.rotating && (
            <span
              style={{
                backgroundColor: "var(--bg-card)",
                color: "var(--accent)",
              }}
              className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
            >
              Ротация IP
            </span>
          )}
        </div>

        <div
          style={{ backgroundColor: "var(--bg-card)" }}
          className="rounded-[10px] p-3 space-y-1.5 text-[12px] tabular-nums"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-tertiary)]">Выходной IP</span>
            <span className="font-mono-tabular font-semibold text-[var(--text-primary)]">
              {countryCodeToFlag(result.geo?.country_code)}{" "}
              {result.exit_ip ?? "—"}
            </span>
          </div>
          {result.geo && (
            <>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[var(--text-tertiary)]">Локация</span>
                <span className="text-right text-[var(--text-primary)] truncate">
                  {[result.geo.city, result.geo.country_name]
                    .filter(Boolean)
                    .join(", ") || "—"}
                </span>
              </div>
              {result.geo.isp && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--text-tertiary)]">Провайдер</span>
                  <span className="text-right text-[var(--text-secondary)] truncate max-w-[190px]">
                    {result.geo.isp}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <span className="text-[var(--text-tertiary)]">Пояс / Язык</span>
                <span className="font-mono-tabular text-[var(--text-primary)]">
                  {result.geo.timezone ?? "—"} · {result.geo.locale ?? "—"}
                </span>
              </div>
            </>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-tertiary)]">Задержка</span>
            <span className="font-mono-tabular font-semibold text-[var(--success-text)]">
              {result.latency_ms !== null ? `${result.latency_ms} мс` : "—"}
            </span>
          </div>
        </div>

        {result.geo && !disabled && (
          <button
            type="button"
            onClick={() => void onApplyGeo()}
            style={{
              backgroundColor: "var(--bg-card)",
              border: "1px solid var(--success-border)",
              color: "var(--success-text)",
            }}
            className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-[9px] text-[12px] font-semibold hover:brightness-98 active:scale-[0.98] hig-transition cursor-pointer"
          >
            <Globe className="w-3.5 h-3.5" />
            Применить пояс и язык к профилю
          </button>
        )}
      </div>
    );
  }

  const isWarning = failure.tone === "warning";

  return (
    <div
      style={{
        backgroundColor: isWarning ? "var(--warning-soft)" : "var(--danger-soft)",
        border: `1px solid ${
          isWarning ? "var(--warning-border)" : "var(--danger-border)"
        }`,
      }}
      className="rounded-[12px] p-3.5 space-y-2.5"
    >
      <div
        className="flex items-start gap-2 text-[12.5px] font-semibold leading-snug"
        style={{
          color: isWarning ? "var(--warning-text)" : "var(--danger-text)",
        }}
      >
        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
        <span>{failure.title}</span>
      </div>
      <p className="text-[12px] leading-relaxed text-[var(--text-primary)]">
        {result.diagnostic_message}
      </p>

      {result.attempts.length > 0 && (
        <div
          style={{ backgroundColor: "var(--bg-card)" }}
          className="rounded-[9px] p-2.5 space-y-1 text-[11px] font-mono-tabular"
        >
          {result.attempts.map((a, i) => (
            <div
              key={i}
              className="flex items-center justify-between gap-2 text-[var(--text-secondary)]"
            >
              <span>Попытка #{i + 1}</span>
              <span className="truncate">
                {a.http_status ? `HTTP ${a.http_status}` : a.ok ? "OK" : "ERR"}
                {a.latency_ms !== null ? ` · ${a.latency_ms} мс` : ""}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function FpRow({
  label,
  value,
  mono = false,
  stacked = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  stacked?: boolean;
}) {
  if (stacked) {
    return (
      <div className="px-3.5 py-2.5 space-y-1">
        <div className="text-[11px] font-medium text-[var(--text-tertiary)]">
          {label}
        </div>
        <div
          className={`text-[11.5px] text-[var(--text-primary)] break-words leading-relaxed ${
            mono ? "font-mono-tabular" : ""
          }`}
        >
          {value}
        </div>
      </div>
    );
  }
  return (
    <div className="px-3.5 py-2.5 flex items-start justify-between gap-3">
      <span className="text-[11.5px] text-[var(--text-tertiary)] shrink-0">
        {label}
      </span>
      <span
        className={`text-right text-[11.5px] text-[var(--text-primary)] break-words leading-snug ${
          mono ? "font-mono-tabular" : ""
        }`}
      >
        {value}
      </span>
    </div>
  );
}

function ToggleRow({
  label,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  checked: boolean;
  disabled: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-[12px] text-[var(--text-primary)]">{label}</span>
      <AppleSwitch
        checked={checked}
        disabled={disabled}
        ariaLabel={label}
        onChange={onChange}
      />
    </div>
  );
}

function CleanupToggleRow({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
  disabled: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-[12px] font-medium text-[var(--text-primary)] leading-tight">
          {label}
        </div>
        <div className="text-[11px] text-[var(--text-tertiary)] leading-snug">
          {hint}
        </div>
      </div>
      <AppleSwitch
        checked={checked}
        disabled={disabled}
        ariaLabel={label}
        onChange={onChange}
      />
    </div>
  );
}
