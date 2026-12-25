import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  Activity, AlertCircle, AlertTriangle, Check, CheckCircle2, Eraser, Eye, EyeOff,
  Fingerprint, Folder, Globe, HardDrive, Info, KeyRound, Laptop, Loader2, Pencil,
  Pin, Plus, Puzzle, RefreshCw, Shield, ShieldAlert, ShieldCheck, ShieldOff,
  Sparkles, Star, Trash2, Wifi, X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type * as T from "../types";
import {
  countryCodeToFlag, formatSerial, formatTimestamp, hostPlatformOs, isMacPlatform, languagesForLocale,
  platformLabel, proxyFailureBadge, webrtcFullLabel,
} from "../utils/format";
import { isRedactedSavedProxy, proxiesEqual, proxyCheckPersistence, proxyInputKey, serializeProxyForInput } from "../utils/proxy";
import { AppleSwitch } from "./AppleSwitch";
import { ProxyInput } from "./ProxyInput";
import { Callout, KvRow, ModalShell, SwitchRow } from "./ui";

export interface ProfileFormModalProps {
  editingProfile?: T.Profile | null;
  runtime?: T.ProfileRuntimeView;
  activeRuntime?: T.RuntimeInfo | null;
  dataDir?: string;
  groups: T.GroupRecord[];
  extensions: T.ExtensionRecord[];
  savedProxies?: T.SavedProxyView[];
  defaultGroupName?: string;
  defaultWebRtcPolicy: T.WebRtcPolicy;
  defaultAgentProfileId?: string | null;
  onSetDefaultAgentProfile?: (profileId: string | null) => Promise<void>;
  onClose: () => void;
  onCreate?: (input: T.ProfileCreateInput) => Promise<T.Profile | void>;
  onUpdate?: (
    profileId: string,
    patch: T.ProfileUpdateInput,
    meta: { personaChanged: boolean; checkedProxyResult?: T.ProxyCheckResult | null },
  ) => Promise<void>;
  onProfileReplaced?: (profile: T.Profile) => void;
  onProxyCheckPersisted?: (profileId: string, checkedProxy: T.ProxySpec, result: T.ProxyCheckResult) => void;
  onSavedProxyCreated?: (saved: T.SavedProxyView) => void;
  onSavedProxyUpdated?: (saved: T.SavedProxyView) => void;
  onOpenExtensionsWorkspace?: () => void;
  onNotify?: (kind: T.ToastMessage["kind"], title: string, description?: string) => void;
}

const DEFAULT_CLEANUP: T.CloseCleanupPolicy = {
  clear_history: false, clear_tabs: false, clear_cookies: false, clear_site_storage: false,
};

const MODAL_TABS: Array<{ id: T.ProfileModalTab; label: string }> = [
  { id: "general", label: "Основное" },
  { id: "proxy", label: "Прокси" },
  { id: "fingerprint", label: "Отпечаток" },
  { id: "credentials", label: "Пароли" },
  { id: "session", label: "Сессия" },
];

const FP_TOGGLES: Array<{ key: "canvas_noise" | "audio_noise" | "webgl_noise" | "stealth_extension_enabled"; label: string }> = [
  { key: "canvas_noise", label: "Шум Canvas" },
  { key: "audio_noise", label: "Шум AudioContext" },
  { key: "webgl_noise", label: "Шум WebGL" },
  { key: "stealth_extension_enabled", label: "Встроенная MV3-защита (Stealth Guard)" },
];

const CLEANUP_ITEMS: Array<{ key: keyof T.CloseCleanupPolicy; label: string; hint: string }> = [
  { key: "clear_history", label: "История посещений", hint: "Удалять историю, посещённые ссылки и подсказки" },
  { key: "clear_tabs", label: "Открытые вкладки", hint: "Не восстанавливать вкладки при следующем запуске" },
  { key: "clear_cookies", label: "Cookies и входы", hint: "Сбрасывать авторизацию и cookies сайтов" },
  { key: "clear_site_storage", label: "Хранилище сайтов", hint: "Очищать Local Storage, IndexedDB и Service Workers" },
];

const EMPTY_CRED = {
  open: false, editingId: null as string | null, label: "", origin: "",
  username: "", password: "", notes: "", showPassword: false, saving: false, error: null as string | null,
};

type PendingCredAction =
  | { type: "close" }
  | { type: "new" }
  | { type: "edit"; cred: T.CredentialSummary }
  | { type: "delete"; cred: T.CredentialSummary };

const STATUS_TEXT: Record<T.ProfileRuntimeView["state"], string> = {
  running: "Запущен", starting: "Запускается…", stopping: "Останавливается…", error: "Ошибка", stopped: "Остановлен",
};

const arraysEqual = (a: string[], b: string[]) => a.length === b.length && a.every((v, i) => v === b[i]);
const screenStr = (raw: string | null | undefined, w: number, h: number) => (raw ? raw.replace(/x/gi, "×") : `${w}×${h}`);

export function ProfileFormModal({
  editingProfile = null, runtime, activeRuntime = null, dataDir = "", groups, extensions, savedProxies = [],
  defaultGroupName = "", defaultWebRtcPolicy, defaultAgentProfileId = null, onSetDefaultAgentProfile,
  onClose, onCreate, onUpdate, onProfileReplaced, onProxyCheckPersisted,
  onSavedProxyCreated, onSavedProxyUpdated, onOpenExtensionsWorkspace, onNotify,
}: ProfileFormModalProps) {
  const isEdit = Boolean(editingProfile);
  const isMac = isMacPlatform();
  const hostOs: T.PlatformOs = hostPlatformOs();
  const defaultOs: T.PlatformOs = hostOs;
  const [activeTab, setActiveTab] = useState<T.ProfileModalTab>("general");

  const [name, setName] = useState(() => editingProfile?.name ?? "");
  const [groupName, setGroupName] = useState(() => editingProfile?.group_name ?? defaultGroupName);
  const [platformOs, setPlatformOs] = useState<T.PlatformOs>(() => editingProfile?.fingerprint.platform_os ?? defaultOs);
  const [tags, setTags] = useState<string[]>(() => (editingProfile ? [...editingProfile.tags] : []));
  const [tagInput, setTagInput] = useState("");
  const [notes, setNotes] = useState(() => editingProfile?.notes ?? "");
  const [selectedExts, setSelectedExts] = useState<string[]>(() => (editingProfile ? [...editingProfile.extensions] : []));

  const initialProxyMode: "none" | "library" | "manual" = editingProfile?.proxy_id
    ? "library"
    : editingProfile?.proxy
      ? "manual"
      : "none";
  const [proxyMode, setProxyMode] = useState<"none" | "library" | "manual">(() => initialProxyMode);
  const [selectedSavedProxyId, setSelectedSavedProxyId] = useState<string>(() => editingProfile?.proxy_id ?? "");
  const [saveToLibOpen, setSaveToLibOpen] = useState(false);
  const [saveToLibName, setSaveToLibName] = useState("");
  const [savingToLib, setSavingToLib] = useState(false);

  const initialProxyRaw = useRef(serializeProxyForInput(editingProfile?.proxy ?? null));
  const [proxyRaw, setProxyRaw] = useState(() => initialProxyRaw.current);
  const [proxyCleared, setProxyCleared] = useState(false);
  const [defaultScheme, setDefaultScheme] = useState<T.ProxyScheme>(() => editingProfile?.proxy?.scheme ?? "socks5");
  const [parsedProxy, setParsedProxy] = useState<T.ProxySpec | null>(() => editingProfile?.proxy ?? null);
  const [proxyParseErr, setProxyParseErr] = useState<string | null>(null);
  const [showParsedPwd, setShowParsedPwd] = useState(false);
  const [checkingProxy, setCheckingProxy] = useState(false);
  const [proxyResult, setProxyResult] = useState<T.ProxyCheckResult | null>(() => {
    if (editingProfile?.proxy_id) {
      const sp = savedProxies.find((x) => x.id === editingProfile.proxy_id);
      return sp?.last_check ?? editingProfile.last_proxy_check ?? null;
    }
    return editingProfile?.last_proxy_check ?? null;
  });
  const [proxyCheckedInModal, setProxyCheckedInModal] = useState(false);
  const [webrtcPolicy, setWebrtcPolicy] = useState<T.WebRtcPolicy>(() => editingProfile?.webrtc_policy ?? defaultWebRtcPolicy);

  const [fingerprint, setFingerprint] = useState<T.FingerprintConfig | null>(() =>
    editingProfile ? structuredClone(editingProfile.fingerprint) : null,
  );
  const [fpObserved, setFpObserved] = useState<T.ObservedFingerprint | null>(() => editingProfile?.fp_observed ?? null);
  const [fpVerdict, setFpVerdict] = useState<T.FingerprintVerdict | null>(() => editingProfile?.fp_verdict ?? null);
  const [mismatchWarning, setMismatchWarning] = useState<string | null>(null);
  const [loadingFp, setLoadingFp] = useState(false);
  const [capturingFp, setCapturingFp] = useState(false);

  const [keepOpen, setKeepOpen] = useState(() => editingProfile?.keep_open ?? false);
  const [blockAgentAccess, setBlockAgentAccess] = useState(() => editingProfile?.block_agent_access ?? false);
  const [isDefaultAgent, setIsDefaultAgent] = useState(() =>
    Boolean(editingProfile && defaultAgentProfileId === editingProfile.id && !editingProfile.block_agent_access),
  );
  const [closeCleanup, setCloseCleanup] = useState<T.CloseCleanupPolicy>(() => ({ ...DEFAULT_CLEANUP, ...(editingProfile?.close_cleanup ?? {}) }));

  const [credentials, setCredentials] = useState<T.CredentialSummary[]>([]);
  const [credLoading, setCredLoading] = useState(false);
  const [credError, setCredError] = useState<string | null>(null);
  const [credForm, setCredForm] = useState(EMPTY_CRED);
  const [armedCredId, setArmedCredId] = useState<string | null>(null);
  const [deletingCredId, setDeletingCredId] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [pendingDefaultRetry, setPendingDefaultRetry] = useState(false);
  const [confirmOpenExtensions, setConfirmOpenExtensions] = useState(false);
  const [confirmCloseModal, setConfirmCloseModal] = useState(false);
  const [pendingCredAction, setPendingCredAction] = useState<PendingCredAction | null>(null);
  const parseSeqRef = useRef(0);
  const checkSeqRef = useRef(0);
  const parsedKeyRef = useRef<string | null>(editingProfile?.proxy ? proxyInputKey(initialProxyRaw.current, editingProfile.proxy.scheme) : null);
  const checkedKeyRef = useRef<string | null>(null);
  const fpReqIdRef = useRef(0);
  const initFpSnapRef = useRef<string | null>(editingProfile ? JSON.stringify(editingProfile.fingerprint) : null);
  const fingerprintRef = useRef(fingerprint);
  fingerprintRef.current = fingerprint;
  const mountedRef = useRef(true);
  const createdProfileIdRef = useRef<string | null>(null);
  const instanceKey = editingProfile?.id ?? "create-new";
  const instanceKeyRef = useRef(instanceKey);
  instanceKeyRef.current = instanceKey;

  interface EditBaseline {
    profileId: string;
    name: string;
    group_name: string;
    tags: string[];
    notes: string;
    proxy_id: string | null;
    proxy: T.ProxySpec | null;
    fingerprint: T.FingerprintConfig;
    webrtc_policy: T.WebRtcPolicy;
    keep_open: boolean;
    block_agent_access: boolean;
    close_cleanup: T.CloseCleanupPolicy;
    extensions: string[];
    wasDefaultAgent: boolean;
  }

  const makeBaseline = (p: T.Profile): EditBaseline => ({
    profileId: p.id,
    name: p.name.trim(),
    group_name: p.group_name,
    tags: [...p.tags],
    notes: p.notes.trim(),
    proxy_id: p.proxy_id ?? null,
    proxy: p.proxy ? { ...p.proxy } : null,
    fingerprint: structuredClone(p.fingerprint),
    webrtc_policy: p.webrtc_policy,
    keep_open: p.keep_open,
    block_agent_access: p.block_agent_access,
    close_cleanup: { ...DEFAULT_CLEANUP, ...p.close_cleanup },
    extensions: [...p.extensions],
    wasDefaultAgent: defaultAgentProfileId === p.id && !p.block_agent_access,
  });

  const editBaselineRef = useRef<EditBaseline | null>(editingProfile ? makeBaseline(editingProfile) : null);
  if (editingProfile && editBaselineRef.current?.profileId !== editingProfile.id) {
    editBaselineRef.current = makeBaseline(editingProfile);
  }

  const baselineProxy = editBaselineRef.current?.proxy ?? null;
  const hasRedactedSavedProxy = isRedactedSavedProxy(baselineProxy);
  const keepingSavedProxy = hasRedactedSavedProxy && !proxyCleared && !proxyRaw.trim();

  const closeModal = () => {
    setCredForm(EMPTY_CRED);
    setProxyRaw("");
    setParsedProxy(null);
    onClose();
  };

  useEffect(() => {
    setCredForm(EMPTY_CRED);
    setProxyCleared(false);
    return () => {
      setCredForm(EMPTY_CRED);
      setProxyRaw("");
      setParsedProxy(null);
    };
  }, [instanceKey]);

  useEffect(() => { mountedRef.current = true; return () => { mountedRef.current = false; }; }, []);

  useEffect(() => {
    if (!editingProfile) return;
    setFpObserved(editingProfile.fp_observed);
    setFpVerdict(editingProfile.fp_verdict);
  }, [editingProfile?.fp_observed, editingProfile?.fp_verdict, editingProfile]);

  useEffect(() => {
    const id = editingProfile?.id;
    if (!id) return;
    let cancelled = false;
    setCredLoading(true);
    setCredError(null);
    void api.listProfileCredentials(id)
      .then((list) => !cancelled && setCredentials(list))
      .catch((err) => !cancelled && setCredError(formatError(err)))
      .finally(() => !cancelled && setCredLoading(false));
    return () => { cancelled = true; };
  }, [editingProfile?.id]);

  useEffect(() => {
    if (!armedCredId) return;
    const t = window.setTimeout(() => setArmedCredId(null), 4000);
    return () => window.clearTimeout(t);
  }, [armedCredId]);

  useEffect(() => {
    setShowParsedPwd(false);
  }, [instanceKey, proxyRaw, defaultScheme]);

  const loadFingerprint = async (os: T.PlatformOs, tz?: string | null, loc?: string | null) => {
    const reqId = ++fpReqIdRef.current;
    setLoadingFp(true);
    try {
      const fp = await api.generateFingerprintPreview(os, tz, loc);
      if (reqId === fpReqIdRef.current && mountedRef.current) {
        if (!isEdit && initFpSnapRef.current === null) {
          initFpSnapRef.current = JSON.stringify(fp);
        }
        setFingerprint(fp);
        setPlatformOs(fp.platform_os);
        setSubmitError((cur) => (cur?.includes("Отпечаток не соответствует") ? null : cur));
      }
    } catch (err) {
      if (reqId === fpReqIdRef.current && mountedRef.current) {
        if (fingerprintRef.current) setPlatformOs(fingerprintRef.current.platform_os);
        onNotify?.("error", "Не удалось сгенерировать отпечаток", formatError(err));
      }
    } finally {
      if (reqId === fpReqIdRef.current && mountedRef.current) setLoadingFp(false);
    }
  };

  useEffect(() => { if (!editingProfile) void loadFingerprint(defaultOs); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);

  useEffect(() => {
    if (!fingerprint) return setMismatchWarning(null);
    let cancelled = false;
    void api.checkLocaleTimezoneMismatch(fingerprint.locale, fingerprint.timezone)
      .then((w) => !cancelled && setMismatchWarning(w))
      .catch(() => !cancelled && setMismatchWarning(null));
    return () => { cancelled = true; };
  }, [fingerprint?.locale, fingerprint?.timezone]);

  useEffect(() => {
    const trimmed = proxyRaw.trim();
    const baseProxy = editBaselineRef.current?.proxy ?? null;
    if (!trimmed) {
      parseSeqRef.current += 1; parsedKeyRef.current = null;
      if (isRedactedSavedProxy(baseProxy) && !proxyCleared) {
        setParsedProxy(baseProxy ? { ...baseProxy, scheme: defaultScheme } : null);
        setProxyParseErr(null);
      } else {
        setParsedProxy(null); setProxyParseErr(null);
      }
      return;
    }
    const key = proxyInputKey(trimmed, defaultScheme);
    if (baseProxy && !isRedactedSavedProxy(baseProxy) && trimmed === initialProxyRaw.current && defaultScheme === baseProxy.scheme) {
      parseSeqRef.current += 1; parsedKeyRef.current = key;
      setParsedProxy(baseProxy); setProxyParseErr(null);
      return;
    }
    const seq = ++parseSeqRef.current;
    const t = window.setTimeout(() => {
      void api.parseProxyInput(trimmed, defaultScheme)
        .then((spec) => { if (seq === parseSeqRef.current) { parsedKeyRef.current = key; setParsedProxy(spec); setProxyParseErr(null); } })
        .catch((err) => { if (seq === parseSeqRef.current) { parsedKeyRef.current = null; setParsedProxy(null); setProxyParseErr(formatError(err)); } });
    }, 150);
    return () => window.clearTimeout(t);
  }, [proxyRaw, proxyCleared, defaultScheme, editingProfile]);

  const invalidateProxyCheck = () => {
    checkSeqRef.current += 1; checkedKeyRef.current = null;
    setCheckingProxy(false); setProxyResult(null); setProxyCheckedInModal(false);
  };

  const resolveProxy = async (): Promise<T.ProxySpec | null> => {
    const trimmed = proxyRaw.trim();
    if (!trimmed) return keepingSavedProxy && baselineProxy ? { ...baselineProxy, scheme: defaultScheme } : null;
    const key = proxyInputKey(trimmed, defaultScheme);
    if (parsedProxy && parsedKeyRef.current === key) return parsedProxy;
    const seq = ++parseSeqRef.current;
    const spec = await api.parseProxyInput(trimmed, defaultScheme);
    if (seq === parseSeqRef.current) { parsedKeyRef.current = key; setParsedProxy(spec); setProxyParseErr(null); }
    return spec;
  };

  const addTag = () => {
    const clean = tagInput.trim().replace(/^#/, "");
    if (clean && !tags.includes(clean)) setTags((prev) => [...prev, clean]);
    setTagInput("");
  };

  const handleSelectScheme = (scheme: T.ProxyScheme) => {
    if (scheme === defaultScheme) return;
    setDefaultScheme(scheme);
    const trimmed = proxyRaw.trim();
    if (/^(https?|socks5):\/\//i.test(trimmed)) setProxyRaw(trimmed.replace(/^(https?|socks5):\/\//i, `${scheme}://`));
    invalidateProxyCheck();
  };

  const handleClearProxy = () => {
    setProxyMode("none");
    setSelectedSavedProxyId("");
    setProxyCleared(true);
    setProxyRaw(""); parseSeqRef.current += 1; parsedKeyRef.current = null;
    setParsedProxy(null); setProxyParseErr(null); invalidateProxyCheck();
  };

  const handleSelectProxyMode = (nextMode: "none" | "library" | "manual") => {
    if (nextMode === proxyMode) return;
    invalidateProxyCheck();
    setProxyMode(nextMode);
    setProxyParseErr(null);
    setSaveToLibOpen(false);
    if (nextMode === "library") {
      const targetId = selectedSavedProxyId || savedProxies[0]?.id || "";
      setSelectedSavedProxyId(targetId);
      const found = savedProxies.find((x) => x.id === targetId);
      setProxyResult(found?.last_check ?? null);
    } else if (nextMode === "manual") {
      const sameInline =
        editingProfile?.proxy &&
        !proxyCleared &&
        !proxyRaw.trim() &&
        defaultScheme === editingProfile.proxy.scheme;
      setProxyResult(sameInline ? editingProfile.last_proxy_check : null);
    }
  };

  const handleCheckSavedProxy = async () => {
    if (!selectedSavedProxyId || checkingProxy) return;
    const seq = ++checkSeqRef.current;
    setCheckingProxy(true);
    setProxyParseErr(null);
    try {
      const { persisted: _persisted, ...res } = await api.checkProxySpec(null, editingProfile?.id ?? null, selectedSavedProxyId);
      if (seq !== checkSeqRef.current || !mountedRef.current) return;
      setProxyResult(res);
      setProxyCheckedInModal(true);
      const existing = savedProxies.find((x) => x.id === selectedSavedProxyId);
      if (existing) {
        onSavedProxyUpdated?.({ ...existing, last_check: res, updated_at: Date.now() });
      }
      if (res.region_changed_from) {
        onNotify?.(
          "warning",
          `Прокси сменил страну: ${res.region_changed_from} → ${res.geo?.country_code ?? "?"}`,
          existing?.name,
        );
      }
    } catch (err) {
      if (seq === checkSeqRef.current && mountedRef.current) setProxyParseErr(formatError(err));
    } finally {
      if (seq === checkSeqRef.current && mountedRef.current) setCheckingProxy(false);
    }
  };

  const handleSaveManualToLibrary = async () => {
    const cleanLibName = saveToLibName.trim();
    if (!cleanLibName) {
      setProxyParseErr("Введите название прокси для библиотеки");
      return;
    }
    setSavingToLib(true);
    setProxyParseErr(null);
    try {
      const spec = await resolveProxy();
      if (!spec) {
        setProxyParseErr("Сначала введите корректный адрес прокси");
        setSavingToLib(false);
        return;
      }
      const created = await api.createSavedProxy({
        name: cleanLibName,
        spec,
        note: "",
      });
      if (!mountedRef.current) return;
      onSavedProxyCreated?.(created);
      setSelectedSavedProxyId(created.id);
      setProxyMode("library");
      setSaveToLibOpen(false);
      setSaveToLibName("");
      onNotify?.("success", "Прокси сохранён в библиотеку", created.name);
    } catch (err) {
      if (mountedRef.current) setProxyParseErr(formatError(err));
    } finally {
      if (mountedRef.current) setSavingToLib(false);
    }
  };

  const handleCheckProxy = async () => {
    if (!proxyRaw.trim() && !keepingSavedProxy) return;
    const key = keepingSavedProxy ? `__saved_redacted__\n${defaultScheme}` : proxyInputKey(proxyRaw, defaultScheme);
    const seq = ++checkSeqRef.current;
    setCheckingProxy(true); setProxyParseErr(null);
    try {
      if (keepingSavedProxy && editingProfile && baselineProxy) {
        const effectiveSaved: T.ProxySpec = { ...baselineProxy, scheme: defaultScheme };
        const sameScheme = defaultScheme === baselineProxy.scheme;
        const { persisted, ...res } = await api.checkProxySpec(
          sameScheme ? null : effectiveSaved,
          editingProfile.id,
        );
        if (seq !== checkSeqRef.current || !mountedRef.current) return;
        checkedKeyRef.current = key; setProxyResult(res); setProxyCheckedInModal(true);
        if (persisted && sameScheme) {
          onProxyCheckPersisted?.(editingProfile.id, baselineProxy, res);
        }
        if (res.region_changed_from) {
          onNotify?.(
            "warning",
            `Прокси сменил страну: ${res.region_changed_from} → ${res.geo?.country_code ?? "?"}`,
          );
        }
        return;
      }
      const spec = await resolveProxy();
      if (!spec || seq !== checkSeqRef.current) return;
      const baseProxy = editBaselineRef.current?.proxy ?? editingProfile?.proxy ?? null;
      const isSaved = Boolean(editingProfile && proxiesEqual(spec, baseProxy));
      const { persisted, ...res } = await api.checkProxySpec(spec, isSaved ? editingProfile!.id : null);
      if (seq !== checkSeqRef.current || !mountedRef.current) return;
      checkedKeyRef.current = key; setProxyResult(res); setProxyCheckedInModal(true);
      if (isSaved && editingProfile && persisted) {
        onProxyCheckPersisted?.(editingProfile.id, spec, res);
      }
      if (res.region_changed_from) {
        onNotify?.(
          "warning",
          `Прокси сменил страну: ${res.region_changed_from} → ${res.geo?.country_code ?? "?"}`,
        );
      }
    } catch (err) {
      if (seq === checkSeqRef.current && mountedRef.current) setProxyParseErr(formatError(err));
    } finally {
      if (seq === checkSeqRef.current && mountedRef.current) setCheckingProxy(false);
    }
  };

  const handleApplyGeo = () => {
    const geo = proxyResult?.geo;
    if (!geo || !fingerprint || loadingFp) return;
    const nextLocale = geo.locale || fingerprint.locale;
    const nextTz = geo.timezone || fingerprint.timezone;
    setFingerprint({
      ...fingerprint, timezone: nextTz, timezone_manual: false, locale: nextLocale, languages: languagesForLocale(nextLocale),
      geolocation: geo.latitude !== null && geo.longitude !== null
        ? { latitude: geo.latitude, longitude: geo.longitude, accuracy: 35, manual: false }
        : fingerprint.geolocation,
    });
    onNotify?.("success", "Пояс и язык применены", `${nextTz} · ${nextLocale}`);
  };

  const handleCaptureFp = async () => {
    if (!editingProfile || loadingFp || fpUnsaved) return;
    setCapturingFp(true);
    try {
      const res = await api.captureProfileFingerprint(editingProfile.id);
      if (!mountedRef.current) return;
      const obs = res.observed ?? res.profile?.fp_observed ?? fpObserved;
      const verd = res.verdict ?? res.profile?.fp_verdict ?? fpVerdict;
      setFpObserved(obs); setFpVerdict(verd);
      onProfileReplaced?.(res.profile ?? { ...editingProfile, fp_observed: obs, fp_verdict: verd });
      if (verd?.matched) onNotify?.("success", "Отпечаток подтверждён (9/9)", "Все контрольные поля совпали в изолированной вкладке CDP.");
      else onNotify?.("warning", "Найдены расхождения отпечатка", `Несовпадений: ${verd?.mismatches.length ?? 0}`);
    } catch (err) {
      if (mountedRef.current) onNotify?.("error", "Ошибка проверки в браузере", formatError(err));
    } finally {
      if (mountedRef.current) setCapturingFp(false);
    }
  };

  const handleSaveCredential = async () => {
    if (!editingProfile) return;
    const label = credForm.label.trim();
    const origin_pattern = credForm.origin.trim();
    const username = credForm.username.trim();
    const notesVal = credForm.notes.trim();
    const fail = (error: string) => setCredForm((f) => ({ ...f, error }));
    if (!label) return fail("Укажите название доступа (например: Suno)");
    if (!origin_pattern) return fail("Укажите домен сайта (например: suno.com)");
    if (!username) return fail("Укажите логин или email");
    if (!credForm.editingId && !credForm.password) return fail("Укажите пароль");

    setCredForm((f) => ({ ...f, saving: true, error: null }));
    try {
      if (credForm.editingId) {
        const u = await api.updateProfileCredential(credForm.editingId, { label, origin_pattern, username, notes: notesVal, ...(credForm.password ? { password: credForm.password } : {}) });
        if (!mountedRef.current) return;
        setCredentials((p) => p.map((c) => (c.id === u.id ? u : c)));
        onNotify?.("success", "Доступ обновлён", u.label);
      } else {
        const c = await api.createProfileCredential(editingProfile.id, { label, origin_pattern, username, password: credForm.password, notes: notesVal });
        if (!mountedRef.current) return;
        setCredentials((p) => [...p, c]);
        onNotify?.("success", "Доступ сохранён", c.label);
      }
      setCredForm(EMPTY_CRED);
      setPendingCredAction(null);
      setSubmitError(null);
    } catch (err) {
      if (mountedRef.current) setCredForm((f) => ({ ...f, saving: false, error: formatError(err) }));
    }
  };

  const performDeleteCredential = async (cred: T.CredentialSummary) => {
    setArmedCredId(null); setDeletingCredId(cred.id);
    try {
      await api.deleteProfileCredential(cred.id);
      if (!mountedRef.current) return;
      setCredentials((p) => p.filter((c) => c.id !== cred.id));
      if (credForm.editingId === cred.id) {
        setCredForm(EMPTY_CRED);
        setPendingCredAction(null);
      }
      onNotify?.("info", "Доступ удалён", cred.label);
    } catch (err) {
      if (mountedRef.current) onNotify?.("error", "Не удалось удалить доступ", formatError(err));
    } finally {
      if (mountedRef.current) setDeletingCredId(null);
    }
  };

  const handleDeleteCredential = async (cred: T.CredentialSummary) => {
    if (credForm.saving || submitting || pendingDefaultRetry) return;
    if (hasUnsavedCredDraft && credForm.editingId === cred.id) {
      setPendingCredAction({ type: "delete", cred });
      return;
    }
    if (armedCredId !== cred.id) return setArmedCredId(cred.id);
    await performDeleteCredential(cred);
  };

  const executeCredAction = (action: PendingCredAction) => {
    setPendingCredAction(null);
    setSubmitError(null);
    if (action.type === "close") {
      setCredForm(EMPTY_CRED);
    } else if (action.type === "new") {
      setCredForm({ ...EMPTY_CRED, open: true });
    } else if (action.type === "edit") {
      setCredForm({
        ...EMPTY_CRED, open: true, editingId: action.cred.id,
        label: action.cred.label, origin: action.cred.origin_pattern, username: action.cred.username, notes: action.cred.notes,
      });
    } else if (action.type === "delete") {
      setCredForm(EMPTY_CRED);
      void performDeleteCredential(action.cred);
    }
  };

  const requestCredAction = (action: PendingCredAction) => {
    if (credForm.saving || submitting || pendingDefaultRetry) return;
    if (action.type === "edit" && credForm.open && credForm.editingId === action.cred.id) return;
    if (hasUnsavedCredDraft) {
      setPendingCredAction(action);
      return;
    }
    executeCredAction(action);
  };

  const hasUnsavedCredDraft = (() => {
    if (!credForm.open) return false;
    if (!credForm.editingId) {
      return Boolean(
        credForm.label.trim() ||
        credForm.origin.trim() ||
        credForm.username.trim() ||
        credForm.password.length > 0 ||
        credForm.notes.trim(),
      );
    }
    const orig = credentials.find((c) => c.id === credForm.editingId);
    if (!orig) return true;
    return (
      credForm.password.length > 0 ||
      credForm.label !== orig.label ||
      credForm.origin !== orig.origin_pattern ||
      credForm.username !== orig.username ||
      credForm.notes !== orig.notes
    );
  })();

  const isBusy = submitting || credForm.saving;
  const fieldsLocked = submitting || pendingDefaultRetry;
  const fpPlatformMismatch = !isEdit && Boolean(fingerprint && fingerprint.platform_os !== platformOs);

  const handleSubmit = async (e?: FormEvent, options?: { confirmDirect?: boolean }) => {
    e?.preventDefault();
    if (submitting || loadingFp || checkingProxy) return;

    const submitInstanceKey = instanceKeyRef.current;
    const isSameInstance = () => mountedRef.current && instanceKeyRef.current === submitInstanceKey;

    if (!editingProfile && pendingDefaultRetry && createdProfileIdRef.current) {
      setSubmitting(true); setSubmitError(null);
      try {
        await onSetDefaultAgentProfile?.(createdProfileIdRef.current);
        if (isSameInstance()) {
          setPendingDefaultRetry(false);
          closeModal();
        }
      } catch (err) {
        if (isSameInstance()) {
          setSubmitError(`Профиль создан, но не удалось назначить его профилем по умолчанию: ${formatError(err)}`);
        }
      } finally {
        if (isSameInstance()) setSubmitting(false);
      }
      return;
    }

    if (credForm.saving) {
      setSubmitError("Дождитесь завершения сохранения доступа на вкладке «Пароли»");
      setActiveTab("credentials");
      return;
    }
    if (hasUnsavedCredDraft) {
      setSubmitError("На вкладке «Пароли» есть несохранённый доступ. Сначала сохраните или отмените его в форме доступа.");
      setActiveTab("credentials");
      return;
    }
    if (fpPlatformMismatch) {
      setSubmitError("Отпечаток не соответствует выбранной ОС. Сгенерируйте новый отпечаток.");
      setActiveTab("fingerprint");
      return;
    }
    const cleanName = name.trim();
    if (!cleanName) { setSubmitError("Укажите название профиля"); setActiveTab("general"); return; }

    setConfirmOpenExtensions(false);
    setConfirmCloseModal(false);
    if (proxyMode === "library" && !selectedSavedProxyId) {
      setSubmitError("Выберите прокси из библиотеки или переключите режим на «Без прокси»");
      setActiveTab("proxy");
      return;
    }
    setSubmitting(true); setSubmitError(null);
    try {
      const proxyToSave = proxyMode === "manual" ? await resolveProxy() : null;
      const savedProxyIdToSave = proxyMode === "library" ? selectedSavedProxyId : null;
      const expectedCheckedKey = keepingSavedProxy
        ? `__saved_redacted__\n${defaultScheme}`
        : proxyInputKey(proxyRaw, defaultScheme);
      const checkedResult =
        proxyMode === "manual" && proxyToSave && proxyCheckedInModal && proxyResult && checkedKeyRef.current === expectedCheckedKey
          ? proxyResult : null;
      const pendingTag = tagInput.trim().replace(/^#/, "");
      const finalTags = pendingTag && !tags.includes(pendingTag) ? [...tags, pendingTag] : tags;

      if (editingProfile && onUpdate) {
        const base = editBaselineRef.current ?? makeBaseline(editingProfile);
        const patch: T.ProfileUpdateInput = {};
        if (cleanName !== base.name) patch.name = cleanName;
        if (groupName !== base.group_name) patch.group_name = groupName;
        if (!arraysEqual(finalTags, base.tags)) patch.tags = finalTags;
        if (notes.trim() !== base.notes) patch.notes = notes.trim();
        if (webrtcPolicy !== base.webrtc_policy) patch.webrtc_policy = webrtcPolicy;
        if (keepOpen !== base.keep_open) patch.keep_open = keepOpen;
        if (blockAgentAccess !== base.block_agent_access) patch.block_agent_access = blockAgentAccess;
        if (JSON.stringify(closeCleanup) !== JSON.stringify(base.close_cleanup)) patch.close_cleanup = closeCleanup;
        if (!arraysEqual(selectedExts, base.extensions)) patch.extensions = selectedExts;

        let proxyChanged = false;
        if (proxyMode === "none") {
          if (base.proxy !== null) { patch.clear_proxy = true; patch.clear_proxy_error = true; proxyChanged = true; }
          if (base.proxy_id !== null) { patch.clear_proxy_id = true; patch.clear_proxy_error = true; proxyChanged = true; }
          if (
            options?.confirmDirect &&
            editingProfile.proxy_error &&
            editingProfile.proxy_error.trim().length > 0
          ) {
            patch.clear_proxy_error = true;
          }
        } else if (proxyMode === "library") {
          if (savedProxyIdToSave !== base.proxy_id || base.proxy !== null) {
            patch.proxy_id = savedProxyIdToSave;
            patch.clear_proxy = true;
            patch.clear_proxy_error = true;
            proxyChanged = true;
          }
        } else {
          if (base.proxy_id !== null) {
            patch.clear_proxy_id = true;
            patch.clear_proxy_error = true;
            proxyChanged = true;
          }
          if (!proxyToSave) {
            if (base.proxy !== null) { patch.clear_proxy = true; patch.clear_proxy_error = true; proxyChanged = true; }
          } else {
            const manualChanged = !proxiesEqual(proxyToSave, base.proxy);
            if (manualChanged || base.proxy_id !== null) {
              patch.proxy = proxyToSave;
              proxyChanged = true;
              if (checkedResult) Object.assign(patch, proxyCheckPersistence(checkedResult));
              else patch.clear_proxy_error = true;
            }
          }
        }
        const fpChanged = Boolean(fingerprint && JSON.stringify(fingerprint) !== JSON.stringify(base.fingerprint));
        if (fpChanged && fingerprint) patch.fingerprint = fingerprint;

        const hasPatchFields = Object.keys(patch).length > 0;
        const wantDefault = isDefaultAgent && !blockAgentAccess;
        const defaultChanged = wantDefault !== base.wasDefaultAgent;

        if (!hasPatchFields && !defaultChanged) {
          if (isSameInstance()) closeModal();
          return;
        }

        const personaChanged = proxyChanged || fpChanged || patch.webrtc_policy !== undefined || patch.extensions !== undefined;
        if (hasPatchFields) {
          await onUpdate(editingProfile.id, patch, {
            personaChanged,
            checkedProxyResult: proxyChanged ? (checkedResult ?? undefined) : undefined,
          });
          if (isSameInstance()) {
            setProxyCheckedInModal(false);
            editBaselineRef.current = {
              ...base,
              name: cleanName,
              group_name: groupName,
              tags: [...finalTags],
              notes: notes.trim(),
              proxy_id: savedProxyIdToSave,
              proxy: proxyToSave ? { ...proxyToSave } : null,
              fingerprint: fingerprint ? structuredClone(fingerprint) : base.fingerprint,
              webrtc_policy: webrtcPolicy,
              keep_open: keepOpen,
              block_agent_access: blockAgentAccess,
              close_cleanup: { ...closeCleanup },
              extensions: [...selectedExts],
            };
          }
        }
        if (wantDefault && !base.wasDefaultAgent) await onSetDefaultAgentProfile?.(editingProfile.id);
        else if (!wantDefault && base.wasDefaultAgent && !blockAgentAccess) await onSetDefaultAgentProfile?.(null);
        if (isSameInstance()) closeModal();
      } else if (onCreate) {
        let createdId = createdProfileIdRef.current;
        if (!createdId) {
          const created = await onCreate({
            name: cleanName, group_name: groupName, tags: finalTags, notes: notes.trim(),
            proxy_id: savedProxyIdToSave,
            proxy: proxyToSave, last_proxy_check: checkedResult, platform_os: platformOs, fingerprint,
            webrtc_policy: webrtcPolicy, keep_open: keepOpen, block_agent_access: blockAgentAccess,
            close_cleanup: closeCleanup, extensions: selectedExts,
          });
          if (!created) {
            if (isSameInstance()) closeModal();
            return;
          }
          createdId = created.id;
          createdProfileIdRef.current = createdId;
        }
        if (isDefaultAgent && !blockAgentAccess) {
          try {
            await onSetDefaultAgentProfile?.(createdId);
          } catch (err) {
            if (isSameInstance()) {
              setPendingDefaultRetry(true);
              setSubmitError(`Профиль создан, но не удалось назначить его профилем по умолчанию: ${formatError(err)}`);
            }
            return;
          }
        }
        if (isSameInstance()) {
          setPendingDefaultRetry(false);
          closeModal();
        }
      }
    } catch (err) {
      if (isSameInstance()) setSubmitError(formatError(err));
    } finally {
      if (isSameInstance()) setSubmitting(false);
    }
  };

  const runtimeState = runtime?.state ?? "stopped";
  const isRunning = runtimeState === "running";
  const geoApplied = Boolean(
    proxyResult?.status === "working" && proxyResult.geo && fingerprint &&
    (!proxyResult.geo.timezone || fingerprint.timezone === proxyResult.geo.timezone) &&
    (!proxyResult.geo.locale || fingerprint.locale === proxyResult.geo.locale),
  );
  const webrtcOptions: Array<{ value: T.WebRtcPolicy; label: string; hint: string }> = [
    { value: "disable_non_proxied_udp", label: webrtcFullLabel("disable_non_proxied_udp"), hint: "Запрещает UDP в обход прокси. Основной режим защиты." },
    { value: "default_public_interface_only", label: webrtcFullLabel("default_public_interface_only"), hint: "Подходит для прямого выхода и VPN, скрывает локальные LAN IP." },
    ...(webrtcPolicy === "disabled" ? [{ value: "disabled" as const, label: webrtcFullLabel("disabled"), hint: "Старое значение: Chromium применяет его так же, как «Только через прокси»." }] : []),
  ];

  const fpUnsaved = Boolean(
    isEdit &&
    editBaselineRef.current &&
    fingerprint &&
    JSON.stringify(fingerprint) !== JSON.stringify(editBaselineRef.current.fingerprint),
  );
  const fpSeedChanged = Boolean(isEdit && editingProfile && fingerprint && fingerprint.seed !== editingProfile.fingerprint.seed);
  const activeObserved = fpSeedChanged ? null : fpObserved;
  const activeVerdict = fpSeedChanged ? null : fpVerdict;
  const hasObserved = activeObserved !== null;
  const isPatchedRuntime = Boolean(activeRuntime?.capabilities.supports_native_fingerprint_flags || activeRuntime?.kind === "patched_chromium");

  const displayUa = activeObserved?.ua || fingerprint?.user_agent || "—";
  const displayUaCh = activeObserved?.ua_ch_brands.length ? activeObserved.ua_ch_brands : (fingerprint?.ua_ch_brands ?? []);
  const displayPlatMeta = [activeObserved?.ua_ch_platform || fingerprint?.ua_ch_platform, activeObserved?.ua_ch_platform_version || fingerprint?.ua_ch_platform_version].filter(Boolean).join(" ");
  const displayScreen = fingerprint
    ? [
        screenStr(activeObserved?.screen, fingerprint.screen_width, fingerprint.screen_height),
        `(доступно ${screenStr(activeObserved?.available_screen, fingerprint.avail_width, fingerprint.avail_height)})`,
        `· ${activeObserved?.device_pixel_ratio ?? fingerprint.device_pixel_ratio}x`,
      ].join(" ")
    : "—";
  const displayWebgl = fingerprint
    ? `${activeObserved?.webgl_vendor || fingerprint.webgl_vendor} · ${activeObserved?.webgl_renderer || fingerprint.webgl_renderer}`
    : "—";
  const displayResources = fingerprint
    ? `${activeObserved?.hardware_concurrency ?? fingerprint.hardware_concurrency} ядер · ${activeObserved?.device_memory ?? fingerprint.device_memory} ГБ RAM`
    : "—";
  const displayTzLocale = `${activeObserved?.timezone || fingerprint?.timezone || "—"} · ${activeObserved?.languages[0] || activeObserved?.language || fingerprint?.locale || "—"}`;
  const defaultDataDirHint = isMac
    ? "~/Library/Application Support/com.antidebrowser.desktop"
    : "%APPDATA%\\com.antidebrowser.desktop";
  const pathSep = !isMac || dataDir.includes("\\") ? "\\" : "/";
  const isolationPath = editingProfile
    ? `${(dataDir || defaultDataDirHint).replace(/[\\/]+$/, "")}${pathSep}profiles${pathSep}${editingProfile.id}`
    : "";

  const formSnapshot = JSON.stringify({
    name, groupName, platformOs, tags, tagInput, notes, selectedExts,
    proxyMode, selectedSavedProxyId, proxyRaw, proxyCleared, defaultScheme,
    webrtcPolicy, keepOpen, blockAgentAccess, isDefaultAgent, closeCleanup,
  });
  const initSnapRef = useRef<string | null>(null);
  if (initSnapRef.current === null) initSnapRef.current = formSnapshot;
  const fpDirty = Boolean(
    initFpSnapRef.current !== null &&
    fingerprint !== null &&
    JSON.stringify(fingerprint) !== initFpSnapRef.current,
  );
  const isDirty = !pendingDefaultRetry && (formSnapshot !== initSnapRef.current || fpDirty || hasUnsavedCredDraft || credForm.saving);

  useEffect(() => {
    if (!isDirty && confirmOpenExtensions) setConfirmOpenExtensions(false);
    if (!isDirty && confirmCloseModal) setConfirmCloseModal(false);
  }, [isDirty, confirmOpenExtensions, confirmCloseModal]);

  useEffect(() => {
    if ((!credForm.open || !hasUnsavedCredDraft) && pendingCredAction) setPendingCredAction(null);
  }, [credForm.open, hasUnsavedCredDraft, pendingCredAction]);

  const handleSafeClose = (fromEscape = false) => {
    if (isBusy) return;
    if (fromEscape && credForm.open) {
      if (hasUnsavedCredDraft) {
        setActiveTab("credentials");
        setPendingCredAction({ type: "close" });
      } else {
        setCredForm(EMPTY_CRED);
        setPendingCredAction(null);
        setSubmitError(null);
      }
      return;
    }
    if (isDirty) {
      setConfirmCloseModal(true);
      return;
    }
    closeModal();
  };

  const escapeHandlerRef = useRef<(e: KeyboardEvent) => void>(() => {});
  escapeHandlerRef.current = (e: KeyboardEvent) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (isBusy) return;
    if (confirmCloseModal) {
      setConfirmCloseModal(false);
      return;
    }
    if (pendingCredAction) {
      setPendingCredAction(null);
      return;
    }
    handleSafeClose(true);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => escapeHandlerRef.current(e);
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const handleOpenExtensionsClick = () => {
    if (isBusy || fieldsLocked || !onOpenExtensionsWorkspace) return;
    if (isDirty) {
      setConfirmOpenExtensions(true);
      return;
    }
    onOpenExtensionsWorkspace();
  };

  const statusColor = isRunning ? "var(--success-text)" : runtimeState === "error" ? "var(--danger-text)" : "var(--text-secondary)";
  const statusDot = isRunning ? "var(--success)" : runtimeState === "error" ? "var(--danger)" : "var(--text-tertiary)";

  return (
    <ModalShell
      title={isEdit ? editingProfile?.name || "Редактировать профиль" : "Новый профиль Chromium"}
      subtitle={
        isEdit && editingProfile ? (
          <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[var(--text-secondary)]">
            <span className="font-mono-tabular text-[var(--text-tertiary)]">{formatSerial(editingProfile.serial, editingProfile.custom_no)}</span>
            <span className="text-[var(--text-tertiary)] opacity-50">·</span>
            <span style={{ color: statusColor }} className="inline-flex items-center gap-1.5 text-[11.5px] font-medium">
              <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: statusDot }} />
              {STATUS_TEXT[runtimeState]}
            </span>
          </div>
        ) : (
          "Изолированная папка, собственный отпечаток и защита WebRTC"
        )
      }
      closeLabel="Закрыть окно"
      sheetClassName="h-[min(640px,84vh)] max-h-[84vh]"
      bodyClassName="px-5 py-4 space-y-4"
      onClose={() => handleSafeClose(false)}
      closeDisabled={isBusy}
      onBackdropClick={() => !isBusy && !isDirty && closeModal()}
      onSubmit={(e) => void handleSubmit(e)}
      headerExtra={
        <div className="lg-segmented grid grid-cols-5 gap-0.5 h-[32px]" role="tablist" aria-label="Разделы настроек профиля">
          {MODAL_TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              disabled={fieldsLocked}
              aria-selected={activeTab === t.id}
              data-active={activeTab === t.id ? "true" : "false"}
              onClick={() => !fieldsLocked && setActiveTab(t.id)}
              className="lg-segmented-item h-full px-2 text-[12px] truncate disabled:opacity-55 disabled:cursor-not-allowed"
            >
              {t.label}
            </button>
          ))}
        </div>
      }
      banner={
        (submitError || confirmCloseModal) && (
          <div className="px-5 pt-3 space-y-2 shrink-0">
            {submitError && (
              <Callout tone="danger" icon={<AlertTriangle className="w-4 h-4" />} className="font-medium">{submitError}</Callout>
            )}
            {confirmCloseModal && (
              <Callout tone="warning" icon={<AlertTriangle className="w-4 h-4" />} className="text-[12px]">
                <div className="space-y-2">
                  <p className="font-medium">Есть несохранённые изменения. Закрыть окно без сохранения?</p>
                  <div className="flex items-center gap-2">
                    <button type="button" onClick={() => closeModal()} className="lg-btn-danger">
                      Закрыть без сохранения
                    </button>
                    <button type="button" onClick={() => setConfirmCloseModal(false)} className="lg-btn">
                      Продолжить редактирование
                    </button>
                  </div>
                </div>
              </Callout>
            )}
          </div>
        )
      }
      footer={
        <>
          <button type="button" onClick={() => handleSafeClose(false)} disabled={isBusy} className="lg-btn lg-btn-md">
            {pendingDefaultRetry ? "Закрыть" : "Отмена"}
          </button>
          <button
            type="submit"
            disabled={submitting || loadingFp || checkingProxy || fpPlatformMismatch}
            title={checkingProxy ? "Дождитесь завершения проверки прокси" : undefined}
            className="lg-btn-primary lg-btn-md"
          >
            {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : isEdit ? <Check className="w-3.5 h-3.5 stroke-[2.4]" /> : <Plus className="w-3.5 h-3.5 stroke-[2.4]" />}
            {isEdit ? "Сохранить" : pendingDefaultRetry ? "Повторить назначение по умолчанию" : "Создать профиль"}
          </button>
        </>
      }
    >
      <fieldset disabled={fieldsLocked} className={`space-y-4 min-w-0 border-0 p-0 m-0 ${fieldsLocked ? "opacity-75 pointer-events-none" : ""}`}>
      {/* TAB 1: ОСНОВНОЕ */}
      {activeTab === "general" && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
            <div className="sm:col-span-3 space-y-1.5">
              <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Название профиля *</label>
              <input
                autoFocus
                type="text"
                value={name}
                onChange={(e) => { setName(e.target.value); if (submitError) setSubmitError(null); }}
                placeholder="Например: EU Реклама · Берлин"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
              />
            </div>
            <div className="sm:col-span-2 space-y-1.5">
              <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]"><Folder className="w-3.5 h-3.5" />Папка</label>
              <select value={groupName} onChange={(e) => setGroupName(e.target.value)} className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]">
                <option value="">Без папки</option>
                {groups.map((g) => <option key={g.name} value={g.name}>{g.name}</option>)}
              </select>
            </div>
          </div>

          {isEdit ? (
            <div className="space-y-1.5">
              <div className="lg-section-group px-3.5 py-2.5 flex items-center justify-between gap-3">
                <span className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-secondary)]"><Laptop className="w-3.5 h-3.5" />Операционная система профиля</span>
                <span className="lg-tone-accent px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold">{platformLabel(platformOs)}</span>
              </div>
              {platformOs !== hostOs && (
                <Callout tone="warning" icon={<Info className="w-3.5 h-3.5" />} className="text-[11.5px]">
                  Для максимальной скрытности на строгих сайтах рекомендуем выбирать ОС вашего компьютера — системные шрифты и рендер текста привязаны к ней.
                </Callout>
              )}
            </div>
          ) : (
            <div className="space-y-1.5">
              <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]"><Laptop className="w-3.5 h-3.5" />Операционная система профиля</label>
              <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
                {(["macos", "windows", "linux"] as T.PlatformOs[]).map((os) => (
                  <button
                    key={os}
                    type="button"
                    data-active={platformOs === os ? "true" : "false"}
                    onClick={() => {
                      if (os !== platformOs) {
                        setPlatformOs(os);
                        void loadFingerprint(os, fingerprint?.timezone, fingerprint?.locale);
                      }
                    }}
                    className="lg-segmented-item h-full px-2 text-[12.5px]"
                  >
                    {platformLabel(os)}
                  </button>
                ))}
              </div>
              {platformOs !== hostOs && (
                <Callout tone="warning" icon={<Info className="w-3.5 h-3.5" />} className="text-[11.5px]">
                  Для максимальной скрытности на строгих сайтах рекомендуем выбирать ОС вашего компьютера — системные шрифты и рендер текста привязаны к ней.
                </Callout>
              )}
            </div>
          )}

          <div className="space-y-2">
            <label className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">Теги</label>
            {tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {tags.map((tag) => (
                  <span key={tag} className="lg-tone-accent inline-flex items-center gap-1 pl-2.5 pr-1.5 py-[3px] rounded-full text-[11.5px] font-medium">
                    <span>#{tag}</span>
                    <button type="button" onClick={() => setTags((p) => p.filter((t) => t !== tag))} className="p-0.5 rounded-full hover:bg-black/10 dark:hover:bg-white/15 cursor-pointer" aria-label={`Удалить тег ${tag}`}>
                      <X className="w-2.5 h-2.5" />
                    </button>
                  </span>
                ))}
              </div>
            )}
            <div className="flex items-center gap-1.5">
              <input
                type="text"
                value={tagInput}
                onChange={(e) => setTagInput(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addTag(); } }}
                placeholder="Добавить тег и нажать Enter…"
                className="hig-input flex-1 rounded-[10px] px-3 py-1.5 text-[12.5px]"
              />
              <button type="button" onClick={addTag} disabled={!tagInput.trim()} className="lg-btn-icon" title="Добавить тег" aria-label="Добавить тег">
                <Plus className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">Заметки</label>
            <textarea
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Логины, назначение аккаунта, рабочие пометки…"
              className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] resize-none leading-relaxed"
            />
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                <Puzzle className="w-3.5 h-3.5" /><span>Расширения профиля</span>
                {extensions.length > 0 && <span className="text-[11px] font-medium tabular-nums text-[var(--text-tertiary)]">({selectedExts.length} из {extensions.length})</span>}
              </div>
              {onOpenExtensionsWorkspace && (
                <button type="button" disabled={isBusy} onClick={handleOpenExtensionsClick} className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-[var(--accent-text)] hover:underline cursor-pointer shrink-0 disabled:opacity-50">
                  <Plus className="w-3 h-3" />Установить расширение…
                </button>
              )}
            </div>
            {confirmOpenExtensions && onOpenExtensionsWorkspace && (
              <Callout tone="warning" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px]">
                <div className="space-y-2">
                  <p>В форме есть несохранённые изменения. Если перейти к установке расширений сейчас, они пропадут.</p>
                  <div className="flex items-center gap-2">
                    <button type="button" onClick={() => { setConfirmOpenExtensions(false); onOpenExtensionsWorkspace(); }} className="lg-btn-danger">
                      Перейти без сохранения
                    </button>
                    <button type="button" onClick={() => setConfirmOpenExtensions(false)} className="lg-btn">
                      Остаться
                    </button>
                  </div>
                </div>
              </Callout>
            )}
            {extensions.length === 0 ? (
              <div className="lg-section-group px-3.5 py-3 text-[12px] text-[var(--text-tertiary)]">
                Установленных расширений нет. Нажмите «Установить расширение…», чтобы добавить из Chrome Web Store или файла.
              </div>
            ) : (
              <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
                {extensions.map((ext) => (
                  <div key={ext.id} className="flex items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-[var(--bg-card-hover)] hig-transition">
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-medium text-[var(--text-primary)] truncate">{ext.name}</div>
                      <div className="text-[10.5px] font-mono-tabular text-[var(--text-tertiary)] truncate">{ext.extension_id}</div>
                    </div>
                    <AppleSwitch
                      checked={selectedExts.includes(ext.id)}
                      disabled={fieldsLocked}
                      ariaLabel={`Расширение ${ext.name}`}
                      onChange={() => setSelectedExts((p) => (p.includes(ext.id) ? p.filter((i) => i !== ext.id) : [...p, ext.id]))}
                    />
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {/* TAB 2: ПРОКСИ */}
      {activeTab === "proxy" && (
        <>
          <div className="lg-section-group p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <label className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Globe className="w-3.5 h-3.5 text-[var(--accent-text)]" />Режим прокси
              </label>
              <div className="lg-segmented inline-flex items-center h-[28px]">
                {([
                  { id: "none", label: "Без прокси" },
                  { id: "library", label: "Из библиотеки" },
                  { id: "manual", label: "Свой вручную" },
                ] as const).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    disabled={fieldsLocked}
                    onClick={() => handleSelectProxyMode(opt.id)}
                    data-active={proxyMode === opt.id ? "true" : "false"}
                    className="lg-segmented-item h-full px-2.5 text-[11.5px]"
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            {proxyMode === "none" && (
              <div className="space-y-2.5">
                <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                  Профиль выходит в интернет напрямую через ваше текущее подключение (без прокси).
                </p>
                {isEdit && editingProfile?.proxy_error?.trim() && (
                  <Callout tone="warning" icon={<AlertTriangle className="w-4 h-4" />} className="text-[12px] space-y-2">
                    <div className="space-y-1">
                      <div className="font-semibold">Запуск профиля заблокирован после ошибки прокси</div>
                      <p className="leading-relaxed opacity-90">{editingProfile.proxy_error}</p>
                      <p className="text-[11.5px] opacity-80">
                        Выберите новый прокси или подтвердите прямое подключение без прокси, чтобы снять ограничение.
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={submitting || loadingFp || checkingProxy || fpPlatformMismatch}
                      onClick={() => void handleSubmit(undefined, { confirmDirect: true })}
                      className="lg-btn-tinted !h-7 !px-3 !text-[11.5px]"
                    >
                      {submitting ? <Loader2 className="w-3 h-3 animate-spin" /> : <Check className="w-3 h-3 stroke-[2.4]" />}
                      Подтвердить прямое подключение (сбросить ошибку)
                    </button>
                  </Callout>
                )}
              </div>
            )}

            {proxyMode === "library" && (
              <div className="space-y-2.5">
                {savedProxies.length === 0 ? (
                  <Callout tone="warning" icon={<Info className="w-3.5 h-3.5" />} className="text-[11.5px]">
                    Библиотека прокси пуста. Добавьте прокси в разделе «Прокси» или переключитесь на «Свой вручную».
                  </Callout>
                ) : (
                  <>
                    <div className="flex items-center gap-2">
                      <select
                        value={selectedSavedProxyId}
                        disabled={fieldsLocked}
                        onChange={(e) => {
                          invalidateProxyCheck();
                          const nextId = e.target.value;
                          setSelectedSavedProxyId(nextId);
                          const found = savedProxies.find((x) => x.id === nextId);
                          setProxyResult(found?.last_check ?? null);
                          setProxyParseErr(null);
                        }}
                        className="hig-input flex-1 min-w-0 rounded-[10px] px-3 py-2 text-[12.5px]"
                      >
                        <option value="">Выберите прокси из библиотеки…</option>
                        {savedProxies.map((px) => {
                          const flag = px.last_check?.geo?.country_code ? countryCodeToFlag(px.last_check.geo.country_code) : "🔌";
                          const country = px.last_check?.geo?.country_name || px.last_check?.geo?.country_code || "";
                          const stLabel = !px.last_check
                            ? "не проверен"
                            : px.last_check.status === "working"
                              ? (px.last_check.rotating ? "ротация" : "OK")
                              : proxyFailureBadge(px.last_check.failure_reason).short;
                          return (
                            <option key={px.id} value={px.id}>
                              {flag} {px.name}{country ? ` · ${country}` : ""} ({stLabel})
                            </option>
                          );
                        })}
                      </select>
                      <button
                        type="button"
                        disabled={fieldsLocked || !selectedSavedProxyId || checkingProxy}
                        onClick={() => void handleCheckSavedProxy()}
                        className="lg-btn shrink-0"
                      >
                        {checkingProxy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5 text-[var(--accent-text)]" />}
                        Проверить
                      </button>
                    </div>
                    <p className="text-[11px] text-[var(--text-tertiary)] leading-relaxed">
                      IP, порт и учётные данные берутся из зашифрованного хранилища при запуске и никогда не отображаются на экране.
                    </p>
                  </>
                )}
                {proxyParseErr && <Callout tone="warning" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px]">{proxyParseErr}</Callout>}
              </div>
            )}

            {proxyMode === "manual" && (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[11.5px] font-medium text-[var(--text-secondary)]">Протокол по умолчанию</span>
                  <div className="lg-segmented inline-flex items-center h-[24px]">
                    {(["socks5", "http", "https"] as T.ProxyScheme[]).map((s) => (
                      <button key={s} type="button" onClick={() => handleSelectScheme(s)} data-active={defaultScheme === s ? "true" : "false"} className="lg-segmented-item h-full px-2.5 text-[10.5px] uppercase">{s}</button>
                    ))}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <ProxyInput
                    value={proxyRaw}
                    onChange={(next) => { setProxyRaw(next); if (next.trim()) setProxyCleared(false); invalidateProxyCheck(); }}
                    savedProxy={baselineProxy}
                    keepingSavedProxy={keepingSavedProxy}
                    defaultScheme={defaultScheme}
                    resetKey={instanceKey}
                    disabled={fieldsLocked}
                    placeholder="host:port:user:pass или socks5://user:pass@host:port"
                    className="hig-input rounded-[10px] px-3 py-1.5 text-[12.5px] font-mono-tabular"
                  />
                  <button type="button" disabled={fieldsLocked || (!proxyRaw.trim() && !keepingSavedProxy) || checkingProxy} onClick={() => void handleCheckProxy()} className="lg-btn shrink-0">
                    {checkingProxy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5 text-[var(--accent-text)]" />}Проверить
                  </button>
                </div>

                <p className="text-[11px] text-[var(--text-tertiary)] leading-relaxed">
                  Поддерживает HTTP, HTTPS, SOCKS5, IPv6 и авто-разбор учётных данных. Пароль никогда не передаётся в аргументы Chromium.
                </p>

                {proxyParseErr && <Callout tone="warning" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px]">{proxyParseErr}</Callout>}

                {parsedProxy && (
                  <div className="lg-card-muted rounded-[11px] p-3 space-y-2 text-[12px]">
                    <div className="flex items-center justify-between">
                      <span className="text-[10.5px] font-semibold uppercase tracking-[0.03em] text-[var(--text-tertiary)]">Распознанные параметры</span>
                      <span className="px-2 py-0.5 rounded-md text-[10.5px] font-semibold uppercase bg-[var(--accent-soft)] text-[var(--accent-text)]">{parsedProxy.scheme}</span>
                    </div>
                    <div className="grid grid-cols-2 gap-y-1.5 text-[12px] tabular-nums">
                      <span className="text-[var(--text-tertiary)]">Хост</span>
                      <span className="text-right font-mono-tabular text-[var(--text-primary)] truncate">{parsedProxy.host}</span>
                      <span className="text-[var(--text-tertiary)]">Порт</span>
                      <span className="text-right font-mono-tabular text-[var(--text-primary)]">{parsedProxy.port}</span>
                      <span className="text-[var(--text-tertiary)]">Авторизация</span>
                      <span className="text-right text-[var(--text-primary)] flex items-center justify-end gap-1.5">
                        {parsedProxy.username || parsedProxy.password || parsedProxy.has_password ? (
                          <>
                            <span className="font-mono-tabular truncate max-w-[180px]">
                              {parsedProxy.username || "—"} :{" "}
                              {parsedProxy.password
                                ? (showParsedPwd ? parsedProxy.password : "••••••")
                                : parsedProxy.has_password
                                  ? "••••••"
                                  : "—"}
                            </span>
                            {parsedProxy.password && (
                              <button type="button" onClick={() => setShowParsedPwd((v) => !v)} className="p-0.5 rounded text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer" title={showParsedPwd ? "Скрыть пароль" : "Показать пароль"}>
                                {showParsedPwd ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                              </button>
                            )}
                          </>
                        ) : (
                          <span className="text-[var(--text-tertiary)]">Без пароля</span>
                        )}
                      </span>
                    </div>
                  </div>
                )}

                {parsedProxy && !isRedactedSavedProxy(parsedProxy) && !fieldsLocked && (
                  saveToLibOpen ? (
                    <div className="flex items-center gap-2 pt-1">
                      <input
                        type="text"
                        value={saveToLibName}
                        onChange={(e) => setSaveToLibName(e.target.value)}
                        placeholder="Название прокси в библиотеке…"
                        className="hig-input flex-1 min-w-0 rounded-[9px] px-2.5 py-1.5 text-[12px]"
                      />
                      <button
                        type="button"
                        disabled={savingToLib}
                        onClick={() => void handleSaveManualToLibrary()}
                        className="lg-btn-tinted shrink-0"
                      >
                        {savingToLib ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                        Сохранить
                      </button>
                      <button type="button" onClick={() => setSaveToLibOpen(false)} className="lg-btn-icon shrink-0" aria-label="Отмена">
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => { setSaveToLibOpen(true); setSaveToLibName(name.trim() ? `${name.trim()} — прокси` : ""); }}
                      className="lg-btn w-full"
                    >
                      <Plus className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                      Сохранить в библиотеку
                    </button>
                  )
                )}

                {(proxyRaw.trim() || parsedProxy) && (
                  <button type="button" onClick={handleClearProxy} className="lg-btn-danger w-full">
                    <Trash2 className="w-3.5 h-3.5" />Убрать прокси (переключить на прямой IP)
                  </button>
                )}
              </div>
            )}
          </div>

          {proxyMode !== "none" && proxyResult && (
            <ModalProxyDiagnosticCard
              result={proxyResult}
              hideIp={proxyMode === "library"}
              geoApplied={geoApplied}
              disabledApplyGeo={fieldsLocked || loadingFp || !fingerprint}
              onApplyGeo={handleApplyGeo}
            />
          )}

          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]"><Shield className="w-3.5 h-3.5" />Политика WebRTC</div>
            <div className="space-y-1.5">
              {webrtcOptions.map((opt) => {
                const active = webrtcPolicy === opt.value;
                return (
                  <button key={opt.value} type="button" data-active={active ? "true" : "false"} onClick={() => setWebrtcPolicy(opt.value)} className="lg-option-card w-full text-left rounded-[11px] px-3.5 py-2.5 hig-transition cursor-pointer">
                    <div className="flex items-center justify-between gap-2">
                      <span className={`text-[12.5px] font-semibold ${active ? "text-[var(--accent-text)]" : "text-[var(--text-primary)]"}`}>{opt.label}</span>
                      {active && <Check className="w-3.5 h-3.5 shrink-0 text-[var(--accent-text)]" />}
                    </div>
                    <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5">{opt.hint}</p>
                  </button>
                );
              })}
            </div>
          </div>
        </>
      )}

      {/* TAB 3: ОТПЕЧАТОК */}
      {activeTab === "fingerprint" && (
        <>
          {mismatchWarning && <Callout tone="warning" icon={<AlertTriangle className="w-4 h-4" />} className="p-3 text-[11.5px]">{mismatchWarning}</Callout>}

          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <button type="button" disabled={loadingFp} onClick={() => void loadFingerprint(platformOs, fingerprint?.timezone, fingerprint?.locale)} className="lg-btn flex-1">
                {loadingFp ? <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" /> : <Sparkles className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0" />}Новый отпечаток
              </button>
              {isEdit && editingProfile && (
                <button
                  type="button"
                  disabled={!isRunning || capturingFp || loadingFp || fpUnsaved}
                  title={
                    fpUnsaved
                      ? "Сохраните и перезапустите профиль"
                      : isRunning
                        ? "Снять реальный отпечаток через CDP"
                        : "Запустите профиль для проверки в браузере"
                  }
                  onClick={() => void handleCaptureFp()}
                  className="lg-btn-tinted flex-1"
                >
                  {capturingFp ? <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" /> : <Fingerprint className="w-3.5 h-3.5 shrink-0" />}Тест в браузере
                </button>
              )}
            </div>
            {isEdit && fpUnsaved ? (
              <p className="text-[11px] text-[var(--text-tertiary)]">Сохраните и перезапустите профиль, чтобы проверить новый отпечаток в браузере.</p>
            ) : isEdit && !isRunning ? (
              <p className="text-[11px] text-[var(--text-tertiary)]">Чтобы выполнить «Тест в браузере» через CDP, сначала запустите профиль.</p>
            ) : null}
          </div>

          {(activeVerdict || activeObserved) && (
            <div className={`${activeVerdict?.matched ? "lg-tone-success" : "lg-tone-warning"} rounded-[12px] p-3.5 space-y-2.5`}>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap min-w-0 truncate">
                  {activeVerdict?.matched ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <ShieldAlert className="w-4 h-4 shrink-0" />}
                  <span className="truncate">{activeVerdict?.matched ? "Отпечаток подтверждён (9/9)" : `Найдены расхождения (${activeVerdict?.mismatches.length ?? 0})`}</span>
                </div>
                {activeObserved?.webdriver === false && (
                  <span className="px-2 py-0.5 rounded-full text-[10.5px] font-mono-tabular font-semibold whitespace-nowrap shrink-0 bg-[var(--bg-card)] text-[var(--success-text)]">webdriver: false</span>
                )}
              </div>
              {activeObserved && (
                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono-tabular">
                  {[{ l: "Canvas хэш", v: activeObserved.canvas }, { l: "Audio хэш", v: activeObserved.audio }].map((x) => (
                    <div key={x.l} className="rounded-lg px-2.5 py-1.5 bg-[var(--bg-card)]">
                      <div className="text-[10px] text-[var(--text-tertiary)] font-sans">{x.l}</div>
                      <div className="text-[var(--text-primary)] truncate">{x.v ?? "—"}</div>
                    </div>
                  ))}
                </div>
              )}
              {activeVerdict && activeVerdict.mismatches.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  {activeVerdict.mismatches.map((m) => (
                    <div key={m.field} className="rounded-lg p-2 text-[11px] font-mono-tabular space-y-0.5 bg-[var(--bg-card)]">
                      <div className="font-semibold text-[var(--text-primary)]">{m.field}</div>
                      <div className="text-[var(--text-secondary)]">Ожидалось: {m.expected}</div>
                      <div className="text-[var(--danger-text)]">Получено: {m.observed}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {!hasObserved && isPatchedRuntime && (
            <Callout tone="accent" icon={<Info className="w-3.5 h-3.5" />} className="text-[11.5px] !text-[var(--text-secondary)]">
              Ориентировочный — точный отпечаток движок выдаёт по Seed; нажмите «Тест в браузере» после запуска.
            </Callout>
          )}

          {fingerprint && (
            <div className="lg-section-group divide-y divide-[var(--border-hairline)] text-[12px] overflow-hidden">
              {(hasObserved || isPatchedRuntime) && (
                <div className="px-3.5 py-2 flex items-center justify-between gap-2">
                  <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Характеристики</span>
                  <span className={`${hasObserved ? "lg-tone-success" : "lg-tone-accent"} px-2 py-0.5 rounded-full text-[10px] font-semibold whitespace-nowrap`}>
                    {hasObserved ? "Фактический (из движка)" : "Ориентировочный"}
                  </span>
                </div>
              )}
              <KvRow label="ОС и платформа" value={`${platformLabel(fingerprint.platform_os)}${displayPlatMeta ? ` (${displayPlatMeta})` : ""}`} />
              <KvRow label="User-Agent" value={displayUa} mono stacked />
              <KvRow label="Client Hints (Sec-CH-UA)" value={displayUaCh.map((b) => `"${b.brand}";v="${b.version}"`).join(", ")} mono stacked />
              <KvRow label="Экран и DPR" value={displayScreen} mono />
              <KvRow label="WebGL" value={displayWebgl} stacked />
              <KvRow label="Ресурсы" value={displayResources} mono />
              <KvRow label="Пояс и локаль" value={displayTzLocale} mono />
              <KvRow label="Геолокация" value={fingerprint.geolocation ? `${fingerprint.geolocation.latitude.toFixed(4)}, ${fingerprint.geolocation.longitude.toFixed(4)}` : "По IP"} mono />
              <KvRow label="Seed" value={`#${fingerprint.seed}`} mono />
            </div>
          )}

          {fingerprint && (
            <div className="lg-section-group p-3.5 space-y-2.5">
              <div className="space-y-0.5">
                <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Шум и MV3-защита</div>
                <p className="text-[11px] text-[var(--text-tertiary)] leading-relaxed">
                  На Patched Chromium используется единый встроенный генератор шума по Seed профиля.
                </p>
              </div>
              {FP_TOGGLES.map(({ key, label }) => (
                <SwitchRow
                  key={key}
                  label={label}
                  disabled={fieldsLocked || loadingFp}
                  checked={fingerprint[key]}
                  onChange={(v) => { if (!loadingFp) setFingerprint((p) => (p ? { ...p, [key]: v } : p)); }}
                />
              ))}
            </div>
          )}
        </>
      )}

      {/* TAB 4: ПАРОЛИ */}
      {activeTab === "credentials" && (!isEdit || !editingProfile ? (
        <div className="lg-section-group p-5 text-center space-y-2.5">
          <div className="w-10 h-10 mx-auto rounded-[12px] flex items-center justify-center bg-[var(--accent-soft)] text-[var(--accent-text)]"><KeyRound className="w-4.5 h-4.5" /></div>
          <div className="text-[13px] font-semibold text-[var(--text-primary)]">Сейф паролей профиля</div>
          <p className="text-[12px] leading-relaxed text-[var(--text-secondary)] max-w-sm mx-auto">Сохраните профиль, чтобы добавить доступы для безопасной автоподстановки.</p>
        </div>
      ) : (
        <>
          <Callout tone="accent" icon={<ShieldCheck className="w-4 h-4" />} className="px-3.5 py-2.5 text-[11.5px] !text-[var(--text-secondary)]">
            Агент видит только название, сайт и логин. Пароль подставляется браузером напрямую только на указанном домене и никогда не попадает в чат.
          </Callout>

          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <KeyRound className="w-3.5 h-3.5" /><span>Сохранённые доступы</span>
              <span className="text-[11px] font-medium tabular-nums text-[var(--text-tertiary)]">({credentials.length})</span>
            </div>
            {!credForm.open && (
              <button type="button" disabled={credForm.saving || fieldsLocked} onClick={() => requestCredAction({ type: "new" })} className="lg-btn-tinted">
                <Plus className="w-3 h-3 stroke-[2.4]" />Добавить доступ
              </button>
            )}
          </div>

          {credForm.open && (
            <div
              className="lg-section-group p-3.5 space-y-3"
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  const tag = (e.target as HTMLElement | null)?.tagName;
                  if (tag !== "INPUT" && tag !== "TEXTAREA") return;
                  e.preventDefault();
                  e.stopPropagation();
                  if (!credForm.saving) void handleSaveCredential();
                }
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">{credForm.editingId ? "Редактировать доступ" : "Новый доступ"}</span>
                <button type="button" onClick={() => requestCredAction({ type: "close" })} disabled={credForm.saving} aria-label="Закрыть форму доступа" className="lg-btn-icon"><X className="w-3 h-3" /></button>
              </div>
              {credForm.error && <Callout tone="danger" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px] font-medium">{credForm.error}</Callout>}
              {pendingCredAction && (
                <Callout tone="warning" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px]">
                  <div className="space-y-2">
                    <p>
                      {pendingCredAction.type === "edit"
                        ? `В форме доступа есть несохранённые изменения. Сбросить черновик и открыть «${pendingCredAction.cred.label}»?`
                        : pendingCredAction.type === "delete"
                          ? `В форме доступа есть несохранённые изменения. Сбросить черновик и удалить «${pendingCredAction.cred.label}»?`
                          : pendingCredAction.type === "new"
                            ? "В форме доступа есть несохранённые изменения. Сбросить черновик и создать новый доступ?"
                            : "В форме доступа есть несохранённые изменения. Закрыть форму без сохранения?"}
                    </p>
                    <div className="flex items-center gap-2">
                      <button type="button" onClick={() => executeCredAction(pendingCredAction)} className="lg-btn-danger">
                        {pendingCredAction.type === "delete" ? "Удалить и сбросить" : "Сбросить черновик"}
                      </button>
                      <button type="button" onClick={() => setPendingCredAction(null)} className="lg-btn">
                        Остаться
                      </button>
                    </div>
                  </div>
                </Callout>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {([
                  { key: "label", label: "Название *", placeholder: "Например: Suno", mono: false },
                  { key: "origin", label: "Домен сайта *", placeholder: "suno.com", mono: true },
                  { key: "username", label: "Логин *", placeholder: "name@example.com", mono: false },
                ] as const).map((f) => (
                  <div key={f.key} className="space-y-1">
                    <label className="text-[11px] font-semibold text-[var(--text-secondary)]">{f.label}</label>
                    <input
                      type="text"
                      disabled={credForm.saving}
                      value={credForm[f.key]}
                      onChange={(e) => setCredForm((p) => ({ ...p, [f.key]: e.target.value, error: null }))}
                      placeholder={f.placeholder}
                      className={`hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px] ${f.mono ? "font-mono-tabular" : ""}`}
                    />
                  </div>
                ))}
                <div className="space-y-1">
                  <label className="text-[11px] font-semibold text-[var(--text-secondary)]">{credForm.editingId ? "Новый пароль" : "Пароль *"}</label>
                  <div className="relative">
                    <input
                      type={credForm.showPassword ? "text" : "password"}
                      disabled={credForm.saving}
                      value={credForm.password}
                      onChange={(e) => setCredForm((p) => ({ ...p, password: e.target.value, error: null }))}
                      placeholder={credForm.editingId ? "Оставьте пустым, чтобы не менять" : "Введите пароль"}
                      className="hig-input w-full rounded-[9px] pl-2.5 pr-8 py-1.5 text-[12.5px]"
                    />
                    <button
                      type="button"
                      disabled={credForm.saving}
                      onClick={() => setCredForm((p) => ({ ...p, showPassword: !p.showPassword }))}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer"
                      title={credForm.showPassword ? "Скрыть пароль" : "Показать пароль"}
                      aria-label={credForm.showPassword ? "Скрыть пароль" : "Показать пароль"}
                    >
                      {credForm.showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-[11px] font-semibold text-[var(--text-secondary)]">Заметка (опционально)</label>
                <input
                  type="text"
                  disabled={credForm.saving}
                  value={credForm.notes}
                  onChange={(e) => setCredForm((p) => ({ ...p, notes: e.target.value }))}
                  placeholder="Подсказка для себя или агента (например: основной рабочий аккаунт)"
                  className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px]"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-0.5">
                <button type="button" onClick={() => requestCredAction({ type: "close" })} disabled={credForm.saving} className="lg-btn">Отмена</button>
                <button type="button" onClick={() => void handleSaveCredential()} disabled={credForm.saving} className="lg-btn-primary">
                  {credForm.saving ? <Loader2 className="w-3 h-3 animate-spin" /> : <Check className="w-3 h-3 stroke-[2.4]" />}
                  {credForm.editingId ? "Сохранить доступ" : "Добавить"}
                </button>
              </div>
            </div>
          )}

          {credError && <Callout tone="danger" icon={<AlertTriangle className="w-4 h-4" />}>{credError}</Callout>}

          {credLoading ? (
            <div className="lg-section-group px-4 py-6 flex items-center justify-center gap-2 text-[12px] text-[var(--text-secondary)]">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-tertiary)]" />Загрузка доступов…
            </div>
          ) : credentials.length === 0 ? !credForm.open && (
            <div className="lg-section-group px-4 py-5 text-center text-[12px] text-[var(--text-tertiary)]">
              Пока нет сохранённых доступов. Нажмите «Добавить доступ», чтобы сохранить логин и пароль для безопасной подстановки.
            </div>
          ) : (
            <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
              {credentials.map((cred) => {
                const isArmed = armedCredId === cred.id;
                const isDeleting = deletingCredId === cred.id;
                return (
                  <div key={cred.id} className="px-3.5 py-2.5 flex items-center justify-between gap-3 hover:bg-[var(--bg-card-hover)] hig-transition">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-[12.5px] font-semibold text-[var(--text-primary)] truncate">{cred.label}</span>
                        <span className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">{cred.origin_pattern}</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)] min-w-0">
                        <span className="font-mono-tabular truncate">{cred.username}</span>
                        {cred.notes && <><span className="text-[var(--text-tertiary)] opacity-60 shrink-0">·</span><span className="text-[var(--text-tertiary)] truncate">{cred.notes}</span></>}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={isDeleting || credForm.saving || fieldsLocked}
                        title="Редактировать доступ"
                        aria-label={`Редактировать доступ ${cred.label}`}
                        onClick={() => requestCredAction({ type: "edit", cred })}
                        className="lg-btn-icon"
                      >
                        <Pencil className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        disabled={isDeleting || credForm.saving || fieldsLocked}
                        onClick={() => void handleDeleteCredential(cred)}
                        onBlur={() => isArmed && setArmedCredId(null)}
                        title={isArmed ? "Нажмите ещё раз для удаления" : "Удалить доступ"}
                        aria-label={`Удалить доступ ${cred.label}`}
                        className={isArmed ? "lg-btn-danger-solid" : "lg-btn-icon lg-btn-icon-danger"}
                      >
                        {isDeleting ? <Loader2 className="w-3 h-3 animate-spin" /> : <Trash2 className="w-3 h-3" />}
                        {isArmed && <span>Удалить?</span>}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      ))}

      {/* TAB 5: СЕССИЯ */}
      {activeTab === "session" && (
        <>
          <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
            <SwitchRow
              className="p-3.5"
              icon={<Pin className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0" />}
              label="Постоянный профиль (Keep Open)"
              hint="Автоматически запускается вместе с AntiDebrowser и не закрывается при отключении внешних агентов."
              checked={keepOpen}
              disabled={fieldsLocked}
              onChange={setKeepOpen}
            />
            <SwitchRow
              className="p-3.5"
              icon={<Star className={`w-3.5 h-3.5 shrink-0 ${isDefaultAgent && !blockAgentAccess ? "text-[var(--accent-text)]" : "text-[var(--text-secondary)]"}`} />}
              label="Профиль по умолчанию для агентов"
              hint={blockAgentAccess ? "Недоступно, пока запрещён доступ агентам" : "Агент сможет открывать этот профиль без указания ID."}
              checked={isDefaultAgent && !blockAgentAccess}
              disabled={fieldsLocked || blockAgentAccess}
              onChange={setIsDefaultAgent}
            />
            <SwitchRow
              className="p-3.5"
              icon={<ShieldOff className={`w-3.5 h-3.5 shrink-0 ${blockAgentAccess ? "text-[var(--warning-text)]" : "text-[var(--text-secondary)]"}`} />}
              label="Запретить доступ агентам (MCP)"
              hint="Скрыть профиль от ИИ-агентов и запретить подключение через MCP."
              checked={blockAgentAccess}
              disabled={fieldsLocked}
              onChange={(next) => { setBlockAgentAccess(next); if (next) setIsDefaultAgent(false); }}
            />
          </div>

          <div className="lg-section-group p-3.5 space-y-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]"><Eraser className="w-3.5 h-3.5 text-[var(--accent-text)]" />Очистка при закрытии профиля</div>
              <p className="text-[11.5px] text-[var(--text-tertiary)]">По умолчанию всё сохраняется. Выбранные данные удаляются после закрытия браузера.</p>
            </div>
            <div className="space-y-2.5">
              {CLEANUP_ITEMS.map(({ key, label, hint }) => (
                <SwitchRow key={key} label={label} hint={hint} disabled={fieldsLocked} checked={closeCleanup[key]} onChange={(v) => setCloseCleanup((p) => ({ ...p, [key]: v }))} />
              ))}
            </div>
          </div>

          {isEdit && editingProfile && (
            <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
              <div className="p-3.5 space-y-2.5">
                <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                  <Activity className={`w-3.5 h-3.5 ${isRunning ? "text-[var(--success)]" : "text-[var(--text-tertiary)]"}`} />Состояние процесса и данные
                </div>
                <div className="grid grid-cols-2 gap-y-2 text-[12px] tabular-nums">
                  <span className="text-[var(--text-tertiary)]">Статус</span>
                  <span className="text-right font-semibold text-[var(--text-primary)]">{STATUS_TEXT[runtimeState].replace("…", "")}</span>
                  <span className="text-[var(--text-tertiary)]">PID</span>
                  <span className="text-right font-mono-tabular text-[var(--text-primary)]">{runtime?.pid ?? "—"}</span>
                  <span className="text-[var(--text-tertiary)]">CDP порт</span>
                  <span className="text-right font-mono-tabular text-[var(--text-primary)]">{runtime?.debug_port ? `127.0.0.1:${runtime.debug_port}` : "—"}</span>
                  <span className="text-[var(--text-tertiary)]">Локальный прокси-мост</span>
                  <span className="text-right font-mono-tabular text-[var(--text-primary)]">{runtime?.relay_port ? `127.0.0.1:${runtime.relay_port}` : "—"}</span>
                </div>
                {runtime?.needs_restart && <Callout tone="warning" icon={<RefreshCw className="w-3.5 h-3.5" />} className="text-[11.5px] font-medium">Настройки изменены — перезапустите профиль для применения.</Callout>}
                {runtime?.error && <Callout tone="danger" icon={<AlertCircle className="w-3.5 h-3.5" />} className="text-[11.5px] font-medium">{runtime.error}</Callout>}
              </div>
              <div className="p-3.5 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]"><HardDrive className="w-3.5 h-3.5 text-[var(--text-tertiary)]" />Папка изоляции (--user-data-dir)</div>
                <p className="text-[11px] font-mono-tabular text-[var(--text-secondary)] break-all leading-relaxed select-text">{isolationPath}</p>
              </div>
              <KvRow label="ID профиля" value={editingProfile.id} mono />
              <KvRow label="Создан" value={formatTimestamp(editingProfile.created_at)} mono />
              <KvRow label="Обновлён" value={formatTimestamp(editingProfile.updated_at)} mono />
              <KvRow label="Последний запуск" value={formatTimestamp(editingProfile.last_open_at)} mono />
            </div>
          )}
        </>
      )}
      </fieldset>
    </ModalShell>
  );
}

function ModalProxyDiagnosticCard({
  result, hideIp = false, geoApplied, disabledApplyGeo = false, onApplyGeo,
}: {
  result: T.ProxyCheckResult; hideIp?: boolean; geoApplied: boolean; disabledApplyGeo?: boolean; onApplyGeo: () => void;
}) {
  if (result.status === "working") {
    return (
      <div className="lg-tone-success rounded-[12px] p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold"><CheckCircle2 className="w-4 h-4 shrink-0" />Прокси работает</div>
          <div className="flex items-center gap-1.5 flex-wrap">
            {result.udp_supported !== undefined && result.udp_supported !== null && (
              <span className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-[var(--bg-card)] ${result.udp_supported ? "text-[var(--success-text)]" : "text-[var(--warning-text)]"}`}>
                {result.udp_supported ? "UDP OK" : "Только TCP"}
              </span>
            )}
            {result.rotating && <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-[var(--bg-card)] text-[var(--accent-text)]">Ротация IP</span>}
          </div>
        </div>
        {result.region_changed_from && (
          <Callout tone="warning" icon={<AlertTriangle className="w-3.5 h-3.5" />} className="text-[11.5px] font-medium">
            Прокси сменил страну: {result.region_changed_from} → {result.geo?.country_code ?? "?"}
          </Callout>
        )}
        <div className="rounded-[10px] p-3 space-y-1.5 text-[12px] tabular-nums bg-[var(--bg-card)]">
          {!hideIp && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-[var(--text-tertiary)]">Выходной IP</span>
              <span className="font-mono-tabular font-semibold text-[var(--text-primary)]">{countryCodeToFlag(result.geo?.country_code)} {result.exit_ip ?? "—"}</span>
            </div>
          )}
          {result.geo && (
            <>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[var(--text-tertiary)]">Локация</span>
                <span className="text-right text-[var(--text-primary)] truncate">{[result.geo.city, result.geo.country_name].filter(Boolean).join(", ") || "—"}</span>
              </div>
              {result.geo.isp && (
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--text-tertiary)]">Провайдер</span>
                  <span className="text-right text-[var(--text-secondary)] truncate max-w-[260px]">{result.geo.isp}</span>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <span className="text-[var(--text-tertiary)]">Пояс / Язык</span>
                <span className="font-mono-tabular text-[var(--text-primary)]">{result.geo.timezone ?? "—"} · {result.geo.locale ?? "—"}</span>
              </div>
            </>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-tertiary)]">Задержка</span>
            <span className="font-mono-tabular font-semibold text-[var(--success-text)]">{result.latency_ms !== null ? `${result.latency_ms} мс` : "—"}</span>
          </div>
        </div>
        {result.geo && (
          <button type="button" disabled={disabledApplyGeo} onClick={onApplyGeo} className="lg-btn w-full">
            {geoApplied ? <Check className="w-3.5 h-3.5 stroke-[2.5] text-[var(--success-text)]" /> : <Globe className="w-3.5 h-3.5 text-[var(--success-text)]" />}
            {geoApplied ? "Пояс и язык применены к профилю" : "Применить пояс и язык к профилю"}
          </button>
        )}
      </div>
    );
  }

  const failure = proxyFailureBadge(result.failure_reason);
  return (
    <div className={`${failure.tone === "warning" ? "lg-tone-warning" : "lg-tone-danger"} rounded-[12px] p-3.5 space-y-2.5`}>
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2 text-[12.5px] font-semibold leading-snug"><ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" /><span>{failure.title}</span></div>
        <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold shrink-0 bg-[var(--bg-card)]">{failure.short}</span>
      </div>
      {result.diagnostic_message && <p className="text-[12px] leading-relaxed text-[var(--text-primary)]">{result.diagnostic_message}</p>}
      {result.attempts.length > 0 && (
        <div className="rounded-[9px] p-2.5 space-y-1 text-[11px] font-mono-tabular bg-[var(--bg-card)]">
          {result.attempts.map((a, i) => (
            <div key={i} className="flex items-center justify-between gap-2 text-[var(--text-secondary)]">
              <span>Попытка #{i + 1}</span>
              <span className="truncate">{a.http_status ? `HTTP ${a.http_status}` : a.ok ? "OK" : "ERR"}{a.latency_ms !== null ? ` · ${a.latency_ms} мс` : ""}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
