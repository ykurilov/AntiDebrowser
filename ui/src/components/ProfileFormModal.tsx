import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Eraser,
  Eye,
  EyeOff,
  Fingerprint,
  Folder,
  Globe,
  HardDrive,
  Info,
  KeyRound,
  Laptop,
  Loader2,
  Pencil,
  Pin,
  Plus,
  Puzzle,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Star,
  Trash2,
  Wifi,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  CloseCleanupPolicy,
  CredentialSummary,
  ExtensionRecord,
  FingerprintConfig,
  FingerprintVerdict,
  GroupRecord,
  ObservedFingerprint,
  PlatformOs,
  Profile,
  ProfileCreateInput,
  ProfileModalTab,
  ProfileRuntimeView,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  RuntimeInfo,
  WebRtcPolicy,
} from "../types";
import {
  countryCodeToFlag,
  formatSerial,
  formatTimestamp,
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
  runtime?: ProfileRuntimeView;
  activeRuntime?: RuntimeInfo | null;
  dataDir?: string;
  groups: GroupRecord[];
  extensions: ExtensionRecord[];
  defaultGroupName?: string;
  defaultWebRtcPolicy: WebRtcPolicy;
  defaultAgentProfileId?: string | null;
  onSetDefaultAgentProfile?: (profileId: string | null) => Promise<void>;
  onClose: () => void;
  onCreate?: (input: ProfileCreateInput) => Promise<Profile | void>;
  onUpdate?: (
    profileId: string,
    patch: ProfileUpdateInput,
    meta: {
      personaChanged: boolean;
      checkedProxyResult?: ProxyCheckResult | null;
    },
  ) => Promise<void>;
  onProfileReplaced?: (profile: Profile) => void;
  onOpenExtensionsWorkspace?: () => void;
  onNotify?: (
    kind: "success" | "error" | "warning" | "info",
    title: string,
    description?: string,
  ) => void;
}

const DEFAULT_CLOSE_CLEANUP: CloseCleanupPolicy = {
  clear_history: false,
  clear_tabs: false,
  clear_cookies: false,
  clear_site_storage: false,
};

const MODAL_TABS: Array<{ id: ProfileModalTab; label: string }> = [
  { id: "general", label: "Основное" },
  { id: "proxy", label: "Прокси" },
  { id: "fingerprint", label: "Отпечаток" },
  { id: "credentials", label: "Пароли" },
  { id: "session", label: "Сессия" },
];

function stringArraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((v, idx) => v === b[idx]);
}

function formatScreenDims(
  raw: string | null | undefined,
  width: number,
  height: number,
): string {
  return raw ? raw.replace(/x/gi, "×") : `${width}×${height}`;
}

export function ProfileFormModal({
  editingProfile = null,
  runtime,
  activeRuntime = null,
  dataDir = "",
  groups,
  extensions,
  defaultGroupName = "",
  defaultWebRtcPolicy,
  defaultAgentProfileId = null,
  onSetDefaultAgentProfile,
  onClose,
  onCreate,
  onUpdate,
  onProfileReplaced,
  onOpenExtensionsWorkspace,
  onNotify,
}: ProfileFormModalProps) {
  const isEdit = Boolean(editingProfile);
  const [activeTab, setActiveTab] = useState<ProfileModalTab>("general");

  // General state
  const [name, setName] = useState(() => editingProfile?.name ?? "");
  const [groupName, setGroupName] = useState(
    () => editingProfile?.group_name ?? defaultGroupName,
  );
  const [platformOs, setPlatformOs] = useState<PlatformOs>(
    () => editingProfile?.fingerprint.platform_os ?? "macos",
  );
  const [tags, setTags] = useState<string[]>(() =>
    editingProfile ? [...editingProfile.tags] : [],
  );
  const [tagInput, setTagInput] = useState("");
  const [notes, setNotes] = useState(() => editingProfile?.notes ?? "");
  const [selectedExtensions, setSelectedExtensions] = useState<string[]>(() =>
    editingProfile ? [...editingProfile.extensions] : [],
  );

  // Proxy & WebRTC state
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
  const [showParsedPassword, setShowParsedPassword] = useState(false);
  const [checkingProxy, setCheckingProxy] = useState(false);
  const [proxyResult, setProxyResult] = useState<ProxyCheckResult | null>(
    () => editingProfile?.last_proxy_check ?? null,
  );
  const [proxyCheckedInModal, setProxyCheckedInModal] = useState(false);
  const [webrtcPolicy, setWebrtcPolicy] = useState<WebRtcPolicy>(
    () => editingProfile?.webrtc_policy ?? defaultWebRtcPolicy,
  );

  // Fingerprint state
  const [fingerprint, setFingerprint] = useState<FingerprintConfig | null>(() =>
    editingProfile ? structuredClone(editingProfile.fingerprint) : null,
  );
  const [fpObserved, setFpObserved] = useState<ObservedFingerprint | null>(
    () => editingProfile?.fp_observed ?? null,
  );
  const [fpVerdict, setFpVerdict] = useState<FingerprintVerdict | null>(
    () => editingProfile?.fp_verdict ?? null,
  );
  const [mismatchWarning, setMismatchWarning] = useState<string | null>(null);
  const [loadingFp, setLoadingFp] = useState(false);
  const [capturingFp, setCapturingFp] = useState(false);

  // Session state
  const [keepOpen, setKeepOpen] = useState(
    () => editingProfile?.keep_open ?? false,
  );
  const [blockAgentAccess, setBlockAgentAccess] = useState(
    () => editingProfile?.block_agent_access ?? false,
  );
  const [isDefaultAgentProfile, setIsDefaultAgentProfile] = useState(() =>
    Boolean(
      editingProfile &&
        defaultAgentProfileId === editingProfile.id &&
        !editingProfile.block_agent_access,
    ),
  );
  const [closeCleanup, setCloseCleanup] = useState<CloseCleanupPolicy>(() => ({
    ...DEFAULT_CLOSE_CLEANUP,
    ...(editingProfile?.close_cleanup ?? {}),
  }));

  // Credentials vault state (edit mode)
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [credentialsLoading, setCredentialsLoading] = useState(false);
  const [credentialsError, setCredentialsError] = useState<string | null>(null);
  const [credFormOpen, setCredFormOpen] = useState(false);
  const [editingCredId, setEditingCredId] = useState<string | null>(null);
  const [credLabel, setCredLabel] = useState("");
  const [credOrigin, setCredOrigin] = useState("");
  const [credUsername, setCredUsername] = useState("");
  const [credPassword, setCredPassword] = useState("");
  const [credNotes, setCredNotes] = useState("");
  const [showCredPassword, setShowCredPassword] = useState(false);
  const [credSaving, setCredSaving] = useState(false);
  const [credFormError, setCredFormError] = useState<string | null>(null);
  const [armedDeleteCredId, setArmedDeleteCredId] = useState<string | null>(
    null,
  );
  const [deletingCredId, setDeletingCredId] = useState<string | null>(null);

  // Form submission state
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  // Sequence numbers let late answers for an outdated input be ignored.
  const parseSeqRef = useRef(0);
  const checkSeqRef = useRef(0);
  const parsedProxyKeyRef = useRef<string | null>(
    editingProfile?.proxy
      ? proxyInputKey(initialProxyRaw.current, editingProfile.proxy.scheme)
      : null,
  );
  const checkedProxyKeyRef = useRef<string | null>(null);
  const fpSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Keep observed/verdict synced if parent replaces the profile externally.
  useEffect(() => {
    if (!editingProfile) return;
    setFpObserved(editingProfile.fp_observed);
    setFpVerdict(editingProfile.fp_verdict);
  }, [editingProfile?.fp_observed, editingProfile?.fp_verdict, editingProfile]);

  // Load saved credentials for the profile in edit mode.
  useEffect(() => {
    const profileId = editingProfile?.id;
    if (!profileId) return;
    let cancelled = false;
    setCredentialsLoading(true);
    setCredentialsError(null);
    void api
      .listProfileCredentials(profileId)
      .then((list) => {
        if (!cancelled) setCredentials(list);
      })
      .catch((err) => {
        if (!cancelled) setCredentialsError(formatError(err));
      })
      .finally(() => {
        if (!cancelled) setCredentialsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [editingProfile?.id]);

  // Auto-disarm two-step delete button for credentials after 4 seconds.
  useEffect(() => {
    if (!armedDeleteCredId) return;
    const timer = window.setTimeout(() => setArmedDeleteCredId(null), 4000);
    return () => window.clearTimeout(timer);
  }, [armedDeleteCredId]);

  const loadFingerprint = async (
    os: PlatformOs,
    tz?: string | null,
    loc?: string | null,
  ) => {
    const seq = ++fpSeqRef.current;
    setLoadingFp(true);
    try {
      const fp = await api.generateFingerprintPreview(os, tz, loc);
      if (seq === fpSeqRef.current) setFingerprint(fp);
    } catch (err) {
      if (seq === fpSeqRef.current) {
        onNotify?.("error", "Не удалось сгенерировать отпечаток", formatError(err));
      }
    } finally {
      if (seq === fpSeqRef.current) setLoadingFp(false);
    }
  };

  // In create mode, generate an initial fingerprint preview once on mount.
  useEffect(() => {
    if (!editingProfile) {
      void loadFingerprint("macos");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Check locale / timezone mismatch whenever fingerprint locale or timezone changes
  useEffect(() => {
    if (!fingerprint) {
      setMismatchWarning(null);
      return;
    }
    let cancelled = false;
    void api
      .checkLocaleTimezoneMismatch(fingerprint.locale, fingerprint.timezone)
      .then((warning) => {
        if (!cancelled) setMismatchWarning(warning);
      })
      .catch(() => {
        if (!cancelled) setMismatchWarning(null);
      });
    return () => {
      cancelled = true;
    };
  }, [fingerprint?.locale, fingerprint?.timezone]);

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

  const invalidateProxyCheck = () => {
    checkSeqRef.current += 1;
    checkedProxyKeyRef.current = null;
    setCheckingProxy(false);
    setProxyResult(null);
    setProxyCheckedInModal(false);
  };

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
    if (isEdit || os === platformOs) return;
    setPlatformOs(os);
    void loadFingerprint(os, fingerprint?.timezone, fingerprint?.locale);
  };

  const handleAddTag = () => {
    const clean = tagInput.trim().replace(/^#/, "");
    if (!clean) return;
    if (!tags.includes(clean)) {
      setTags((prev) => [...prev, clean]);
    }
    setTagInput("");
  };

  const handleRemoveTag = (tag: string) => {
    setTags((prev) => prev.filter((t) => t !== tag));
  };

  const handleToggleExtension = (extId: string) => {
    setSelectedExtensions((prev) =>
      prev.includes(extId)
        ? prev.filter((id) => id !== extId)
        : [...prev, extId],
    );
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
      if (seq !== checkSeqRef.current || !mountedRef.current) return;
      checkedProxyKeyRef.current = key;
      setProxyResult(res);
      setProxyCheckedInModal(true);
    } catch (err) {
      if (seq === checkSeqRef.current && mountedRef.current) {
        setProxyParseErr(formatError(err));
      }
    } finally {
      if (seq === checkSeqRef.current && mountedRef.current) {
        setCheckingProxy(false);
      }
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
    onNotify?.("success", "Пояс и язык применены", `${nextTz} · ${nextLocale}`);
  };

  const handleCaptureFingerprint = async () => {
    if (!editingProfile) return;
    setCapturingFp(true);
    try {
      const result = await api.captureProfileFingerprint(editingProfile.id);
      if (!mountedRef.current) return;
      const nextObserved = result.observed ?? result.profile?.fp_observed ?? fpObserved;
      const nextVerdict = result.verdict ?? result.profile?.fp_verdict ?? fpVerdict;
      setFpObserved(nextObserved);
      setFpVerdict(nextVerdict);

      if (result.profile) {
        onProfileReplaced?.(result.profile);
      } else {
        onProfileReplaced?.({
          ...editingProfile,
          fp_observed: nextObserved,
          fp_verdict: nextVerdict,
        });
      }

      if (nextVerdict?.matched) {
        onNotify?.(
          "success",
          "Отпечаток подтверждён (9/9)",
          "Все контрольные поля совпали в изолированной вкладке CDP.",
        );
      } else {
        onNotify?.(
          "warning",
          "Найдены расхождения отпечатка",
          `Несовпадений: ${nextVerdict?.mismatches.length ?? 0}`,
        );
      }
    } catch (err) {
      if (mountedRef.current) {
        onNotify?.("error", "Ошибка проверки в браузере", formatError(err));
      }
    } finally {
      if (mountedRef.current) setCapturingFp(false);
    }
  };

  const handleToggleFpFlag = (
    key:
      | "canvas_noise"
      | "audio_noise"
      | "webgl_noise"
      | "stealth_extension_enabled",
    val: boolean,
  ) => {
    setFingerprint((prev) => (prev ? { ...prev, [key]: val } : prev));
  };

  const handleToggleCloseCleanup = (
    key: keyof CloseCleanupPolicy,
    val: boolean,
  ) => {
    setCloseCleanup((prev) => ({ ...prev, [key]: val }));
  };

  const resetCredForm = () => {
    setCredFormOpen(false);
    setEditingCredId(null);
    setCredLabel("");
    setCredOrigin("");
    setCredUsername("");
    setCredPassword("");
    setCredNotes("");
    setShowCredPassword(false);
    setCredFormError(null);
  };

  const handleOpenAddCredential = () => {
    setEditingCredId(null);
    setCredLabel("");
    setCredOrigin("");
    setCredUsername("");
    setCredPassword("");
    setCredNotes("");
    setShowCredPassword(false);
    setCredFormError(null);
    setCredFormOpen(true);
  };

  const handleOpenEditCredential = (cred: CredentialSummary) => {
    setEditingCredId(cred.id);
    setCredLabel(cred.label);
    setCredOrigin(cred.origin_pattern);
    setCredUsername(cred.username);
    setCredPassword("");
    setCredNotes(cred.notes);
    setShowCredPassword(false);
    setCredFormError(null);
    setCredFormOpen(true);
  };

  const handleSaveCredential = async () => {
    if (!editingProfile) return;
    const label = credLabel.trim();
    const origin_pattern = credOrigin.trim();
    const username = credUsername.trim();
    const notesValue = credNotes.trim();

    if (!label) {
      setCredFormError("Укажите название доступа (например: Suno)");
      return;
    }
    if (!origin_pattern) {
      setCredFormError("Укажите домен сайта (например: suno.com)");
      return;
    }
    if (!username) {
      setCredFormError("Укажите логин или email");
      return;
    }
    if (!editingCredId && !credPassword) {
      setCredFormError("Укажите пароль");
      return;
    }

    setCredSaving(true);
    setCredFormError(null);
    try {
      if (editingCredId) {
        const updated = await api.updateProfileCredential(editingCredId, {
          label,
          origin_pattern,
          username,
          notes: notesValue,
          ...(credPassword ? { password: credPassword } : {}),
        });
        if (!mountedRef.current) return;
        setCredentials((prev) =>
          prev.map((c) => (c.id === updated.id ? updated : c)),
        );
        onNotify?.("success", "Доступ обновлён", updated.label);
      } else {
        const created = await api.createProfileCredential(editingProfile.id, {
          label,
          origin_pattern,
          username,
          password: credPassword,
          notes: notesValue,
        });
        if (!mountedRef.current) return;
        setCredentials((prev) => [...prev, created]);
        onNotify?.("success", "Доступ сохранён", created.label);
      }
      resetCredForm();
    } catch (err) {
      if (mountedRef.current) {
        setCredFormError(formatError(err));
      }
    } finally {
      if (mountedRef.current) setCredSaving(false);
    }
  };

  const handleDeleteCredential = async (cred: CredentialSummary) => {
    if (armedDeleteCredId !== cred.id) {
      setArmedDeleteCredId(cred.id);
      return;
    }
    setArmedDeleteCredId(null);
    setDeletingCredId(cred.id);
    try {
      await api.deleteProfileCredential(cred.id);
      if (!mountedRef.current) return;
      setCredentials((prev) => prev.filter((c) => c.id !== cred.id));
      if (editingCredId === cred.id) {
        resetCredForm();
      }
      onNotify?.("info", "Доступ удалён", cred.label);
    } catch (err) {
      if (mountedRef.current) {
        onNotify?.("error", "Не удалось удалить доступ", formatError(err));
      }
    } finally {
      if (mountedRef.current) setDeletingCredId(null);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loadingFp) return;
    const cleanName = name.trim();
    if (!cleanName) {
      setSubmitError("Укажите название профиля");
      setActiveTab("general");
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    try {
      const proxyToSave = await resolveCurrentProxy();
      const checkedResult =
        proxyToSave &&
        proxyCheckedInModal &&
        proxyResult &&
        checkedProxyKeyRef.current === proxyInputKey(proxyRaw, defaultScheme)
          ? proxyResult
          : null;

      // Include any pending tag typed into the tag field even if user did not hit Enter.
      const pendingTag = tagInput.trim().replace(/^#/, "");
      const finalTags =
        pendingTag && !tags.includes(pendingTag) ? [...tags, pendingTag] : tags;

      if (editingProfile && onUpdate) {
        const patch: ProfileUpdateInput = {
          name: cleanName,
          group_name: groupName,
          tags: finalTags,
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

        const wantDefault = isDefaultAgentProfile && !blockAgentAccess;
        const wasDefault = defaultAgentProfileId === editingProfile.id;
        if (wantDefault && !wasDefault) {
          await onSetDefaultAgentProfile?.(editingProfile.id);
        } else if (!wantDefault && wasDefault && !blockAgentAccess) {
          await onSetDefaultAgentProfile?.(null);
        }

        onClose();
      } else if (onCreate) {
        const created = await onCreate({
          name: cleanName,
          group_name: groupName,
          tags: finalTags,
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
        if (created && isDefaultAgentProfile && !blockAgentAccess) {
          await onSetDefaultAgentProfile?.(created.id);
        }
        onClose();
      }
    } catch (err) {
      setSubmitError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  // Derived state
  const runtimeState = runtime?.state ?? "stopped";
  const isRunning = runtimeState === "running";
  const isBusy = runtimeState === "starting" || runtimeState === "stopping";
  const hasProxyValue = Boolean(proxyRaw.trim() || parsedProxy);

  const geoApplied = Boolean(
    proxyResult?.status === "working" &&
      proxyResult.geo &&
      fingerprint &&
      (!proxyResult.geo.timezone ||
        fingerprint.timezone === proxyResult.geo.timezone) &&
      (!proxyResult.geo.locale || fingerprint.locale === proxyResult.geo.locale),
  );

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
    ...(webrtcPolicy === "disabled"
      ? [
          {
            value: "disabled" as const,
            label: webrtcFullLabel("disabled"),
            hint: "Старое значение: Chromium применяет его так же, как «Только через прокси».",
          },
        ]
      : []),
  ];

  // If the user regenerated a new seed in the modal, the old observed attestation belongs to the old seed.
  const fpSeedChanged = Boolean(
    isEdit &&
      editingProfile &&
      fingerprint &&
      fingerprint.seed !== editingProfile.fingerprint.seed,
  );
  const activeObserved = fpSeedChanged ? null : fpObserved;
  const activeVerdict = fpSeedChanged ? null : fpVerdict;
  const hasObserved = activeObserved !== null;
  const isPatchedRuntime = Boolean(
    activeRuntime?.capabilities.supports_native_fingerprint_flags ||
      activeRuntime?.kind === "patched_chromium",
  );

  const displayUa = activeObserved?.ua || fingerprint?.user_agent || "—";
  const displayUaChBrands =
    activeObserved && activeObserved.ua_ch_brands.length > 0
      ? activeObserved.ua_ch_brands
      : (fingerprint?.ua_ch_brands ?? []);
  const displayPlatformMeta = [
    activeObserved?.ua_ch_platform || fingerprint?.ua_ch_platform,
    activeObserved?.ua_ch_platform_version || fingerprint?.ua_ch_platform_version,
  ]
    .filter(Boolean)
    .join(" ");
  const displayScreen = fingerprint
    ? `${formatScreenDims(
        activeObserved?.screen,
        fingerprint.screen_width,
        fingerprint.screen_height,
      )} (доступно ${formatScreenDims(
        activeObserved?.available_screen,
        fingerprint.avail_width,
        fingerprint.avail_height,
      )}) · ${activeObserved?.device_pixel_ratio ?? fingerprint.device_pixel_ratio}x`
    : "—";
  const displayWebgl = fingerprint
    ? `${activeObserved?.webgl_vendor || fingerprint.webgl_vendor} · ${activeObserved?.webgl_renderer || fingerprint.webgl_renderer}`
    : "—";
  const displayResources = fingerprint
    ? `${activeObserved?.hardware_concurrency ?? fingerprint.hardware_concurrency} ядер · ${activeObserved?.device_memory ?? fingerprint.device_memory} ГБ RAM`
    : "—";
  const displayLocale =
    activeObserved?.languages[0] ||
    activeObserved?.language ||
    fingerprint?.locale ||
    "—";
  const displayTzAndLocale = `${activeObserved?.timezone || fingerprint?.timezone || "—"} · ${displayLocale}`;

  const isolationPath = editingProfile
    ? dataDir
      ? `${dataDir.replace(/\/$/, "")}/profiles/${editingProfile.id}`
      : `~/Library/Application Support/com.antidebrowser.desktop/profiles/${editingProfile.id}`
    : "";

  // Dirty check protects unsaved edits against accidental backdrop clicks.
  const formSnapshot = JSON.stringify({
    name,
    groupName,
    platformOs,
    tags,
    tagInput,
    notes,
    selectedExtensions,
    proxyRaw,
    defaultScheme,
    webrtcPolicy,
    keepOpen,
    blockAgentAccess,
    isDefaultAgentProfile,
    closeCleanup,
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
        className="lg-sheet w-full max-w-[640px] h-[min(640px,84vh)] max-h-[84vh] flex flex-col overflow-hidden animate-sheet-in"
      >
        {/* Sheet Header + Liquid Glass Tabs */}
        <div
          style={{ borderBottom: "1px solid var(--border-hairline)" }}
          className="px-5 pt-4 pb-3.5 space-y-3 shrink-0"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
                {isEdit
                  ? editingProfile?.name || "Редактировать профиль"
                  : "Новый профиль Chromium"}
              </h2>
              {isEdit && editingProfile ? (
                <div className="flex items-center gap-2 mt-0.5 text-[12px] text-[var(--text-secondary)]">
                  <span className="font-mono-tabular text-[var(--text-tertiary)]">
                    {formatSerial(editingProfile.serial, editingProfile.custom_no)}
                  </span>
                  <span className="text-[var(--text-tertiary)] opacity-50">·</span>
                  <span
                    style={{
                      color: isRunning
                        ? "var(--success-text)"
                        : runtimeState === "error"
                          ? "var(--danger-text)"
                          : "var(--text-secondary)",
                    }}
                    className="inline-flex items-center gap-1.5 text-[11.5px] font-medium"
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{
                        backgroundColor: isRunning
                          ? "var(--success)"
                          : runtimeState === "error"
                            ? "var(--danger)"
                            : "var(--text-tertiary)",
                      }}
                    />
                    {isRunning
                      ? "Запущен"
                      : isBusy
                        ? runtimeState === "starting"
                          ? "Запускается…"
                          : "Останавливается…"
                        : runtimeState === "error"
                          ? "Ошибка"
                          : "Остановлен"}
                  </span>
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
              className="lg-btn-icon shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* 5 macOS Tahoe Liquid Glass Segmented Tabs */}
          <div
            className="lg-segmented grid grid-cols-5 gap-0.5 h-[32px]"
            role="tablist"
            aria-label="Разделы настроек профиля"
          >
            {MODAL_TABS.map((t) => {
              const active = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-active={active ? "true" : "false"}
                  onClick={() => setActiveTab(t.id)}
                  className="lg-segmented-item h-full px-2 text-[12px] truncate"
                >
                  {t.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Fixed Error Banner (always visible across tabs) */}
        {submitError && (
          <div className="px-5 pt-3 shrink-0">
            <div
              style={{
                backgroundColor: "var(--danger-soft)",
                border: "1px solid var(--danger-border)",
                color: "var(--danger-text)",
              }}
              className="rounded-[10px] px-3 py-2 text-[12px] font-medium flex items-center gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{submitError}</span>
            </div>
          </div>
        )}

        {/* Scrollable Tab Body */}
        <div className="flex-1 overflow-y-auto mac-scroll px-5 py-4 space-y-4">
          {/* ======================== TAB 1: ОСНОВНОЕ ======================== */}
          {activeTab === "general" && (
            <>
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
                    onChange={(e) => {
                      setName(e.target.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder="Например: EU Реклама · Берлин"
                    className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
                  />
                </div>
                <div className="sm:col-span-2 space-y-1.5">
                  <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                    <Folder className="w-3.5 h-3.5" />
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

              {/* OS Selector (create) or Badge Row (edit) */}
              {isEdit ? (
                <div className="lg-section-group px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <span className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-secondary)]">
                    <Laptop className="w-3.5 h-3.5" />
                    Операционная система профиля
                  </span>
                  <span
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      border: "1px solid var(--accent-border)",
                      color: "var(--accent-text)",
                    }}
                    className="px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold"
                  >
                    {platformLabel(platformOs)}
                  </span>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                    <Laptop className="w-3.5 h-3.5" />
                    Операционная система профиля
                  </label>
                  <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
                    {(["macos", "windows", "linux"] as PlatformOs[]).map((os) => {
                      const active = platformOs === os;
                      return (
                        <button
                          key={os}
                          type="button"
                          onClick={() => handleSelectOs(os)}
                          data-active={active ? "true" : "false"}
                          className="lg-segmented-item h-full px-2 text-[12.5px]"
                        >
                          {platformLabel(os)}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Tags Chips + Input */}
              <div className="space-y-2">
                <label className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  Теги
                </label>
                {tags.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {tags.map((tag) => (
                      <span
                        key={tag}
                        style={{
                          backgroundColor: "var(--accent-soft)",
                          color: "var(--accent-text)",
                          border: "1px solid var(--accent-border)",
                        }}
                        className="inline-flex items-center gap-1 pl-2.5 pr-1.5 py-[3px] rounded-full text-[11.5px] font-medium"
                      >
                        <span>#{tag}</span>
                        <button
                          type="button"
                          onClick={() => handleRemoveTag(tag)}
                          className="p-0.5 rounded-full hover:bg-black/10 dark:hover:bg-white/15 cursor-pointer"
                          aria-label={`Удалить тег ${tag}`}
                        >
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
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddTag();
                      }
                    }}
                    placeholder="Добавить тег и нажать Enter…"
                    className="hig-input flex-1 rounded-[10px] px-3 py-1.5 text-[12.5px]"
                  />
                  <button
                    type="button"
                    onClick={handleAddTag}
                    disabled={!tagInput.trim()}
                    className="lg-btn-icon"
                    title="Добавить тег"
                    aria-label="Добавить тег"
                  >
                    <Plus className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              {/* Notes Textarea */}
              <div className="space-y-1.5">
                <label className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  Заметки
                </label>
                <textarea
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Логины, назначение аккаунта, рабочие пометки…"
                  className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] resize-none leading-relaxed"
                />
              </div>

              {/* Profile Extensions */}
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                    <Puzzle className="w-3.5 h-3.5" />
                    <span>Расширения профиля</span>
                    {extensions.length > 0 && (
                      <span className="text-[11px] font-medium tabular-nums text-[var(--text-tertiary)]">
                        ({selectedExtensions.length} из {extensions.length})
                      </span>
                    )}
                  </div>
                  {onOpenExtensionsWorkspace && (
                    <button
                      type="button"
                      onClick={onOpenExtensionsWorkspace}
                      style={{ color: "var(--accent-text)" }}
                      className="inline-flex items-center gap-1 text-[11.5px] font-semibold hover:underline cursor-pointer shrink-0"
                    >
                      <Plus className="w-3 h-3" />
                      Установить расширение…
                    </button>
                  )}
                </div>

                {extensions.length === 0 ? (
                  <div className="lg-section-group px-3.5 py-3 text-[12px] text-[var(--text-tertiary)]">
                    Установленных расширений нет. Нажмите «Установить расширение…», чтобы добавить из Chrome Web Store или файла.
                  </div>
                ) : (
                  <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
                    {extensions.map((ext) => {
                      const enabled = selectedExtensions.includes(ext.id);
                      return (
                        <div
                          key={ext.id}
                          className="flex items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-[var(--bg-card-hover)] hig-transition"
                        >
                          <div className="min-w-0">
                            <div className="text-[12.5px] font-medium text-[var(--text-primary)] truncate">
                              {ext.name}
                            </div>
                            <div className="text-[10.5px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                              {ext.extension_id}
                            </div>
                          </div>
                          <AppleSwitch
                            checked={enabled}
                            ariaLabel={`Расширение ${ext.name}`}
                            onChange={() => handleToggleExtension(ext.id)}
                          />
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </>
          )}

          {/* ======================== TAB 2: ПРОКСИ ======================== */}
          {activeTab === "proxy" && (
            <>
              <div className="lg-section-group p-3.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <label className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                    <Globe className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                    Адрес прокси
                  </label>
                  <div className="lg-segmented inline-flex items-center h-[24px]">
                    {(["socks5", "http", "https"] as ProxyScheme[]).map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => handleSelectScheme(s)}
                        data-active={defaultScheme === s ? "true" : "false"}
                        className="lg-segmented-item h-full px-2.5 text-[10.5px] uppercase"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <ProxyInput
                    value={proxyRaw}
                    onChange={handleProxyRawChange}
                    savedProxy={editingProfile?.proxy ?? null}
                    placeholder="host:port:user:pass или socks5://user:pass@host:port"
                    className="hig-input rounded-[10px] px-3 py-1.5 text-[12.5px] font-mono-tabular"
                  />
                  <button
                    type="button"
                    disabled={!proxyRaw.trim() || checkingProxy}
                    onClick={() => void handleCheckProxy()}
                    className="lg-btn shrink-0"
                  >
                    {checkingProxy ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Wifi className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                    )}
                    Проверить
                  </button>
                </div>

                <p className="text-[11px] text-[var(--text-tertiary)] leading-relaxed">
                  Поддерживает HTTP, HTTPS, SOCKS5, IPv6 и авто-разбор учётных данных. Пароль никогда не передаётся в аргументы Chromium.
                </p>

                {proxyParseErr && (
                  <div
                    style={{
                      backgroundColor: "var(--warning-soft)",
                      border: "1px solid var(--warning-border)",
                      color: "var(--warning-text)",
                    }}
                    className="rounded-[10px] px-3 py-2 text-[11.5px] flex items-center gap-2"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{proxyParseErr}</span>
                  </div>
                )}

                {parsedProxy && (
                  <div
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: "1px solid var(--border-hairline)",
                    }}
                    className="rounded-[11px] p-3 space-y-2 text-[12px]"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[10.5px] font-semibold uppercase tracking-[0.03em] text-[var(--text-tertiary)]">
                        Распознанные параметры
                      </span>
                      <span
                        style={{
                          backgroundColor: "var(--accent-soft)",
                          color: "var(--accent-text)",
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
                      <span className="text-[var(--text-tertiary)]">
                        Авторизация
                      </span>
                      <span className="text-right text-[var(--text-primary)] flex items-center justify-end gap-1.5">
                        {parsedProxy.username || parsedProxy.password ? (
                          <>
                            <span className="font-mono-tabular truncate max-w-[180px]">
                              {parsedProxy.username || "—"} :{" "}
                              {showParsedPassword
                                ? parsedProxy.password || "—"
                                : "••••••"}
                            </span>
                            <button
                              type="button"
                              onClick={() => setShowParsedPassword((v) => !v)}
                              className="p-0.5 rounded text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer"
                              title={
                                showParsedPassword
                                  ? "Скрыть пароль"
                                  : "Показать пароль"
                              }
                            >
                              {showParsedPassword ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Eye className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </>
                        ) : (
                          <span className="text-[var(--text-tertiary)]">
                            Без пароля
                          </span>
                        )}
                      </span>
                    </div>
                  </div>
                )}

                {hasProxyValue && (
                  <button
                    type="button"
                    onClick={handleClearProxy}
                    className="lg-btn-danger w-full"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Убрать прокси (переключить на прямой IP)
                  </button>
                )}
              </div>

              {proxyResult && (
                <ModalProxyDiagnosticCard
                  result={proxyResult}
                  geoApplied={geoApplied}
                  onApplyGeo={handleApplyGeo}
                />
              )}

              {/* WebRTC Policy */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                  <Shield className="w-3.5 h-3.5" />
                  Политика WebRTC
                </div>
                <div className="space-y-1.5">
                  {webrtcOptions.map((opt) => {
                    const active = webrtcPolicy === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        onClick={() => setWebrtcPolicy(opt.value)}
                        style={{
                          backgroundColor: active
                            ? "var(--accent-soft)"
                            : "var(--bg-section)",
                          border: `1px solid ${
                            active
                              ? "var(--accent-border)"
                              : "var(--border-hairline)"
                          }`,
                        }}
                        className="w-full text-left rounded-[11px] px-3.5 py-2.5 hig-transition cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="text-[12.5px] font-semibold"
                            style={{
                              color: active
                                ? "var(--accent-text)"
                                : "var(--text-primary)",
                            }}
                          >
                            {opt.label}
                          </span>
                          {active && (
                            <Check
                              className="w-3.5 h-3.5 shrink-0"
                              style={{ color: "var(--accent-text)" }}
                            />
                          )}
                        </div>
                        <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5">
                          {opt.hint}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>
            </>
          )}

          {/* ======================== TAB 3: ОТПЕЧАТОК ======================== */}
          {activeTab === "fingerprint" && (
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
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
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
                    className="lg-btn flex-1"
                  >
                    {loadingFp ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0" />
                    )}
                    Новый отпечаток
                  </button>

                  {isEdit && editingProfile && (
                    <button
                      type="button"
                      disabled={!isRunning || capturingFp}
                      title={
                        isRunning
                          ? "Снять реальный отпечаток через CDP"
                          : "Запустите профиль для проверки в браузере"
                      }
                      onClick={() => void handleCaptureFingerprint()}
                      className="lg-btn-tinted flex-1"
                    >
                      {capturingFp ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                      ) : (
                        <Fingerprint className="w-3.5 h-3.5 shrink-0" />
                      )}
                      Тест в браузере
                    </button>
                  )}
                </div>

                {isEdit && !isRunning && (
                  <p className="text-[11px] text-[var(--text-tertiary)]">
                    Чтобы выполнить «Тест в браузере» через CDP, сначала запустите профиль.
                  </p>
                )}
              </div>

              {/* Attestation Result */}
              {(activeVerdict || activeObserved) && (
                <div
                  style={{
                    backgroundColor: activeVerdict?.matched
                      ? "var(--success-soft)"
                      : "var(--warning-soft)",
                    border: `1px solid ${
                      activeVerdict?.matched
                        ? "var(--success-border)"
                        : "var(--warning-border)"
                    }`,
                  }}
                  className="rounded-[12px] p-3.5 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div
                      className="flex items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap min-w-0 truncate"
                      style={{
                        color: activeVerdict?.matched
                          ? "var(--success-text)"
                          : "var(--warning-text)",
                      }}
                    >
                      {activeVerdict?.matched ? (
                        <CheckCircle2 className="w-4 h-4 shrink-0" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 shrink-0" />
                      )}
                      <span className="truncate">
                        {activeVerdict?.matched
                          ? "Отпечаток подтверждён (9/9)"
                          : `Найдены расхождения (${activeVerdict?.mismatches.length ?? 0})`}
                      </span>
                    </div>
                    {activeObserved?.webdriver === false && (
                      <span
                        style={{
                          backgroundColor: "var(--bg-card)",
                          color: "var(--success-text)",
                        }}
                        className="px-2 py-0.5 rounded-full text-[10.5px] font-mono-tabular font-semibold whitespace-nowrap shrink-0"
                      >
                        webdriver: false
                      </span>
                    )}
                  </div>

                  {activeObserved && (
                    <div className="grid grid-cols-2 gap-2 text-[11px] font-mono-tabular">
                      <div
                        style={{ backgroundColor: "var(--bg-card)" }}
                        className="rounded-lg px-2.5 py-1.5"
                      >
                        <div className="text-[10px] text-[var(--text-tertiary)] font-sans">
                          Canvas хэш
                        </div>
                        <div className="text-[var(--text-primary)] truncate">
                          {activeObserved.canvas ?? "—"}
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
                          {activeObserved.audio ?? "—"}
                        </div>
                      </div>
                    </div>
                  )}

                  {activeVerdict && activeVerdict.mismatches.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      {activeVerdict.mismatches.map((m) => (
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
                    style={{ color: "var(--accent-text)" }}
                  />
                  <span>
                    Ориентировочный — точный отпечаток движок выдаёт по Seed; нажмите «Тест в браузере» после запуска.
                  </span>
                </div>
              )}

              {/* Structured Fingerprint Parameters Table */}
              {fingerprint && (
                <div className="lg-section-group divide-y divide-[var(--border-hairline)] text-[12px] overflow-hidden">
                  {(hasObserved || isPatchedRuntime) && (
                    <div className="px-3.5 py-2 flex items-center justify-between gap-2">
                      <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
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
                            color: "var(--accent-text)",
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
                    value={`${platformLabel(fingerprint.platform_os)}${
                      displayPlatformMeta ? ` (${displayPlatformMeta})` : ""
                    }`}
                  />
                  <FpRow label="User-Agent" value={displayUa} mono stacked />
                  <FpRow
                    label="Client Hints (Sec-CH-UA)"
                    value={displayUaChBrands
                      .map((b) => `"${b.brand}";v="${b.version}"`)
                      .join(", ")}
                    mono
                    stacked
                  />
                  <FpRow label="Экран и DPR" value={displayScreen} mono />
                  <FpRow label="WebGL" value={displayWebgl} stacked />
                  <FpRow label="Ресурсы" value={displayResources} mono />
                  <FpRow label="Пояс и локаль" value={displayTzAndLocale} mono />
                  <FpRow
                    label="Геолокация"
                    value={
                      fingerprint.geolocation
                        ? `${fingerprint.geolocation.latitude.toFixed(4)}, ${fingerprint.geolocation.longitude.toFixed(4)}`
                        : "По IP"
                    }
                    mono
                  />
                  <FpRow label="Seed" value={`#${fingerprint.seed}`} mono />
                </div>
              )}

              {/* Noise & Stealth Toggles */}
              {fingerprint && (
                <div className="lg-section-group p-3.5 space-y-2.5">
                  <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                    Шум и MV3-защита
                  </div>
                  <ToggleRow
                    label="Шум Canvas"
                    checked={fingerprint.canvas_noise}
                    onChange={(v) => handleToggleFpFlag("canvas_noise", v)}
                  />
                  <ToggleRow
                    label="Шум AudioContext"
                    checked={fingerprint.audio_noise}
                    onChange={(v) => handleToggleFpFlag("audio_noise", v)}
                  />
                  <ToggleRow
                    label="Шум WebGL"
                    checked={fingerprint.webgl_noise}
                    onChange={(v) => handleToggleFpFlag("webgl_noise", v)}
                  />
                  <ToggleRow
                    label="Встроенная MV3-защита (Stealth Guard)"
                    checked={fingerprint.stealth_extension_enabled}
                    onChange={(v) =>
                      handleToggleFpFlag("stealth_extension_enabled", v)
                    }
                  />
                </div>
              )}
            </>
          )}

          {/* ======================== TAB 4: ПАРОЛИ ======================== */}
          {activeTab === "credentials" && (
            <>
              {!isEdit || !editingProfile ? (
                <div className="lg-section-group p-5 text-center space-y-2.5">
                  <div
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      color: "var(--accent-text)",
                    }}
                    className="w-10 h-10 mx-auto rounded-[12px] flex items-center justify-center"
                  >
                    <KeyRound className="w-4.5 h-4.5" />
                  </div>
                  <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                    Сейф паролей профиля
                  </div>
                  <p className="text-[12px] leading-relaxed text-[var(--text-secondary)] max-w-sm mx-auto">
                    Сохраните профиль, чтобы добавить доступы для безопасной автоподстановки.
                  </p>
                </div>
              ) : (
                <>
                  {/* Security Info Banner */}
                  <div
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      border: "1px solid var(--accent-border)",
                      color: "var(--text-secondary)",
                    }}
                    className="rounded-[12px] px-3.5 py-2.5 flex items-start gap-2.5 text-[11.5px] leading-relaxed"
                  >
                    <ShieldCheck
                      className="w-4 h-4 shrink-0 mt-0.5"
                      style={{ color: "var(--accent-text)" }}
                    />
                    <span>
                      Агент видит только название, сайт и логин. Пароль подставляется браузером напрямую только на указанном домене и никогда не попадает в чат.
                    </span>
                  </div>

                  {/* Header + Add Button */}
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                      <KeyRound className="w-3.5 h-3.5" />
                      <span>Сохранённые доступы</span>
                      <span className="text-[11px] font-medium tabular-nums text-[var(--text-tertiary)]">
                        ({credentials.length})
                      </span>
                    </div>
                    {!credFormOpen && (
                      <button
                        type="button"
                        onClick={handleOpenAddCredential}
                        className="lg-btn-tinted"
                      >
                        <Plus className="w-3 h-3 stroke-[2.4]" />
                        Добавить доступ
                      </button>
                    )}
                  </div>

                  {/* Inline Add / Edit Credential Form */}
                  {credFormOpen && (
                    <div
                      className="lg-section-group p-3.5 space-y-3"
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !e.shiftKey) {
                          e.preventDefault();
                          e.stopPropagation();
                          if (!credSaving) void handleSaveCredential();
                        }
                      }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                          {editingCredId ? "Редактировать доступ" : "Новый доступ"}
                        </span>
                        <button
                          type="button"
                          onClick={resetCredForm}
                          aria-label="Закрыть форму доступа"
                          className="lg-btn-icon"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </div>

                      {credFormError && (
                        <div
                          style={{
                            backgroundColor: "var(--danger-soft)",
                            border: "1px solid var(--danger-border)",
                            color: "var(--danger-text)",
                          }}
                          className="rounded-[9px] px-3 py-2 text-[11.5px] font-medium flex items-center gap-2"
                        >
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          <span>{credFormError}</span>
                        </div>
                      )}

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <div className="space-y-1">
                          <label className="text-[11px] font-semibold text-[var(--text-secondary)]">
                            Название *
                          </label>
                          <input
                            type="text"
                            value={credLabel}
                            onChange={(e) => {
                              setCredLabel(e.target.value);
                              if (credFormError) setCredFormError(null);
                            }}
                            placeholder="Например: Suno"
                            className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px]"
                          />
                        </div>
                        <div className="space-y-1">
                          <label className="text-[11px] font-semibold text-[var(--text-secondary)]">
                            Домен сайта *
                          </label>
                          <input
                            type="text"
                            value={credOrigin}
                            onChange={(e) => {
                              setCredOrigin(e.target.value);
                              if (credFormError) setCredFormError(null);
                            }}
                            placeholder="suno.com"
                            className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px] font-mono-tabular"
                          />
                        </div>
                        <div className="space-y-1">
                          <label className="text-[11px] font-semibold text-[var(--text-secondary)]">
                            Логин *
                          </label>
                          <input
                            type="text"
                            value={credUsername}
                            onChange={(e) => {
                              setCredUsername(e.target.value);
                              if (credFormError) setCredFormError(null);
                            }}
                            placeholder="name@example.com"
                            className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px]"
                          />
                        </div>
                        <div className="space-y-1">
                          <label className="text-[11px] font-semibold text-[var(--text-secondary)]">
                            {editingCredId ? "Новый пароль" : "Пароль *"}
                          </label>
                          <div className="relative">
                            <input
                              type={showCredPassword ? "text" : "password"}
                              value={credPassword}
                              onChange={(e) => {
                                setCredPassword(e.target.value);
                                if (credFormError) setCredFormError(null);
                              }}
                              placeholder={
                                editingCredId
                                  ? "Оставьте пустым, чтобы не менять"
                                  : "Введите пароль"
                              }
                              className="hig-input w-full rounded-[9px] pl-2.5 pr-8 py-1.5 text-[12.5px]"
                            />
                            <button
                              type="button"
                              onClick={() => setShowCredPassword((v) => !v)}
                              className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer"
                              title={
                                showCredPassword
                                  ? "Скрыть пароль"
                                  : "Показать пароль"
                              }
                              aria-label={
                                showCredPassword
                                  ? "Скрыть пароль"
                                  : "Показать пароль"
                              }
                            >
                              {showCredPassword ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Eye className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="space-y-1">
                        <label className="text-[11px] font-semibold text-[var(--text-secondary)]">
                          Заметка (опционально)
                        </label>
                        <input
                          type="text"
                          value={credNotes}
                          onChange={(e) => setCredNotes(e.target.value)}
                          placeholder="Подсказка для себя или агента (например: основной рабочий аккаунт)"
                          className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px]"
                        />
                      </div>

                      <div className="flex items-center justify-end gap-2 pt-0.5">
                        <button
                          type="button"
                          onClick={resetCredForm}
                          disabled={credSaving}
                          className="lg-btn"
                        >
                          Отмена
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleSaveCredential()}
                          disabled={credSaving}
                          className="lg-btn-primary"
                        >
                          {credSaving ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Check className="w-3 h-3 stroke-[2.4]" />
                          )}
                          {editingCredId ? "Сохранить доступ" : "Добавить"}
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Saved Credentials List */}
                  {credentialsError && (
                    <div
                      style={{
                        backgroundColor: "var(--danger-soft)",
                        border: "1px solid var(--danger-border)",
                        color: "var(--danger-text)",
                      }}
                      className="rounded-[10px] px-3 py-2 text-[12px] flex items-center gap-2"
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>{credentialsError}</span>
                    </div>
                  )}

                  {credentialsLoading ? (
                    <div className="lg-section-group px-4 py-6 flex items-center justify-center gap-2 text-[12px] text-[var(--text-secondary)]">
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-tertiary)]" />
                      Загрузка доступов…
                    </div>
                  ) : credentials.length === 0 ? (
                    !credFormOpen && (
                      <div className="lg-section-group px-4 py-5 text-center text-[12px] text-[var(--text-tertiary)]">
                        Пока нет сохранённых доступов. Нажмите «Добавить доступ», чтобы сохранить логин и пароль для безопасной подстановки.
                      </div>
                    )
                  ) : (
                    <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
                      {credentials.map((cred) => {
                        const isArmed = armedDeleteCredId === cred.id;
                        const isDeleting = deletingCredId === cred.id;
                        return (
                          <div
                            key={cred.id}
                            className="px-3.5 py-2.5 flex items-center justify-between gap-3 hover:bg-[var(--bg-card-hover)] hig-transition"
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="text-[12.5px] font-semibold text-[var(--text-primary)] truncate">
                                  {cred.label}
                                </span>
                                <span className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                                  {cred.origin_pattern}
                                </span>
                              </div>
                              <div className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)] min-w-0">
                                <span className="font-mono-tabular truncate">
                                  {cred.username}
                                </span>
                                {cred.notes && (
                                  <>
                                    <span className="text-[var(--text-tertiary)] opacity-60 shrink-0">
                                      ·
                                    </span>
                                    <span className="text-[var(--text-tertiary)] truncate">
                                      {cred.notes}
                                    </span>
                                  </>
                                )}
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => handleOpenEditCredential(cred)}
                                disabled={isDeleting}
                                title="Редактировать доступ"
                                aria-label={`Редактировать доступ ${cred.label}`}
                                className="lg-btn-icon"
                              >
                                <Pencil className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleDeleteCredential(cred)
                                }
                                onBlur={() => {
                                  if (isArmed) setArmedDeleteCredId(null);
                                }}
                                disabled={isDeleting}
                                title={
                                  isArmed
                                    ? "Нажмите ещё раз для удаления"
                                    : "Удалить доступ"
                                }
                                aria-label={`Удалить доступ ${cred.label}`}
                                className={
                                  isArmed
                                    ? "lg-btn-danger-solid"
                                    : "lg-btn-icon lg-btn-icon-danger"
                                }
                              >
                                {isDeleting ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Trash2 className="w-3 h-3" />
                                )}
                                {isArmed && <span>Удалить?</span>}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </>
              )}
            </>
          )}

          {/* ======================== TAB 5: СЕССИЯ ======================== */}
          {activeTab === "session" && (
            <>
              {/* Grouped Behavior Toggles */}
              <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
                <div className="p-3.5 flex items-start justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                      <Pin className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0" />
                      Постоянный профиль (Keep Open)
                    </div>
                    <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                      Автоматически запускается вместе с AntiDebrowser и не закрывается при отключении внешних агентов.
                    </p>
                  </div>
                  <AppleSwitch
                    checked={keepOpen}
                    onChange={setKeepOpen}
                    ariaLabel="Постоянный профиль"
                  />
                </div>

                <div className="p-3.5 flex items-start justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                      <Star
                        className="w-3.5 h-3.5 shrink-0"
                        style={{
                          color:
                            isDefaultAgentProfile && !blockAgentAccess
                              ? "var(--accent-text)"
                              : "var(--text-secondary)",
                        }}
                      />
                      Профиль по умолчанию для агентов
                    </div>
                    <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                      {blockAgentAccess
                        ? "Недоступно, пока запрещён доступ агентам"
                        : "Агент сможет открывать этот профиль без указания ID."}
                    </p>
                  </div>
                  <AppleSwitch
                    checked={isDefaultAgentProfile && !blockAgentAccess}
                    disabled={blockAgentAccess}
                    onChange={setIsDefaultAgentProfile}
                    ariaLabel="Профиль по умолчанию для агентов"
                  />
                </div>

                <div className="p-3.5 flex items-start justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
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
                    <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                      Скрыть профиль от ИИ-агентов и запретить подключение через MCP.
                    </p>
                  </div>
                  <AppleSwitch
                    checked={blockAgentAccess}
                    onChange={(next) => {
                      setBlockAgentAccess(next);
                      if (next) setIsDefaultAgentProfile(false);
                    }}
                    ariaLabel="Запретить доступ агентам (MCP)"
                  />
                </div>
              </div>

              {/* Close Cleanup Policy (4 switches) */}
              <div className="lg-section-group p-3.5 space-y-3">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                    <Eraser className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                    Очистка при закрытии профиля
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)]">
                    По умолчанию всё сохраняется. Выбранные данные удаляются после закрытия браузера.
                  </p>
                </div>

                <div className="space-y-2.5">
                  <CleanupToggleRow
                    label="История посещений"
                    hint="Удалять историю, посещённые ссылки и подсказки"
                    checked={closeCleanup.clear_history}
                    onChange={(v) =>
                      handleToggleCloseCleanup("clear_history", v)
                    }
                  />
                  <CleanupToggleRow
                    label="Открытые вкладки"
                    hint="Не восстанавливать вкладки при следующем запуске"
                    checked={closeCleanup.clear_tabs}
                    onChange={(v) => handleToggleCloseCleanup("clear_tabs", v)}
                  />
                  <CleanupToggleRow
                    label="Cookies и входы"
                    hint="Сбрасывать авторизацию и cookies сайтов"
                    checked={closeCleanup.clear_cookies}
                    onChange={(v) =>
                      handleToggleCloseCleanup("clear_cookies", v)
                    }
                  />
                  <CleanupToggleRow
                    label="Хранилище сайтов"
                    hint="Очищать Local Storage, IndexedDB и Service Workers"
                    checked={closeCleanup.clear_site_storage}
                    onChange={(v) =>
                      handleToggleCloseCleanup("clear_site_storage", v)
                    }
                  />
                </div>
              </div>

              {/* Process Status & Data (edit mode only) */}
              {isEdit && editingProfile && (
                <div className="lg-section-group divide-y divide-[var(--border-hairline)] overflow-hidden">
                  <div className="p-3.5 space-y-2.5">
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                      <Activity
                        className="w-3.5 h-3.5"
                        style={{
                          color: isRunning
                            ? "var(--success)"
                            : "var(--text-tertiary)",
                        }}
                      />
                      Состояние процесса и данные
                    </div>

                    <div className="grid grid-cols-2 gap-y-2 text-[12px] tabular-nums">
                      <span className="text-[var(--text-tertiary)]">Статус</span>
                      <span className="text-right font-semibold text-[var(--text-primary)]">
                        {isRunning
                          ? "Запущен"
                          : runtimeState === "starting"
                            ? "Запускается"
                            : runtimeState === "stopping"
                              ? "Останавливается"
                              : runtimeState === "error"
                                ? "Ошибка"
                                : "Остановлен"}
                      </span>

                      <span className="text-[var(--text-tertiary)]">PID</span>
                      <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                        {runtime?.pid ?? "—"}
                      </span>

                      <span className="text-[var(--text-tertiary)]">
                        CDP порт
                      </span>
                      <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                        {runtime?.debug_port
                          ? `127.0.0.1:${runtime.debug_port}`
                          : "—"}
                      </span>

                      <span className="text-[var(--text-tertiary)]">
                        Локальный прокси-мост
                      </span>
                      <span className="text-right font-mono-tabular text-[var(--text-primary)]">
                        {runtime?.relay_port
                          ? `127.0.0.1:${runtime.relay_port}`
                          : "—"}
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
                        <span>{runtime.error}</span>
                      </div>
                    )}
                  </div>

                  {/* Isolation Path */}
                  <div className="p-3.5 space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
                      <HardDrive className="w-3.5 h-3.5 text-[var(--text-tertiary)]" />
                      Папка изоляции (--user-data-dir)
                    </div>
                    <p className="text-[11px] font-mono-tabular text-[var(--text-secondary)] break-all leading-relaxed select-text">
                      {isolationPath}
                    </p>
                  </div>

                  {/* ID & Timestamps */}
                  <FpRow label="ID профиля" value={editingProfile.id} mono />
                  <FpRow
                    label="Создан"
                    value={formatTimestamp(editingProfile.created_at)}
                    mono
                  />
                  <FpRow
                    label="Обновлён"
                    value={formatTimestamp(editingProfile.updated_at)}
                    mono
                  />
                  <FpRow
                    label="Последний запуск"
                    value={formatTimestamp(editingProfile.last_open_at)}
                    mono
                  />
                </div>
              )}
            </>
          )}
        </div>

        {/* Sheet Footer */}
        <div
          style={{ borderTop: "1px solid var(--border-hairline)" }}
          className="px-5 py-3.5 flex items-center justify-end gap-2 shrink-0"
        >
          <button
            type="button"
            onClick={onClose}
            className="lg-btn lg-btn-md"
          >
            Отмена
          </button>
          <button
            type="submit"
            disabled={submitting || loadingFp}
            className="lg-btn-primary lg-btn-md"
          >
            {submitting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : isEdit ? (
              <Check className="w-3.5 h-3.5 stroke-[2.4]" />
            ) : (
              <Plus className="w-3.5 h-3.5 stroke-[2.4]" />
            )}
            {isEdit ? "Сохранить" : "Создать профиль"}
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
                color: "var(--accent-text)",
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
                  <span className="text-right text-[var(--text-secondary)] truncate max-w-[260px]">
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

        {result.geo && (
          <button
            type="button"
            onClick={onApplyGeo}
            className="lg-btn w-full"
          >
            {geoApplied ? (
              <>
                <Check className="w-3.5 h-3.5 stroke-[2.5] text-[var(--success-text)]" />
                Пояс и язык применены к профилю
              </>
            ) : (
              <>
                <Globe className="w-3.5 h-3.5 text-[var(--success-text)]" />
                Применить пояс и язык к профилю
              </>
            )}
          </button>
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
      className="rounded-[12px] p-3.5 space-y-2.5"
    >
      <div className="flex items-start justify-between gap-2">
        <div
          className="flex items-start gap-2 text-[12.5px] font-semibold leading-snug"
          style={{
            color: isWarning ? "var(--warning-text)" : "var(--danger-text)",
          }}
        >
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{failure.title}</span>
        </div>
        <span
          style={{
            backgroundColor: "var(--bg-card)",
            color: isWarning ? "var(--warning-text)" : "var(--danger-text)",
          }}
          className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold shrink-0"
        >
          {failure.short}
        </span>
      </div>

      {result.diagnostic_message && (
        <p className="text-[12px] leading-relaxed text-[var(--text-primary)]">
          {result.diagnostic_message}
        </p>
      )}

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
          className={`text-[11.5px] text-[var(--text-primary)] break-words leading-relaxed select-text ${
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
        className={`text-right text-[11.5px] text-[var(--text-primary)] break-words leading-snug select-text ${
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
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-[12px] text-[var(--text-primary)]">{label}</span>
      <AppleSwitch checked={checked} ariaLabel={label} onChange={onChange} />
    </div>
  );
}

function CleanupToggleRow({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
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
      <AppleSwitch checked={checked} ariaLabel={label} onChange={onChange} />
    </div>
  );
}
