import { useEffect, useMemo, useRef, useState, type Dispatch, type FormEvent, type SetStateAction } from "react";
import {
  AlertCircle, AlertTriangle, CheckCircle2, Eye, Globe, Loader2, Lock, Pencil, Plus,
  RefreshCw, RotateCcw, Search, ShieldCheck, Trash2, Wifi, X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  ProxyScheme,
  SavedProxyReveal,
  SavedProxyView,
  ToastMessage,
} from "../types";
import { countryCodeToFlag, formatTimestamp, matchesSavedProxyQuery, proxyFailureBadge } from "../utils/format";
import { Callout } from "./ui";

interface ProxiesWorkspaceProps {
  savedProxies: SavedProxyView[];
  searchQuery: string;
  onResetSearch: () => void;
  onSavedProxiesChanged: Dispatch<SetStateAction<SavedProxyView[]>>;
  onProfilesNeedRefresh: () => Promise<void>;
  onNotify: (kind: ToastMessage["kind"], title: string, description?: string) => void;
}

const pluralProfiles = (n: number) => {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return `${n} профиль`;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${n} профиля`;
  return `${n} профилей`;
};

function savedProxyStatusMeta(proxy: SavedProxyView) {
  const check = proxy.last_check;
  if (!check) {
    return { label: "Не проверен", tone: "neutral" as const, flag: "🔌", location: null as string | null, tz: null as string | null };
  }
  const flag = countryCodeToFlag(check.geo?.country_code);
  const locationParts = [check.geo?.country_name || check.geo?.country_code, check.geo?.city].filter(Boolean);
  const location = locationParts.length > 0 ? locationParts.join(", ") : null;
  const tz = check.geo?.timezone ?? null;

  if (check.status === "working") {
    return { label: check.rotating ? "Ротация" : "Работает", tone: "success" as const, flag, location, tz };
  }
  if (check.status === "unstable") {
    const fb = proxyFailureBadge(check.failure_reason ?? "intermittent");
    return { label: fb.short, tone: "warning" as const, flag, location, tz };
  }
  const fb = proxyFailureBadge(check.failure_reason);
  return { label: fb.short, tone: fb.tone, flag: check.geo?.country_code ? flag : "⚠️", location, tz };
}

const STATUS_STYLE = {
  success: { text: "var(--success-text)", dot: "var(--success)" },
  warning: { text: "var(--warning-text)", dot: "var(--warning)" },
  danger: { text: "var(--danger-text)", dot: "var(--danger)" },
  neutral: { text: "var(--text-tertiary)", dot: null },
};

export function ProxiesWorkspace({
  savedProxies,
  searchQuery,
  onResetSearch,
  onSavedProxiesChanged,
  onProfilesNeedRefresh,
  onNotify,
}: ProxiesWorkspaceProps) {
  const [checkingAll, setCheckingAll] = useState(false);
  const [checkingIds, setCheckingIds] = useState<Record<string, boolean>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [modalMode, setModalMode] = useState<"create" | "edit" | null>(null);
  const [editingProxy, setEditingProxy] = useState<SavedProxyView | null>(null);
  const [modalSessionId, setModalSessionId] = useState(0);
  const modalSessionIdRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const filteredProxies = useMemo(() => {
    if (!searchQuery.trim()) return savedProxies;
    return savedProxies.filter((px) => matchesSavedProxyQuery(px, searchQuery));
  }, [savedProxies, searchQuery]);

  const handleCheckOne = async (proxy: SavedProxyView) => {
    if (checkingIds[proxy.id] || checkingAll) return;
    setCheckingIds((prev) => ({ ...prev, [proxy.id]: true }));
    try {
      const updated = await api.checkSavedProxy(proxy.id);
      onSavedProxiesChanged((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      const st = savedProxyStatusMeta(updated);
      if (updated.last_check?.region_changed_from) {
        onNotify(
          "warning",
          `Прокси сменил страну: ${updated.last_check.region_changed_from} → ${updated.last_check.geo?.country_code ?? "?"}`,
          `«${updated.name}»${st.location ? ` · ${st.location}` : ""}`,
        );
      } else {
        onNotify(
          updated.last_check?.status === "working" ? "success" : "warning",
          `Прокси «${updated.name}»: ${st.label}`,
          st.location ? `${st.location}${updated.last_check?.latency_ms != null ? ` · ${updated.last_check.latency_ms} мс` : ""}` : updated.last_check?.diagnostic_message,
        );
      }
    } catch (err) {
      onNotify("error", `Не удалось проверить «${proxy.name}»`, formatError(err));
    } finally {
      setCheckingIds((prev) => {
        const next = { ...prev };
        delete next[proxy.id];
        return next;
      });
    }
  };

  const handleCheckAll = async () => {
    if (checkingAll || savedProxies.length === 0) return;
    setCheckingAll(true);
    try {
      const updated = await api.checkAllSavedProxies();
      if (!mountedRef.current) return;
      onSavedProxiesChanged(updated);
      const okCount = updated.filter((p) => p.last_check?.status === "working").length;
      const changedRegion = updated.filter((p) => Boolean(p.last_check?.region_changed_from));
      if (changedRegion.length > 0) {
        const first = changedRegion[0]!;
        const desc = changedRegion.length === 1
          ? `«${first.name}»: ${first.last_check?.region_changed_from} → ${first.last_check?.geo?.country_code ?? "?"}`
          : `Смена страны у ${changedRegion.length} прокси · Работают: ${okCount} из ${updated.length}`;
        onNotify("warning", "Проверка прокси: обнаружена смена страны", desc);
      } else {
        onNotify("success", "Проверка прокси завершена", `Работают: ${okCount} из ${updated.length}`);
      }
    } catch (err) {
      try {
        const fresh = await api.listSavedProxies();
        if (mountedRef.current) {
          onSavedProxiesChanged(fresh);
        }
      } catch {
        // Ignore refresh failure and surface the primary bulk-check error below.
      }
      if (mountedRef.current) {
        onNotify("error", "Ошибка массовой проверки прокси", formatError(err));
      }
    } finally {
      if (mountedRef.current) {
        setCheckingAll(false);
      }
    }
  };

  const handleDelete = async (proxy: SavedProxyView) => {
    if (deletingId) return;
    setDeletingId(proxy.id);
    try {
      const res = await api.deleteSavedProxy(proxy.id);
      onSavedProxiesChanged((prev) => prev.filter((item) => item.id !== proxy.id));
      setConfirmDeleteId(null);
      if (res.affected_profiles > 0) {
        await onProfilesNeedRefresh();
      }
      onNotify(
        "success",
        `Прокси «${proxy.name}» удалён`,
        res.affected_profiles > 0 ? `Отвязан от ${pluralProfiles(res.affected_profiles)}` : undefined,
      );
    } catch (err) {
      onNotify("error", "Не удалось удалить прокси", formatError(err));
    } finally {
      setDeletingId(null);
    }
  };

  const openCreate = () => {
    const nextSession = modalSessionIdRef.current + 1;
    modalSessionIdRef.current = nextSession;
    setModalSessionId(nextSession);
    setEditingProxy(null);
    setModalMode("create");
  };

  const openEdit = (proxy: SavedProxyView) => {
    const nextSession = modalSessionIdRef.current + 1;
    modalSessionIdRef.current = nextSession;
    setModalSessionId(nextSession);
    setEditingProxy(proxy);
    setModalMode("edit");
  };

  const closeModal = () => {
    modalSessionIdRef.current += 1;
    setModalMode(null);
    setEditingProxy(null);
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
      <div className="flex-1 overflow-y-auto mac-scroll px-5 pb-5 pt-1 space-y-4">
        <section className="lg-grouped-list rounded-[16px] p-4 flex items-center justify-between gap-4 flex-wrap">
          <div className="flex items-start gap-3 min-w-0 flex-1">
            <div className="w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 mt-0.5 bg-[var(--accent-soft)] text-[var(--accent)]">
              <ShieldCheck className="w-[18px] h-[18px]" />
            </div>
            <div className="min-w-0">
              <h2 className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                Общая библиотека прокси
              </h2>
              <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                IP, порт, логин и пароль скрыты на экране — безопасно для записи видео и прямых эфиров.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={checkingAll || savedProxies.length === 0}
              onClick={() => void handleCheckAll()}
              className="lg-btn lg-btn-md"
            >
              {checkingAll ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
              {checkingAll ? "Проверяем…" : "Проверить все"}
            </button>
            <button type="button" onClick={openCreate} className="lg-btn-primary lg-btn-md">
              <Plus className="w-3.5 h-3.5 stroke-[2.4]" />
              Добавить прокси
            </button>
          </div>
        </section>

        {savedProxies.length === 0 || filteredProxies.length === 0 ? (
          <div className="py-12 flex items-center justify-center">
            <div className="max-w-sm text-center animate-fade-in">
              <div className="lg-grouped-list w-14 h-14 mx-auto rounded-2xl flex items-center justify-center mb-4">
                {savedProxies.length === 0 ? <Globe className="w-6 h-6 text-[var(--accent)]" /> : <Search className="w-5 h-5 text-[var(--text-tertiary)]" />}
              </div>
              <h3 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                {savedProxies.length === 0 ? "Прокси в библиотеке пока нет" : "Прокси не найдены"}
              </h3>
              <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                {savedProxies.length === 0
                  ? "Добавьте прокси один раз с понятным названием и подключайте его к любым профилям без показа IP."
                  : `По запросу «${searchQuery}» ничего не найдено.`}
              </p>
              <div className="mt-4 flex items-center justify-center gap-2">
                {savedProxies.length > 0 ? (
                  <button type="button" onClick={onResetSearch} className="lg-btn lg-btn-md">
                    <RotateCcw className="w-3.5 h-3.5" />Сбросить поиск
                  </button>
                ) : (
                  <button type="button" onClick={openCreate} className="lg-btn-primary lg-btn-md">
                    <Plus className="w-4 h-4 stroke-[2.4]" />Добавить первый прокси
                  </button>
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="lg-grouped-list rounded-[16px] overflow-hidden">
            {filteredProxies.map((proxy, idx) => {
              const meta = savedProxyStatusMeta(proxy);
              const toneStyle = STATUS_STYLE[meta.tone];
              const isChecking = Boolean(checkingIds[proxy.id]) || checkingAll;
              const isConfirming = confirmDeleteId === proxy.id;
              const isDeleting = deletingId === proxy.id;

              return (
                <article
                  key={proxy.id}
                  className={`px-4 py-3.5 hig-transition hover:bg-[var(--bg-card-hover)] ${idx > 0 ? "lg-hairline-t" : ""}`}
                >
                  <div className="flex items-center justify-between gap-4">
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <div className="w-[38px] h-[38px] rounded-[11px] bg-[var(--bg-segmented)] flex items-center justify-center text-[18px] shrink-0">
                        {meta.flag}
                      </div>
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap min-w-0">
                          <h3 className="text-[13.5px] font-semibold tracking-[-0.012em] text-[var(--text-primary)] truncate">
                            {proxy.name}
                          </h3>
                          <span className="px-1.5 py-[1px] rounded-md text-[10px] font-semibold uppercase bg-[var(--accent-soft)] text-[var(--accent-text)] shrink-0">
                            {proxy.scheme}
                          </span>
                          {proxy.scheme === "socks5" && proxy.last_check?.udp_supported !== undefined && proxy.last_check?.udp_supported !== null && (
                            <span className={`px-1.5 py-[1px] rounded-md text-[10px] font-semibold shrink-0 ${proxy.last_check.udp_supported ? "bg-[var(--success-soft)] text-[var(--success-text)]" : "bg-[var(--warning-soft)] text-[var(--warning-text)]"}`}>
                              {proxy.last_check.udp_supported ? "UDP OK" : "Только TCP"}
                            </span>
                          )}
                          {proxy.last_check?.region_changed_from && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-md text-[10px] font-semibold bg-[var(--warning-soft)] text-[var(--warning-text)] shrink-0">
                              <AlertTriangle className="w-2.5 h-2.5" />
                              Страна: {proxy.last_check.region_changed_from} → {proxy.last_check.geo?.country_code ?? "?"}
                            </span>
                          )}
                          <span className="font-mono-tabular text-[11.5px] text-[var(--text-tertiary)] shrink-0">
                            {proxy.masked_endpoint}
                          </span>
                          {proxy.has_auth && (
                            <span
                              title={proxy.has_password ? "Логин и пароль сохранены в зашифрованном виде" : "Указан логин"}
                              className="inline-flex items-center gap-1 text-[11px] text-[var(--text-tertiary)] shrink-0"
                            >
                              <Lock className="w-3 h-3" />
                              {proxy.has_password ? "С паролем" : "Авторизация"}
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)] flex-wrap tabular-nums">
                          <span style={{ color: toneStyle.text }} className="inline-flex items-center gap-1 font-medium shrink-0">
                            {toneStyle.dot && (
                              <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: toneStyle.dot }} />
                            )}
                            {meta.label}
                          </span>
                          {proxy.last_check?.latency_ms != null && (
                            <>
                              <span className="text-[var(--text-tertiary)] opacity-60">·</span>
                              <span className="text-[var(--text-tertiary)]">{proxy.last_check.latency_ms} мс</span>
                            </>
                          )}
                          {meta.location && (
                            <>
                              <span className="text-[var(--text-tertiary)] opacity-60">·</span>
                              <span className="truncate">{meta.location}</span>
                            </>
                          )}
                          {meta.tz && (
                            <>
                              <span className="text-[var(--text-tertiary)] opacity-60">·</span>
                              <span className="text-[var(--text-tertiary)] truncate">{meta.tz}</span>
                            </>
                          )}
                          <span className="text-[var(--text-tertiary)] opacity-60">·</span>
                          <span className="text-[var(--text-tertiary)]">
                            {proxy.usage_count > 0 ? `Используют: ${pluralProfiles(proxy.usage_count)}` : "Не привязан"}
                          </span>
                          {proxy.last_check && (
                            <>
                              <span className="text-[var(--text-tertiary)] opacity-60 hidden lg:inline">·</span>
                              <span className="text-[var(--text-tertiary)] hidden lg:inline">
                                {formatTimestamp(proxy.last_check.checked_at)}
                              </span>
                            </>
                          )}
                        </div>

                        {proxy.note.trim() && (
                          <p className="text-[11.5px] text-[var(--text-tertiary)] truncate">{proxy.note}</p>
                        )}
                      </div>
                    </div>

                    <div className="shrink-0 flex items-center gap-1.5">
                      {isConfirming ? (
                        <div className="flex items-center gap-1.5 bg-[var(--danger-soft)] px-2.5 py-1 rounded-full">
                          <span className="text-[11.5px] font-medium text-[var(--danger-text)]">
                            {proxy.usage_count > 0
                              ? `Удалить и отвязать от ${pluralProfiles(proxy.usage_count)}?`
                              : "Удалить прокси?"}
                          </span>
                          <button
                            type="button"
                            disabled={isDeleting}
                            onClick={() => void handleDelete(proxy)}
                            className="lg-btn-danger !h-6 !px-2.5 !text-[11.5px]"
                          >
                            {isDeleting ? <Loader2 className="w-3 h-3 animate-spin" /> : "Да"}
                          </button>
                          <button
                            type="button"
                            disabled={isDeleting}
                            onClick={() => setConfirmDeleteId(null)}
                            className="lg-btn !h-6 !px-2 !text-[11.5px]"
                          >
                            Нет
                          </button>
                        </div>
                      ) : (
                        <>
                          <button
                            type="button"
                            disabled={isChecking}
                            onClick={() => void handleCheckOne(proxy)}
                            className="lg-btn"
                            title="Проверить прокси"
                          >
                            {isChecking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Wifi className="w-3.5 h-3.5 text-[var(--accent-text)]" />}
                            Проверить
                          </button>
                          <div className="lg-pill-group">
                            <button
                              type="button"
                              onClick={() => openEdit(proxy)}
                              title="Изменить прокси"
                              aria-label="Изменить прокси"
                            >
                              <Pencil className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(proxy.id)}
                              title="Удалить прокси"
                              aria-label="Удалить прокси"
                              className="hover:!text-[var(--danger-text)] hover:!bg-[var(--danger-soft)]"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>

      {modalMode && (
        <SavedProxyFormModal
          key={modalSessionId}
          mode={modalMode}
          proxy={editingProxy}
          onClose={closeModal}
          onSaved={(saved, isNew, shouldClose) => {
            const sessionId = modalSessionId;
            if (isNew) {
              onSavedProxiesChanged((prev) =>
                prev.some((item) => item.id === saved.id)
                  ? prev.map((item) => (item.id === saved.id ? saved : item))
                  : [...prev, saved],
              );
            } else {
              onSavedProxiesChanged((prev) => prev.map((item) => (item.id === saved.id ? saved : item)));
            }
            if (shouldClose && modalSessionIdRef.current === sessionId) {
              modalSessionIdRef.current += 1;
              setModalMode(null);
              setEditingProxy(null);
            }
            onNotify("success", isNew ? "Прокси добавлен в библиотеку" : "Прокси обновлён", saved.name);
          }}
          onChecked={(updated) => {
            onSavedProxiesChanged((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
            setEditingProxy((prev) => (prev && prev.id === updated.id ? updated : prev));
          }}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}

interface SavedProxyFormModalProps {
  mode: "create" | "edit";
  proxy: SavedProxyView | null;
  onClose: () => void;
  onSaved: (saved: SavedProxyView, isNew: boolean, shouldClose: boolean) => void;
  onChecked: (updated: SavedProxyView) => void;
  onNotify: (kind: ToastMessage["kind"], title: string, description?: string) => void;
}

function SavedProxyFormModal({ mode, proxy, onClose, onSaved, onChecked, onNotify }: SavedProxyFormModalProps) {
  const isEdit = mode === "edit" && proxy !== null;
  const [name, setName] = useState(proxy?.name ?? "");
  const [note, setNote] = useState(proxy?.note ?? "");
  const [defaultScheme, setDefaultScheme] = useState<ProxyScheme>(proxy?.scheme ?? "socks5");
  const [proxyInput, setProxyInput] = useState("");

  // Edit reveal state — real host/port/username are NEVER loaded until user clicks "Показать адрес"
  const [revealed, setRevealed] = useState<SavedProxyReveal | null>(null);
  const [revealing, setRevealing] = useState(false);
  const [editScheme, setEditScheme] = useState<ProxyScheme>(proxy?.scheme ?? "socks5");
  const [editHost, setEditHost] = useState("");
  const [editPort, setEditPort] = useState("");
  const [editUsername, setEditUsername] = useState("");
  const [editPassword, setEditPassword] = useState("");
  const [clearExistingPassword, setClearExistingPassword] = useState(false);

  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const activeProxyIdRef = useRef<string | null>(proxy?.id ?? null);
  activeProxyIdRef.current = proxy?.id ?? null;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const hasUnsavedProxySpecChanges = Boolean(
    revealed && (
      editScheme !== revealed.scheme ||
      editHost.trim() !== revealed.host ||
      editPort.trim() !== String(revealed.port) ||
      editUsername.trim() !== revealed.username ||
      editPassword.length > 0 ||
      clearExistingPassword
    ),
  );

  const handleReveal = async () => {
    if (!proxy || revealing) return;
    const targetProxyId = proxy.id;
    setRevealing(true);
    setError(null);
    try {
      const data = await api.revealSavedProxy(targetProxyId);
      if (!mountedRef.current || activeProxyIdRef.current !== targetProxyId) return;
      setRevealed(data);
      setEditScheme(data.scheme);
      setEditHost(data.host);
      setEditPort(String(data.port));
      setEditUsername(data.username);
      setEditPassword("");
      setClearExistingPassword(false);
    } catch (err) {
      if (!mountedRef.current || activeProxyIdRef.current !== targetProxyId) return;
      setError(formatError(err));
    } finally {
      if (mountedRef.current && activeProxyIdRef.current === targetProxyId) {
        setRevealing(false);
      }
    }
  };

  const handleCheck = async () => {
    if (!proxy || checking) return;
    const targetProxyId = proxy.id;
    setChecking(true);
    setError(null);
    try {
      const updated = await api.checkSavedProxy(targetProxyId);
      if (!mountedRef.current || activeProxyIdRef.current !== targetProxyId) return;
      onChecked(updated);
      const st = savedProxyStatusMeta(updated);
      if (updated.last_check?.region_changed_from) {
        onNotify(
          "warning",
          `Прокси сменил страну: ${updated.last_check.region_changed_from} → ${updated.last_check.geo?.country_code ?? "?"}`,
          `«${updated.name}»${st.location ? ` · ${st.location}` : ""}`,
        );
      } else {
        onNotify(
          updated.last_check?.status === "working" ? "success" : "warning",
          `Проверка «${updated.name}»: ${st.label}`,
          st.location ?? updated.last_check?.diagnostic_message,
        );
      }
    } catch (err) {
      if (!mountedRef.current || activeProxyIdRef.current !== targetProxyId) return;
      setError(formatError(err));
    } finally {
      if (mountedRef.current && activeProxyIdRef.current === targetProxyId) {
        setChecking(false);
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving) return;
    const cleanName = name.trim();
    if (!cleanName) {
      setError("Введите название прокси");
      return;
    }
    const targetProxyId = proxy?.id ?? null;
    setSaving(true);
    setError(null);
    try {
      if (!isEdit) {
        if (!proxyInput.trim()) {
          setError("Введите адрес прокси");
          setSaving(false);
          return;
        }
        const created = await api.createSavedProxy({
          name: cleanName,
          proxy_input: proxyInput.trim(),
          default_scheme: defaultScheme,
          note: note.trim(),
        });
        const isStillActive = mountedRef.current && activeProxyIdRef.current === targetProxyId;
        onSaved(created, true, isStillActive);
      } else {
        const updatePayload: Parameters<typeof api.updateSavedProxy>[1] = {
          name: cleanName,
          note: note.trim(),
        };
        if (revealed && hasUnsavedProxySpecChanges) {
          const parsedPort = Number.parseInt(editPort.trim(), 10);
          if (!editHost.trim()) {
            setError("Укажите хост прокси");
            setSaving(false);
            return;
          }
          if (!Number.isFinite(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
            setError("Укажите корректный порт (1–65535)");
            setSaving(false);
            return;
          }
          updatePayload.scheme = editScheme;
          updatePayload.host = editHost.trim();
          updatePayload.port = parsedPort;
          updatePayload.username = editUsername.trim();
          if (editPassword.length > 0) {
            updatePayload.password = editPassword;
            updatePayload.keep_existing_password = false;
          } else if (clearExistingPassword) {
            updatePayload.password = "";
            updatePayload.keep_existing_password = false;
          } else {
            updatePayload.keep_existing_password = true;
          }
        }
        const updated = await api.updateSavedProxy(proxy.id, updatePayload);
        const isStillActive = mountedRef.current && activeProxyIdRef.current === targetProxyId;
        onSaved(updated, false, isStillActive);
      }
    } catch (err) {
      if (mountedRef.current && activeProxyIdRef.current === targetProxyId) {
        setError(formatError(err));
      }
    } finally {
      if (mountedRef.current && activeProxyIdRef.current === targetProxyId) {
        setSaving(false);
      }
    }
  };

  const editStatus = proxy ? savedProxyStatusMeta(proxy) : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-[3px] p-4 animate-fade-in"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={isEdit ? "Редактирование прокси" : "Новый прокси"}
        onClick={(e) => e.stopPropagation()}
        className="lg-modal w-full max-w-[480px] rounded-[18px] overflow-hidden flex flex-col max-h-[88vh]"
      >
        <div className="px-5 py-3.5 lg-hairline-b flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent-text)] flex items-center justify-center shrink-0">
              <Globe className="w-4 h-4" />
            </div>
            <h2 className="text-[14.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
              {isEdit ? "Редактировать прокси" : "Добавить прокси в библиотеку"}
            </h2>
          </div>
          <button type="button" onClick={onClose} className="lg-btn-icon" aria-label="Закрыть">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4 overflow-y-auto mac-scroll">
          <div className="space-y-1.5">
            <label className="text-[12px] font-semibold text-[var(--text-primary)]">Название</label>
            <input
              autoFocus
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Например, Нидерланды — основной"
              className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
            />
          </div>

          {!isEdit ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <label className="text-[12px] font-semibold text-[var(--text-primary)]">Адрес прокси</label>
                <div className="lg-segmented inline-flex items-center h-[24px]">
                  {(["socks5", "http", "https"] as ProxyScheme[]).map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setDefaultScheme(s)}
                      data-active={defaultScheme === s ? "true" : "false"}
                      className="lg-segmented-item h-full px-2.5 text-[10.5px] uppercase"
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>
              <input
                type="text"
                value={proxyInput}
                onChange={(e) => setProxyInput(e.target.value)}
                placeholder="user:pass@host:port, host:port:user:pass или socks5://user:pass@host:port"
                className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] font-mono-tabular"
              />
              <p className="text-[11px] text-[var(--text-tertiary)] leading-relaxed">
                Пароль шифруется в локальном хранилище и больше никогда не возвращается в интерфейс.
              </p>
            </div>
          ) : (
            <div className="lg-card-muted rounded-[12px] p-3.5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[12px] font-semibold text-[var(--text-primary)]">Адрес и доступ</div>
                  <div className="text-[11.5px] text-[var(--text-tertiary)] font-mono-tabular">
                    {revealed ? `${editScheme}://${editHost}:${editPort}` : proxy.masked_endpoint}
                  </div>
                </div>
                {!revealed && (
                  <button
                    type="button"
                    disabled={revealing}
                    onClick={() => void handleReveal()}
                    className="lg-btn shrink-0"
                  >
                    {revealing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Eye className="w-3.5 h-3.5" />}
                    Показать адрес
                  </button>
                )}
              </div>

              {revealed && (
                <div className="space-y-2.5 pt-1 lg-hairline-t">
                  <div className="flex items-center justify-between gap-2 pt-2">
                    <span className="text-[11.5px] font-medium text-[var(--text-secondary)]">Протокол</span>
                    <div className="lg-segmented inline-flex items-center h-[24px]">
                      {(["socks5", "http", "https"] as ProxyScheme[]).map((s) => (
                        <button
                          key={s}
                          type="button"
                          onClick={() => setEditScheme(s)}
                          data-active={editScheme === s ? "true" : "false"}
                          className="lg-segmented-item h-full px-2.5 text-[10.5px] uppercase"
                        >
                          {s}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="col-span-2 space-y-1">
                      <label className="text-[11px] font-medium text-[var(--text-secondary)]">Хост / IP</label>
                      <input
                        type="text"
                        value={editHost}
                        onChange={(e) => setEditHost(e.target.value)}
                        className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px] font-mono-tabular"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11px] font-medium text-[var(--text-secondary)]">Порт</label>
                      <input
                        type="text"
                        inputMode="numeric"
                        value={editPort}
                        onChange={(e) => setEditPort(e.target.value)}
                        className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px] font-mono-tabular"
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-[var(--text-secondary)]">Логин</label>
                    <input
                      type="text"
                      value={editUsername}
                      onChange={(e) => setEditUsername(e.target.value)}
                      placeholder="Без авторизации"
                      className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px] font-mono-tabular"
                    />
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <label className="text-[11px] font-medium text-[var(--text-secondary)]">Пароль</label>
                      {revealed.has_password && !clearExistingPassword && (
                        <button
                          type="button"
                          onClick={() => {
                            setEditPassword("");
                            setClearExistingPassword(true);
                          }}
                          className="text-[11px] font-medium text-[var(--danger-text)] hover:underline cursor-pointer"
                        >
                          Удалить пароль
                        </button>
                      )}
                      {clearExistingPassword && (
                        <button
                          type="button"
                          onClick={() => setClearExistingPassword(false)}
                          className="text-[11px] font-medium text-[var(--accent-text)] hover:underline cursor-pointer"
                        >
                          Оставить прежний
                        </button>
                      )}
                    </div>
                    <input
                      type="password"
                      value={editPassword}
                      onChange={(e) => {
                        setEditPassword(e.target.value);
                        if (e.target.value.length > 0 && clearExistingPassword) {
                          setClearExistingPassword(false);
                        }
                      }}
                      placeholder={
                        clearExistingPassword
                          ? "Пароль будет удалён при сохранении"
                          : revealed.has_password
                            ? "Сохранён — оставьте пустым, чтобы не менять"
                            : "Без пароля — введите новый при необходимости"
                      }
                      className="hig-input w-full rounded-[9px] px-2.5 py-1.5 text-[12.5px]"
                    />
                  </div>
                </div>
              )}

              {editStatus && (
                <div className="pt-2 lg-hairline-t space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-[11.5px]">
                    <div className="flex items-center gap-1.5 min-w-0 truncate">
                      <span>{editStatus.flag}</span>
                      <span className="font-medium text-[var(--text-primary)]">{editStatus.label}</span>
                      {editStatus.location && <span className="text-[var(--text-secondary)] truncate">· {editStatus.location}</span>}
                      {proxy.last_check?.latency_ms != null && (
                        <span className="text-[var(--text-tertiary)] shrink-0">· {proxy.last_check.latency_ms} мс</span>
                      )}
                    </div>
                    <button
                      type="button"
                      disabled={checking || hasUnsavedProxySpecChanges}
                      title={hasUnsavedProxySpecChanges ? "Сначала сохраните изменения" : "Проверить прокси"}
                      onClick={() => void handleCheck()}
                      className="lg-btn !h-7 !px-2.5 !text-[11.5px] shrink-0"
                    >
                      {checking ? <Loader2 className="w-3 h-3 animate-spin" /> : <Wifi className="w-3 h-3 text-[var(--accent-text)]" />}
                      Проверить
                    </button>
                  </div>
                  {hasUnsavedProxySpecChanges && (
                    <p className="text-[11px] text-[var(--warning-text)]">
                      Сначала сохраните изменения, чтобы проверить новые параметры прокси.
                    </p>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-[12px] font-semibold text-[var(--text-primary)]">Заметка</label>
            <textarea
              rows={2}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Провайдер, срок оплаты или назначение…"
              className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px] resize-none"
            />
          </div>

          {error && <Callout tone="danger" icon={<AlertCircle className="w-4 h-4" />}>{error}</Callout>}

          <div className="flex items-center justify-end gap-2 pt-2 lg-hairline-t">
            <button type="button" onClick={onClose} className="lg-btn lg-btn-md">
              Отмена
            </button>
            <button type="submit" disabled={saving} className="lg-btn-primary lg-btn-md">
              {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
              {isEdit ? "Сохранить" : "Добавить"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
