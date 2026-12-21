import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle, CheckCheck, Download, FileArchive, Folder, FolderOpen, Globe, Loader2,
  MinusCircle, Puzzle, RefreshCw, RotateCcw, Search, SlidersHorizontal, Trash2, X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type { ExtensionRecord, Profile, ProfileRuntimeView, ToastMessage } from "../types";
import { formatSerial } from "../utils/format";
import { AppleSwitch } from "./AppleSwitch";
import { Callout, ProfileAvatar } from "./ui";

interface ExtensionsWorkspaceProps {
  extensions: ExtensionRecord[];
  profiles: Profile[];
  runtimeById: Record<string, ProfileRuntimeView>;
  searchQuery: string;
  onResetSearch: () => void;
  onExtensionsChanged: () => Promise<void>;
  onDeleteExtension: (ext: ExtensionRecord) => Promise<boolean>;
  onToggleProfileExtension: (profile: Profile, extensionId: string, enabled: boolean) => Promise<boolean>;
  onBatchSetExtensionForProfiles: (extensionId: string, targetProfiles: Profile[], enabled: boolean) => Promise<string[]>;
  onNotify: (kind: ToastMessage["kind"], title: string, description?: string) => void;
}

export function extensionSourceMeta(source: string) {
  const s = source.trim().toLowerCase();
  if (s.startsWith("webstore:")) return { label: "Web Store", bg: "var(--accent-soft)", color: "var(--accent)" };
  if (s.startsWith("crx:") || s.endsWith(".crx")) return { label: "CRX", bg: "var(--success-soft)", color: "var(--success-text)" };
  if (s.startsWith("zip:") || s.startsWith("archive:") || s.endsWith(".zip")) return { label: "ZIP", bg: "var(--bg-segmented)", color: "var(--text-secondary)" };
  if (s.startsWith("builtin:")) return { label: "Встроенное", bg: "var(--bg-segmented)", color: "var(--text-secondary)" };
  return { label: "Папка", bg: "var(--bg-segmented)", color: "var(--text-secondary)" };
}

const pluralProfileDative = (n: number) => (n % 10 === 1 && n % 100 !== 11 ? "профилю" : "профилям");

export function ExtensionsWorkspace({
  extensions, profiles, runtimeById, searchQuery, onResetSearch,
  onExtensionsChanged, onDeleteExtension, onToggleProfileExtension, onBatchSetExtensionForProfiles, onNotify,
}: ExtensionsWorkspaceProps) {
  const [webstoreInput, setWebstoreInput] = useState("");
  const [installing, setInstalling] = useState<"webstore" | "archive" | "dir" | null>(null);
  const [installError, setInstallError] = useState<string | null>(null);
  const [selectedExtId, setSelectedExtId] = useState<string | null>(() => extensions[0]?.id ?? null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [profileSearch, setProfileSearch] = useState("");
  const [togglingKey, setTogglingKey] = useState<string | null>(null);
  const [batchBusy, setBatchBusy] = useState<{ extId: string; mode: "all" | "none" } | null>(null);
  const [restartTouched, setRestartTouched] = useState<Record<string, boolean>>({});

  const isExtMutating = (extId: string) =>
    deletingId === extId ||
    batchBusy?.extId === extId ||
    Boolean(togglingKey && togglingKey.endsWith(`:${extId}`));

  const activeProfiles = useMemo(() => profiles.filter((p) => p.trashed_at === 0), [profiles]);
  const filteredExtensions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return q ? extensions.filter((e) => e.name.toLowerCase().includes(q) || e.extension_id.toLowerCase().includes(q) || e.source.toLowerCase().includes(q)) : extensions;
  }, [extensions, searchQuery]);

  useEffect(() => {
    if (extensions.length === 0) return setSelectedExtId(null);
    if (!selectedExtId || !extensions.some((e) => e.id === selectedExtId)) {
      setSelectedExtId(filteredExtensions[0]?.id ?? extensions[0]?.id ?? null);
    }
  }, [extensions, filteredExtensions, selectedExtId]);

  const selectedExtension = useMemo(() => extensions.find((e) => e.id === selectedExtId) ?? null, [extensions, selectedExtId]);

  const profilesByExtension = useMemo(() => {
    const map = new Map<string, Profile[]>(extensions.map((ext) => [ext.id, []]));
    for (const p of activeProfiles) for (const id of p.extensions) map.get(id)?.push(p);
    return map;
  }, [extensions, activeProfiles]);

  const filteredActiveProfiles = useMemo(() => {
    const q = profileSearch.trim().toLowerCase();
    if (!q) return activeProfiles;
    return activeProfiles.filter(
      (p) => p.name.toLowerCase().includes(q) || p.group_name.toLowerCase().includes(q) || String(p.serial).includes(q) || p.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [activeProfiles, profileSearch]);

  const runInstall = async (kind: "webstore" | "archive" | "dir", task: () => Promise<ExtensionRecord>, okTitle: string, errTitle: string) => {
    setInstalling(kind);
    setInstallError(null);
    try {
      const installed = await task();
      if (kind === "webstore") setWebstoreInput("");
      await onExtensionsChanged();
      setSelectedExtId(installed.id);
      onNotify("success", okTitle, installed.name);
    } catch (err) {
      const msg = formatError(err);
      setInstallError(msg);
      onNotify("error", errTitle, msg);
    } finally {
      setInstalling(null);
    }
  };

  const handleInstallWebstore = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = webstoreInput.trim();
    if (!trimmed || installing) return;
    void runInstall("webstore", () => api.installExtensionFromWebstore(trimmed), "Расширение установлено из Web Store", "Ошибка установки из Chrome Web Store");
  };

  const handleInstallLocal = async (directory: boolean) => {
    if (installing) return;
    const picked = await api.pickFile({
      title: directory ? "Выберите распакованную папку расширения" : "Выберите архив расширения (.zip или .crx)",
      directory,
      extensions: directory ? undefined : ["zip", "crx"],
    });
    if (picked) void runInstall(directory ? "dir" : "archive", () => api.installExtension(picked), "Расширение установлено", "Ошибка установки расширения");
  };

  const handleSwitchProfile = async (profile: Profile, ext: ExtensionRecord, next: boolean) => {
    if (isExtMutating(ext.id)) return;
    const key = `${profile.id}:${ext.id}`;
    setTogglingKey(key);
    try {
      const ok = await onToggleProfileExtension(profile, ext.id, next);
      if (ok && runtimeById[profile.id]?.state === "running") {
        setRestartTouched((p) => ({ ...p, [profile.id]: true }));
      }
    } finally {
      setTogglingKey((p) => (p === key ? null : p));
    }
  };

  const handleBatchAttach = async (ext: ExtensionRecord, enabled: boolean) => {
    if (isExtMutating(ext.id)) return;
    const targets = activeProfiles.filter((p) => (enabled ? !p.extensions.includes(ext.id) : p.extensions.includes(ext.id)));
    if (targets.length === 0) return;
    setBatchBusy({ extId: ext.id, mode: enabled ? "all" : "none" });
    try {
      const updatedIds = await onBatchSetExtensionForProfiles(ext.id, targets, enabled);
      const updatedSet = new Set(updatedIds);
      const touched = Object.fromEntries(
        targets
          .filter((p) => updatedSet.has(p.id) && runtimeById[p.id]?.state === "running")
          .map((p) => [p.id, true]),
      );
      if (Object.keys(touched).length) setRestartTouched((p) => ({ ...p, ...touched }));
    } finally {
      setBatchBusy((cur) => (cur?.extId === ext.id ? null : cur));
    }
  };

  const attachedCount = selectedExtension ? (profilesByExtension.get(selectedExtension.id)?.length ?? 0) : 0;

  return (
    <div className="flex-1 min-h-0 flex overflow-hidden">
      <div className="flex-1 min-w-0 h-full overflow-y-auto mac-scroll px-5 pb-5 pt-1 space-y-4">
        <section className="lg-grouped-list rounded-[16px] p-4 space-y-3" aria-label="Установка расширений">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 mt-0.5 bg-[var(--accent-soft)] text-[var(--accent)]">
              <Globe className="w-[18px] h-[18px]" />
            </div>
            <div className="min-w-0 flex-1">
              <h2 className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">Установить расширение</h2>
              <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                Вставьте ссылку из Chrome Web Store или 32-символьный ID — CRX скачается и проверится автоматически.
              </p>
            </div>
          </div>

          <form onSubmit={handleInstallWebstore} className="flex items-center gap-2">
            <input
              type="text"
              value={webstoreInput}
              disabled={installing !== null}
              onChange={(e) => { setWebstoreInput(e.target.value); if (installError) setInstallError(null); }}
              placeholder="Ссылка из Chrome Web Store или 32-символьный ID"
              className="hig-input flex-1 min-w-0 rounded-[10px] px-3 py-2 text-[12.5px] font-mono-tabular"
            />
            <button type="submit" disabled={!webstoreInput.trim() || installing !== null} className="lg-btn-primary lg-btn-md shrink-0">
              {installing === "webstore" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
              {installing === "webstore" ? "Установка…" : "Установить"}
            </button>
          </form>

          {installError && <Callout tone="danger" icon={<AlertCircle className="w-4 h-4" />}>{installError}</Callout>}

          <div className="lg-hairline-t pt-3 flex items-center flex-wrap gap-2">
            <span className="text-[11.5px] font-medium text-[var(--text-tertiary)] mr-1">Локально:</span>
            <button type="button" disabled={installing !== null} onClick={() => void handleInstallLocal(false)} className="lg-btn">
              {installing === "archive" ? <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" /> : <FileArchive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />}
              Добавить .zip / .crx
            </button>
            <button type="button" disabled={installing !== null} onClick={() => void handleInstallLocal(true)} className="lg-btn">
              {installing === "dir" ? <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" /> : <FolderOpen className="w-3.5 h-3.5 text-[var(--text-secondary)]" />}
              Добавить папку
            </button>
          </div>
        </section>

        {extensions.length === 0 || filteredExtensions.length === 0 ? (
          <div className="py-12 flex items-center justify-center">
            <div className="max-w-sm text-center animate-fade-in">
              <div className="lg-grouped-list w-14 h-14 mx-auto rounded-2xl flex items-center justify-center mb-4">
                {extensions.length === 0 ? <Puzzle className="w-6 h-6 text-[var(--accent)]" /> : <Search className="w-5 h-5 text-[var(--text-tertiary)]" />}
              </div>
              <h3 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                {extensions.length === 0 ? "Расширений пока нет" : "Расширения не найдены"}
              </h3>
              <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                {extensions.length === 0
                  ? "Установите расширение по ссылке из Chrome Web Store или добавьте локальный архив выше, а затем подключите к нужным профилям."
                  : `По запросу «${searchQuery}» ничего не найдено.`}
              </p>
              {extensions.length > 0 && (
                <button type="button" onClick={onResetSearch} className="mt-4 lg-btn lg-btn-md">
                  <RotateCcw className="w-3.5 h-3.5" />Сбросить поиск
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center justify-between px-1">
              <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">
                Установленные расширения ({filteredExtensions.length})
              </span>
              <span className="text-[11.5px] text-[var(--text-tertiary)]">Выберите расширение для настройки профилей</span>
            </div>

            <div className="lg-grouped-list rounded-[16px] overflow-hidden">
              {filteredExtensions.map((ext, idx) => {
                const isSelected = selectedExtension?.id === ext.id;
                const srcBadge = extensionSourceMeta(ext.source);
                const attached = profilesByExtension.get(ext.id) ?? [];
                const isDeleting = deletingId === ext.id;
                const isBusyExt = isExtMutating(ext.id);
                return (
                  <article
                    key={ext.id}
                    onClick={() => { setSelectedExtId(ext.id); if (confirmDeleteId && confirmDeleteId !== ext.id) setConfirmDeleteId(null); }}
                    style={{ backgroundColor: isSelected ? "var(--bg-card-selected)" : undefined }}
                    className={`group relative px-4 py-3.5 hig-transition hover:bg-[var(--bg-card-hover)] cursor-pointer ${idx > 0 ? "lg-hairline-t" : ""}`}
                  >
                    {isSelected && <span className="absolute left-1 top-3 bottom-3 w-[3px] rounded-full bg-[var(--accent)]" />}
                    <div className="flex items-center justify-between gap-3.5">
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <div
                          className={`w-[38px] h-[38px] rounded-[11px] flex items-center justify-center shrink-0 hig-transition ${
                            isSelected ? "bg-[var(--accent-soft)] text-[var(--accent-text)]" : "bg-[var(--bg-segmented)] text-[var(--text-secondary)]"
                          }`}
                        >
                          <Puzzle className="w-[17px] h-[17px]" />
                        </div>
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex items-center gap-2 min-w-0">
                            <h3 className="text-[13.5px] font-semibold tracking-[-0.012em] text-[var(--text-primary)] truncate">{ext.name}</h3>
                            <span style={{ color: srcBadge.color }} className="text-[11.5px] font-medium shrink-0">· {srcBadge.label}</span>
                          </div>
                          <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)] truncate">
                            <span className="font-mono-tabular text-[var(--text-tertiary)] truncate max-w-[200px]">{ext.extension_id}</span>
                            <span className="opacity-35 shrink-0">·</span>
                            {attached.length > 0 ? (
                              <span className="inline-flex items-center gap-1 font-medium shrink-0 text-[var(--success-text)]">
                                <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
                                Подключено к {attached.length} {pluralProfileDative(attached.length)}
                              </span>
                            ) : (
                              <span className="text-[var(--text-tertiary)] shrink-0">Не подключено</span>
                            )}
                          </div>
                        </div>
                      </div>

                      <div className="shrink-0 flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                        <button type="button" onClick={() => setSelectedExtId(ext.id)} className={isSelected ? "lg-btn-tinted" : "lg-btn"}>
                          <SlidersHorizontal className="w-3 h-3" />Профили
                        </button>
                        {confirmDeleteId === ext.id ? (
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={isBusyExt}
                              onClick={async () => {
                                if (isExtMutating(ext.id)) return;
                                setDeletingId(ext.id);
                                try {
                                  const ok = await onDeleteExtension(ext);
                                  if (ok) setConfirmDeleteId((cur) => (cur === ext.id ? null : cur));
                                } finally {
                                  setDeletingId((cur) => (cur === ext.id ? null : cur));
                                }
                              }}
                              className="lg-btn-danger-solid"
                            >
                              {isDeleting ? <Loader2 className="w-3 h-3 animate-spin" /> : "Удалить"}
                            </button>
                            <button type="button" disabled={isDeleting} onClick={() => setConfirmDeleteId(null)} aria-label="Отменить удаление" className="lg-btn-icon">
                              <X className="w-3 h-3" />
                            </button>
                          </div>
                        ) : (
                          <button type="button" disabled={isBusyExt} onClick={() => setConfirmDeleteId(ext.id)} title="Удалить расширение" aria-label="Удалить расширение" className="lg-btn-icon lg-btn-icon-danger">
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {selectedExtension && (
        <aside style={{ width: 376 }} className="lg-glass-surface m-2 ml-0 rounded-[16px] shrink-0 h-[calc(100%-16px)] flex flex-col select-none animate-inspector-in overflow-hidden" aria-label="Подключение к профилям">
          <div className="lg-hairline-b px-4 pt-4 pb-3 space-y-3 shrink-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--text-tertiary)]">Подключение к профилям</span>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold tabular-nums bg-[var(--bg-segmented)] text-[var(--text-secondary)]">
                {attachedCount} / {activeProfiles.length}
              </span>
            </div>

            <div className="flex items-start gap-2.5">
              <div className="w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 mt-0.5 bg-[var(--accent-soft)] text-[var(--accent)]">
                <Puzzle className="w-[17px] h-[17px]" />
              </div>
              <div className="min-w-0 flex-1">
                <h3 className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">{selectedExtension.name}</h3>
                <div className="text-[11px] font-mono-tabular tabular-nums text-[var(--text-tertiary)] truncate mt-0.5">{selectedExtension.extension_id}</div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <button type="button" disabled={activeProfiles.length === 0 || attachedCount === activeProfiles.length || isExtMutating(selectedExtension.id)} onClick={() => void handleBatchAttach(selectedExtension, true)} className="lg-btn-tinted w-full">
                {batchBusy?.extId === selectedExtension.id && batchBusy.mode === "all" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCheck className="w-3.5 h-3.5" />}Все профили
              </button>
              <button type="button" disabled={attachedCount === 0 || isExtMutating(selectedExtension.id)} onClick={() => void handleBatchAttach(selectedExtension, false)} className="lg-btn w-full">
                {batchBusy?.extId === selectedExtension.id && batchBusy.mode === "none" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <MinusCircle className="w-3.5 h-3.5 text-[var(--text-secondary)]" />}Снять все
              </button>
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none z-10" />
              <input
                type="text"
                value={profileSearch}
                onChange={(e) => setProfileSearch(e.target.value)}
                placeholder="Фильтр профилей…"
                className="lg-search-input !h-[30px] w-full pl-8 pr-8 text-[12px]"
              />
              {profileSearch && (
                <button
                  type="button"
                  onClick={() => setProfileSearch("")}
                  aria-label="Очистить фильтр профилей"
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-full text-[var(--text-tertiary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          <div className="flex-1 overflow-y-auto mac-scroll p-3 space-y-1.5">
            {activeProfiles.length === 0 || filteredActiveProfiles.length === 0 ? (
              <div className="py-10 text-center text-[12.5px] text-[var(--text-tertiary)]">
                {activeProfiles.length === 0 ? "Активных профилей пока нет." : "Профили по фильтру не найдены."}
              </div>
            ) : (
              filteredActiveProfiles.map((profile) => {
                const rt = runtimeById[profile.id];
                const isRunning = rt?.state === "running";
                const isAttached = profile.extensions.includes(selectedExtension.id);
                const showRestartHint = isRunning && (rt?.needs_restart || restartTouched[profile.id]);
                return (
                  <div key={profile.id} style={{ borderColor: isAttached ? "var(--accent-border)" : undefined }} className="lg-card-muted rounded-[12px] px-3 py-2.5 space-y-2 hig-transition">
                    <div className="flex items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2.5 min-w-0 flex-1">
                        <ProfileAvatar name={profile.name} seed={profile.fingerprint.seed} running={isRunning} size="sm" dotRing="var(--bg-elevated)" />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-[10.5px] font-semibold font-mono-tabular text-[var(--text-tertiary)] shrink-0">{formatSerial(profile.serial, profile.custom_no)}</span>
                            <span className="text-[12.5px] font-semibold text-[var(--text-primary)] truncate">{profile.name}</span>
                          </div>
                          <div className="flex items-center gap-1.5 mt-0.5 text-[11px] text-[var(--text-tertiary)]">
                            {profile.group_name && (
                              <><span className="inline-flex items-center gap-1 truncate max-w-[120px]"><Folder className="w-2.5 h-2.5 shrink-0" /><span className="truncate">{profile.group_name}</span></span><span className="opacity-45">·</span></>
                            )}
                            <span className={isRunning ? "font-medium text-[var(--success-text)]" : "text-[var(--text-tertiary)]"}>{isRunning ? "Запущен" : "Остановлен"}</span>
                          </div>
                        </div>
                      </div>
                      <AppleSwitch
                        checked={isAttached}
                        disabled={togglingKey === `${profile.id}:${selectedExtension.id}` || isExtMutating(selectedExtension.id)}
                        ariaLabel={`Подключить ${selectedExtension.name} к ${profile.name}`}
                        onChange={(next) => void handleSwitchProfile(profile, selectedExtension, next)}
                      />
                    </div>
                    {showRestartHint && (
                      <div className="lg-tone-warning rounded-[8px] px-2.5 py-1 text-[11px] font-medium flex items-center gap-1.5">
                        <RefreshCw className="w-3 h-3 shrink-0" /><span>применится после перезапуска</span>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </aside>
      )}
    </div>
  );
}
