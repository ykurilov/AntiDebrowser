import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle,
  CheckCheck,
  Download,
  FileArchive,
  Folder,
  FolderOpen,
  Globe,
  Loader2,
  MinusCircle,
  Puzzle,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  ExtensionRecord,
  Profile,
  ProfileRuntimeView,
} from "../types";
import {
  avatarPaletteFromSeed,
  formatSerial,
  profileInitials,
} from "../utils/format";
import { AppleSwitch } from "./AppleSwitch";

interface ExtensionsWorkspaceProps {
  extensions: ExtensionRecord[];
  profiles: Profile[];
  runtimeById: Record<string, ProfileRuntimeView>;
  searchQuery: string;
  onResetSearch: () => void;
  onExtensionsChanged: () => Promise<void>;
  onDeleteExtension: (ext: ExtensionRecord) => Promise<void>;
  onToggleProfileExtension: (
    profile: Profile,
    extensionId: string,
    enabled: boolean,
  ) => Promise<void>;
  onBatchSetExtensionForProfiles: (
    extensionId: string,
    targetProfiles: Profile[],
    enabled: boolean,
  ) => Promise<void>;
  onNotify: (
    kind: "success" | "error" | "warning" | "info",
    title: string,
    description?: string,
  ) => void;
}

export function extensionSourceMeta(source: string): {
  label: string;
  bg: string;
  color: string;
} {
  const lower = source.trim().toLowerCase();
  if (lower.startsWith("webstore:")) {
    return {
      label: "Web Store",
      bg: "var(--accent-soft)",
      color: "var(--accent)",
    };
  }
  if (lower.startsWith("crx:") || lower.endsWith(".crx")) {
    return {
      label: "CRX",
      bg: "var(--success-soft)",
      color: "var(--success-text)",
    };
  }
  if (
    lower.startsWith("zip:") ||
    lower.startsWith("archive:") ||
    lower.endsWith(".zip")
  ) {
    return {
      label: "ZIP",
      bg: "var(--bg-segmented)",
      color: "var(--text-secondary)",
    };
  }
  if (lower.startsWith("builtin:")) {
    return {
      label: "Встроенное",
      bg: "var(--bg-segmented)",
      color: "var(--text-secondary)",
    };
  }
  return {
    label: "Папка",
    bg: "var(--bg-segmented)",
    color: "var(--text-secondary)",
  };
}

function pluralProfileDative(count: number): string {
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 === 1 && mod100 !== 11) return "профилю";
  return "профилям";
}

export function ExtensionsWorkspace({
  extensions,
  profiles,
  runtimeById,
  searchQuery,
  onResetSearch,
  onExtensionsChanged,
  onDeleteExtension,
  onToggleProfileExtension,
  onBatchSetExtensionForProfiles,
  onNotify,
}: ExtensionsWorkspaceProps) {
  const [webstoreInput, setWebstoreInput] = useState("");
  const [installingWebstore, setInstallingWebstore] = useState(false);
  const [installingLocal, setInstallingLocal] = useState<
    "archive" | "dir" | null
  >(null);
  const [webstoreError, setWebstoreError] = useState<string | null>(null);

  const [selectedExtId, setSelectedExtId] = useState<string | null>(
    () => extensions[0]?.id ?? null,
  );
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const [profileSearch, setProfileSearch] = useState("");
  const [togglingKey, setTogglingKey] = useState<string | null>(null);
  const [batchBusy, setBatchBusy] = useState<"all" | "none" | null>(null);
  const [restartTouchedProfileIds, setRestartTouchedProfileIds] = useState<
    Record<string, boolean>
  >({});

  const activeProfiles = useMemo(
    () => profiles.filter((p) => p.trashed_at === 0),
    [profiles],
  );

  const filteredExtensions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return extensions;
    return extensions.filter(
      (ext) =>
        ext.name.toLowerCase().includes(q) ||
        ext.extension_id.toLowerCase().includes(q) ||
        ext.source.toLowerCase().includes(q),
    );
  }, [extensions, searchQuery]);

  // Keep selected extension valid (auto-select first available extension)
  useEffect(() => {
    if (extensions.length === 0) {
      setSelectedExtId(null);
      return;
    }
    if (!selectedExtId || !extensions.some((e) => e.id === selectedExtId)) {
      setSelectedExtId(filteredExtensions[0]?.id ?? extensions[0]?.id ?? null);
    }
  }, [extensions, filteredExtensions, selectedExtId]);

  const selectedExtension = useMemo(
    () => extensions.find((e) => e.id === selectedExtId) ?? null,
    [extensions, selectedExtId],
  );

  // Map extension.id -> active profiles having it enabled
  const profilesByExtension = useMemo(() => {
    const map = new Map<string, Profile[]>();
    for (const ext of extensions) {
      map.set(ext.id, []);
    }
    for (const profile of activeProfiles) {
      for (const extId of profile.extensions) {
        const list = map.get(extId);
        if (list) list.push(profile);
      }
    }
    return map;
  }, [extensions, activeProfiles]);

  const filteredActiveProfiles = useMemo(() => {
    const q = profileSearch.trim().toLowerCase();
    if (!q) return activeProfiles;
    return activeProfiles.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.group_name.toLowerCase().includes(q) ||
        String(p.serial).includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [activeProfiles, profileSearch]);

  const isBusyInstalling = installingWebstore || installingLocal !== null;

  const handleInstallWebstore = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = webstoreInput.trim();
    if (!trimmed || isBusyInstalling) return;

    setInstallingWebstore(true);
    setWebstoreError(null);
    try {
      const installed = await api.installExtensionFromWebstore(trimmed);
      setWebstoreInput("");
      await onExtensionsChanged();
      setSelectedExtId(installed.id);
      onNotify("success", "Расширение установлено из Web Store", installed.name);
    } catch (err) {
      const msg = formatError(err);
      setWebstoreError(msg);
      onNotify("error", "Ошибка установки из Chrome Web Store", msg);
    } finally {
      setInstallingWebstore(false);
    }
  };

  const handleInstallLocal = async (directory: boolean) => {
    if (isBusyInstalling) return;
    const picked = await api.pickFile({
      title: directory
        ? "Выберите распакованную папку расширения"
        : "Выберите архив расширения (.zip или .crx)",
      directory,
      extensions: directory ? undefined : ["zip", "crx"],
    });
    if (!picked) return;

    setInstallingLocal(directory ? "dir" : "archive");
    setWebstoreError(null);
    try {
      const installed = await api.installExtension(picked);
      await onExtensionsChanged();
      setSelectedExtId(installed.id);
      onNotify("success", "Расширение установлено", installed.name);
    } catch (err) {
      const msg = formatError(err);
      setWebstoreError(msg);
      onNotify("error", "Ошибка установки расширения", msg);
    } finally {
      setInstallingLocal(null);
    }
  };

  const handleConfirmDelete = async (ext: ExtensionRecord) => {
    setDeletingId(ext.id);
    try {
      await onDeleteExtension(ext);
      setConfirmDeleteId(null);
    } finally {
      setDeletingId(null);
    }
  };

  const handleSwitchProfile = async (
    profile: Profile,
    ext: ExtensionRecord,
    nextEnabled: boolean,
  ) => {
    const key = `${profile.id}:${ext.id}`;
    setTogglingKey(key);
    try {
      await onToggleProfileExtension(profile, ext.id, nextEnabled);
      if (runtimeById[profile.id]?.state === "running") {
        setRestartTouchedProfileIds((prev) => ({ ...prev, [profile.id]: true }));
      }
    } finally {
      setTogglingKey((prev) => (prev === key ? null : prev));
    }
  };

  const handleBatchAttach = async (ext: ExtensionRecord, enabled: boolean) => {
    const targets = activeProfiles.filter((p) => {
      const has = p.extensions.includes(ext.id);
      return enabled ? !has : has;
    });
    if (targets.length === 0) return;

    setBatchBusy(enabled ? "all" : "none");
    try {
      await onBatchSetExtensionForProfiles(ext.id, targets, enabled);
      const runningTouched: Record<string, boolean> = {};
      for (const p of targets) {
        if (runtimeById[p.id]?.state === "running") {
          runningTouched[p.id] = true;
        }
      }
      if (Object.keys(runningTouched).length > 0) {
        setRestartTouchedProfileIds((prev) => ({ ...prev, ...runningTouched }));
      }
    } finally {
      setBatchBusy(null);
    }
  };

  const selectedAttachedCount = selectedExtension
    ? (profilesByExtension.get(selectedExtension.id)?.length ?? 0)
    : 0;

  return (
    <div className="flex-1 min-h-0 flex overflow-hidden">
      {/* Left Pane: Install Card + Installed Extensions List */}
      <div className="flex-1 min-w-0 h-full overflow-y-auto mac-scroll px-5 pb-5 pt-1 space-y-4">
        {/* Top Install Card */}
        <section
          className="lg-grouped-list rounded-[16px] p-4 space-y-3"
          aria-label="Установка расширений"
        >
          <div className="flex items-start gap-3">
            <div
              style={{
                backgroundColor: "var(--accent-soft)",
                color: "var(--accent)",
              }}
              className="w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 mt-0.5"
            >
              <Globe className="w-[18px] h-[18px]" />
            </div>
            <div className="min-w-0 flex-1">
              <h2 className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                Установить расширение
              </h2>
              <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                Вставьте ссылку из Chrome Web Store или 32-символьный ID — CRX скачается и проверится автоматически.
              </p>
            </div>
          </div>

          <form
            onSubmit={(e) => void handleInstallWebstore(e)}
            className="flex items-center gap-2"
          >
            <input
              type="text"
              value={webstoreInput}
              disabled={isBusyInstalling}
              onChange={(e) => {
                setWebstoreInput(e.target.value);
                if (webstoreError) setWebstoreError(null);
              }}
              placeholder="Ссылка из Chrome Web Store или 32-символьный ID"
              className="hig-input flex-1 min-w-0 rounded-[10px] px-3 py-2 text-[12.5px] font-mono-tabular"
            />
            <button
              type="submit"
              disabled={!webstoreInput.trim() || isBusyInstalling}
              className="lg-btn-primary lg-btn-md shrink-0"
            >
              {installingWebstore ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  Установка…
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  Установить
                </>
              )}
            </button>
          </form>

          {webstoreError && (
            <div
              style={{
                backgroundColor: "var(--danger-soft)",
                border: "1px solid var(--danger-border)",
                color: "var(--danger-text)",
              }}
              className="rounded-[10px] px-3 py-2 text-[12px] flex items-start gap-2 leading-snug"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{webstoreError}</span>
            </div>
          )}

          <div
            style={{ borderTop: "1px solid var(--border-hairline)" }}
            className="pt-3 flex items-center flex-wrap gap-2"
          >
            <span className="text-[11.5px] font-medium text-[var(--text-tertiary)] mr-1">
              Локально:
            </span>
            <button
              type="button"
              disabled={isBusyInstalling}
              onClick={() => void handleInstallLocal(false)}
              className="lg-btn"
            >
              {installingLocal === "archive" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" />
              ) : (
                <FileArchive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
              )}
              Добавить .zip / .crx
            </button>
            <button
              type="button"
              disabled={isBusyInstalling}
              onClick={() => void handleInstallLocal(true)}
              className="lg-btn"
            >
              {installingLocal === "dir" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" />
              ) : (
                <FolderOpen className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
              )}
              Добавить папку
            </button>
          </div>
        </section>

        {/* Extensions List */}
        {extensions.length === 0 ? (
          <div className="py-12 flex items-center justify-center">
            <div className="max-w-sm text-center animate-fade-in">
              <div
                style={{
                  backgroundColor: "var(--bg-card)",
                  border: "1px solid var(--border-hairline)",
                  boxShadow: "var(--shadow-card)",
                }}
                className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center mb-4"
              >
                <Puzzle
                  className="w-6 h-6"
                  style={{ color: "var(--accent)" }}
                />
              </div>
              <h3 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                Расширений пока нет
              </h3>
              <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                Установите расширение по ссылке из Chrome Web Store или добавьте локальный архив выше, а затем подключите к нужным профилям.
              </p>
            </div>
          </div>
        ) : filteredExtensions.length === 0 ? (
          <div className="py-12 flex items-center justify-center">
            <div className="max-w-sm text-center animate-fade-in">
              <div
                style={{
                  backgroundColor: "var(--bg-card)",
                  border: "1px solid var(--border-hairline)",
                  boxShadow: "var(--shadow-card)",
                }}
                className="w-12 h-12 mx-auto rounded-2xl flex items-center justify-center mb-3"
              >
                <Search className="w-5 h-5 text-[var(--text-tertiary)]" />
              </div>
              <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
                Расширения не найдены
              </h3>
              <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
                По запросу «{searchQuery}» ничего не найдено.
              </p>
              <button
                type="button"
                onClick={onResetSearch}
                className="mt-4 lg-btn lg-btn-md"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Сбросить поиск
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center justify-between px-1">
              <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">
                Установленные расширения ({filteredExtensions.length})
              </span>
              <span className="text-[11.5px] text-[var(--text-tertiary)]">
                Выберите расширение для настройки профилей
              </span>
            </div>

            <div className="lg-grouped-list rounded-[16px] overflow-hidden">
              {filteredExtensions.map((ext, idx) => {
                const isSelected = selectedExtension?.id === ext.id;
                const srcBadge = extensionSourceMeta(ext.source);
                const attached = profilesByExtension.get(ext.id) ?? [];
                const isConfirming = confirmDeleteId === ext.id;
                const isDeleting = deletingId === ext.id;

                return (
                  <article
                    key={ext.id}
                    onClick={() => {
                      setSelectedExtId(ext.id);
                      if (confirmDeleteId && confirmDeleteId !== ext.id) {
                        setConfirmDeleteId(null);
                      }
                    }}
                    style={{
                      borderTop:
                        idx > 0 ? "1px solid var(--border-hairline)" : undefined,
                      backgroundColor: isSelected
                        ? "var(--bg-card-selected)"
                        : undefined,
                    }}
                    className="group relative px-4 py-3.5 hig-transition hover:bg-[var(--bg-card-hover)] cursor-pointer"
                  >
                    {isSelected && (
                      <span
                        style={{ backgroundColor: "var(--accent)" }}
                        className="absolute left-1 top-3 bottom-3 w-[3px] rounded-full"
                      />
                    )}
                    <div className="flex items-center justify-between gap-3.5">
                      {/* Left: Icon + Clean 2-Line Meta */}
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <div
                          style={{
                            backgroundColor: isSelected
                              ? "var(--accent-soft)"
                              : "var(--bg-segmented)",
                            color: isSelected
                              ? "var(--accent-text)"
                              : "var(--text-secondary)",
                          }}
                          className="w-[38px] h-[38px] rounded-[11px] flex items-center justify-center shrink-0 hig-transition"
                        >
                          <Puzzle className="w-[17px] h-[17px]" />
                        </div>

                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex items-center gap-2 min-w-0">
                            <h3 className="text-[13.5px] font-semibold tracking-[-0.012em] text-[var(--text-primary)] truncate">
                              {ext.name}
                            </h3>
                            <span
                              style={{ color: srcBadge.color }}
                              className="text-[11.5px] font-medium shrink-0"
                            >
                              · {srcBadge.label}
                            </span>
                          </div>

                          <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)] truncate">
                            <span className="font-mono-tabular text-[var(--text-tertiary)] truncate max-w-[200px]">
                              {ext.extension_id}
                            </span>
                            <span className="opacity-35 shrink-0">·</span>
                            {attached.length > 0 ? (
                              <span
                                style={{ color: "var(--success-text)" }}
                                className="inline-flex items-center gap-1 font-medium shrink-0"
                              >
                                <span
                                  className="w-1.5 h-1.5 rounded-full"
                                  style={{ backgroundColor: "var(--success)" }}
                                />
                                Подключено к {attached.length}{" "}
                                {pluralProfileDative(attached.length)}
                              </span>
                            ) : (
                              <span className="text-[var(--text-tertiary)] shrink-0">
                                Не подключено
                              </span>
                            )}
                          </div>
                        </div>
                      </div>

                      {/* Right: Unified 28px Liquid Glass Actions */}
                      <div
                        className="shrink-0 flex items-center gap-1.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedExtId(ext.id)}
                          className={isSelected ? "lg-btn-tinted" : "lg-btn"}
                        >
                          <SlidersHorizontal className="w-3 h-3" />
                          Профили
                        </button>

                        {isConfirming ? (
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={isDeleting}
                              onClick={() => void handleConfirmDelete(ext)}
                              className="lg-btn-danger-solid"
                            >
                              {isDeleting ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                "Удалить"
                              )}
                            </button>
                            <button
                              type="button"
                              disabled={isDeleting}
                              onClick={() => setConfirmDeleteId(null)}
                              aria-label="Отменить удаление"
                              className="lg-btn-icon"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(ext.id)}
                            title="Удалить расширение"
                            aria-label="Удалить расширение"
                            className="lg-btn-icon lg-btn-icon-danger"
                          >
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

      {/* Right Pane: Floating Glass Panel — Attach to Profiles */}
      {selectedExtension && (
        <aside
          style={{ width: 376 }}
          className="lg-glass-surface m-2 ml-0 rounded-[16px] shrink-0 h-[calc(100%-16px)] flex flex-col select-none animate-inspector-in overflow-hidden"
          aria-label="Подключение к профилям"
        >
          {/* Panel Header */}
          <div
            style={{ borderBottom: "1px solid var(--border-hairline)" }}
            className="px-4 pt-4 pb-3 space-y-3 shrink-0"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--text-tertiary)]">
                Подключение к профилям
              </span>
              <span
                style={{
                  backgroundColor: "var(--bg-segmented)",
                  color: "var(--text-secondary)",
                }}
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold tabular-nums"
              >
                {selectedAttachedCount} / {activeProfiles.length}
              </span>
            </div>

            <div className="flex items-start gap-2.5">
              <div
                style={{
                  backgroundColor: "var(--accent-soft)",
                  color: "var(--accent)",
                }}
                className="w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 mt-0.5"
              >
                <Puzzle className="w-[17px] h-[17px]" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5">
                  <h3 className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
                    {selectedExtension.name}
                  </h3>
                </div>
                <div className="text-[11px] font-mono-tabular tabular-nums text-[var(--text-tertiary)] truncate mt-0.5">
                  {selectedExtension.extension_id}
                </div>
              </div>
            </div>

            {/* Bulk Actions: All Profiles / Clear All */}
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={
                  activeProfiles.length === 0 ||
                  selectedAttachedCount === activeProfiles.length ||
                  batchBusy !== null
                }
                onClick={() => void handleBatchAttach(selectedExtension, true)}
                className="lg-btn-tinted w-full"
              >
                {batchBusy === "all" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <CheckCheck className="w-3.5 h-3.5" />
                )}
                Все профили
              </button>
              <button
                type="button"
                disabled={selectedAttachedCount === 0 || batchBusy !== null}
                onClick={() => void handleBatchAttach(selectedExtension, false)}
                className="lg-btn w-full"
              >
                {batchBusy === "none" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <MinusCircle className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                )}
                Снять все
              </button>
            </div>

            {/* Profile Filter Input */}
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

          {/* Scrollable Active Profiles List */}
          <div className="flex-1 overflow-y-auto mac-scroll p-3 space-y-1.5">
            {activeProfiles.length === 0 ? (
              <div className="py-10 text-center text-[12.5px] text-[var(--text-tertiary)]">
                Активных профилей пока нет.
              </div>
            ) : filteredActiveProfiles.length === 0 ? (
              <div className="py-10 text-center text-[12.5px] text-[var(--text-tertiary)]">
                Профили по фильтру не найдены.
              </div>
            ) : (
              filteredActiveProfiles.map((profile) => {
                const rt = runtimeById[profile.id];
                const isRunning = rt?.state === "running";
                const isAttached = profile.extensions.includes(
                  selectedExtension.id,
                );
                const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
                const switchKey = `${profile.id}:${selectedExtension.id}`;
                const isRowBusy =
                  togglingKey === switchKey || batchBusy !== null;
                const showRestartHint =
                  isRunning &&
                  (rt?.needs_restart || restartTouchedProfileIds[profile.id]);

                return (
                  <div
                    key={profile.id}
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: `1px solid ${
                        isAttached
                          ? "var(--accent-border)"
                          : "var(--border-hairline)"
                      }`,
                    }}
                    className="rounded-[12px] px-3 py-2.5 space-y-2 hig-transition"
                  >
                    <div className="flex items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2.5 min-w-0 flex-1">
                        <div className="relative shrink-0">
                          <div
                            style={{
                              background: `linear-gradient(135deg, ${palette.from}, ${palette.to})`,
                              boxShadow: isRunning
                                ? "var(--running-glow)"
                                : undefined,
                            }}
                            className="w-8 h-8 rounded-[9px] flex items-center justify-center text-[11px] font-bold text-white"
                          >
                            {profileInitials(profile.name)}
                          </div>
                          {isRunning && (
                            <span
                              style={{
                                backgroundColor: "var(--success)",
                                boxShadow: "0 0 0 2px var(--bg-elevated)",
                              }}
                              className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full"
                              title="Запущен"
                            />
                          )}
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-[10.5px] font-semibold font-mono-tabular text-[var(--text-tertiary)] shrink-0">
                              {formatSerial(profile.serial, profile.custom_no)}
                            </span>
                            <span className="text-[12.5px] font-semibold text-[var(--text-primary)] truncate">
                              {profile.name}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 mt-0.5 text-[11px] text-[var(--text-tertiary)]">
                            {profile.group_name && (
                              <span className="inline-flex items-center gap-1 truncate max-w-[120px]">
                                <Folder className="w-2.5 h-2.5 shrink-0" />
                                <span className="truncate">
                                  {profile.group_name}
                                </span>
                              </span>
                            )}
                            {profile.group_name && (
                              <span className="opacity-45">·</span>
                            )}
                            <span
                              style={{
                                color: isRunning
                                  ? "var(--success-text)"
                                  : "var(--text-tertiary)",
                              }}
                              className={isRunning ? "font-medium" : undefined}
                            >
                              {isRunning ? "Запущен" : "Остановлен"}
                            </span>
                          </div>
                        </div>
                      </div>

                      <AppleSwitch
                        checked={isAttached}
                        disabled={isRowBusy}
                        ariaLabel={`Подключить ${selectedExtension.name} к ${profile.name}`}
                        onChange={(next) =>
                          void handleSwitchProfile(
                            profile,
                            selectedExtension,
                            next,
                          )
                        }
                      />
                    </div>

                    {showRestartHint && (
                      <div
                        style={{
                          backgroundColor: "var(--warning-soft)",
                          border: "1px solid var(--warning-border)",
                          color: "var(--warning-text)",
                        }}
                        className="rounded-[8px] px-2.5 py-1 text-[11px] font-medium flex items-center gap-1.5"
                      >
                        <RefreshCw className="w-3 h-3 shrink-0" />
                        <span>применится после перезапуска</span>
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
