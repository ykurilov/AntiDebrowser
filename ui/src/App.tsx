import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { api, formatError, isTauriRuntime } from "./api/client";
import { CloneProfileModal } from "./components/CloneProfileModal";
import { ExtensionsWorkspace } from "./components/ExtensionsWorkspace";
import { ProfileFormModal } from "./components/ProfileFormModal";
import { ProfileList } from "./components/ProfileList";
import { SettingsModal } from "./components/SettingsModal";
import { Sidebar } from "./components/Sidebar";
import { ToastStack } from "./components/Toast";
import { Toolbar } from "./components/Toolbar";
import type * as T from "./types";
import { proxiesEqual } from "./utils/proxy";

const DEFAULT_SETTINGS: T.AppSettings = {
  theme: "system", active_runtime_id: null, custom_chromium_path: null,
  auto_start_keep_open: true, default_webrtc_policy: "disable_non_proxied_udp",
  data_dir: "", default_agent_profile_id: null,
  pacing: { default_mode: "normal", domain_rules: [{ domain: "suno.com", mode: "careful" }] },
};

const FOCUS_SYNC_THROTTLE_MS = 2000;
const SECTION_TITLES: Record<T.NavSection, string> = {
  all: "Все профили", running: "Запущенные", keep_open: "Постоянные", extensions: "Расширения", trash: "Корзина",
};

const makeView = (
  profile_id: string, state: T.ProfileRuntimeView["state"], prev?: T.ProfileRuntimeView, error: string | null = null,
): T.ProfileRuntimeView => {
  const keepPorts = state === "starting" || state === "stopping";
  return {
    profile_id, state, pid: keepPorts ? (prev?.pid ?? null) : null, debug_port: keepPorts ? (prev?.debug_port ?? null) : null,
    relay_port: keepPorts ? (prev?.relay_port ?? null) : null, needs_restart: false,
    keep_open: prev?.keep_open ?? false, started_at: keepPorts ? (prev?.started_at ?? null) : null, error,
  };
};

const toggleExt = (list: string[], id: string, on: boolean) =>
  on ? (list.includes(id) ? list : [...list, id]) : list.filter((x) => x !== id);

export function App() {
  const [loading, setLoading] = useState(true);
  const [profiles, setProfiles] = useState<T.Profile[]>([]);
  const [groups, setGroups] = useState<T.GroupRecord[]>([]);
  const [extensions, setExtensions] = useState<T.ExtensionRecord[]>([]);
  const [runtimes, setRuntimes] = useState<T.RuntimeInfo[]>([]);
  const [runtimeById, setRuntimeById] = useState<Record<string, T.ProfileRuntimeView>>({});
  const [settings, setSettings] = useState<T.AppSettings>(DEFAULT_SETTINGS);

  const [activeSection, setActiveSection] = useState<T.NavSection>("all");
  const [selectedGroup, setSelectedGroup] = useState<string | null>(null);
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [viewMode, setViewMode] = useState<T.ViewMode>("cards");

  const [createOpen, setCreateOpen] = useState(false);
  const [editingProfileId, setEditingProfileId] = useState<string | null>(null);
  const [cloneTarget, setCloneTarget] = useState<T.Profile | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<T.SettingsTab>("runtime");
  const [downloadProgress, setDownloadProgress] = useState<T.RuntimeDownloadProgress | null>(null);
  const [downloadingKind, setDownloadingKind] = useState<"patched" | "cft" | null>(null);
  const [toasts, setToasts] = useState<T.ToastMessage[]>([]);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const downloadClearTimerRef = useRef<number | null>(null);
  const profilesRef = useRef<T.Profile[]>([]);
  profilesRef.current = profiles;
  const runtimeClockRef = useRef(0);
  const runtimeTouchedAtRef = useRef<Record<string, number>>({});
  const bootstrappedRef = useRef(false);
  const lastSyncRef = useRef(0);
  const syncEpochRef = useRef(0);
  const pendingSettingsSavesRef = useRef(0);
  const extensionQueueRef = useRef<Map<string, Promise<unknown>>>(new Map());
  const settingsQueueRef = useRef<Promise<unknown>>(Promise.resolve());

  const bumpSyncEpoch = useCallback(() => {
    syncEpochRef.current += 1;
    return syncEpochRef.current;
  }, []);

  const notify = useCallback((kind: T.ToastMessage["kind"], title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, kind, title, description }]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 4200);
  }, []);

  const dismissToast = useCallback((id: string) => setToasts((prev) => prev.filter((t) => t.id !== id)), []);

  const runAction = useCallback(async (errTitle: string, fn: () => Promise<void>): Promise<boolean> => {
    try {
      await fn();
      return true;
    } catch (err) {
      notify("error", errTitle, formatError(err));
      return false;
    }
  }, [notify]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark = settings.theme === "dark" || (settings.theme === "system" && mq.matches);
      document.documentElement.classList.toggle("theme-dark", dark);
      document.documentElement.classList.toggle("theme-light", !dark);
    };
    apply();
    if (settings.theme !== "system") return;
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [settings.theme]);

  const touchRuntime = useCallback((profileId: string) => {
    const stamp = ++runtimeClockRef.current;
    runtimeTouchedAtRef.current[profileId] = stamp;
    return stamp;
  }, []);

  const applyRuntimeSnapshot = useCallback((views: T.ProfileRuntimeView[], requestedAt: number) => {
    setRuntimeById((prev) => {
      const next: Record<string, T.ProfileRuntimeView> = Object.fromEntries(views.map((v) => [v.profile_id, v]));
      for (const [id, view] of Object.entries(prev)) {
        if ((runtimeTouchedAtRef.current[id] ?? 0) > requestedAt || (!next[id] && view.state === "error")) next[id] = view;
      }
      return next;
    });
  }, []);

  useEffect(() => {
    const bootEpoch = ++syncEpochRef.current;
    const requestedAt = ++runtimeClockRef.current;
    void api.getBootstrap()
      .then((d) => {
        bootstrappedRef.current = true;
        if (syncEpochRef.current !== bootEpoch) return;
        setProfiles(d.profiles); setGroups(d.groups); setExtensions(d.extensions);
        setRuntimes(d.runtimes); setSettings(d.settings);
        applyRuntimeSnapshot(d.runtime_views, requestedAt);
      })
      .catch((err) => notify("error", "Ошибка загрузки данных", formatError(err)))
      .finally(() => setLoading(false));
  }, [notify, applyRuntimeSnapshot]);

  const syncFromBackend = useCallback(async () => {
    if (!bootstrappedRef.current) return;
    lastSyncRef.current = Date.now();
    const syncEpoch = ++syncEpochRef.current;
    const requestedAt = ++runtimeClockRef.current;
    try {
      const [p, g, v, s] = await Promise.all([api.listProfiles({ include_trashed: true }), api.listGroups(), api.getRuntimeViews(), api.getSettings()]);
      if (syncEpochRef.current !== syncEpoch) return;
      applyRuntimeSnapshot(v, requestedAt);
      setProfiles(p);
      setGroups(g);
      if (pendingSettingsSavesRef.current === 0) setSettings(s);
    } catch { /* Harmless background refresh */ }
  }, [applyRuntimeSnapshot]);

  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];
    const register = (sub: Promise<() => void>) => { void sub.then((fn) => (disposed ? fn() : unlisteners.push(fn))).catch(() => {}); };

    register(api.onProfileStatus((v) => { touchRuntime(v.profile_id); setRuntimeById((p) => ({ ...p, [v.profile_id]: v })); }));
    register(api.onRuntimeDownloadProgress((p) => {
      if (downloadClearTimerRef.current !== null) {
        window.clearTimeout(downloadClearTimerRef.current);
        downloadClearTimerRef.current = null;
      }
      setDownloadProgress(p);
      if (p.stage === "ready" || p.stage === "Готово") {
        downloadClearTimerRef.current = window.setTimeout(() => {
          downloadClearTimerRef.current = null;
          setDownloadProgress(null);
        }, 1600);
      }
    }));
    register(api.onProfilesChanged(() => void syncFromBackend()));

    const onFocus = () => { if (Date.now() - lastSyncRef.current >= FOCUS_SYNC_THROTTLE_MS) void syncFromBackend(); };
    window.addEventListener("focus", onFocus);
    return () => {
      disposed = true;
      if (downloadClearTimerRef.current !== null) {
        window.clearTimeout(downloadClearTimerRef.current);
        downloadClearTimerRef.current = null;
      }
      window.removeEventListener("focus", onFocus);
      unlisteners.forEach((fn) => fn());
    };
  }, [touchRuntime, syncFromBackend]);

  useEffect(() => {
    const anyModalOpen = Boolean(createOpen || editingProfileId || cloneTarget || settingsOpen);
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        if (anyModalOpen) return;
        e.preventDefault(); searchInputRef.current?.focus(); searchInputRef.current?.select();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "n") {
        if (anyModalOpen || loading || !bootstrappedRef.current) return;
        e.preventDefault(); setEditingProfileId(null); setCreateOpen(true);
      } else if (e.key === "Escape") {
        if (createOpen || editingProfileId || cloneTarget) return;
        if (settingsOpen) setSettingsOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [createOpen, editingProfileId, cloneTarget, settingsOpen, loading]);

  const activeProfiles = useMemo(() => profiles.filter((p) => p.trashed_at === 0), [profiles]);
  const trashedProfiles = useMemo(() => profiles.filter((p) => p.trashed_at > 0), [profiles]);

  const counts = useMemo(() => ({
    all: activeProfiles.length,
    running: activeProfiles.filter((p) => runtimeById[p.id]?.state === "running").length,
    keepOpen: activeProfiles.filter((p) => p.keep_open).length,
    extensions: extensions.length,
    trash: trashedProfiles.length,
  }), [activeProfiles, trashedProfiles.length, runtimeById, extensions.length]);

  const groupCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const p of activeProfiles) if (p.group_name) map[p.group_name] = (map[p.group_name] ?? 0) + 1;
    return map;
  }, [activeProfiles]);

  const tags = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of activeProfiles) for (const t of p.tags) map.set(t, (map.get(t) ?? 0) + 1);
    return Array.from(map, ([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  }, [activeProfiles]);

  const filteredProfiles = useMemo(() => {
    const base = activeSection === "trash" ? trashedProfiles : activeProfiles;
    const q = searchQuery.trim().toLowerCase();
    return base.filter((p) => {
      if (activeSection === "running" && runtimeById[p.id]?.state !== "running") return false;
      if (activeSection === "keep_open" && !p.keep_open) return false;
      if (selectedGroup && p.group_name !== selectedGroup) return false;
      if (selectedTag && !p.tags.includes(selectedTag)) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) || p.notes.toLowerCase().includes(q) || p.group_name.toLowerCase().includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q)) || (p.proxy?.host.toLowerCase().includes(q) ?? false) ||
        (p.last_proxy_check?.exit_ip?.toLowerCase().includes(q) ?? false) || String(p.serial).includes(q)
      );
    });
  }, [activeSection, activeProfiles, trashedProfiles, runtimeById, selectedGroup, selectedTag, searchQuery]);

  const filteredExtensionsCount = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return q ? extensions.filter((e) => e.name.toLowerCase().includes(q) || e.extension_id.toLowerCase().includes(q) || e.source.toLowerCase().includes(q)).length : extensions.length;
  }, [extensions, searchQuery]);

  const isExtensionsView = activeSection === "extensions";
  const editingProfile = useMemo(() => (editingProfileId ? (profiles.find((p) => p.id === editingProfileId) ?? null) : null), [profiles, editingProfileId]);
  const activeRuntime = useMemo(() => runtimes.find((r) => r.id === settings.active_runtime_id) ?? runtimes.find((r) => r.installed) ?? runtimes[0] ?? null, [runtimes, settings.active_runtime_id]);

  const toolbarTitle = isExtensionsView ? "Расширения" : selectedGroup || (selectedTag ? `#${selectedTag}` : SECTION_TITLES[activeSection]);
  const toolbarSubtitle = isExtensionsView
    ? "установка и подключение к профилям"
    : selectedGroup && selectedTag ? `тег #${selectedTag}`
    : activeSection === "running" ? "активные процессы Chromium"
    : activeSection === "keep_open" ? "автозапуск и защита от закрытия"
    : activeSection === "trash" ? "cookies сохранены до очистки"
    : undefined;

  const handleSaveSettings = useCallback(async (patch: Partial<T.AppSettings>): Promise<boolean> => {
    bumpSyncEpoch();
    pendingSettingsSavesRef.current += 1;
    setSettings((cur) => ({ ...cur, ...patch }));
    const task = settingsQueueRef.current.then(async () => {
      try {
        const saved = await api.patchSettings(patch);
        bumpSyncEpoch();
        setSettings(saved);
        return true;
      } catch (err) {
        const fresh = await api.getSettings().catch(() => null);
        if (fresh) {
          bumpSyncEpoch();
          setSettings(fresh);
        }
        throw err;
      }
    });
    settingsQueueRef.current = task.catch(() => {});
    try {
      return await task;
    } catch (err) {
      notify("error", "Не удалось сохранить настройки", formatError(err));
      return false;
    } finally {
      pendingSettingsSavesRef.current -= 1;
    }
  }, [bumpSyncEpoch, notify]);

  const handleSetCustomChromiumPath = useCallback(async (path: string | null): Promise<T.RuntimeInfo | null> => {
    bumpSyncEpoch();
    pendingSettingsSavesRef.current += 1;
    const task = settingsQueueRef.current.then(async () => {
      const info = await api.setCustomChromiumPath(path);
      const [freshSettings, freshRuntimes] = await Promise.all([api.getSettings(), api.listRuntimes()]);
      bumpSyncEpoch();
      setSettings(freshSettings);
      setRuntimes(freshRuntimes);
      return info;
    });
    settingsQueueRef.current = task.catch(() => {});
    try {
      return await task;
    } finally {
      pendingSettingsSavesRef.current -= 1;
    }
  }, [bumpSyncEpoch]);

  const handleDownloadRuntime = useCallback(async (kind: "patched" | "cft") => {
    if (downloadClearTimerRef.current !== null) {
      window.clearTimeout(downloadClearTimerRef.current);
      downloadClearTimerRef.current = null;
    }
    setDownloadingKind(kind);
    try {
      const installed = kind === "patched" ? await api.downloadPatchedChromiumRuntime() : await api.downloadCftRuntime();
      setRuntimes(await api.listRuntimes());
      await handleSaveSettings({ active_runtime_id: installed.id });
      notify(
        "success",
        kind === "patched" ? "Patched Chromium 155 установлен" : "Chrome for Testing установлен",
        `${installed.name} (${installed.version})`,
      );
    } catch (err) {
      if (downloadClearTimerRef.current !== null) {
        window.clearTimeout(downloadClearTimerRef.current);
        downloadClearTimerRef.current = null;
      }
      setDownloadProgress(null);
      notify(
        "error",
        kind === "patched" ? "Ошибка скачивания Patched Chromium 155" : "Ошибка скачивания Chromium",
        formatError(err),
      );
    } finally {
      setDownloadingKind(null);
    }
  }, [handleSaveSettings, notify]);

  const handleSetDefaultAgentProfile = useCallback(async (id: string | null) => {
    bumpSyncEpoch();
    pendingSettingsSavesRef.current += 1;
    const task = settingsQueueRef.current.then(async () => {
      const saved = await api.patchSettings({ default_agent_profile_id: id });
      bumpSyncEpoch();
      setSettings(saved);
    });
    settingsQueueRef.current = task.catch(() => {});
    try {
      await task;
    } finally {
      pendingSettingsSavesRef.current -= 1;
    }
  }, [bumpSyncEpoch]);

  const handleCreateProfile = useCallback(async (input: T.ProfileCreateInput): Promise<T.Profile> => {
    bumpSyncEpoch();
    const raw = await api.createProfile(input);
    const created = input.last_proxy_check && !raw.last_proxy_check ? { ...raw, last_proxy_check: input.last_proxy_check } : raw;
    bumpSyncEpoch();
    setProfiles((prev) => [created, ...prev]);
    if (activeSection === "trash" || activeSection === "extensions") setActiveSection("all");
    notify("success", "Профиль создан", created.name);
    return created;
  }, [activeSection, bumpSyncEpoch, notify]);

  const handleEditProfileSave = useCallback(async (
    profileId: string, patch: T.ProfileUpdateInput, meta: { personaChanged: boolean; checkedProxyResult?: T.ProxyCheckResult | null },
  ) => {
    bumpSyncEpoch();
    const updated = await api.updateProfile(profileId, patch);
    const merged = meta.checkedProxyResult !== undefined ? { ...updated, last_proxy_check: meta.checkedProxyResult } : updated;
    bumpSyncEpoch();
    setProfiles((prev) => prev.map((p) => (p.id === profileId ? merged : p)));
    if (merged.block_agent_access) setSettings((prev) => (prev.default_agent_profile_id === profileId ? { ...prev, default_agent_profile_id: null } : prev));
    const running = runtimeById[profileId]?.state === "running";
    notify("success", "Профиль обновлён", running && meta.personaChanged ? `${merged.name} · изменения применятся после перезапуска` : merged.name);
  }, [bumpSyncEpoch, notify, runtimeById]);

  const handleStartProfile = useCallback(async (profileId: string) => {
    const stamp = touchRuntime(profileId);
    setRuntimeById((prev) => ({ ...prev, [profileId]: makeView(profileId, "starting", prev[profileId]) }));
    try {
      const outcome = await api.startProfile(profileId, false);
      if ((runtimeTouchedAtRef.current[profileId] ?? 0) === stamp) {
        touchRuntime(profileId);
        setRuntimeById((prev) => ({ ...prev, [profileId]: outcome.runtime }));
      }
      if (outcome.warning) notify("warning", "Часовой пояс прокси не определён", outcome.warning);
      const freshEpoch = syncEpochRef.current;
      const fresh = await api.listProfiles({ include_trashed: true }).catch(() => null);
      if (fresh && syncEpochRef.current === freshEpoch) setProfiles(fresh);
    } catch (err) {
      const msg = formatError(err);
      touchRuntime(profileId);
      setRuntimeById((prev) => ({ ...prev, [profileId]: makeView(profileId, "error", prev[profileId], msg) }));
      notify("error", "Не удалось запустить профиль", msg);
    }
  }, [notify, touchRuntime]);

  const handleStopProfile = useCallback(async (profileId: string) => {
    touchRuntime(profileId);
    setRuntimeById((prev) => ({ ...prev, [profileId]: makeView(profileId, "stopping", prev[profileId]) }));
    try {
      const view = await api.stopProfile(profileId);
      touchRuntime(profileId);
      setRuntimeById((prev) => ({ ...prev, [profileId]: view ?? makeView(profileId, "stopped", prev[profileId]) }));
    } catch (err) {
      notify("error", "Ошибка остановки профиля", formatError(err));
      const requestedAt = ++runtimeClockRef.current;
      const fresh = await api.getRuntimeViews().catch(() => null);
      if (fresh) applyRuntimeSnapshot(fresh, requestedAt);
    }
  }, [notify, touchRuntime, applyRuntimeSnapshot]);

  const handleCloneProfile = useCallback(async (profileId: string, newName: string, mode: T.CloneMode) => {
    bumpSyncEpoch();
    const cloned = await api.cloneProfile(profileId, newName, mode);
    bumpSyncEpoch();
    setProfiles((prev) => [cloned, ...prev]);
    notify("success", "Профиль клонирован", `${cloned.name} (${mode === "with_session_data" ? "с cookies и сессией" : "новый отпечаток"})`);
  }, [bumpSyncEpoch, notify]);

  const enqueueProfileExtensionUpdate = useCallback(async (
    profileId: string,
    fallbackProfile: T.Profile,
    extensionId: string,
    enabled: boolean,
  ): Promise<T.Profile | null> => {
    const queue = extensionQueueRef.current;
    let updatedProfile: T.Profile | null = null;
    const prev = queue.get(profileId) ?? Promise.resolve();
    const task = prev.then(async () => {
      const cur = profilesRef.current.find((p) => p.id === profileId) ?? fallbackProfile;
      const nextExtensions = toggleExt(cur.extensions, extensionId, enabled);
      if (
        nextExtensions.length === cur.extensions.length &&
        nextExtensions.every((id, idx) => id === cur.extensions[idx])
      ) {
        return;
      }
      bumpSyncEpoch();
      const updated = await api.updateProfile(profileId, { extensions: nextExtensions });
      bumpSyncEpoch();
      profilesRef.current = profilesRef.current.map((p) => (p.id === profileId ? updated : p));
      setProfiles((list) => list.map((p) => (p.id === profileId ? updated : p)));
      updatedProfile = updated;
    });
    const tail = task.catch(() => {});
    queue.set(profileId, tail);
    try {
      await task;
      return updatedProfile;
    } finally {
      if (queue.get(profileId) === tail) queue.delete(profileId);
    }
  }, [bumpSyncEpoch]);

  const handleToggleProfileExtension = useCallback(async (profile: T.Profile, extensionId: string, enabled: boolean): Promise<boolean> => {
    return runAction("Ошибка сохранения профиля", async () => {
      await enqueueProfileExtensionUpdate(profile.id, profile, extensionId, enabled);
    });
  }, [enqueueProfileExtensionUpdate, runAction]);

  const handleBatchSetExtensionForProfiles = useCallback(async (extensionId: string, targets: T.Profile[], enabled: boolean): Promise<string[]> => {
    const updatedIds: string[] = [];
    let failed = 0;
    for (const p of targets) {
      try {
        const u = await enqueueProfileExtensionUpdate(p.id, p, extensionId, enabled);
        if (u) updatedIds.push(u.id);
      } catch {
        failed += 1;
      }
    }
    if (failed > 0) notify("warning", "Часть профилей не обновлена", `Обновлено: ${updatedIds.length}, ошибок: ${failed}`);
    else if (updatedIds.length > 0) notify("success", enabled ? "Расширение подключено ко всем профилям" : "Расширение отключено у всех профилей", `Обновлено профилей: ${updatedIds.length}`);
    return updatedIds;
  }, [enqueueProfileExtensionUpdate, notify]);

  const hasActiveFilters = Boolean(searchQuery.trim() || selectedGroup || selectedTag || activeSection !== "all");

  return (
    <div className="lg-canvas h-screen w-screen flex overflow-hidden text-[var(--text-primary)]">
      <Sidebar
        activeSection={activeSection} selectedGroup={selectedGroup} selectedTag={selectedTag}
        counts={counts} groups={groups} groupCounts={groupCounts} tags={tags}
        activeRuntime={activeRuntime} isPreviewMode={!isTauriRuntime()}
        onSelectSection={setActiveSection} onSelectGroup={setSelectedGroup} onSelectTag={setSelectedTag}
        onCreateGroup={async (name) => {
          await runAction("Не удалось создать папку", async () => {
            bumpSyncEpoch();
            const created = await api.createGroup(name);
            bumpSyncEpoch();
            setGroups((prev) => [...prev, created]);
            notify("success", "Папка создана", created.name);
          });
        }}
        onRenameGroup={async (oldName, newName) => {
          await runAction("Не удалось переименовать папку", async () => {
            bumpSyncEpoch();
            await api.renameGroup(oldName, newName);
            bumpSyncEpoch();
            setGroups((prev) => prev.map((g) => (g.name === oldName ? { ...g, name: newName } : g)));
            setProfiles((prev) => prev.map((p) => (p.group_name === oldName ? { ...p, group_name: newName } : p)));
            if (selectedGroup === oldName) setSelectedGroup(newName);
            notify("success", "Папка переименована", `${oldName} → ${newName}`);
          });
        }}
        onDeleteGroup={async (name) => {
          await runAction("Не удалось удалить папку", async () => {
            bumpSyncEpoch();
            await api.deleteGroup(name);
            bumpSyncEpoch();
            setGroups((prev) => prev.filter((g) => g.name !== name));
            setProfiles((prev) => prev.map((p) => (p.group_name === name ? { ...p, group_name: "" } : p)));
            if (selectedGroup === name) setSelectedGroup(null);
            notify("info", "Папка удалена", "Профили перенесены в общий список");
          });
        }}
      />

      <main className="flex-1 min-w-0 h-full flex flex-col">
        <Toolbar
          title={toolbarTitle} subtitle={toolbarSubtitle}
          count={isExtensionsView ? filteredExtensionsCount : filteredProfiles.length}
          searchQuery={searchQuery} searchPlaceholder={isExtensionsView ? "Поиск расширений…" : undefined}
          viewMode={viewMode} showViewSwitcher={!isExtensionsView} searchInputRef={searchInputRef}
          onSearchChange={setSearchQuery} onViewModeChange={setViewMode}
          newProfileDisabled={loading}
          onNewProfile={() => { if (loading || !bootstrappedRef.current) return; setEditingProfileId(null); setCreateOpen(true); }}
          onOpenSettings={() => { setSettingsTab("general"); setSettingsOpen(true); }}
        />

        {loading ? (
          <div className="flex-1 flex flex-col items-center justify-center gap-3 text-[var(--text-secondary)]">
            <Loader2 className="w-6 h-6 animate-spin text-[var(--accent)]" />
            <span className="text-[13px] font-medium">Загрузка профилей AntiDebrowser…</span>
          </div>
        ) : isExtensionsView ? (
          <ExtensionsWorkspace
            extensions={extensions} profiles={profiles} runtimeById={runtimeById} searchQuery={searchQuery}
            onResetSearch={() => setSearchQuery("")}
            onExtensionsChanged={async () => setExtensions(await api.listExtensions())}
            onDeleteExtension={(ext) => runAction("Не удалось удалить расширение", async () => {
              bumpSyncEpoch();
              await api.deleteExtension(ext.id);
              bumpSyncEpoch();
              setExtensions((prev) => prev.filter((i) => i.id !== ext.id));
              setProfiles((prev) => prev.map((p) => (p.extensions.includes(ext.id) ? { ...p, extensions: p.extensions.filter((id) => id !== ext.id) } : p)));
              notify("info", "Расширение удалено", ext.name);
            })}
            onToggleProfileExtension={handleToggleProfileExtension}
            onBatchSetExtensionForProfiles={handleBatchSetExtensionForProfiles}
            onNotify={notify}
          />
        ) : (
          <ProfileList
            profiles={filteredProfiles} runtimeById={runtimeById} defaultAgentProfileId={settings.default_agent_profile_id}
            viewMode={viewMode} isTrashView={activeSection === "trash"} hasActiveFilters={hasActiveFilters}
            onStartProfile={(id) => void handleStartProfile(id)}
            onStopProfile={(id) => void handleStopProfile(id)}
            onFocusProfile={(id) => void runAction("Не удалось вывести окно на передний план", () => api.focusProfile(id))}
            onEditProfile={(p) => { setCreateOpen(false); setEditingProfileId(p.id); }}
            onCloneProfile={setCloneTarget}
            onTrashProfile={(p) => void runAction("Не удалось переместить в корзину", async () => {
              bumpSyncEpoch();
              const trashed = await api.trashProfile(p.id);
              bumpSyncEpoch();
              setProfiles((prev) => prev.map((x) => (x.id === p.id ? trashed : x)));
              setSettings((prev) => (prev.default_agent_profile_id === p.id ? { ...prev, default_agent_profile_id: null } : prev));
              if (editingProfileId === p.id) setEditingProfileId(null);
              notify("info", "Перемещено в корзину", p.name);
            })}
            onRestoreProfile={(p) => void runAction("Не удалось восстановить профиль", async () => {
              bumpSyncEpoch();
              const restored = await api.restoreProfile(p.id);
              bumpSyncEpoch();
              setProfiles((prev) => prev.map((x) => (x.id === p.id ? restored : x)));
              if (restored.group_name) {
                const grpEpoch = syncEpochRef.current;
                const fg = await api.listGroups().catch(() => null);
                if (fg && syncEpochRef.current === grpEpoch) setGroups(fg);
              }
              notify("success", "Профиль восстановлен", p.name);
            })}
            onPurgeProfile={(p) => void runAction("Не удалось удалить профиль", async () => {
              bumpSyncEpoch();
              await api.purgeProfile(p.id);
              bumpSyncEpoch();
              setProfiles((prev) => prev.filter((x) => x.id !== p.id));
              if (editingProfileId === p.id) setEditingProfileId(null);
              notify("info", "Профиль удалён навсегда", p.name);
            })}
            onResetFilters={() => { setSearchQuery(""); setSelectedGroup(null); setSelectedTag(null); setActiveSection("all"); }}
            onCreateProfile={() => { if (loading || !bootstrappedRef.current) return; setEditingProfileId(null); setCreateOpen(true); }}
          />
        )}
      </main>

      {(createOpen || editingProfile) && (
        <ProfileFormModal
          key={editingProfile ? editingProfile.id : "create-new"}
          editingProfile={editingProfile}
          runtime={editingProfile ? runtimeById[editingProfile.id] : undefined}
          activeRuntime={activeRuntime}
          dataDir={settings.data_dir}
          groups={groups}
          extensions={extensions}
          defaultGroupName={selectedGroup ?? ""}
          defaultWebRtcPolicy={settings.default_webrtc_policy}
          defaultAgentProfileId={settings.default_agent_profile_id}
          onSetDefaultAgentProfile={handleSetDefaultAgentProfile}
          onClose={() => { setCreateOpen(false); setEditingProfileId(null); }}
          onCreate={handleCreateProfile}
          onUpdate={handleEditProfileSave}
          onProfileReplaced={(u) => { bumpSyncEpoch(); setProfiles((prev) => prev.map((p) => (p.id === u.id ? u : p))); }}
          onProxyCheckPersisted={(profileId, checkedProxy, res) => {
            bumpSyncEpoch();
            setProfiles((prev) =>
              prev.map((p) =>
                p.id === profileId && proxiesEqual(p.proxy, checkedProxy)
                  ? {
                      ...p,
                      last_proxy_check: res,
                      proxy_error: res.status === "failed" ? res.diagnostic_message : null,
                    }
                  : p,
              ),
            );
          }}
          onOpenExtensionsWorkspace={() => {
            setCreateOpen(false); setEditingProfileId(null); setSelectedGroup(null);
            setSelectedTag(null); setSearchQuery(""); setActiveSection("extensions");
          }}
          onNotify={notify}
        />
      )}

      {cloneTarget && (
        <CloneProfileModal
          key={cloneTarget.id}
          profile={cloneTarget}
          isRunning={["running", "starting", "stopping"].includes(runtimeById[cloneTarget.id]?.state ?? "stopped")}
          onClose={() => setCloneTarget((cur) => (cur?.id === cloneTarget.id ? null : cur))}
          onClone={handleCloneProfile}
        />
      )}

      {settingsOpen && (
        <SettingsModal
          initialTab={settingsTab}
          settings={settings}
          runtimes={runtimes}
          downloadProgress={downloadProgress}
          downloadingKind={downloadingKind}
          onClose={() => setSettingsOpen(false)}
          onSaveSettings={handleSaveSettings}
          onDownloadRuntime={handleDownloadRuntime}
          onSetCustomChromiumPath={handleSetCustomChromiumPath}
          onNotify={notify}
        />
      )}

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
