import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { api, formatError, isTauriRuntime } from "./api/client";
import { CloneProfileModal } from "./components/CloneProfileModal";
import { ExtensionsWorkspace } from "./components/ExtensionsWorkspace";
import { ProfileFormModal } from "./components/ProfileFormModal";
import { ProfileInspector } from "./components/ProfileInspector";
import { ProfileList } from "./components/ProfileList";
import { SettingsModal } from "./components/SettingsModal";
import { Sidebar } from "./components/Sidebar";
import { ToastStack } from "./components/Toast";
import { Toolbar } from "./components/Toolbar";
import type {
  AppSettings,
  CloneMode,
  ExtensionRecord,
  GroupRecord,
  NavSection,
  Profile,
  ProfileCreateInput,
  ProfileRuntimeView,
  ProfileUpdateInput,
  ProxyCheckResult,
  RuntimeDownloadProgress,
  RuntimeInfo,
  SettingsTab,
  ToastMessage,
  ViewMode,
} from "./types";

const DEFAULT_SETTINGS: AppSettings = {
  theme: "system",
  active_runtime_id: null,
  custom_chromium_path: null,
  auto_start_keep_open: true,
  default_webrtc_policy: "disable_non_proxied_udp",
  data_dir: "",
};

const FOCUS_SYNC_THROTTLE_MS = 2000;

export function App() {
  const [loading, setLoading] = useState(true);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [extensions, setExtensions] = useState<ExtensionRecord[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeInfo[]>([]);
  const [runtimeById, setRuntimeById] = useState<
    Record<string, ProfileRuntimeView>
  >({});
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);

  // Navigation & filter state
  const [activeSection, setActiveSection] = useState<NavSection>("all");
  const [selectedGroup, setSelectedGroup] = useState<string | null>(null);
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [viewMode, setViewMode] = useState<ViewMode>("cards");
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(
    null,
  );

  // Modals & notifications
  const [createOpen, setCreateOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [cloneTarget, setCloneTarget] = useState<Profile | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("runtime");
  const [downloadProgress, setDownloadProgress] =
    useState<RuntimeDownloadProgress | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  // Always the latest profiles, readable inside queued async work.
  const profilesRef = useRef<Profile[]>([]);
  profilesRef.current = profiles;
  // Logical clock: orders runtime updates against snapshot requests without wall-clock races.
  const runtimeClockRef = useRef(0);
  const runtimeTouchedAtRef = useRef<Record<string, number>>({});
  const bootstrappedRef = useRef(false);
  const lastBackendSyncAtRef = useRef(0);
  const extensionQueueRef = useRef<Map<string, Promise<unknown>>>(new Map());
  const isPreviewMode = !isTauriRuntime();

  const notify = useCallback(
    (
      kind: ToastMessage["kind"],
      title: string,
      description?: string,
    ) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, kind, title, description }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4200);
    },
    [],
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Resolve and apply .theme-light / .theme-dark on <html>
  useEffect(() => {
    const root = document.documentElement;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");

    const apply = () => {
      const resolvedDark =
        settings.theme === "dark" ||
        (settings.theme === "system" && mq.matches);
      root.classList.toggle("theme-dark", resolvedDark);
      root.classList.toggle("theme-light", !resolvedDark);
    };

    apply();
    if (settings.theme === "system") {
      mq.addEventListener("change", apply);
      return () => mq.removeEventListener("change", apply);
    }
  }, [settings.theme]);

  /** Marks a profile's runtime view as changed now, so older snapshots never overwrite it. */
  const touchRuntime = useCallback((profileId: string): number => {
    const stamp = ++runtimeClockRef.current;
    runtimeTouchedAtRef.current[profileId] = stamp;
    return stamp;
  }, []);

  /** Applies a fetched list of runtime views without discarding statuses that arrived after the request. */
  const applyRuntimeSnapshot = useCallback(
    (views: ProfileRuntimeView[], requestedAt: number) => {
      setRuntimeById((prev) => {
        const next: Record<string, ProfileRuntimeView> = {};
        for (const view of views) next[view.profile_id] = view;
        for (const [profileId, view] of Object.entries(prev)) {
          const newerThanRequest =
            (runtimeTouchedAtRef.current[profileId] ?? 0) > requestedAt;
          const startFailure = !next[profileId] && view.state === "error";
          if (newerThanRequest || startFailure) next[profileId] = view;
        }
        return next;
      });
    },
    [],
  );

  // Initial bootstrap load
  const loadBootstrap = useCallback(async () => {
    setLoading(true);
    const requestedAt = ++runtimeClockRef.current;
    try {
      const data = await api.getBootstrap();
      setProfiles(data.profiles);
      setGroups(data.groups);
      setExtensions(data.extensions);
      setRuntimes(data.runtimes);
      setSettings(data.settings);
      applyRuntimeSnapshot(data.runtime_views, requestedAt);
      bootstrappedRef.current = true;
    } catch (err) {
      notify("error", "Ошибка загрузки данных", formatError(err));
    } finally {
      setLoading(false);
    }
  }, [notify, applyRuntimeSnapshot]);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  /** Re-reads profiles, folders and statuses that may have changed outside this window (MCP, lost events). */
  const syncFromBackend = useCallback(async () => {
    if (!bootstrappedRef.current) return;
    lastBackendSyncAtRef.current = Date.now();
    const requestedAt = ++runtimeClockRef.current;
    try {
      const [freshProfiles, freshGroups, views] = await Promise.all([
        api.listProfiles({ include_trashed: true }),
        api.listGroups(),
        api.getRuntimeViews(),
      ]);
      setProfiles(freshProfiles);
      setGroups(freshGroups);
      applyRuntimeSnapshot(views, requestedAt);
    } catch {
      // A failed background refresh is harmless: the next focus or event retries.
    }
  }, [applyRuntimeSnapshot]);

  // Subscribe to Tauri real-time events
  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    // A listener that resolves after unmount must be released immediately, not leaked.
    const register = (subscription: Promise<() => void>) => {
      void subscription
        .then((unlisten) => {
          if (disposed) unlisten();
          else unlisteners.push(unlisten);
        })
        .catch(() => {});
    };

    register(
      api.onProfileStatus((view) => {
        touchRuntime(view.profile_id);
        setRuntimeById((prev) => ({ ...prev, [view.profile_id]: view }));
      }),
    );
    register(
      api.onRuntimeDownloadProgress((progress) => {
        setDownloadProgress(progress);
        if (progress.stage === "ready" || progress.stage === "Готово") {
          window.setTimeout(() => setDownloadProgress(null), 1600);
        }
      }),
    );
    register(api.onProfilesChanged(() => void syncFromBackend()));

    const onWindowFocus = () => {
      if (Date.now() - lastBackendSyncAtRef.current < FOCUS_SYNC_THROTTLE_MS) {
        return;
      }
      void syncFromBackend();
    };
    window.addEventListener("focus", onWindowFocus);

    return () => {
      disposed = true;
      window.removeEventListener("focus", onWindowFocus);
      for (const unlisten of unlisteners) unlisten();
    };
  }, [touchRuntime, syncFromBackend]);

  // Global keyboard shortcuts: ⌘K (search), ⌘N (new profile), Esc (close sheet/inspector)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setEditingProfile(null);
        setCreateOpen(true);
      } else if (e.key === "Escape") {
        if (createOpen) {
          setCreateOpen(false);
        } else if (editingProfile) {
          setEditingProfile(null);
        } else if (cloneTarget) {
          setCloneTarget(null);
        } else if (settingsOpen) {
          setSettingsOpen(false);
        } else if (selectedProfileId) {
          setSelectedProfileId(null);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [createOpen, editingProfile, cloneTarget, settingsOpen, selectedProfileId]);

  // Derived counts, tags, filtered profiles
  const activeProfiles = useMemo(
    () => profiles.filter((p) => p.trashed_at === 0),
    [profiles],
  );
  const trashedProfiles = useMemo(
    () => profiles.filter((p) => p.trashed_at > 0),
    [profiles],
  );

  const counts = useMemo(() => {
    let running = 0;
    let keepOpen = 0;
    for (const p of activeProfiles) {
      if (runtimeById[p.id]?.state === "running") running += 1;
      if (p.keep_open) keepOpen += 1;
    }
    return {
      all: activeProfiles.length,
      running,
      keepOpen,
      extensions: extensions.length,
      trash: trashedProfiles.length,
    };
  }, [activeProfiles, trashedProfiles, runtimeById, extensions.length]);

  const groupCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const p of activeProfiles) {
      if (p.group_name) {
        map[p.group_name] = (map[p.group_name] ?? 0) + 1;
      }
    }
    return map;
  }, [activeProfiles]);

  const tags = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of activeProfiles) {
      for (const tag of p.tags) {
        map.set(tag, (map.get(tag) ?? 0) + 1);
      }
    }
    return Array.from(map.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  }, [activeProfiles]);

  const filteredProfiles = useMemo(() => {
    const base =
      activeSection === "trash" ? trashedProfiles : activeProfiles;
    const q = searchQuery.trim().toLowerCase();

    return base.filter((p) => {
      if (activeSection === "running" && runtimeById[p.id]?.state !== "running") {
        return false;
      }
      if (activeSection === "keep_open" && !p.keep_open) {
        return false;
      }
      if (selectedGroup && p.group_name !== selectedGroup) {
        return false;
      }
      if (selectedTag && !p.tags.includes(selectedTag)) {
        return false;
      }
      if (q) {
        const hit =
          p.name.toLowerCase().includes(q) ||
          p.notes.toLowerCase().includes(q) ||
          p.group_name.toLowerCase().includes(q) ||
          p.tags.some((t) => t.toLowerCase().includes(q)) ||
          (p.proxy?.host.toLowerCase().includes(q) ?? false) ||
          (p.last_proxy_check?.exit_ip?.toLowerCase().includes(q) ?? false) ||
          String(p.serial).includes(q);
        if (!hit) return false;
      }
      return true;
    });
  }, [
    activeSection,
    activeProfiles,
    trashedProfiles,
    runtimeById,
    selectedGroup,
    selectedTag,
    searchQuery,
  ]);

  const filteredExtensionsCount = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return extensions.length;
    return extensions.filter(
      (ext) =>
        ext.name.toLowerCase().includes(q) ||
        ext.extension_id.toLowerCase().includes(q) ||
        ext.source.toLowerCase().includes(q),
    ).length;
  }, [extensions, searchQuery]);

  const isExtensionsView = activeSection === "extensions";

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.id === selectedProfileId) ?? null,
    [profiles, selectedProfileId],
  );

  const activeRuntime = useMemo(() => {
    if (settings.active_runtime_id) {
      const exact = runtimes.find((r) => r.id === settings.active_runtime_id);
      if (exact) return exact;
    }
    return runtimes.find((r) => r.installed) ?? runtimes[0] ?? null;
  }, [runtimes, settings.active_runtime_id]);

  // Section header title
  const toolbarTitle = useMemo(() => {
    if (activeSection === "extensions") return "Расширения";
    if (selectedGroup) return selectedGroup;
    if (selectedTag) return `#${selectedTag}`;
    switch (activeSection) {
      case "all":
        return "Все профили";
      case "running":
        return "Запущенные";
      case "keep_open":
        return "Постоянные";
      case "trash":
        return "Корзина";
    }
  }, [activeSection, selectedGroup, selectedTag]);

  const toolbarSubtitle = useMemo(() => {
    if (activeSection === "extensions") {
      return "установка и подключение к профилям";
    }
    if (selectedGroup && selectedTag) return `тег #${selectedTag}`;
    if (activeSection === "running") return "активные процессы Chromium";
    if (activeSection === "keep_open") return "автозапуск и защита от закрытия";
    if (activeSection === "trash") return "cookies сохранены до очистки";
    return undefined;
  }, [activeSection, selectedGroup, selectedTag]);

  // Actions
  const handleSaveSettings = useCallback(
    async (next: AppSettings) => {
      setSettings(next);
      try {
        const saved = await api.saveSettings(next);
        setSettings(saved);
      } catch (err) {
        notify("error", "Не удалось сохранить настройки", formatError(err));
      }
    },
    [notify],
  );

  const handleCreateProfile = useCallback(
    async (input: ProfileCreateInput) => {
      const createdByBackend = await api.createProfile(input);
      // Show the proxy check made in the form even if the backend did not echo it back.
      const created: Profile =
        input.last_proxy_check && !createdByBackend.last_proxy_check
          ? { ...createdByBackend, last_proxy_check: input.last_proxy_check }
          : createdByBackend;
      setProfiles((prev) => [created, ...prev]);
      setSelectedProfileId(created.id);
      if (activeSection === "trash" || activeSection === "extensions") {
        setActiveSection("all");
      }
      notify("success", "Профиль создан", created.name);
    },
    [activeSection, notify],
  );

  const handleEditProfileSave = useCallback(
    async (
      profileId: string,
      patch: ProfileUpdateInput,
      meta: {
        personaChanged: boolean;
        checkedProxyResult?: ProxyCheckResult | null;
      },
    ) => {
      const updated = await api.updateProfile(profileId, patch);
      const merged: Profile =
        meta.checkedProxyResult !== undefined
          ? { ...updated, last_proxy_check: meta.checkedProxyResult }
          : updated;
      setProfiles((prev) =>
        prev.map((p) => (p.id === profileId ? merged : p)),
      );
      const isProfileRunning = runtimeById[profileId]?.state === "running";
      notify(
        "success",
        "Профиль обновлён",
        isProfileRunning && meta.personaChanged
          ? `${merged.name} · изменения применятся после перезапуска`
          : merged.name,
      );
    },
    [notify, runtimeById],
  );

  const handleUpdateProfile = useCallback(
    async (
      profileId: string,
      patch: ProfileUpdateInput,
      silent = false,
    ): Promise<Profile | null> => {
      try {
        const updated = await api.updateProfile(profileId, patch);
        // Update the ref now: queued follow-up edits read it before React re-renders.
        profilesRef.current = profilesRef.current.map((p) =>
          p.id === profileId ? updated : p,
        );
        setProfiles((prev) =>
          prev.map((p) => (p.id === profileId ? updated : p)),
        );
        if (!silent) {
          notify("success", "Изменения сохранены", updated.name);
        }
        return updated;
      } catch (err) {
        notify("error", "Ошибка сохранения профиля", formatError(err));
        return null;
      }
    },
    [notify],
  );

  const handleProfileReplaced = useCallback((updated: Profile) => {
    setProfiles((prev) =>
      prev.map((p) => (p.id === updated.id ? updated : p)),
    );
  }, []);

  const handleSetKeepOpen = useCallback(
    async (profileId: string, keepOpen: boolean) => {
      try {
        const updated = await api.setKeepOpen(profileId, keepOpen);
        setProfiles((prev) =>
          prev.map((p) => (p.id === profileId ? updated : p)),
        );
        notify(
          "info",
          keepOpen ? "Включён режим Keep Open" : "Режим Keep Open отключён",
          updated.name,
        );
      } catch (err) {
        notify("error", "Ошибка изменения Keep Open", formatError(err));
      }
    },
    [notify],
  );

  const handleStartProfile = useCallback(
    async (profileId: string) => {
      const optimisticStamp = touchRuntime(profileId);
      setRuntimeById((prev) => ({
        ...prev,
        [profileId]: {
          profile_id: profileId,
          state: "starting",
          pid: prev[profileId]?.pid ?? null,
          debug_port: prev[profileId]?.debug_port ?? null,
          relay_port: prev[profileId]?.relay_port ?? null,
          needs_restart: false,
          keep_open: prev[profileId]?.keep_open ?? false,
          started_at: prev[profileId]?.started_at ?? null,
          error: null,
        },
      }));
      try {
        const outcome = await api.startProfile(profileId, false);
        const view = outcome.runtime;
        // A status event that arrived during startup is newer than this reply (for example a quick Stopped).
        if (
          (runtimeTouchedAtRef.current[profileId] ?? 0) === optimisticStamp
        ) {
          touchRuntime(profileId);
          setRuntimeById((prev) => ({ ...prev, [profileId]: view }));
        }
        if (outcome.warning) {
          notify("warning", "Часовой пояс прокси не определён", outcome.warning);
        }
        // Refresh profiles silently so auto-synced GeoIP (flag, IP, timezone, locale) reflects immediately.
        const freshProfiles = await api
          .listProfiles({ include_trashed: true })
          .catch(() => null);
        if (freshProfiles) {
          setProfiles(freshProfiles);
        }
      } catch (err) {
        const msg = formatError(err);
        touchRuntime(profileId);
        setRuntimeById((prev) => ({
          ...prev,
          [profileId]: {
            profile_id: profileId,
            state: "error",
            pid: null,
            debug_port: null,
            relay_port: null,
            needs_restart: false,
            keep_open: prev[profileId]?.keep_open ?? false,
            started_at: null,
            error: msg,
          },
        }));
        notify("error", "Не удалось запустить профиль", msg);
      }
    },
    [notify, touchRuntime],
  );

  const handleStopProfile = useCallback(
    async (profileId: string) => {
      touchRuntime(profileId);
      setRuntimeById((prev) => ({
        ...prev,
        [profileId]: {
          ...(prev[profileId] ?? {
            profile_id: profileId,
            pid: null,
            debug_port: null,
            relay_port: null,
            needs_restart: false,
            keep_open: false,
            started_at: null,
            error: null,
          }),
          state: "stopping",
        },
      }));
      try {
        const view = await api.stopProfile(profileId);
        touchRuntime(profileId);
        setRuntimeById((prev) => ({
          ...prev,
          [profileId]: view ?? {
            profile_id: profileId,
            state: "stopped",
            pid: null,
            debug_port: null,
            relay_port: null,
            needs_restart: false,
            keep_open: prev[profileId]?.keep_open ?? false,
            started_at: null,
            error: null,
          },
        }));
      } catch (err) {
        notify("error", "Ошибка остановки профиля", formatError(err));
        const requestedAt = ++runtimeClockRef.current;
        const fresh = await api.getRuntimeViews().catch(() => null);
        if (fresh) applyRuntimeSnapshot(fresh, requestedAt);
      }
    },
    [notify, touchRuntime, applyRuntimeSnapshot],
  );

  const handleFocusProfile = useCallback(
    async (profileId: string) => {
      try {
        await api.focusProfile(profileId);
      } catch (err) {
        notify("error", "Не удалось вывести окно на передний план", formatError(err));
      }
    },
    [notify],
  );

  const handleCloneProfile = useCallback(
    async (profileId: string, newName: string, mode: CloneMode) => {
      const cloned = await api.cloneProfile(profileId, newName, mode);
      setProfiles((prev) => [cloned, ...prev]);
      setSelectedProfileId(cloned.id);
      notify(
        "success",
        "Профиль клонирован",
        mode === "with_session_data"
          ? `${cloned.name} (с cookies и сессией)`
          : `${cloned.name} (новый отпечаток)`,
      );
    },
    [notify],
  );

  const handleTrashProfile = useCallback(
    async (profile: Profile) => {
      try {
        const trashed = await api.trashProfile(profile.id);
        setProfiles((prev) =>
          prev.map((p) => (p.id === profile.id ? trashed : p)),
        );
        if (selectedProfileId === profile.id) {
          setSelectedProfileId(null);
        }
        notify("info", "Перемещено в корзину", profile.name);
      } catch (err) {
        notify("error", "Не удалось переместить в корзину", formatError(err));
      }
    },
    [notify, selectedProfileId],
  );

  const handleRestoreProfile = useCallback(
    async (profile: Profile) => {
      try {
        const restored = await api.restoreProfile(profile.id);
        setProfiles((prev) =>
          prev.map((p) => (p.id === profile.id ? restored : p)),
        );
        if (restored.group_name) {
          // The folder may have been removed while the profile sat in the trash.
          const freshGroups = await api.listGroups().catch(() => null);
          if (freshGroups) setGroups(freshGroups);
        }
        notify("success", "Профиль восстановлен", profile.name);
      } catch (err) {
        notify("error", "Не удалось восстановить профиль", formatError(err));
      }
    },
    [notify],
  );

  const handlePurgeProfile = useCallback(
    async (profile: Profile) => {
      try {
        await api.purgeProfile(profile.id);
        setProfiles((prev) => prev.filter((p) => p.id !== profile.id));
        if (selectedProfileId === profile.id) {
          setSelectedProfileId(null);
        }
        notify("info", "Профиль удалён навсегда", profile.name);
      } catch (err) {
        notify("error", "Не удалось удалить профиль", formatError(err));
      }
    },
    [notify, selectedProfileId],
  );

  // Groups
  const handleCreateGroup = useCallback(
    async (name: string) => {
      try {
        const created = await api.createGroup(name);
        setGroups((prev) => [...prev, created]);
        notify("success", "Папка создана", created.name);
      } catch (err) {
        notify("error", "Не удалось создать папку", formatError(err));
      }
    },
    [notify],
  );

  const handleRenameGroup = useCallback(
    async (oldName: string, newName: string) => {
      try {
        await api.renameGroup(oldName, newName);
        setGroups((prev) =>
          prev.map((g) => (g.name === oldName ? { ...g, name: newName } : g)),
        );
        setProfiles((prev) =>
          prev.map((p) =>
            p.group_name === oldName ? { ...p, group_name: newName } : p,
          ),
        );
        if (selectedGroup === oldName) setSelectedGroup(newName);
        notify("success", "Папка переименована", `${oldName} → ${newName}`);
      } catch (err) {
        notify("error", "Не удалось переименовать папку", formatError(err));
      }
    },
    [notify, selectedGroup],
  );

  const handleDeleteGroup = useCallback(
    async (name: string) => {
      try {
        await api.deleteGroup(name);
        setGroups((prev) => prev.filter((g) => g.name !== name));
        setProfiles((prev) =>
          prev.map((p) => (p.group_name === name ? { ...p, group_name: "" } : p)),
        );
        if (selectedGroup === name) setSelectedGroup(null);
        notify("info", "Папка удалена", "Профили перенесены в общий список");
      } catch (err) {
        notify("error", "Не удалось удалить папку", formatError(err));
      }
    },
    [notify, selectedGroup],
  );

  const handleRefreshRuntimes = useCallback(async () => {
    const next = await api.listRuntimes();
    setRuntimes(next);
  }, []);

  const handleRefreshExtensions = useCallback(async () => {
    const next = await api.listExtensions();
    setExtensions(next);
  }, []);

  const handleDeleteExtension = useCallback(
    async (ext: ExtensionRecord) => {
      try {
        await api.deleteExtension(ext.id);
        setExtensions((prev) => prev.filter((item) => item.id !== ext.id));
        setProfiles((prev) =>
          prev.map((p) =>
            p.extensions.includes(ext.id)
              ? { ...p, extensions: p.extensions.filter((id) => id !== ext.id) }
              : p,
          ),
        );
        notify("info", "Расширение удалено", ext.name);
      } catch (err) {
        notify("error", "Не удалось удалить расширение", formatError(err));
      }
    },
    [notify],
  );

  // Fast clicks on several extensions of one profile run one after another,
  // each starting from the profile as the previous click left it.
  const handleToggleProfileExtension = useCallback(
    async (profile: Profile, extensionId: string, enabled: boolean) => {
      const queue = extensionQueueRef.current;
      const previous = queue.get(profile.id) ?? Promise.resolve();
      const task = previous.then(async () => {
        const current =
          profilesRef.current.find((p) => p.id === profile.id) ?? profile;
        const nextExts = enabled
          ? current.extensions.includes(extensionId)
            ? current.extensions
            : [...current.extensions, extensionId]
          : current.extensions.filter((id) => id !== extensionId);
        await handleUpdateProfile(profile.id, { extensions: nextExts }, true);
      });
      queue.set(
        profile.id,
        task.catch(() => {}),
      );
      await task;
    },
    [handleUpdateProfile],
  );

  const handleBatchSetExtensionForProfiles = useCallback(
    async (
      extensionId: string,
      targetProfiles: Profile[],
      enabled: boolean,
    ) => {
      const updatedMap = new Map<string, Profile>();
      let failed = 0;
      for (const profile of targetProfiles) {
        const nextExts = enabled
          ? profile.extensions.includes(extensionId)
            ? profile.extensions
            : [...profile.extensions, extensionId]
          : profile.extensions.filter((id) => id !== extensionId);
        try {
          const updated = await api.updateProfile(profile.id, {
            extensions: nextExts,
          });
          updatedMap.set(updated.id, updated);
        } catch {
          failed += 1;
        }
      }
      if (updatedMap.size > 0) {
        setProfiles((prev) => prev.map((p) => updatedMap.get(p.id) ?? p));
      }
      if (failed > 0) {
        notify(
          "warning",
          "Часть профилей не обновлена",
          `Обновлено: ${updatedMap.size}, ошибок: ${failed}`,
        );
      } else if (updatedMap.size > 0) {
        notify(
          "success",
          enabled
            ? "Расширение подключено ко всем профилям"
            : "Расширение отключено у всех профилей",
          `Обновлено профилей: ${updatedMap.size}`,
        );
      }
    },
    [notify],
  );

  const hasActiveFilters = Boolean(
    searchQuery.trim() || selectedGroup || selectedTag || activeSection !== "all",
  );

  return (
    <div
      style={{ backgroundColor: "var(--bg-canvas)", color: "var(--text-primary)" }}
      className="h-screen w-screen flex overflow-hidden"
    >
      {/* Left Panel: macOS Frosted Sidebar (248px) */}
      <Sidebar
        activeSection={activeSection}
        selectedGroup={selectedGroup}
        selectedTag={selectedTag}
        counts={counts}
        groups={groups}
        groupCounts={groupCounts}
        tags={tags}
        activeRuntime={activeRuntime}
        isPreviewMode={isPreviewMode}
        onSelectSection={(sec) => {
          setActiveSection(sec);
          if (sec === "extensions") {
            setSelectedProfileId(null);
          }
        }}
        onSelectGroup={setSelectedGroup}
        onSelectTag={setSelectedTag}
        onCreateGroup={handleCreateGroup}
        onRenameGroup={handleRenameGroup}
        onDeleteGroup={handleDeleteGroup}
      />

      {/* Center Panel: Top Toolbar (56px) + Profile or Extensions Workspace */}
      <main className="flex-1 min-w-0 h-full flex flex-col">
        <Toolbar
          title={toolbarTitle}
          subtitle={toolbarSubtitle}
          count={isExtensionsView ? filteredExtensionsCount : filteredProfiles.length}
          searchQuery={searchQuery}
          searchPlaceholder={
            isExtensionsView ? "Поиск расширений…" : undefined
          }
          viewMode={viewMode}
          showViewSwitcher={!isExtensionsView}
          compact={!isExtensionsView && Boolean(selectedProfile)}
          searchInputRef={searchInputRef}
          onSearchChange={setSearchQuery}
          onViewModeChange={setViewMode}
          onNewProfile={() => {
            setEditingProfile(null);
            setCreateOpen(true);
          }}
          onOpenSettings={() => {
            setSettingsTab("general");
            setSettingsOpen(true);
          }}
        />

        {loading ? (
          <div className="flex-1 flex flex-col items-center justify-center gap-3 text-[var(--text-secondary)]">
            <Loader2
              className="w-6 h-6 animate-spin"
              style={{ color: "var(--accent)" }}
            />
            <span className="text-[13px] font-medium">
              Загрузка профилей AntiDebrowser…
            </span>
          </div>
        ) : isExtensionsView ? (
          <ExtensionsWorkspace
            extensions={extensions}
            profiles={profiles}
            runtimeById={runtimeById}
            searchQuery={searchQuery}
            onResetSearch={() => setSearchQuery("")}
            onExtensionsChanged={handleRefreshExtensions}
            onDeleteExtension={handleDeleteExtension}
            onToggleProfileExtension={handleToggleProfileExtension}
            onBatchSetExtensionForProfiles={handleBatchSetExtensionForProfiles}
            onNotify={notify}
          />
        ) : (
          <ProfileList
            profiles={filteredProfiles}
            runtimeById={runtimeById}
            selectedProfileId={selectedProfileId}
            viewMode={viewMode}
            isTrashView={activeSection === "trash"}
            hasActiveFilters={hasActiveFilters}
            onSelectProfile={(id) =>
              setSelectedProfileId((prev) => (prev === id ? null : id))
            }
            onStartProfile={(id) => void handleStartProfile(id)}
            onStopProfile={(id) => void handleStopProfile(id)}
            onFocusProfile={(id) => void handleFocusProfile(id)}
            onEditProfile={(p) => {
              setCreateOpen(false);
              setEditingProfile(p);
            }}
            onCloneProfile={(p) => setCloneTarget(p)}
            onTrashProfile={(p) => void handleTrashProfile(p)}
            onRestoreProfile={(p) => void handleRestoreProfile(p)}
            onPurgeProfile={(p) => void handlePurgeProfile(p)}
            onResetFilters={() => {
              setSearchQuery("");
              setSelectedGroup(null);
              setSelectedTag(null);
              setActiveSection("all");
            }}
            onCreateProfile={() => {
              setEditingProfile(null);
              setCreateOpen(true);
            }}
          />
        )}
      </main>

      {/* Right Panel: Profile Inspector (400px) */}
      {!isExtensionsView && selectedProfile && (
        <ProfileInspector
          key={selectedProfile.id}
          profile={selectedProfile}
          runtime={runtimeById[selectedProfile.id]}
          activeRuntime={activeRuntime}
          groups={groups}
          extensions={extensions}
          dataDir={settings.data_dir}
          onClose={() => setSelectedProfileId(null)}
          onUpdateProfile={handleUpdateProfile}
          onProfileReplaced={handleProfileReplaced}
          onSetKeepOpen={handleSetKeepOpen}
          onStartProfile={(id) => void handleStartProfile(id)}
          onStopProfile={(id) => void handleStopProfile(id)}
          onFocusProfile={(id) => void handleFocusProfile(id)}
          onEditProfile={(p) => {
            setCreateOpen(false);
            setEditingProfile(p);
          }}
          onCloneProfile={(p) => setCloneTarget(p)}
          onTrashProfile={(p) => void handleTrashProfile(p)}
          onRestoreProfile={(p) => void handleRestoreProfile(p)}
          onPurgeProfile={(p) => void handlePurgeProfile(p)}
          onOpenExtensionsWorkspace={() => {
            setSelectedProfileId(null);
            setSelectedGroup(null);
            setSelectedTag(null);
            setSearchQuery("");
            setActiveSection("extensions");
          }}
          onNotify={notify}
        />
      )}

      {/* Modals (Apple Sheet) */}
      {(createOpen || editingProfile) && (
        <ProfileFormModal
          key={editingProfile ? editingProfile.id : "create-new"}
          editingProfile={editingProfile}
          isRunning={
            editingProfile
              ? runtimeById[editingProfile.id]?.state === "running"
              : false
          }
          groups={groups}
          extensions={extensions}
          defaultGroupName={selectedGroup ?? ""}
          defaultWebRtcPolicy={settings.default_webrtc_policy}
          onClose={() => {
            setCreateOpen(false);
            setEditingProfile(null);
          }}
          onCreate={handleCreateProfile}
          onUpdate={handleEditProfileSave}
        />
      )}

      {cloneTarget && (
        <CloneProfileModal
          profile={cloneTarget}
          isRunning={runtimeById[cloneTarget.id]?.state === "running"}
          onClose={() => setCloneTarget(null)}
          onClone={handleCloneProfile}
        />
      )}

      {settingsOpen && (
        <SettingsModal
          initialTab={settingsTab}
          settings={settings}
          runtimes={runtimes}
          downloadProgress={downloadProgress}
          onClose={() => setSettingsOpen(false)}
          onSaveSettings={handleSaveSettings}
          onRefreshRuntimes={handleRefreshRuntimes}
          onNotify={notify}
        />
      )}

      {/* Floating Toasts */}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
