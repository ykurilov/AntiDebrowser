import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  Cpu,
  Download,
  FolderOpen,
  Gauge,
  HardDrive,
  Loader2,
  Monitor,
  Moon,
  Plug,
  Plus,
  Settings2,
  Sun,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  AppSettings,
  McpClientId,
  McpClientInstallStatus,
  McpStatusPayload,
  PacingConfig,
  PacingMode,
  RuntimeDownloadProgress,
  RuntimeInfo,
  SettingsTab,
  ThemePreference,
  WebRtcPolicy,
} from "../types";
import {
  formatBytes,
  runtimeKindMeta,
  webrtcFullLabel,
} from "../utils/format";
import { AppleSwitch } from "./AppleSwitch";

interface SettingsModalProps {
  initialTab?: SettingsTab;
  settings: AppSettings;
  runtimes: RuntimeInfo[];
  downloadProgress: RuntimeDownloadProgress | null;
  onClose: () => void;
  onSaveSettings: (next: AppSettings) => Promise<boolean>;
  onRefreshRuntimes: () => Promise<void>;
  onNotify: (
    kind: "success" | "error" | "warning" | "info",
    title: string,
    description?: string,
  ) => void;
}

export function SettingsModal({
  initialTab = "runtime",
  settings,
  runtimes,
  downloadProgress,
  onClose,
  onSaveSettings,
  onRefreshRuntimes,
  onNotify,
}: SettingsModalProps) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [downloadingKind, setDownloadingKind] = useState<
    "patched" | "cft" | null
  >(null);
  const [copiedPath, setCopiedPath] = useState(false);
  const [mcpStatus, setMcpStatus] = useState<McpStatusPayload | null>(null);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpClients, setMcpClients] = useState<McpClientInstallStatus[]>([]);
  const [mcpClientsLoading, setMcpClientsLoading] = useState(false);
  const [busyMcpClientId, setBusyMcpClientId] = useState<McpClientId | null>(
    null,
  );
  const [copiedMcpBinary, setCopiedMcpBinary] = useState(false);
  const [copiedMcpConfig, setCopiedMcpConfig] = useState(false);
  const [newRuleDomain, setNewRuleDomain] = useState("");
  const [newRuleMode, setNewRuleMode] = useState<PacingMode>("careful");
  const [savingPacing, setSavingPacing] = useState(false);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (tab !== "mcp") return;
    let cancelled = false;
    let timer: number | null = null;

    const loadStatus = async (initial: boolean) => {
      if (initial) setMcpLoading(true);
      try {
        const status = await api.getMcpStatus();
        if (cancelled) return;
        setMcpStatus(status);
        if (!status.ready) {
          timer = window.setTimeout(() => void loadStatus(false), 1500);
        }
      } catch (err) {
        if (!cancelled && initial) {
          onNotify("error", "Не удалось получить статус MCP", formatError(err));
        }
      } finally {
        if (!cancelled && initial) setMcpLoading(false);
      }
    };

    const loadClients = async () => {
      setMcpClientsLoading(true);
      try {
        const list = await api.getMcpClientsStatus();
        if (!cancelled) setMcpClients(list);
      } catch (err) {
        if (!cancelled) {
          onNotify(
            "error",
            "Не удалось проверить конфиги MCP-клиентов",
            formatError(err),
          );
        }
      } finally {
        if (!cancelled) setMcpClientsLoading(false);
      }
    };

    void loadStatus(true);
    void loadClients();

    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [tab, onNotify]);

  const downloading = downloadingKind !== null;

  const effectiveActiveRuntimeId =
    (settings.active_runtime_id &&
      runtimes.some((r) => r.id === settings.active_runtime_id) &&
      settings.active_runtime_id) ||
    runtimes[0]?.id ||
    null;

  const formatDownloadStage = (stage: string): string => {
    switch (stage) {
      case "fetching_manifest":
        return "Загрузка манифеста Chrome for Testing…";
      case "downloading":
        return "Скачивание архива Chromium…";
      case "verifying_archive":
        return "Проверка SHA-256 архива…";
      case "extracting":
        return "Распаковка архива (ditto)…";
      case "verifying":
        return "Проверка SHA-256 бинарника…";
      case "ready":
        return "Готово";
      default:
        return stage;
    }
  };

  // The download can take minutes, so the settings captured at render time may be stale:
  // read the current ones right before saving to avoid overwriting changes made meanwhile.
  const activateRuntime = async (runtimeId: string) => {
    const latest = await api.getSettings();
    await onSaveSettings({ ...latest, active_runtime_id: runtimeId });
  };

  const handleDownloadPatched = async () => {
    setDownloadingKind("patched");
    try {
      const installed = await api.downloadPatchedChromiumRuntime();
      await onRefreshRuntimes();
      await activateRuntime(installed.id);
      onNotify(
        "success",
        "Patched Chromium 155 установлен",
        `${installed.name} (${installed.version})`,
      );
    } catch (err) {
      onNotify(
        "error",
        "Ошибка скачивания Patched Chromium 155",
        formatError(err),
      );
    } finally {
      setDownloadingKind(null);
    }
  };

  const handleDownloadCft = async () => {
    setDownloadingKind("cft");
    try {
      const installed = await api.downloadCftRuntime();
      await onRefreshRuntimes();
      await activateRuntime(installed.id);
      onNotify(
        "success",
        "Chrome for Testing установлен",
        `${installed.name} (${installed.version})`,
      );
    } catch (err) {
      onNotify("error", "Ошибка скачивания Chromium", formatError(err));
    } finally {
      setDownloadingKind(null);
    }
  };

  const handlePickCustomBinary = async () => {
    const picked = await api.pickFile({
      title: "Выберите бинарник Chromium или .app",
    });
    if (!picked) return;
    const latest = await api.getSettings();
    await onSaveSettings({ ...latest, custom_chromium_path: picked });
    await onRefreshRuntimes();
    // The backend silently ignores a path that is not a Chromium binary: check it really became a runtime.
    const found = await api.listRuntimes();
    if (!found.some((r) => r.id === "custom")) {
      await onSaveSettings(latest);
      await onRefreshRuntimes();
      onNotify(
        "error",
        "Кастомный Chromium не подключён",
        "Выбранный путь не похож на исполняемый файл или .app Chromium",
      );
      return;
    }
    onNotify("success", "Кастомный Chromium подключён", picked);
  };

  const handleCopyDataDir = async () => {
    try {
      await navigator.clipboard.writeText(settings.data_dir);
      setCopiedPath(true);
      window.setTimeout(() => setCopiedPath(false), 1800);
    } catch {
      onNotify("info", "Папка данных", settings.data_dir);
    }
  };

  const handleCopyMcpBinary = async () => {
    if (!mcpStatus) return;
    try {
      await navigator.clipboard.writeText(mcpStatus.binary_path);
      setCopiedMcpBinary(true);
      window.setTimeout(() => setCopiedMcpBinary(false), 1800);
      onNotify("success", "Путь к antidebrowser-mcp скопирован", mcpStatus.binary_path);
    } catch {
      onNotify("info", "Путь к antidebrowser-mcp", mcpStatus.binary_path);
    }
  };

  const handleCopyMcpConfig = async () => {
    if (!mcpStatus) return;
    try {
      await navigator.clipboard.writeText(mcpStatus.config_json);
      setCopiedMcpConfig(true);
      window.setTimeout(() => setCopiedMcpConfig(false), 2000);
      onNotify(
        "success",
        "Конфиг MCP скопирован",
        "Вставьте JSON в настройки Claude Code, Codex, Antigravity или Paseo",
      );
    } catch {
      onNotify("info", "Конфиг MCP", mcpStatus.binary_path);
    }
  };

  const handleInstallMcpClient = async (client: McpClientInstallStatus) => {
    setBusyMcpClientId(client.id);
    try {
      const updated = await api.installMcpForClient(client.id);
      setMcpClients((prev) =>
        prev.map((c) => (c.id === updated.id ? updated : c)),
      );
      onNotify(
        "success",
        `${updated.name} подключён`,
        "Перезапустите агент, чтобы он подхватил MCP",
      );
    } catch (err) {
      onNotify(
        "error",
        `Не удалось подключить ${client.name}`,
        formatError(err),
      );
    } finally {
      setBusyMcpClientId(null);
    }
  };

  const handleUninstallMcpClient = async (client: McpClientInstallStatus) => {
    setBusyMcpClientId(client.id);
    try {
      const updated = await api.uninstallMcpForClient(client.id);
      setMcpClients((prev) =>
        prev.map((c) => (c.id === updated.id ? updated : c)),
      );
      onNotify(
        "info",
        `${updated.name} отключён`,
        "Перезапустите агент, чтобы он подхватил MCP",
      );
    } catch (err) {
      onNotify(
        "error",
        `Не удалось отключить ${client.name}`,
        formatError(err),
      );
    } finally {
      setBusyMcpClientId(null);
    }
  };

  const pacing: PacingConfig = settings.pacing ?? {
    default_mode: "normal",
    domain_rules: [{ domain: "suno.com", mode: "careful" }],
  };

  const pacingChoices: Array<{
    id: PacingMode;
    label: string;
    description: string;
  }> = [
    {
      id: "fast",
      label: "Быстрый",
      description:
        "Без пауз — агент нажимает кнопки и заполняет поля мгновенно.",
    },
    {
      id: "normal",
      label: "Обычный",
      description:
        "Спокойный человеческий ритм — короткие живые паузы около полсекунды между действиями.",
    },
    {
      id: "careful",
      label: "Осторожный",
      description:
        "Бережный ритм — паузы 2–3 секунды между действиями для сайтов со строгой проверкой.",
    },
  ];

  const activePacingMeta =
    pacingChoices.find((c) => c.id === pacing.default_mode) ?? pacingChoices[1]!;

  const savePacing = async (nextPacing: PacingConfig): Promise<boolean> => {
    setSavingPacing(true);
    try {
      return await onSaveSettings({
        ...settings,
        pacing: nextPacing,
      });
    } finally {
      setSavingPacing(false);
    }
  };

  const handleDefaultPacingChange = async (mode: PacingMode) => {
    if (mode === pacing.default_mode) return;
    await savePacing({ ...pacing, default_mode: mode });
  };

  const handleDomainRuleModeChange = async (
    domain: string,
    mode: PacingMode,
  ) => {
    const nextRules = pacing.domain_rules.map((r) =>
      r.domain === domain ? { ...r, mode } : r,
    );
    await savePacing({ ...pacing, domain_rules: nextRules });
  };

  const handleRemoveDomainRule = async (domain: string) => {
    const nextRules = pacing.domain_rules.filter((r) => r.domain !== domain);
    await savePacing({ ...pacing, domain_rules: nextRules });
  };

  const handleAddDomainRule = async () => {
    const trimmed = newRuleDomain.trim();
    if (!trimmed) {
      onNotify(
        "warning",
        "Укажите домен сайта",
        "Например: instagram.com или suno.com",
      );
      return;
    }
    const nextRules = [
      ...pacing.domain_rules,
      { domain: trimmed, mode: newRuleMode },
    ];
    const ok = await savePacing({ ...pacing, domain_rules: nextRules });
    if (ok) {
      setNewRuleDomain("");
    }
  };

  const progressPercent =
    downloadProgress && downloadProgress.total_bytes
      ? Math.min(
          100,
          Math.round(
            (downloadProgress.downloaded_bytes / downloadProgress.total_bytes) *
              100,
          ),
        )
      : null;

  const tabs: Array<{
    id: SettingsTab;
    label: string;
    icon: typeof Cpu;
  }> = [
    { id: "runtime", label: "Движок Chromium", icon: Cpu },
    { id: "mcp", label: "MCP", icon: Plug },
    { id: "general", label: "Общие", icon: Settings2 },
  ];

  const themeChoices: Array<{
    id: ThemePreference;
    label: string;
    icon: typeof Monitor;
  }> = [
    { id: "system", label: "Система", icon: Monitor },
    { id: "light", label: "Светлая", icon: Sun },
    { id: "dark", label: "Тёмная", icon: Moon },
  ];

  return (
    <div
      style={{ backgroundColor: "var(--bg-backdrop)" }}
      className="fixed inset-0 z-40 flex items-center justify-center p-5 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="lg-sheet w-full max-w-[660px] max-h-[86vh] flex flex-col overflow-hidden animate-sheet-in"
      >
        {/* Header + Segmented Tabs */}
        <div
          style={{ borderBottom: "1px solid var(--border-hairline)" }}
          className="px-5 pt-4 pb-3.5 space-y-3 shrink-0"
        >
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
                Движок и настройки
              </h2>
              <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
                Управление Chromium, MCP-мостом и поведением AntiDebrowser
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Закрыть настройки"
              className="lg-btn-icon"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
            {tabs.map((t) => {
              const Icon = t.icon;
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  data-active={active ? "true" : "false"}
                  className="lg-segmented-item h-full inline-flex items-center justify-center gap-1.5 px-2 text-[12px] whitespace-nowrap"
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span className="truncate">{t.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto mac-scroll p-5 space-y-4">
          {/* ======================== RUNTIME TAB ======================== */}
          {tab === "runtime" && (
            <>
              <div className="flex items-center flex-wrap gap-2">
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handleDownloadPatched()}
                  className="lg-btn-primary lg-btn-md"
                >
                  {downloadingKind === "patched" ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Download className="w-3.5 h-3.5" />
                  )}
                  Скачать Patched Chromium 155 (без плашек, C++ антидетект)
                </button>
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handleDownloadCft()}
                  className="lg-btn lg-btn-md"
                >
                  {downloadingKind === "cft" ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" />
                  ) : (
                    <Download className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                  )}
                  Скачать Chrome for Testing
                </button>
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handlePickCustomBinary()}
                  className="lg-btn lg-btn-md"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                  Выбрать кастомный бинарник…
                </button>
              </div>

              {/* Live download progress bar */}
              {(downloading || downloadProgress) && downloadProgress && (
                <div
                  style={{
                    backgroundColor: "var(--accent-soft)",
                    border: "1px solid var(--accent-border)",
                  }}
                  className="rounded-[12px] p-3.5 space-y-2"
                >
                  <div className="flex items-center justify-between text-[12px]">
                    <span className="font-semibold text-[var(--text-primary)]">
                      {formatDownloadStage(downloadProgress.stage)}
                    </span>
                    <span className="font-mono-tabular font-semibold text-[var(--accent)]">
                      {progressPercent !== null
                        ? `${progressPercent}%`
                        : formatBytes(downloadProgress.downloaded_bytes)}
                    </span>
                  </div>
                  <div
                    style={{ backgroundColor: "var(--bg-card)" }}
                    className="h-2 rounded-full overflow-hidden"
                  >
                    <div
                      style={{
                        width: `${progressPercent ?? 35}%`,
                        backgroundColor: "var(--accent)",
                      }}
                      className="h-full rounded-full hig-transition"
                    />
                  </div>
                  <div className="text-[11px] font-mono-tabular text-[var(--text-secondary)]">
                    {formatBytes(downloadProgress.downloaded_bytes)}
                    {downloadProgress.total_bytes
                      ? ` / ${formatBytes(downloadProgress.total_bytes)}`
                      : ""}
                  </div>
                </div>
              )}

              {/* Discovered Runtimes */}
              <div className="space-y-2">
                <div className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--text-tertiary)]">
                  Найденные Chromium-рантаймы ({runtimes.length})
                </div>
                {runtimes.length === 0 ? (
                  <div
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: "1px solid var(--border-hairline)",
                    }}
                    className="rounded-[12px] p-5 text-center text-[12.5px] text-[var(--text-secondary)]"
                  >
                    Установленных движков Chromium пока нет. Нажмите «Скачать Patched Chromium 155» выше.
                  </div>
                ) : (
                  runtimes.map((rt) => {
                    const active = effectiveActiveRuntimeId === rt.id;
                    const meta = runtimeKindMeta(rt.kind);
                    const badgeStyle =
                      meta.tone === "success"
                        ? {
                            bg: "var(--success-soft)",
                            color: "var(--success-text)",
                          }
                        : meta.tone === "accent"
                          ? {
                              bg: "var(--accent-soft)",
                              color: "var(--accent)",
                            }
                          : {
                              bg: "var(--bg-segmented)",
                              color: "var(--text-secondary)",
                            };

                    return (
                      <button
                        key={rt.id}
                        type="button"
                        onClick={() =>
                          void onSaveSettings({
                            ...settings,
                            active_runtime_id: rt.id,
                          })
                        }
                        style={{
                          backgroundColor: active
                            ? "var(--accent-soft)"
                            : "var(--bg-elevated)",
                          border: `1px solid ${
                            active
                              ? "var(--accent-border)"
                              : "var(--border-hairline)"
                          }`,
                        }}
                        className="w-full text-left rounded-[12px] p-3.5 space-y-2 hig-transition cursor-pointer"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center flex-wrap gap-2">
                              <span className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                                {rt.name}
                              </span>
                              <span
                                style={{
                                  backgroundColor: badgeStyle.bg,
                                  color: badgeStyle.color,
                                }}
                                className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                              >
                                {meta.label}
                              </span>
                              <span className="text-[11.5px] font-mono-tabular text-[var(--text-tertiary)]">
                                v{rt.version}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                              {rt.executable_path}
                            </p>
                          </div>

                          <div
                            style={{
                              backgroundColor: active
                                ? "var(--accent)"
                                : "transparent",
                              border: `1.5px solid ${
                                active ? "var(--accent)" : "var(--border-strong)"
                              }`,
                            }}
                            className="w-5 h-5 rounded-full flex items-center justify-center shrink-0 mt-0.5"
                          >
                            {active && <Check className="w-3 h-3 text-white stroke-[3]" />}
                          </div>
                        </div>

                        {/* Capability chips */}
                        <div className="flex items-center flex-wrap gap-1.5 text-[10.5px]">
                          {rt.capabilities.supports_load_extension && (
                            <span
                              style={{
                                backgroundColor: "var(--bg-card)",
                                color: "var(--text-secondary)",
                              }}
                              className="px-2 py-0.5 rounded-md font-medium"
                            >
                              --load-extension
                            </span>
                          )}
                          {rt.capabilities.supports_native_fingerprint_flags && (
                            <span
                              style={{
                                backgroundColor: "var(--success-soft)",
                                color: "var(--success-text)",
                              }}
                              className="px-2 py-0.5 rounded-md font-semibold"
                            >
                              C++ Fingerprint
                            </span>
                          )}
                          {rt.capabilities.supports_native_webrtc_ip && (
                            <span
                              style={{
                                backgroundColor: "var(--success-soft)",
                                color: "var(--success-text)",
                              }}
                              className="px-2 py-0.5 rounded-md font-semibold"
                            >
                              Native WebRTC IP
                            </span>
                          )}
                          {rt.managed && (
                            <span
                              style={{
                                backgroundColor: "var(--bg-card)",
                                color: "var(--text-tertiary)",
                              }}
                              className="px-2 py-0.5 rounded-md"
                            >
                              Управляемый
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </>
          )}

          {/* ======================== MCP TAB ======================== */}
          {tab === "mcp" && (
            <div className="space-y-4">
              {/* One-Click MCP Client Installer */}
              <div className="lg-section-group overflow-hidden">
                <div
                  style={{ borderBottom: "1px solid var(--border-hairline)" }}
                  className="px-4 py-3 flex items-center justify-between gap-2 flex-wrap"
                >
                  <div>
                    <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                      Подключение в один клик
                    </div>
                    <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">
                      Перезапустите агент, чтобы он подхватил MCP. Другие серверы в конфиге не затрагиваются.
                    </p>
                  </div>
                </div>

                {mcpClientsLoading && mcpClients.length === 0 ? (
                  <div className="px-4 py-5 flex items-center justify-center gap-2 text-[12px] text-[var(--text-secondary)]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-tertiary)]" />
                    Проверка конфигов агентов…
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--border-hairline)]">
                    {mcpClients.map((client) => {
                      const isBusy = busyMcpClientId === client.id;
                      const isConnected =
                        client.installed && client.command_matches;
                      const isOutdatedPath =
                        client.installed && !client.command_matches;

                      return (
                        <div
                          key={client.id}
                          className="px-4 py-3 flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                                {client.name}
                              </span>
                              {isConnected ? (
                                <span
                                  style={{ color: "var(--success-text)" }}
                                  className="inline-flex items-center gap-1 text-[11.5px] font-medium"
                                >
                                  <span
                                    className="w-1.5 h-1.5 rounded-full shrink-0"
                                    style={{ backgroundColor: "var(--success)" }}
                                  />
                                  Подключён
                                </span>
                              ) : isOutdatedPath ? (
                                <span
                                  style={{ color: "var(--warning-text)" }}
                                  className="inline-flex items-center gap-1 text-[11.5px] font-medium"
                                  title={
                                    client.current_command
                                      ? `Текущий путь: ${client.current_command}`
                                      : undefined
                                  }
                                >
                                  <span
                                    className="w-1.5 h-1.5 rounded-full shrink-0"
                                    style={{ backgroundColor: "var(--warning)" }}
                                  />
                                  Другой путь
                                </span>
                              ) : (
                                <span className="text-[11.5px] text-[var(--text-tertiary)]">
                                  Не подключён
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                              {client.config_path}
                            </div>
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
                            {isOutdatedPath && (
                              <button
                                type="button"
                                disabled={isBusy || busyMcpClientId !== null}
                                onClick={() =>
                                  void handleInstallMcpClient(client)
                                }
                                className="lg-btn-tinted"
                              >
                                {isBusy && (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                )}
                                Обновить
                              </button>
                            )}
                            {client.installed ? (
                              <button
                                type="button"
                                disabled={isBusy || busyMcpClientId !== null}
                                onClick={() =>
                                  void handleUninstallMcpClient(client)
                                }
                                className="lg-btn"
                              >
                                {isBusy && (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                )}
                                Отключить
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy || busyMcpClientId !== null}
                                onClick={() =>
                                  void handleInstallMcpClient(client)
                                }
                                className="lg-btn-tinted"
                              >
                                {isBusy && (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                )}
                                Подключить
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Agent Action Pacing */}
              <div className="lg-section-group overflow-hidden">
                <div
                  style={{ borderBottom: "1px solid var(--border-hairline)" }}
                  className="px-4 py-3 flex items-start justify-between gap-2"
                >
                  <div>
                    <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
                      <Gauge className="w-3.5 h-3.5 text-[var(--accent)]" />
                      Темп действий агентов
                    </div>
                    <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">
                      Живые паузы перед кликами, вводом и переходами. Чтение страниц и скриншоты работают сразу.
                    </p>
                  </div>
                </div>

                <div className="divide-y divide-[var(--border-hairline)]">
                  {/* Default mode */}
                  <div className="px-4 py-3 space-y-2">
                    <div className="text-[12px] font-semibold text-[var(--text-secondary)]">
                      Режим по умолчанию
                    </div>
                    <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
                      {pacingChoices.map((ch) => {
                        const active = pacing.default_mode === ch.id;
                        return (
                          <button
                            key={ch.id}
                            type="button"
                            disabled={savingPacing}
                            onClick={() => void handleDefaultPacingChange(ch.id)}
                            data-active={active ? "true" : "false"}
                            className="lg-segmented-item h-full inline-flex items-center justify-center px-2 text-[12px] whitespace-nowrap"
                          >
                            {ch.label}
                          </button>
                        );
                      })}
                    </div>
                    <p className="text-[11.5px] text-[var(--text-secondary)]">
                      {activePacingMeta.description}
                    </p>
                  </div>

                  {/* Per-site rules */}
                  <div className="px-4 py-3 space-y-2.5">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="text-[12px] font-semibold text-[var(--text-secondary)]">
                        Правила для сайтов
                      </span>
                      <span className="text-[11px] text-[var(--text-tertiary)]">
                        Агент не сможет ускорить сайт из списка
                      </span>
                    </div>

                    {pacing.domain_rules.length === 0 ? (
                      <div
                        style={{
                          backgroundColor: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                        }}
                        className="rounded-[10px] px-3 py-2.5 text-[11.5px] text-[var(--text-tertiary)]"
                      >
                        Правил пока нет — для всех сайтов действует режим по умолчанию.
                      </div>
                    ) : (
                      <div
                        style={{
                          backgroundColor: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                        }}
                        className="rounded-[10px] divide-y divide-[var(--border-hairline)] overflow-hidden"
                      >
                        {pacing.domain_rules.map((rule) => (
                          <div
                            key={rule.domain}
                            className="px-3 py-2 flex items-center justify-between gap-2.5"
                          >
                            <span className="text-[12.5px] font-mono-tabular font-medium text-[var(--text-primary)] truncate">
                              {rule.domain}
                            </span>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <select
                                aria-label={`Темп для ${rule.domain}`}
                                disabled={savingPacing}
                                value={rule.mode}
                                onChange={(e) =>
                                  void handleDomainRuleModeChange(
                                    rule.domain,
                                    e.target.value as PacingMode,
                                  )
                                }
                                className="hig-input rounded-full px-2.5 py-1 text-[11.5px] font-medium cursor-pointer"
                              >
                                <option value="careful">Осторожный</option>
                                <option value="normal">Обычный</option>
                                <option value="fast">Быстрый</option>
                              </select>
                              <button
                                type="button"
                                disabled={savingPacing}
                                onClick={() =>
                                  void handleRemoveDomainRule(rule.domain)
                                }
                                aria-label={`Удалить правило для ${rule.domain}`}
                                title="Удалить правило"
                                className="lg-btn-icon lg-btn-icon-danger"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Add new domain rule */}
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void handleAddDomainRule();
                      }}
                      className="flex items-center gap-2"
                    >
                      <input
                        type="text"
                        value={newRuleDomain}
                        disabled={savingPacing}
                        onChange={(e) => setNewRuleDomain(e.target.value)}
                        placeholder="Домен, например instagram.com"
                        className="hig-input flex-1 min-w-0 rounded-[9px] px-3 py-1.5 text-[12px]"
                      />
                      <select
                        aria-label="Режим для нового домена"
                        disabled={savingPacing}
                        value={newRuleMode}
                        onChange={(e) =>
                          setNewRuleMode(e.target.value as PacingMode)
                        }
                        className="hig-input rounded-full px-2.5 py-1.5 text-[11.5px] font-medium shrink-0 cursor-pointer"
                      >
                        <option value="careful">Осторожный</option>
                        <option value="normal">Обычный</option>
                        <option value="fast">Быстрый</option>
                      </select>
                      <button
                        type="submit"
                        disabled={savingPacing || !newRuleDomain.trim()}
                        className="lg-btn-tinted shrink-0"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        Добавить
                      </button>
                    </form>
                  </div>
                </div>
              </div>

              {/* Local MCP Bridge Status Card */}
              <div
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-4 space-y-2.5"
              >
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <div className="flex items-center gap-2.5">
                    <div
                      style={{
                        backgroundColor: mcpStatus?.ready
                          ? "var(--success-soft)"
                          : "var(--bg-segmented)",
                        color: mcpStatus?.ready
                          ? "var(--success-text)"
                          : "var(--text-secondary)",
                      }}
                      className="w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0"
                    >
                      <Plug className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                        Локальный MCP-мост AntiDebrowser
                      </div>
                      <div className="flex items-center gap-1.5 mt-0.5 text-[12px] font-medium">
                        {mcpStatus?.ready && mcpStatus.port ? (
                          <>
                            <span
                              style={{
                                backgroundColor: "var(--success)",
                                boxShadow: "var(--running-glow)",
                              }}
                              className="w-2 h-2 rounded-full shrink-0"
                            />
                            <span
                              style={{ color: "var(--success-text)" }}
                              className="font-mono-tabular"
                            >
                              Активен • 127.0.0.1:{mcpStatus.port}
                            </span>
                          </>
                        ) : (
                          <>
                            <Loader2 className="w-3 h-3 animate-spin text-[var(--text-tertiary)]" />
                            <span className="text-[var(--text-secondary)]">
                              Запускается…
                            </span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  <span
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      color: "var(--accent)",
                    }}
                    className="px-2.5 py-1 rounded-full text-[11px] font-semibold font-mono-tabular shrink-0"
                  >
                    {mcpStatus?.tools_count ?? 29} инструментов
                  </span>
                </div>

                <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                  {mcpStatus?.tools_count ?? 29} инструментов для Claude Code, Codex, Antigravity и Paseo — управление профилями, вкладками, кликами, снапшотами, скриншотами, живым темпом действий и безопасной подстановкой паролей без перехвата фокуса окна и с поддержкой Keep Open.
                </p>
              </div>

              {/* Binary path */}
              <div
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                    <Terminal className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                    Бинарник MCP-сервера
                  </span>
                  <button
                    type="button"
                    disabled={!mcpStatus || mcpLoading}
                    onClick={() => void handleCopyMcpBinary()}
                    className="lg-btn"
                  >
                    {copiedMcpBinary ? (
                      <>
                        <Check
                          className="w-3 h-3"
                          style={{ color: "var(--success-text)" }}
                        />
                        Скопировано!
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3 text-[var(--text-secondary)]" />
                        Скопировать путь
                      </>
                    )}
                  </button>
                </div>
                <input
                  type="text"
                  readOnly
                  value={
                    mcpStatus?.binary_path ??
                    "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp"
                  }
                  onFocus={(e) => e.currentTarget.select()}
                  className="hig-input w-full rounded-[9px] px-3 py-1.5 text-[11.5px] font-mono-tabular text-[var(--text-secondary)]"
                />
              </div>

              {/* Ready-to-copy JSON config */}
              <div
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-3.5 space-y-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                    Конфигурация MCP (JSON)
                  </span>
                  <span className="text-[11px] text-[var(--text-tertiary)]">
                    Claude Code · Codex · Antigravity · Paseo
                  </span>
                </div>

                <pre
                  style={{
                    backgroundColor: "var(--bg-card)",
                    border: "1px solid var(--border-hairline)",
                  }}
                  className="rounded-[10px] px-3 py-2.5 text-[11px] font-mono-tabular text-[var(--text-primary)] overflow-x-auto leading-relaxed select-all"
                >
                  {mcpStatus?.config_json ??
                    `{\n  "mcpServers": {\n    "antidebrowser": {\n      "command": "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp",\n      "args": []\n    }\n  }\n}`}
                </pre>

                <div className="flex items-center justify-between gap-3 pt-0.5">
                  <span className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                    {mcpStatus?.runtime_file ??
                      "~/Library/Application Support/com.antidebrowser.desktop/agent-runtime.json"}
                  </span>
                  <button
                    type="button"
                    disabled={!mcpStatus || mcpLoading}
                    onClick={() => void handleCopyMcpConfig()}
                    className="lg-btn-primary lg-btn-md shrink-0"
                  >
                    {copiedMcpConfig ? (
                      <>
                        <Check className="w-3.5 h-3.5 stroke-[2.5]" />
                        Скопировано!
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        Скопировать конфиг MCP
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* ======================== GENERAL TAB ======================== */}
          {tab === "general" && (
            <div className="space-y-4">
              {/* Theme */}
              <div className="space-y-1.5">
                <label className="text-[12px] font-semibold text-[var(--text-secondary)]">
                  Оформление
                </label>
                <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[34px]">
                  {themeChoices.map((ch) => {
                    const Icon = ch.icon;
                    const active = settings.theme === ch.id;
                    return (
                      <button
                        key={ch.id}
                        type="button"
                        onClick={() =>
                          void onSaveSettings({ ...settings, theme: ch.id })
                        }
                        data-active={active ? "true" : "false"}
                        className="lg-segmented-item h-full inline-flex items-center justify-center gap-1.5 text-[12.5px]"
                      >
                        <Icon className="w-3.5 h-3.5" />
                        {ch.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Auto-start Keep Open */}
              <div
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-3.5 flex items-center justify-between gap-3"
              >
                <div>
                  <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                    Автозапуск постоянных профилей (Keep Open)
                  </div>
                  <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">
                    При открытии AntiDebrowser автоматически поднимать профили с включённым Keep Open.
                  </p>
                </div>
                <AppleSwitch
                  checked={settings.auto_start_keep_open}
                  ariaLabel="Автозапуск Keep Open"
                  onChange={(v) =>
                    void onSaveSettings({
                      ...settings,
                      auto_start_keep_open: v,
                    })
                  }
                />
              </div>

              {/* Default WebRTC */}
              <div className="space-y-1.5">
                <label className="text-[12px] font-semibold text-[var(--text-secondary)]">
                  Политика WebRTC по умолчанию для новых профилей
                </label>
                <select
                  value={settings.default_webrtc_policy}
                  onChange={(e) =>
                    void onSaveSettings({
                      ...settings,
                      default_webrtc_policy: e.target.value as WebRtcPolicy,
                    })
                  }
                  className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px]"
                >
                  <option value="disable_non_proxied_udp">
                    {webrtcFullLabel("disable_non_proxied_udp")}
                  </option>
                  <option value="default_public_interface_only">
                    {webrtcFullLabel("default_public_interface_only")}
                  </option>
                  {settings.default_webrtc_policy === "disabled" && (
                    <option value="disabled">
                      {webrtcFullLabel("disabled")}
                    </option>
                  )}
                </select>
              </div>

              {/* Data directory */}
              <div
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-3.5 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                    <HardDrive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                    Папка данных приложения
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopyDataDir()}
                    style={{ color: "var(--accent)" }}
                    className="inline-flex items-center gap-1 text-[11.5px] font-semibold hover:underline cursor-pointer"
                  >
                    {copiedPath ? (
                      <>
                        <Check className="w-3 h-3" />
                        Скопировано
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Копировать
                      </>
                    )}
                  </button>
                </div>
                <p className="text-[11.5px] font-mono-tabular text-[var(--text-secondary)] break-all">
                  {settings.data_dir ||
                    "~/Library/Application Support/com.antidebrowser.desktop"}
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
