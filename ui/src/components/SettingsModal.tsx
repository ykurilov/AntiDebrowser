import { useEffect, useState, type FormEvent } from "react";
import {
  AlertCircle,
  Check,
  Copy,
  Cpu,
  Download,
  FileArchive,
  FolderOpen,
  Globe,
  HardDrive,
  Loader2,
  Monitor,
  Moon,
  Plug,
  Puzzle,
  Settings2,
  Sun,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type {
  AppSettings,
  ExtensionRecord,
  McpStatusPayload,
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
  extensions: ExtensionRecord[];
  downloadProgress: RuntimeDownloadProgress | null;
  onClose: () => void;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onRefreshRuntimes: () => Promise<void>;
  onRefreshExtensions: () => Promise<void>;
  onNotify: (
    kind: "success" | "error" | "warning" | "info",
    title: string,
    description?: string,
  ) => void;
}

function extensionSourceMeta(source: string): {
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

export function SettingsModal({
  initialTab = "runtime",
  settings,
  runtimes,
  extensions,
  downloadProgress,
  onClose,
  onSaveSettings,
  onRefreshRuntimes,
  onRefreshExtensions,
  onNotify,
}: SettingsModalProps) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [downloadingKind, setDownloadingKind] = useState<
    "patched" | "cft" | null
  >(null);
  const [installingExt, setInstallingExt] = useState(false);
  const [webstoreInput, setWebstoreInput] = useState("");
  const [installingWebstore, setInstallingWebstore] = useState(false);
  const [webstoreError, setWebstoreError] = useState<string | null>(null);
  const [copiedPath, setCopiedPath] = useState(false);
  const [mcpStatus, setMcpStatus] = useState<McpStatusPayload | null>(null);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [copiedMcpBinary, setCopiedMcpBinary] = useState(false);
  const [copiedMcpConfig, setCopiedMcpConfig] = useState(false);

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

    void loadStatus(true);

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

  const handleDownloadPatched = async () => {
    setDownloadingKind("patched");
    try {
      const installed = await api.downloadPatchedChromiumRuntime();
      await onRefreshRuntimes();
      await onSaveSettings({
        ...settings,
        active_runtime_id: installed.id,
      });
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
      await onSaveSettings({
        ...settings,
        active_runtime_id: installed.id,
      });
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
    await onSaveSettings({
      ...settings,
      custom_chromium_path: picked,
    });
    await onRefreshRuntimes();
    onNotify("success", "Кастомный Chromium подключён", picked);
  };

  const handleInstallFromWebstore = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = webstoreInput.trim();
    if (!trimmed || installingWebstore || installingExt) return;

    setInstallingWebstore(true);
    setWebstoreError(null);
    try {
      const ext = await api.installExtensionFromWebstore(trimmed);
      setWebstoreInput("");
      await onRefreshExtensions();
      onNotify("success", "Расширение установлено из Web Store", ext.name);
    } catch (err) {
      const msg = formatError(err);
      setWebstoreError(msg);
      onNotify("error", "Ошибка установки из Chrome Web Store", msg);
    } finally {
      setInstallingWebstore(false);
    }
  };

  const handleInstallExtension = async (directory: boolean) => {
    const picked = await api.pickFile({
      title: directory
        ? "Выберите распакованную папку расширения"
        : "Выберите архив расширения (.zip или .crx)",
      directory,
      extensions: directory ? undefined : ["zip", "crx"],
    });
    if (!picked) return;
    setInstallingExt(true);
    try {
      const ext = await api.installExtension(picked);
      await onRefreshExtensions();
      onNotify("success", "Расширение установлено", ext.name);
    } catch (err) {
      onNotify("error", "Ошибка установки расширения", formatError(err));
    } finally {
      setInstallingExt(false);
    }
  };

  const handleDeleteExtension = async (ext: ExtensionRecord) => {
    try {
      await api.deleteExtension(ext.id);
      await onRefreshExtensions();
      onNotify("info", "Расширение удалено", ext.name);
    } catch (err) {
      onNotify("error", "Не удалось удалить расширение", formatError(err));
    }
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
    { id: "extensions", label: "Расширения", icon: Puzzle },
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
        style={{
          backgroundColor: "var(--bg-sheet)",
          boxShadow: "var(--shadow-sheet)",
        }}
        className="w-full max-w-[660px] max-h-[86vh] rounded-[18px] flex flex-col overflow-hidden backdrop-blur-2xl animate-sheet-in"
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
                Управление Chromium, расширениями и поведением AntiDebrowser
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div
            style={{ backgroundColor: "var(--bg-segmented)" }}
            className="grid grid-cols-4 gap-1 p-[3px] rounded-[10px]"
          >
            {tabs.map((t) => {
              const Icon = t.icon;
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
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
                  className="inline-flex items-center justify-center gap-1.5 py-1.5 px-1.5 rounded-[7.5px] text-[12px] font-semibold whitespace-nowrap hig-transition cursor-pointer"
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
                  style={{ backgroundColor: "var(--accent)" }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-55 active:scale-[0.98] hig-transition cursor-pointer"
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
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-55 active:scale-[0.98] hig-transition cursor-pointer"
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
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-55 active:scale-[0.98] hig-transition cursor-pointer"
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

          {/* ======================== EXTENSIONS TAB ======================== */}
          {tab === "extensions" && (
            <>
              {/* Chrome Web Store installer card */}
              <form
                onSubmit={(e) => void handleInstallFromWebstore(e)}
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                }}
                className="rounded-[12px] p-3.5 space-y-2.5"
              >
                <div className="flex items-start gap-2.5">
                  <div
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      color: "var(--accent)",
                    }}
                    className="w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0 mt-0.5"
                  >
                    <Globe className="w-4 h-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                      Установить из Chrome Web Store
                    </div>
                    <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                      Вставьте ссылку на расширение или его 32-символьный ID. CRX-архив скачается и пройдёт проверку подписи автоматически.
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={webstoreInput}
                    disabled={installingWebstore || installingExt}
                    onChange={(e) => {
                      setWebstoreInput(e.target.value);
                      if (webstoreError) setWebstoreError(null);
                    }}
                    placeholder="Ссылка из Chrome Web Store или 32-символьный ID"
                    className="hig-input flex-1 min-w-0 rounded-[10px] px-3 py-2 text-[12.5px] font-mono-tabular"
                  />
                  <button
                    type="submit"
                    disabled={
                      !webstoreInput.trim() || installingWebstore || installingExt
                    }
                    style={{ backgroundColor: "var(--accent)" }}
                    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer shrink-0"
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
                </div>

                {webstoreError && (
                  <div
                    style={{
                      backgroundColor: "var(--danger-soft)",
                      color: "var(--danger-text)",
                    }}
                    className="rounded-[9px] px-3 py-2 text-[11.5px] flex items-start gap-2 leading-snug"
                  >
                    <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    <span>{webstoreError}</span>
                  </div>
                )}
              </form>

              {/* Local archive / unpacked directory install */}
              <div className="flex items-center flex-wrap gap-2">
                <button
                  type="button"
                  disabled={installingExt || installingWebstore}
                  onClick={() => void handleInstallExtension(false)}
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
                >
                  {installingExt ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" />
                  ) : (
                    <FileArchive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                  )}
                  Добавить .zip / .crx
                </button>
                <button
                  type="button"
                  disabled={installingExt || installingWebstore}
                  onClick={() => void handleInstallExtension(true)}
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                  Добавить папку
                </button>
              </div>

              <div className="space-y-2">
                {extensions.length === 0 ? (
                  <div
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: "1px solid var(--border-hairline)",
                    }}
                    className="rounded-[12px] p-5 text-center text-[12.5px] text-[var(--text-secondary)]"
                  >
                    Расширений пока нет. Установите по ссылке из Chrome Web Store или добавьте .zip, .crx или распакованную папку.
                  </div>
                ) : (
                  extensions.map((ext) => {
                    const srcBadge = extensionSourceMeta(ext.source);
                    return (
                      <div
                        key={ext.id}
                        style={{
                          backgroundColor: "var(--bg-elevated)",
                          border: "1px solid var(--border-hairline)",
                        }}
                        className="rounded-[12px] p-3.5 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center flex-wrap gap-2">
                            <Puzzle className="w-4 h-4 text-[var(--accent)] shrink-0" />
                            <span className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                              {ext.name}
                            </span>
                            <span
                              style={{
                                backgroundColor: srcBadge.bg,
                                color: srcBadge.color,
                              }}
                              className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold shrink-0"
                            >
                              {srcBadge.label}
                            </span>
                          </div>
                          <div className="mt-1 flex items-center flex-wrap gap-x-3 gap-y-0.5 text-[11px] font-mono-tabular tabular-nums text-[var(--text-tertiary)]">
                            <span>ID: {ext.extension_id}</span>
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleDeleteExtension(ext)}
                          title="Удалить расширение"
                          className="p-2 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--danger)] hover:bg-[var(--danger-soft)] hig-transition cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}

          {/* ======================== MCP TAB ======================== */}
          {tab === "mcp" && (
            <div className="space-y-4">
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
                    {mcpStatus?.tools_count ?? 19} инструментов
                  </span>
                </div>

                <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                  19 инструментов для Claude Code, Codex, Antigravity и Paseo — управление профилями, вкладками, кликами, снапшотами и скриншотами без перехвата фокуса окна и с поддержкой Keep Open.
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
                    style={{
                      backgroundColor: "var(--bg-card)",
                      border: "1px solid var(--border-strong)",
                    }}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[8px] text-[11.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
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
                    style={{ backgroundColor: "var(--accent)" }}
                    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer shrink-0"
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
                <div
                  style={{ backgroundColor: "var(--bg-segmented)" }}
                  className="grid grid-cols-3 gap-1 p-[3px] rounded-[10px]"
                >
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
                        style={{
                          backgroundColor: active
                            ? "var(--bg-segmented-active)"
                            : "transparent",
                          boxShadow: active ? "var(--shadow-segmented)" : "none",
                          color: active
                            ? "var(--text-primary)"
                            : "var(--text-secondary)",
                        }}
                        className="inline-flex items-center justify-center gap-1.5 py-2 rounded-[7.5px] text-[12.5px] font-semibold hig-transition cursor-pointer"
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
                  <option value="disabled">
                    {webrtcFullLabel("disabled")}
                  </option>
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
