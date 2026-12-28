import { useEffect, useState } from "react";
import {
  ArrowDownCircle, Check, Copy, Cpu, Download, FolderOpen, Gauge, HardDrive, Loader2,
  Monitor, Moon, Plug, Plus, RefreshCw, Settings2, Sun, Terminal, Trash2,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type * as T from "../types";
import { formatBytes, isMacPlatform, runtimeKindMeta, webrtcFullLabel } from "../utils/format";
import { ModalShell, SwitchRow } from "./ui";

interface SettingsModalProps {
  initialTab?: T.SettingsTab;
  settings: T.AppSettings;
  runtimes: T.RuntimeInfo[];
  downloadProgress: T.RuntimeDownloadProgress | null;
  downloadingKind: "patched" | "cft" | null;
  appVersion: string;
  availableUpdate: T.UpdateCheckResult | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  updateProgress: T.UpdaterProgressEvent | null;
  runningProfilesCount: number;
  onClose: () => void;
  onSaveSettings: (patch: Partial<T.AppSettings>) => Promise<boolean>;
  onDownloadRuntime: (kind: "patched" | "cft") => Promise<void>;
  onSetCustomChromiumPath: (path: string | null) => Promise<T.RuntimeInfo | null>;
  onCheckForUpdate: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
  onNotify: (kind: T.ToastMessage["kind"], title: string, description?: string) => void;
}

const STAGES: Record<string, string> = {
  fetching_manifest: "Подготовка загрузки браузера…",
  downloading: "Скачивание архива Chromium…",
  verifying_archive: "Проверка SHA-256 архива…",
  extracting: isMacPlatform() ? "Распаковка архива (ditto)…" : "Распаковка архива…",
  verifying: "Проверка SHA-256 бинарника…",
  ready: "Готово",
};

const UPDATER_STAGES: Record<T.UpdaterStage, string> = {
  downloading: "Скачивание…",
  closing_profiles: "Закрываем профили…",
  installing: "Установка и перезапуск…",
};

const TABS: Array<{ id: T.SettingsTab; label: string; icon: typeof Cpu }> = [
  { id: "runtime", label: "Движок Chromium", icon: Cpu },
  { id: "mcp", label: "MCP", icon: Plug },
  { id: "general", label: "Общие", icon: Settings2 },
];

const THEMES: Array<{ id: T.ThemePreference; label: string; icon: typeof Monitor }> = [
  { id: "system", label: "Система", icon: Monitor },
  { id: "light", label: "Светлая", icon: Sun },
  { id: "dark", label: "Тёмная", icon: Moon },
];

const PACING_MODES: Array<{ id: T.PacingMode; label: string; description: string }> = [
  { id: "fast", label: "Быстрый", description: "Без пауз — агент нажимает кнопки и заполняет поля мгновенно." },
  { id: "normal", label: "Обычный", description: "Спокойный человеческий ритм — короткие живые паузы около полсекунды между действиями." },
  { id: "careful", label: "Осторожный", description: "Бережный ритм — паузы 2–3 секунды между действиями для сайтов со строгой проверкой." },
];

const FALLBACK_MCP_BIN_MAC = "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";
const FALLBACK_MCP_BIN_WIN = "%LOCALAPPDATA%\\AntiDebrowser\\antidebrowser-mcp.exe";

export function SettingsModal({
  initialTab = "runtime", settings, runtimes, downloadProgress, downloadingKind,
  appVersion, availableUpdate, checkingUpdate, installingUpdate, updateProgress, runningProfilesCount,
  onClose, onSaveSettings, onDownloadRuntime, onSetCustomChromiumPath, onCheckForUpdate, onInstallUpdate, onNotify,
}: SettingsModalProps) {
  const [tab, setTab] = useState<T.SettingsTab>(initialTab);
  const [copiedKey, setCopiedKey] = useState<"dir" | "bin" | "json" | null>(null);
  const [mcpStatus, setMcpStatus] = useState<T.McpStatusPayload | null>(null);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpClients, setMcpClients] = useState<T.McpClientInstallStatus[]>([]);
  const [mcpClientsLoading, setMcpClientsLoading] = useState(false);
  const [busyClientId, setBusyClientId] = useState<T.McpClientId | null>(null);
  const [newRuleDomain, setNewRuleDomain] = useState("");
  const [newRuleMode, setNewRuleMode] = useState<T.PacingMode>("careful");
  const [savingPacing, setSavingPacing] = useState(false);

  useEffect(() => setTab(initialTab), [initialTab]);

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
        if (!status.ready) timer = window.setTimeout(() => void loadStatus(false), 1500);
      } catch (err) {
        if (!cancelled && initial) onNotify("error", "Не удалось получить статус MCP", formatError(err));
      } finally {
        if (!cancelled && initial) setMcpLoading(false);
      }
    };
    setMcpClientsLoading(true);
    void api.getMcpClientsStatus()
      .then((list) => !cancelled && setMcpClients(list))
      .catch((err) => !cancelled && onNotify("error", "Не удалось проверить конфиги MCP-клиентов", formatError(err)))
      .finally(() => !cancelled && setMcpClientsLoading(false));
    void loadStatus(true);
    return () => { cancelled = true; if (timer !== null) window.clearTimeout(timer); };
  }, [tab, onNotify]);

  const isMac = isMacPlatform();
  const fallbackMcpBin = isMac ? FALLBACK_MCP_BIN_MAC : FALLBACK_MCP_BIN_WIN;
  const fallbackMcpJson = JSON.stringify(
    { mcpServers: { antidebrowser: { command: fallbackMcpBin, args: ["serve"] } } },
    null,
    2,
  );
  const fallbackDataDir = isMac
    ? "~/Library/Application Support/com.antidebrowser.desktop"
    : "%APPDATA%\\com.antidebrowser.desktop";
  const fallbackRuntimeFile = isMac
    ? "~/Library/Application Support/com.antidebrowser.desktop/agent-runtime.json"
    : "%APPDATA%\\com.antidebrowser.desktop\\agent-runtime.json";

  const downloading = downloadingKind !== null;
  const hasPatchedRuntime = runtimes.some((r) => r.installed && r.kind === "patched_chromium");
  const hasPatched159 = runtimes.some(
    (r) =>
      r.installed &&
      r.kind === "patched_chromium" &&
      (r.id.includes("159") || r.version.includes("159.")),
  );
  const patchedButtonLabel = hasPatched159
    ? "Переустановить Patched Chromium 159"
    : hasPatchedRuntime
      ? "Обновить до Patched Chromium 159"
      : "Установить браузер (Patched Chromium 159)";
  const activeRuntimeId =
    (settings.active_runtime_id && runtimes.some((r) => r.id === settings.active_runtime_id) && settings.active_runtime_id) ||
    runtimes[0]?.id || null;

  const handleDownload = (kind: "patched" | "cft") => onDownloadRuntime(kind);

  const handlePickCustomBinary = async () => {
    const picked = isMac
      ? await api.pickFile({ title: "Выберите бинарник Chromium или .app" })
      : await api.pickFile({
          title: "Выберите исполняемый файл Chromium (.exe)",
          filterName: "Chromium",
          extensions: ["exe"],
        });
    if (!picked) return;
    try {
      const customRt = await onSetCustomChromiumPath(picked);
      if (customRt) {
        onNotify("success", "Кастомный Chromium подключён", customRt.executable_path);
      }
    } catch (err) {
      onNotify("error", "Кастомный Chromium не подключён", formatError(err));
    }
  };

  const copyText = async (key: "dir" | "bin" | "json", text: string, title: string, desc?: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1900);
      if (key !== "dir") onNotify("success", title, desc ?? text);
    } catch {
      onNotify("info", title, text);
    }
  };

  const handleMcpClientAction = async (client: T.McpClientInstallStatus, install: boolean) => {
    setBusyClientId(client.id);
    try {
      const updated = install ? await api.installMcpForClient(client.id) : await api.uninstallMcpForClient(client.id);
      setMcpClients((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      onNotify(install ? "success" : "info", `${updated.name} ${install ? "подключён" : "отключён"}`, "Перезапустите агент, чтобы он подхватил MCP");
    } catch (err) {
      onNotify("error", `Не удалось ${install ? "подключить" : "отключить"} ${client.name}`, formatError(err));
    } finally {
      setBusyClientId(null);
    }
  };

  const defaultPacing: T.PacingConfig = { default_mode: "normal", domain_rules: [{ domain: "suno.com", mode: "careful" }] };
  const pacing: T.PacingConfig = settings.pacing ?? defaultPacing;
  const activePacingMeta = PACING_MODES.find((c) => c.id === pacing.default_mode) ?? PACING_MODES[1]!;

  const updatePacing = async (updater: (current: T.PacingConfig) => T.PacingConfig) => {
    setSavingPacing(true);
    try {
      const nextPacing = updater(pacing);
      return await onSaveSettings({ pacing: nextPacing });
    } finally {
      setSavingPacing(false);
    }
  };

  const handleAddDomainRule = async () => {
    const trimmed = newRuleDomain.trim();
    if (!trimmed) return onNotify("warning", "Укажите домен сайта", "Например: instagram.com или suno.com");
    const ok = await updatePacing((cur) => {
      const exists = cur.domain_rules.some((r) => r.domain.toLowerCase() === trimmed.toLowerCase());
      const domain_rules = exists
        ? cur.domain_rules.map((r) => (r.domain.toLowerCase() === trimmed.toLowerCase() ? { ...r, mode: newRuleMode } : r))
        : [...cur.domain_rules, { domain: trimmed, mode: newRuleMode }];
      return { ...cur, domain_rules };
    });
    if (ok) setNewRuleDomain("");
  };

  const progressPct = downloadProgress?.total_bytes
    ? Math.min(100, Math.round((downloadProgress.downloaded_bytes / downloadProgress.total_bytes) * 100))
    : null;
  const currentAppVersion = availableUpdate?.current_version || appVersion;
  const updateProgressPct = updateProgress?.total_bytes
    ? Math.min(100, Math.round((updateProgress.downloaded_bytes / updateProgress.total_bytes) * 100))
    : null;

  return (
    <ModalShell
      title="Движок и настройки"
      subtitle="Управление Chromium, MCP-мостом и поведением AntiDebrowser"
      closeLabel="Закрыть настройки"
      maxWidthClass="max-w-[660px]"
      sheetClassName="max-h-[86vh]"
      onClose={onClose}
      headerExtra={
        <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
          {TABS.map(({ id, label, icon: Icon }) => (
            <button key={id} type="button" onClick={() => setTab(id)} data-active={tab === id ? "true" : "false"} className="lg-segmented-item h-full inline-flex items-center justify-center gap-1.5 px-2 text-[12px] whitespace-nowrap">
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">{label}</span>
            </button>
          ))}
        </div>
      }
    >
      {tab === "runtime" && (
        <>
          <div className="flex items-center flex-wrap gap-2">
            <button type="button" disabled={downloading} onClick={() => void handleDownload("patched")} className="lg-btn-primary lg-btn-md">
              {downloadingKind === "patched" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
              {patchedButtonLabel}
            </button>
            <button type="button" disabled={downloading} onClick={() => void handlePickCustomBinary()} className="lg-btn lg-btn-md">
              <FolderOpen className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
              Выбрать кастомный бинарник…
            </button>
          </div>

          {downloadProgress && (
            <div className="lg-tone-accent rounded-[12px] p-3.5 space-y-2">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[var(--text-primary)]">{STAGES[downloadProgress.stage] ?? downloadProgress.stage}</span>
                <span className="font-mono-tabular font-semibold text-[var(--accent)]">
                  {progressPct !== null ? `${progressPct}%` : formatBytes(downloadProgress.downloaded_bytes)}
                </span>
              </div>
              <div className="h-2 rounded-full overflow-hidden bg-[var(--bg-card)]">
                <div style={{ width: `${progressPct ?? 35}%` }} className="h-full rounded-full bg-[var(--accent)] hig-transition" />
              </div>
              <div className="text-[11px] font-mono-tabular text-[var(--text-secondary)]">
                {formatBytes(downloadProgress.downloaded_bytes)}{downloadProgress.total_bytes ? ` / ${formatBytes(downloadProgress.total_bytes)}` : ""}
              </div>
            </div>
          )}

          <div className="space-y-2">
            <div className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--text-tertiary)]">
              Найденные Chromium-рантаймы ({runtimes.length})
            </div>
            {runtimes.length === 0 ? (
              <div className="lg-card-muted rounded-[12px] p-5 text-center text-[12.5px] text-[var(--text-secondary)]">
                Установленных движков Chromium пока нет. Нажмите «Установить браузер (Patched Chromium 159)» выше.
              </div>
            ) : (
              runtimes.map((rt) => {
                const active = activeRuntimeId === rt.id;
                const meta = runtimeKindMeta(rt.kind);
                const badgeCls =
                  meta.tone === "success"
                    ? "bg-[var(--success-soft)] text-[var(--success-text)]"
                    : meta.tone === "accent"
                      ? "bg-[var(--accent-soft)] text-[var(--accent)]"
                      : "bg-[var(--bg-segmented)] text-[var(--text-secondary)]";
                return (
                  <button
                    key={rt.id}
                    type="button"
                    data-active={active ? "true" : "false"}
                    onClick={() => void onSaveSettings({ active_runtime_id: rt.id })}
                    className="lg-option-card w-full text-left rounded-[12px] p-3.5 space-y-2 hig-transition cursor-pointer"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center flex-wrap gap-2">
                          <span className="text-[13.5px] font-semibold text-[var(--text-primary)]">{rt.name}</span>
                          <span className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${badgeCls}`}>{meta.label}</span>
                          <span className="text-[11.5px] font-mono-tabular text-[var(--text-tertiary)]">v{rt.version}</span>
                        </div>
                        <p className="mt-1 text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">{rt.executable_path}</p>
                      </div>
                      <div style={{ backgroundColor: active ? "var(--accent)" : "transparent", border: `1.5px solid ${active ? "var(--accent)" : "var(--border-strong)"}` }} className="w-5 h-5 rounded-full flex items-center justify-center shrink-0 mt-0.5">
                        {active && <Check className="w-3 h-3 text-white stroke-[3]" />}
                      </div>
                    </div>
                    <div className="flex items-center flex-wrap gap-1.5 text-[10.5px]">
                      {rt.capabilities.supports_load_extension && <span className="px-2 py-0.5 rounded-md font-medium bg-[var(--bg-card)] text-[var(--text-secondary)]">--load-extension</span>}
                      {rt.capabilities.supports_native_fingerprint_flags && <span className="px-2 py-0.5 rounded-md font-semibold bg-[var(--success-soft)] text-[var(--success-text)]">C++ Fingerprint</span>}
                      {rt.managed && <span className="px-2 py-0.5 rounded-md bg-[var(--bg-card)] text-[var(--text-tertiary)]">Управляемый</span>}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </>
      )}

      {tab === "mcp" && (
        <div className="space-y-4">
          <div className="lg-section-group overflow-hidden">
            <div className="lg-hairline-b px-4 py-3">
              <div className="text-[13px] font-semibold text-[var(--text-primary)]">Подключение в один клик</div>
              <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">
                Перезапустите агент, чтобы он подхватил MCP. Другие серверы в конфиге не затрагиваются.
              </p>
            </div>
            {mcpClientsLoading && mcpClients.length === 0 ? (
              <div className="px-4 py-5 flex items-center justify-center gap-2 text-[12px] text-[var(--text-secondary)]">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-tertiary)]" />Проверка конфигов агентов…
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)]">
                {mcpClients.map((client) => {
                  const isBusy = busyClientId === client.id;
                  const isConnected = client.installed && client.command_matches;
                  const isOutdated = client.installed && !client.command_matches;
                  return (
                    <div key={client.id} className="px-4 py-3 flex items-center justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[13px] font-semibold text-[var(--text-primary)]">{client.name}</span>
                          {isConnected ? (
                            <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--success-text)]">
                              <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)] shrink-0" />Подключён
                            </span>
                          ) : isOutdated ? (
                            <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--warning-text)]" title={client.current_command ? `Текущий путь: ${client.current_command}` : undefined}>
                              <span className="w-1.5 h-1.5 rounded-full bg-[var(--warning)] shrink-0" />Другой путь
                            </span>
                          ) : (
                            <span className="text-[11.5px] text-[var(--text-tertiary)]">Не подключён</span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">{client.config_path}</div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {isOutdated && (
                          <button type="button" disabled={busyClientId !== null} onClick={() => void handleMcpClientAction(client, true)} className="lg-btn-tinted">
                            {isBusy && <Loader2 className="w-3 h-3 animate-spin" />}Обновить
                          </button>
                        )}
                        <button type="button" disabled={busyClientId !== null} onClick={() => void handleMcpClientAction(client, !client.installed)} className={client.installed ? "lg-btn" : "lg-btn-tinted"}>
                          {isBusy && <Loader2 className="w-3 h-3 animate-spin" />}{client.installed ? "Отключить" : "Подключить"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="lg-section-group overflow-hidden">
            <div className="lg-hairline-b px-4 py-3">
              <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
                <Gauge className="w-3.5 h-3.5 text-[var(--accent)]" />Темп действий агентов
              </div>
              <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">
                Живые паузы перед кликами, вводом и переходами. Чтение страниц и скриншоты работают сразу.
              </p>
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              <div className="px-4 py-3 space-y-2">
                <div className="text-[12px] font-semibold text-[var(--text-secondary)]">Режим по умолчанию</div>
                <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[32px]">
                  {PACING_MODES.map((ch) => (
                    <button
                      key={ch.id}
                      type="button"
                      disabled={savingPacing}
                      data-active={pacing.default_mode === ch.id ? "true" : "false"}
                      onClick={() => ch.id !== pacing.default_mode && void updatePacing((cur) => ({ ...cur, default_mode: ch.id }))}
                      className="lg-segmented-item h-full inline-flex items-center justify-center px-2 text-[12px] whitespace-nowrap"
                    >
                      {ch.label}
                    </button>
                  ))}
                </div>
                <p className="text-[11.5px] text-[var(--text-secondary)]">{activePacingMeta.description}</p>
              </div>

              <div className="px-4 py-3 space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[12px] font-semibold text-[var(--text-secondary)]">Правила для сайтов</span>
                  <span className="text-[11px] text-[var(--text-tertiary)]">Агент не сможет ускорить сайт из списка</span>
                </div>
                {pacing.domain_rules.length === 0 ? (
                  <div className="lg-card-muted rounded-[10px] px-3 py-2.5 text-[11.5px] text-[var(--text-tertiary)]">
                    Правил пока нет — для всех сайтов действует режим по умолчанию.
                  </div>
                ) : (
                  <div className="lg-card-muted rounded-[10px] divide-y divide-[var(--border-hairline)] overflow-hidden">
                    {pacing.domain_rules.map((rule) => (
                      <div key={rule.domain} className="px-3 py-2 flex items-center justify-between gap-2.5">
                        <span className="text-[12.5px] font-mono-tabular font-medium text-[var(--text-primary)] truncate">{rule.domain}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <select
                            aria-label={`Темп для ${rule.domain}`}
                            disabled={savingPacing}
                            value={rule.mode}
                            onChange={(e) => {
                              const mode = e.target.value as T.PacingMode;
                              void updatePacing((cur) => ({ ...cur, domain_rules: cur.domain_rules.map((r) => (r.domain === rule.domain ? { ...r, mode } : r)) }));
                            }}
                            className="hig-input rounded-full px-2.5 py-1 text-[11.5px] font-medium cursor-pointer"
                          >
                            <option value="careful">Осторожный</option>
                            <option value="normal">Обычный</option>
                            <option value="fast">Быстрый</option>
                          </select>
                          <button
                            type="button"
                            disabled={savingPacing}
                            onClick={() => void updatePacing((cur) => ({ ...cur, domain_rules: cur.domain_rules.filter((r) => r.domain !== rule.domain) }))}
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

                <form onSubmit={(e) => { e.preventDefault(); void handleAddDomainRule(); }} className="flex items-center gap-2">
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
                    onChange={(e) => setNewRuleMode(e.target.value as T.PacingMode)}
                    className="hig-input rounded-full px-2.5 py-1.5 text-[11.5px] font-medium shrink-0 cursor-pointer"
                  >
                    <option value="careful">Осторожный</option>
                    <option value="normal">Обычный</option>
                    <option value="fast">Быстрый</option>
                  </select>
                  <button type="submit" disabled={savingPacing || !newRuleDomain.trim()} className="lg-btn-tinted shrink-0">
                    <Plus className="w-3.5 h-3.5" />Добавить
                  </button>
                </form>
              </div>
            </div>
          </div>

          <div className="lg-card-muted rounded-[12px] p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="flex items-center gap-2.5">
                <div className={`w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0 ${mcpStatus?.ready ? "bg-[var(--success-soft)] text-[var(--success-text)]" : "bg-[var(--bg-segmented)] text-[var(--text-secondary)]"}`}>
                  <Plug className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-[13px] font-semibold text-[var(--text-primary)]">Локальный MCP-мост AntiDebrowser</div>
                  <div className="flex items-center gap-1.5 mt-0.5 text-[12px] font-medium">
                    {mcpStatus?.ready && mcpStatus.port ? (
                      <><span style={{ boxShadow: "var(--running-glow)" }} className="w-2 h-2 rounded-full bg-[var(--success)] shrink-0" /><span className="font-mono-tabular text-[var(--success-text)]">Активен • 127.0.0.1:{mcpStatus.port}</span></>
                    ) : (
                      <><Loader2 className="w-3 h-3 animate-spin text-[var(--text-tertiary)]" /><span className="text-[var(--text-secondary)]">Запускается…</span></>
                    )}
                  </div>
                </div>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold font-mono-tabular shrink-0 bg-[var(--accent-soft)] text-[var(--accent)]">
                {mcpStatus?.tools_count ?? 29} инструментов
              </span>
            </div>
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {mcpStatus?.tools_count ?? 29} инструментов для Claude Code, Codex, Antigravity и Paseo — управление профилями, вкладками, кликами, снапшотами, скриншотами, живым темпом действий и безопасной подстановкой паролей без перехвата фокуса окна и с поддержкой Keep Open.
            </p>
          </div>

          <div className="lg-card-muted rounded-[12px] p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <Terminal className="w-3.5 h-3.5 text-[var(--text-secondary)]" />Бинарник MCP-сервера
              </span>
              <button type="button" disabled={!mcpStatus || mcpLoading} onClick={() => mcpStatus && void copyText("bin", mcpStatus.binary_path, isMac ? "Путь к antidebrowser-mcp скопирован" : "Путь к antidebrowser-mcp.exe скопирован")} className="lg-btn">
                {copiedKey === "bin" ? <Check className="w-3 h-3 text-[var(--success-text)]" /> : <Copy className="w-3 h-3 text-[var(--text-secondary)]" />}
                {copiedKey === "bin" ? "Скопировано!" : "Скопировать путь"}
              </button>
            </div>
            <input type="text" readOnly value={mcpStatus?.binary_path ?? fallbackMcpBin} onFocus={(e) => e.currentTarget.select()} className="hig-input w-full rounded-[9px] px-3 py-1.5 text-[11.5px] font-mono-tabular text-[var(--text-secondary)]" />
          </div>

          <div className="lg-card-muted rounded-[12px] p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] font-semibold text-[var(--text-primary)]">Конфигурация MCP (JSON)</span>
              <span className="text-[11px] text-[var(--text-tertiary)]">Claude Code · Codex · Antigravity · Paseo</span>
            </div>
            <pre className="rounded-[10px] px-3 py-2.5 text-[11px] font-mono-tabular text-[var(--text-primary)] bg-[var(--bg-card)] border border-[var(--border-hairline)] overflow-x-auto leading-relaxed select-all">
              {mcpStatus?.config_json ?? fallbackMcpJson}
            </pre>
            <div className="flex items-center justify-between gap-3 pt-0.5">
              <span className="text-[11px] font-mono-tabular text-[var(--text-tertiary)] truncate">
                {mcpStatus?.runtime_file ?? fallbackRuntimeFile}
              </span>
              <button
                type="button"
                disabled={!mcpStatus || mcpLoading}
                onClick={() => mcpStatus && void copyText("json", mcpStatus.config_json, "Конфиг MCP скопирован", "Вставьте JSON в настройки Claude Code, Codex, Antigravity или Paseo")}
                className="lg-btn-primary lg-btn-md shrink-0"
              >
                {copiedKey === "json" ? <Check className="w-3.5 h-3.5 stroke-[2.5]" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === "json" ? "Скопировано!" : "Скопировать конфиг MCP"}
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === "general" && (
        <div className="space-y-4">
          <div className="lg-card-muted rounded-[12px] p-3.5 space-y-3">
            <div className="flex items-start justify-between gap-3 flex-wrap">
              <div className="space-y-0.5 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
                    <ArrowDownCircle className="w-3.5 h-3.5 text-[var(--accent)]" />
                    Обновления приложения
                  </span>
                  {currentAppVersion && (
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-mono-tabular font-medium bg-[var(--bg-segmented)] text-[var(--text-secondary)]">
                      AntiDebrowser v{currentAppVersion}
                    </span>
                  )}
                </div>
                <div className="text-[11.5px] text-[var(--text-secondary)]">
                  {installingUpdate ? (
                    <span className="text-[var(--accent-text)] font-medium">
                      {updateProgress ? UPDATER_STAGES[updateProgress.stage] : UPDATER_STAGES.downloading}
                    </span>
                  ) : availableUpdate?.available && availableUpdate.version ? (
                    <span>
                      Доступна новая версия{" "}
                      <strong className="font-semibold font-mono-tabular text-[var(--text-primary)]">
                        v{availableUpdate.version}
                      </strong>
                      {runningProfilesCount > 0 ? " · запущенные профили будут бережно закрыты" : ""}
                    </span>
                  ) : availableUpdate && !availableUpdate.available ? (
                    <span className="inline-flex items-center gap-1.5 text-[var(--success-text)] font-medium">
                      <Check className="w-3.5 h-3.5 shrink-0" />
                      Установлена последняя версия
                    </span>
                  ) : (
                    <span>Проверка новых версий AntiDebrowser с криптографической подписью</span>
                  )}
                </div>
              </div>

              <button
                type="button"
                disabled={checkingUpdate || installingUpdate}
                onClick={() => void onCheckForUpdate()}
                className="lg-btn shrink-0"
              >
                {checkingUpdate ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--text-secondary)]" />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                )}
                Проверить обновления
              </button>
            </div>

            {availableUpdate?.available && availableUpdate.notes && !installingUpdate && (
              <div className="rounded-[9px] px-3 py-2 text-[11.5px] text-[var(--text-secondary)] bg-[var(--bg-card)] border border-[var(--border-hairline)] whitespace-pre-line leading-relaxed max-h-[96px] overflow-y-auto mac-scroll">
                {availableUpdate.notes}
              </div>
            )}

            {installingUpdate && (
              <div className="lg-tone-accent rounded-[10px] p-3 space-y-1.5">
                <div className="flex items-center justify-between text-[11.5px]">
                  <span className="font-semibold text-[var(--text-primary)]">
                    {updateProgress ? UPDATER_STAGES[updateProgress.stage] : UPDATER_STAGES.downloading}
                  </span>
                  <span className="font-mono-tabular font-semibold text-[var(--accent)]">
                    {updateProgress?.stage === "downloading"
                      ? updateProgressPct !== null
                        ? `${updateProgressPct}%`
                        : formatBytes(updateProgress.downloaded_bytes)
                      : "100%"}
                  </span>
                </div>
                <div className="h-1.5 rounded-full overflow-hidden bg-[var(--bg-card)]">
                  <div
                    style={{
                      width:
                        updateProgress?.stage === "downloading"
                          ? `${updateProgressPct ?? 25}%`
                          : "100%",
                    }}
                    className="h-full rounded-full bg-[var(--accent)] hig-transition"
                  />
                </div>
                {updateProgress?.stage === "downloading" && updateProgress.downloaded_bytes > 0 && (
                  <div className="text-[10.5px] font-mono-tabular text-[var(--text-secondary)]">
                    {formatBytes(updateProgress.downloaded_bytes)}
                    {updateProgress.total_bytes ? ` / ${formatBytes(updateProgress.total_bytes)}` : ""}
                  </div>
                )}
              </div>
            )}

            {availableUpdate?.available && availableUpdate.version && !installingUpdate && (
              <div className="flex items-center justify-end">
                <button
                  type="button"
                  onClick={() => void onInstallUpdate()}
                  className="lg-btn-primary lg-btn-md"
                >
                  <Download className="w-3.5 h-3.5" />
                  Обновить до v{availableUpdate.version} и перезапустить
                </button>
              </div>
            )}
          </div>

          <div className="space-y-1.5">
            <label className="text-[12px] font-semibold text-[var(--text-secondary)]">Оформление</label>
            <div className="lg-segmented grid grid-cols-3 gap-0.5 h-[34px]">
              {THEMES.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => void onSaveSettings({ theme: id })}
                  data-active={settings.theme === id ? "true" : "false"}
                  className="lg-segmented-item h-full inline-flex items-center justify-center gap-1.5 text-[12.5px]"
                >
                  <Icon className="w-3.5 h-3.5" />{label}
                </button>
              ))}
            </div>
          </div>

          <div className="lg-card-muted rounded-[12px] p-3.5">
            <SwitchRow
              label="Автозапуск постоянных профилей (Keep Open)"
              hint="При открытии AntiDebrowser автоматически поднимать профили с включённым Keep Open."
              checked={settings.auto_start_keep_open}
              onChange={(v) => void onSaveSettings({ auto_start_keep_open: v })}
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-[12px] font-semibold text-[var(--text-secondary)]">Политика WebRTC по умолчанию для новых профилей</label>
            <select
              value={settings.default_webrtc_policy}
              onChange={(e) => void onSaveSettings({ default_webrtc_policy: e.target.value as T.WebRtcPolicy })}
              className="hig-input w-full rounded-[10px] px-3 py-2 text-[12.5px]"
            >
              <option value="disable_non_proxied_udp">{webrtcFullLabel("disable_non_proxied_udp")}</option>
              <option value="default_public_interface_only">{webrtcFullLabel("default_public_interface_only")}</option>
              {settings.default_webrtc_policy === "disabled" && <option value="disabled">{webrtcFullLabel("disabled")}</option>}
            </select>
          </div>

          <div className="lg-card-muted rounded-[12px] p-3.5 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                <HardDrive className="w-3.5 h-3.5 text-[var(--text-secondary)]" />Папка данных приложения
              </span>
              <button type="button" onClick={() => void copyText("dir", settings.data_dir, "Папка данных")} className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-[var(--accent)] hover:underline cursor-pointer">
                {copiedKey === "dir" ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                {copiedKey === "dir" ? "Скопировано" : "Копировать"}
              </button>
            </div>
            <p className="text-[11.5px] font-mono-tabular text-[var(--text-secondary)] break-all">
              {settings.data_dir || fallbackDataDir}
            </p>
          </div>
        </div>
      )}
    </ModalShell>
  );
}
