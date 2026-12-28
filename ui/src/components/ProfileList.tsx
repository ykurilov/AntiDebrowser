import {
  AlertTriangle, AppWindow, Copy, Download, History, Loader2, Pencil, Pin, Play, Plus, RefreshCw,
  RotateCcw, ShieldCheck, ShieldOff, Square, Star, Trash2,
} from "lucide-react";
import type { CloseCleanupPolicy, Profile, ProfileRuntimeView, SavedProxyView, ViewMode } from "../types";
import { formatSerial, getProxyCapsule, platformLabel } from "../utils/format";
import { ConfirmPurgeButton } from "./ConfirmPurgeButton";
import { ProfileAvatar } from "./ui";

function getCloseCleanupBadge(policy?: CloseCleanupPolicy | null) {
  if (!policy) return null;
  const parts = [
    policy.clear_history && "история",
    policy.clear_tabs && "вкладки",
    policy.clear_cookies && "cookies",
    policy.clear_site_storage && "хранилище",
  ].filter(Boolean) as string[];
  if (parts.length === 0) return null;
  return {
    label: parts.length === 1 ? `Очистка: ${parts[0]}` : `Автоочистка (${parts.length})`,
    title: `Очищается при закрытии: ${parts.join(", ")}`,
  };
}

interface ProfileListProps {
  profiles: Profile[];
  savedProxiesById?: Record<string, SavedProxyView>;
  runtimeById: Record<string, ProfileRuntimeView>;
  defaultAgentProfileId?: string | null;
  viewMode: ViewMode;
  isTrashView: boolean;
  hasActiveFilters: boolean;
  onStartProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onFocusProfile: (profileId: string) => void;
  onEditProfile: (profile: Profile) => void;
  onCloneProfile: (profile: Profile) => void;
  onBackupsProfile: (profile: Profile) => void;
  onTrashProfile: (profile: Profile) => void;
  onRestoreProfile: (profile: Profile) => void;
  onPurgeProfile: (profile: Profile) => void;
  onResetFilters: () => void;
  onCreateProfile: () => void;
  onSetupRuntime?: () => void;
  runtimeDownloading?: boolean;
}

export function ProfileList({
  profiles, savedProxiesById = {}, runtimeById, defaultAgentProfileId = null, viewMode, isTrashView, hasActiveFilters,
  onStartProfile, onStopProfile, onFocusProfile, onEditProfile, onCloneProfile, onBackupsProfile,
  onTrashProfile, onRestoreProfile, onPurgeProfile, onResetFilters, onCreateProfile,
  onSetupRuntime, runtimeDownloading = false,
}: ProfileListProps) {
  if (profiles.length === 0) {
    return (
      <div className="flex-1 flex items-center justify-center p-10">
        <div className="max-w-sm text-center animate-fade-in">
          <div className="lg-grouped-list w-14 h-14 mx-auto rounded-[16px] flex items-center justify-center mb-4">
            {isTrashView ? <Trash2 className="w-6 h-6 text-[var(--text-tertiary)]" /> : <ShieldCheck className="w-6 h-6 text-[var(--accent)]" />}
          </div>
          <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
            {isTrashView ? "Корзина пуста" : hasActiveFilters ? "Профили не найдены" : "Пока нет ни одного профиля"}
          </h2>
          <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
            {isTrashView
              ? "Удалённые профили хранятся здесь вместе с cookies до окончательной очистки."
              : hasActiveFilters
                ? "Попробуйте изменить поисковый запрос или сбросить выбранные фильтры."
                : "Создайте изолированный Chromium-профиль с собственным отпечатком, прокси и защитой WebRTC."}
          </p>
          <div className="mt-5 flex items-center justify-center gap-2.5">
            {hasActiveFilters ? (
              <button type="button" onClick={onResetFilters} className="lg-btn lg-btn-md">
                <RotateCcw className="w-3.5 h-3.5" />
                Сбросить фильтры
              </button>
            ) : !isTrashView ? (
              <button type="button" onClick={onCreateProfile} className="lg-btn-primary lg-btn-md">
                <Plus className="w-4 h-4 stroke-[2.4]" />
                Создать первый профиль
              </button>
            ) : null}
          </div>
        </div>
      </div>
    );
  }

  const rowMeta = (profile: Profile) => {
    const rt = runtimeById[profile.id];
    const state = rt?.state ?? "stopped";
    return {
      rt,
      isRunning: state === "running",
      isBusy: state === "starting" || state === "stopping",
      proxy: getProxyCapsule(profile, profile.proxy_id ? savedProxiesById[profile.proxy_id] : null),
      cleanupBadge: getCloseCleanupBadge(profile.close_cleanup),
      isDefaultAgent: !isTrashView && defaultAgentProfileId === profile.id && !profile.block_agent_access,
    };
  };

  const renderActions = (p: Profile, isRunning: boolean, isBusy: boolean, compact = false) => (
    <ProfileActions
      isRunning={isRunning} isBusy={isBusy} isTrashView={isTrashView} compact={compact}
      onSetupRuntime={onSetupRuntime} runtimeDownloading={runtimeDownloading}
      onStart={() => onStartProfile(p.id)} onStop={() => onStopProfile(p.id)} onFocus={() => onFocusProfile(p.id)}
      onEdit={() => onEditProfile(p)} onClone={() => onCloneProfile(p)} onBackups={() => onBackupsProfile(p)} onTrash={() => onTrashProfile(p)}
      onRestore={() => onRestoreProfile(p)} onPurge={() => onPurgeProfile(p)}
    />
  );

  if (viewMode === "table") {
    return (
      <div className="flex-1 overflow-y-auto mac-scroll px-5 pb-5 pt-1">
        <div className="lg-grouped-list rounded-[16px] overflow-hidden">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="lg-hairline-b text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">
                <th className="py-2.5 pl-4 pr-3">Профиль</th>
                <th className="py-2.5 px-3">Прокси</th>
                <th className="py-2.5 px-3 hidden lg:table-cell">Отпечаток</th>
                <th className="py-2.5 px-3 hidden xl:table-cell">Папка</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Действия</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((profile, idx) => {
                const { rt, isRunning, isBusy, proxy, cleanupBadge, isDefaultAgent } = rowMeta(profile);
                return (
                  <tr
                    key={profile.id}
                    onClick={!isTrashView ? () => onEditProfile(profile) : undefined}
                    className={`group hig-transition ${idx > 0 ? "lg-hairline-t" : ""} ${!isTrashView ? "hover:bg-[var(--bg-card-hover)] cursor-pointer" : ""}`}
                  >
                    <td className="py-2.5 pl-4 pr-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <ProfileAvatar name={profile.name} seed={profile.fingerprint.seed} running={isRunning} size="sm" />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-[11px] font-medium text-[var(--text-tertiary)] tabular-nums shrink-0">{formatSerial(profile.serial, profile.custom_no)}</span>
                            <span className="text-[13px] font-semibold text-[var(--text-primary)] truncate">{profile.name}</span>
                            {profile.keep_open && <Pin className="w-3 h-3 shrink-0 text-[var(--text-tertiary)]" aria-label="Постоянный профиль" />}
                            {isDefaultAgent && <span title="По умолчанию для ИИ" className="inline-flex shrink-0"><Star className="w-3 h-3 text-[var(--text-tertiary)]" aria-label="По умолчанию для ИИ" /></span>}
                            {profile.block_agent_access && <ShieldOff className="w-3 h-3 shrink-0 text-[var(--text-tertiary)]" aria-label="Доступ агентам (MCP) запрещён" />}
                            {rt?.needs_restart && <span className="text-[11px] font-medium shrink-0 text-[var(--warning-text)]">· Перезапуск</span>}
                          </div>
                          {(cleanupBadge || profile.notes) && (
                            <p className="text-[11.5px] text-[var(--text-tertiary)] truncate max-w-[260px]">
                              {cleanupBadge ? cleanupBadge.label : profile.notes}
                            </p>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="py-2.5 px-3"><ProxyInline presentation={proxy} /></td>
                    <td className="py-2.5 px-3 hidden lg:table-cell">
                      <div className="text-[12px] text-[var(--text-secondary)] tabular-nums truncate">
                        {platformLabel(profile.fingerprint.platform_os)} · {profile.fingerprint.screen_width}×{profile.fingerprint.screen_height} · {profile.fingerprint.timezone}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 hidden xl:table-cell">
                      <span className="text-[12px] text-[var(--text-secondary)] truncate">{profile.group_name || "—"}</span>
                    </td>
                    <td className="py-2.5 pl-3 pr-4 text-right" onClick={(e) => e.stopPropagation()}>
                      {renderActions(profile, isRunning, isBusy, true)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 overflow-y-auto mac-scroll px-5 pb-5 pt-1">
      <div className="lg-grouped-list rounded-[16px] overflow-hidden">
        {profiles.map((profile, idx) => {
          const { rt, isRunning, isBusy, proxy, cleanupBadge, isDefaultAgent } = rowMeta(profile);
          return (
            <article
              key={profile.id}
              onClick={!isTrashView ? () => onEditProfile(profile) : undefined}
              className={`group relative px-4 py-3.5 hig-transition ${idx > 0 ? "lg-hairline-t" : ""} ${!isTrashView ? "hover:bg-[var(--bg-card-hover)] cursor-pointer" : ""}`}
            >
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0 flex-1">
                  <ProfileAvatar name={profile.name} seed={profile.fingerprint.seed} running={isRunning} size="md" />
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[11.5px] font-medium text-[var(--text-tertiary)] tabular-nums shrink-0">{formatSerial(profile.serial, profile.custom_no)}</span>
                      <h3 className="text-[13.5px] font-semibold tracking-[-0.012em] text-[var(--text-primary)] truncate">{profile.name}</h3>
                      {isRunning && (
                        <span className="inline-flex items-center gap-1 text-[11.5px] font-medium shrink-0 text-[var(--success-text)]">
                          <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
                          Запущен
                        </span>
                      )}
                      {rt?.needs_restart && (
                        <span className="inline-flex items-center gap-1 text-[11.5px] font-medium shrink-0 text-[var(--warning-text)]">
                          <RefreshCw className="w-3 h-3" />
                          Перезапуск
                        </span>
                      )}
                      {profile.keep_open && (
                        <span title="Постоянный профиль (Keep Open)" className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0">
                          <Pin className="w-3 h-3" /><span className="hidden sm:inline">Постоянный</span>
                        </span>
                      )}
                      {isDefaultAgent && (
                        <span title="Профиль по умолчанию для ИИ-агентов (MCP)" className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0">
                          <Star className="w-3 h-3" /><span className="hidden sm:inline">По умолчанию для ИИ</span>
                        </span>
                      )}
                      {profile.block_agent_access && (
                        <span title="Доступ агентам (MCP) запрещён" className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0">
                          <ShieldOff className="w-3 h-3" /><span className="hidden sm:inline">Без MCP</span>
                        </span>
                      )}
                      {profile.group_name && <span className="hidden xl:inline text-[11.5px] text-[var(--text-tertiary)] truncate shrink-0">· {profile.group_name}</span>}
                    </div>

                    <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)] tabular-nums min-w-0 truncate">
                      <ProxyInline presentation={proxy} />
                      <span className="text-[var(--text-tertiary)] opacity-60 shrink-0">·</span>
                      <span className="truncate">
                        {platformLabel(profile.fingerprint.platform_os)} · {profile.fingerprint.screen_width}×{profile.fingerprint.screen_height} · {profile.fingerprint.timezone} · {profile.fingerprint.locale}
                        {cleanupBadge && <span title={cleanupBadge.title}> · {cleanupBadge.label}</span>}
                      </span>
                    </div>

                    {profile.proxy_error && !isTrashView && (
                      <div className="flex items-center gap-1.5 text-[11.5px] font-medium pt-0.5 truncate text-[var(--danger-text)]">
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                        <span className="truncate">{profile.proxy_error}</span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="shrink-0 flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                  {renderActions(profile, isRunning, isBusy)}
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}

const TONE_COLOR = {
  success: { text: "var(--success-text)", dot: "var(--success)" },
  danger: { text: "var(--danger-text)", dot: "var(--danger)" },
  warning: { text: "var(--warning-text)", dot: "var(--warning)" },
  neutral: { text: "var(--text-tertiary)", dot: null },
};

function ProxyInline({ presentation }: { presentation: ReturnType<typeof getProxyCapsule> }) {
  if (presentation.isDirect) {
    return (
      <span className="inline-flex items-center gap-1 text-[var(--text-secondary)] shrink-0">
        <span className="text-[12px] leading-none">{presentation.flag}</span>
        <span>Прямой IP</span>
      </span>
    );
  }
  const { text, dot } = TONE_COLOR[presentation.tone];
  return (
    <span className="inline-flex items-center gap-1.5 shrink-0 max-w-full">
      <span className="text-[12.5px] leading-none shrink-0">{presentation.flag}</span>
      <span className="font-mono-tabular text-[var(--text-primary)] truncate max-w-[175px]">{presentation.endpoint}</span>
      {presentation.latencyMs !== null && (
        <><span className="text-[var(--text-tertiary)] opacity-60">·</span><span className="text-[var(--text-tertiary)] shrink-0">{presentation.latencyMs} мс</span></>
      )}
      <span className="text-[var(--text-tertiary)] opacity-60">·</span>
      <span style={{ color: text }} className="inline-flex items-center gap-1 font-medium shrink-0">
        {(presentation.tone === "danger" || presentation.tone === "warning") && dot && (
          <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: dot }} />
        )}
        {presentation.badgeText}
      </span>
    </span>
  );
}

function ProfileActions({
  isRunning, isBusy, isTrashView, compact = false, onSetupRuntime, runtimeDownloading = false,
  onStart, onStop, onFocus, onEdit, onClone, onBackups, onTrash, onRestore, onPurge,
}: {
  isRunning: boolean; isBusy: boolean; isTrashView: boolean; compact?: boolean;
  onSetupRuntime?: () => void; runtimeDownloading?: boolean;
  onStart: () => void; onStop: () => void; onFocus: () => void; onEdit: () => void;
  onClone: () => void; onBackups: () => void; onTrash: () => void; onRestore: () => void; onPurge: () => void;
}) {
  if (isTrashView) {
    return (
      <div className="inline-flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
        <button type="button" onClick={onRestore} className="lg-btn-tinted"><RotateCcw className="w-3 h-3" />Восстановить</button>
        <ConfirmPurgeButton onConfirm={onPurge} />
      </div>
    );
  }
  const trashLabel = isRunning ? "Сначала остановите профиль" : "Переместить в корзину";
  return (
    <div className="inline-flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
      {isBusy ? (
        <span className="lg-btn opacity-75 pointer-events-none"><Loader2 className="w-3 h-3 animate-spin" /><span>{compact ? "…" : "Обработка…"}</span></span>
      ) : isRunning ? (
        <>
          <button type="button" onClick={onFocus} className="lg-btn"><AppWindow className="w-3.5 h-3.5 text-[var(--accent-text)]" />Окно</button>
          <button type="button" onClick={onStop} className="lg-btn-danger"><Square className="w-2.5 h-2.5 fill-current" />Стоп</button>
        </>
      ) : onSetupRuntime ? (
        runtimeDownloading ? (
          <button type="button" onClick={onSetupRuntime} className="lg-btn">
            <Loader2 className="w-3 h-3 animate-spin" />
            <span>Установка…</span>
          </button>
        ) : (
          <button type="button" onClick={onSetupRuntime} className="lg-btn-tinted">
            <Download className="w-3 h-3" />
            <span>Установить браузер</span>
          </button>
        )
      ) : (
        <button type="button" onClick={onStart} className="lg-btn-tinted"><Play className="w-2.5 h-2.5 fill-current" />Запустить</button>
      )}
      <div className="lg-pill-group">
        <button type="button" onClick={onEdit} title="Редактировать профиль" aria-label="Редактировать профиль"><Pencil className="w-3 h-3" /></button>
        <button type="button" onClick={onBackups} title="Снимки профиля" aria-label="Снимки профиля"><History className="w-3 h-3" /></button>
        <button type="button" onClick={onClone} title="Клонировать профиль" aria-label="Клонировать профиль"><Copy className="w-3 h-3" /></button>
        <button type="button" onClick={onTrash} title={trashLabel} aria-label={trashLabel} disabled={isRunning || isBusy} className="hover:!text-[var(--danger-text)] hover:!bg-[var(--danger-soft)]">
          <Trash2 className="w-3 h-3" />
        </button>
      </div>
    </div>
  );
}
