import {
  AlertTriangle,
  AppWindow,
  Clock,
  Copy,
  Eraser,
  Globe,
  Laptop,
  Loader2,
  Monitor,
  Pencil,
  Pin,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  Square,
  Trash2,
} from "lucide-react";
import type {
  CloseCleanupPolicy,
  Profile,
  ProfileRuntimeView,
  ViewMode,
} from "../types";
import { ConfirmPurgeButton } from "./ConfirmPurgeButton";
import {
  avatarPaletteFromSeed,
  formatSerial,
  getProxyCapsule,
  platformLabel,
  profileInitials,
  webrtcShortLabel,
} from "../utils/format";

function getCloseCleanupBadge(policy?: CloseCleanupPolicy | null): {
  label: string;
  title: string;
} | null {
  if (!policy) return null;
  const parts: string[] = [];
  if (policy.clear_history) parts.push("история");
  if (policy.clear_tabs) parts.push("вкладки");
  if (policy.clear_cookies) parts.push("cookies");
  if (policy.clear_site_storage) parts.push("хранилище");
  if (parts.length === 0) return null;
  const label =
    parts.length === 1
      ? `Очистка: ${parts[0]}`
      : `Автоочистка (${parts.length})`;
  return {
    label,
    title: `Очищается при закрытии: ${parts.join(", ")}`,
  };
}

interface ProfileListProps {
  profiles: Profile[];
  runtimeById: Record<string, ProfileRuntimeView>;
  selectedProfileId: string | null;
  viewMode: ViewMode;
  isTrashView: boolean;
  hasActiveFilters: boolean;
  onSelectProfile: (profileId: string) => void;
  onStartProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onFocusProfile: (profileId: string) => void;
  onEditProfile: (profile: Profile) => void;
  onCloneProfile: (profile: Profile) => void;
  onTrashProfile: (profile: Profile) => void;
  onRestoreProfile: (profile: Profile) => void;
  onPurgeProfile: (profile: Profile) => void;
  onResetFilters: () => void;
  onCreateProfile: () => void;
}

export function ProfileList({
  profiles,
  runtimeById,
  selectedProfileId,
  viewMode,
  isTrashView,
  hasActiveFilters,
  onSelectProfile,
  onStartProfile,
  onStopProfile,
  onFocusProfile,
  onEditProfile,
  onCloneProfile,
  onTrashProfile,
  onRestoreProfile,
  onPurgeProfile,
  onResetFilters,
  onCreateProfile,
}: ProfileListProps) {
  if (profiles.length === 0) {
    return (
      <div className="flex-1 flex items-center justify-center p-10">
        <div className="max-w-sm text-center animate-fade-in">
          <div
            style={{
              backgroundColor: "var(--bg-card)",
              border: "1px solid var(--border-hairline)",
              boxShadow: "var(--shadow-card)",
            }}
            className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center mb-4"
          >
            {isTrashView ? (
              <Trash2 className="w-6 h-6 text-[var(--text-tertiary)]" />
            ) : (
              <ShieldCheck
                className="w-6 h-6"
                style={{ color: "var(--accent)" }}
              />
            )}
          </div>
          <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
            {isTrashView
              ? "Корзина пуста"
              : hasActiveFilters
                ? "Профили не найдены"
                : "Пока нет ни одного профиля"}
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
              <button
                type="button"
                onClick={onResetFilters}
                style={{
                  backgroundColor: "var(--bg-card)",
                  border: "1px solid var(--border-strong)",
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[10px] text-[13px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-card-hover)] active:scale-[0.98] hig-transition cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Сбросить фильтры
              </button>
            ) : !isTrashView ? (
              <button
                type="button"
                onClick={onCreateProfile}
                style={{
                  backgroundColor: "var(--accent)",
                  boxShadow: "0 2px 6px rgba(0, 122, 255, 0.28)",
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[10px] text-[13px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
              >
                <Plus className="w-4 h-4 stroke-[2.5]" />
                Создать первый профиль
              </button>
            ) : null}
          </div>
        </div>
      </div>
    );
  }

  if (viewMode === "table") {
    return (
      <div className="flex-1 overflow-y-auto mac-scroll px-5 py-4">
        <div
          style={{
            backgroundColor: "var(--bg-card)",
            border: "1px solid var(--border-hairline)",
            boxShadow: "var(--shadow-card)",
          }}
          className="rounded-[14px] overflow-hidden"
        >
          <table className="w-full border-collapse text-left">
            <thead>
              <tr
                style={{
                  borderBottom: "1px solid var(--border-hairline)",
                  backgroundColor: "var(--bg-elevated)",
                }}
                className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--text-tertiary)]"
              >
                <th className="py-2.5 pl-4 pr-3">Профиль</th>
                <th className="py-2.5 px-3">Прокси</th>
                <th className="py-2.5 px-3 hidden lg:table-cell">Отпечаток</th>
                <th className="py-2.5 px-3 hidden xl:table-cell">Папка / Теги</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Действия</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((profile, idx) => {
                const rt = runtimeById[profile.id];
                const state = rt?.state ?? "stopped";
                const isRunning = state === "running";
                const isBusy = state === "starting" || state === "stopping";
                const isSelected = selectedProfileId === profile.id;
                const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
                const proxy = getProxyCapsule(profile);
                const cleanupBadge = getCloseCleanupBadge(profile.close_cleanup);

                return (
                  <tr
                    key={profile.id}
                    onClick={() => onSelectProfile(profile.id)}
                    style={{
                      borderTop:
                        idx > 0 ? "1px solid var(--border-hairline)" : undefined,
                      backgroundColor: isSelected
                        ? "var(--bg-card-selected)"
                        : undefined,
                    }}
                    className="group hig-transition hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
                  >
                    {/* Profile */}
                    <td className="py-2.5 pl-4 pr-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="relative shrink-0">
                          <div
                            style={{
                              background: `linear-gradient(135deg, ${palette.from}, ${palette.to})`,
                              boxShadow: isRunning
                                ? "var(--running-glow)"
                                : undefined,
                            }}
                            className="w-8 h-8 rounded-[9px] flex items-center justify-center text-[11.5px] font-bold text-white tracking-tight"
                          >
                            {profileInitials(profile.name)}
                          </div>
                          {isRunning && (
                            <span
                              style={{
                                backgroundColor: "var(--success)",
                                boxShadow: "0 0 0 2px var(--bg-card)",
                              }}
                              className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full"
                            />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[11px] font-semibold text-[var(--text-tertiary)] tabular-nums">
                              {formatSerial(profile.serial, profile.custom_no)}
                            </span>
                            <span className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                              {profile.name}
                            </span>
                            {profile.keep_open && (
                              <span
                                title="Постоянный профиль (Keep Open)"
                                style={{
                                  backgroundColor: "var(--accent-soft)",
                                  color: "var(--accent)",
                                }}
                                className="inline-flex items-center px-1.5 py-[1px] rounded-full text-[10px] font-semibold shrink-0"
                              >
                                <Pin className="w-2.5 h-2.5" />
                              </span>
                            )}
                            {profile.block_agent_access && (
                              <span
                                title="Доступ агентам (MCP) запрещён"
                                style={{
                                  backgroundColor: "var(--bg-segmented)",
                                  color: "var(--text-secondary)",
                                  border: "1px solid var(--border-hairline)",
                                }}
                                className="inline-flex items-center px-1.5 py-[1px] rounded-full text-[10px] font-semibold shrink-0"
                              >
                                <ShieldOff className="w-2.5 h-2.5" />
                              </span>
                            )}
                            {rt?.needs_restart && (
                              <span
                                style={{
                                  backgroundColor: "var(--warning-soft)",
                                  color: "var(--warning-text)",
                                }}
                                className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-full text-[10px] font-semibold shrink-0"
                              >
                                Перезапуск
                              </span>
                            )}
                          </div>
                          {profile.notes && (
                            <p className="text-[11.5px] text-[var(--text-tertiary)] truncate max-w-[260px]">
                              {profile.notes}
                            </p>
                          )}
                        </div>
                      </div>
                    </td>

                    {/* Proxy */}
                    <td className="py-2.5 px-3">
                      <ProxyPill presentation={proxy} compact />
                    </td>

                    {/* Fingerprint */}
                    <td className="py-2.5 px-3 hidden lg:table-cell">
                      <div className="flex items-center gap-2 text-[11.5px] text-[var(--text-secondary)] tabular-nums">
                        <span className="font-medium text-[var(--text-primary)]">
                          {platformLabel(profile.fingerprint.platform_os)}
                        </span>
                        <span className="opacity-40">·</span>
                        <span>
                          {profile.fingerprint.screen_width}×
                          {profile.fingerprint.screen_height}
                        </span>
                        <span className="opacity-40">·</span>
                        <span className="truncate max-w-[110px]">
                          {profile.fingerprint.timezone}
                        </span>
                      </div>
                    </td>

                    {/* Group / Tags */}
                    <td className="py-2.5 px-3 hidden xl:table-cell">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        {profile.group_name && (
                          <span
                            style={{
                              backgroundColor: "var(--bg-segmented)",
                              color: "var(--text-secondary)",
                            }}
                            className="px-2 py-0.5 rounded-md text-[11px] font-medium"
                          >
                            {profile.group_name}
                          </span>
                        )}
                        {cleanupBadge && (
                          <span
                            title={cleanupBadge.title}
                            style={{
                              backgroundColor: "var(--warning-soft)",
                              color: "var(--warning-text)",
                            }}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10.5px] font-medium"
                          >
                            <Eraser className="w-2.5 h-2.5 shrink-0" />
                            {cleanupBadge.label}
                          </span>
                        )}
                        {profile.tags.slice(0, 2).map((tag) => (
                          <span
                            key={tag}
                            style={{
                              border: "1px solid var(--border-hairline)",
                              color: "var(--text-tertiary)",
                            }}
                            className="px-1.5 py-0.5 rounded-full text-[10.5px]"
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>
                    </td>

                    {/* Actions */}
                    <td
                      className="py-2.5 pl-3 pr-4 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <ProfileActions
                        isRunning={isRunning}
                        isBusy={isBusy}
                        isTrashView={isTrashView}
                        compact
                        onStart={() => onStartProfile(profile.id)}
                        onStop={() => onStopProfile(profile.id)}
                        onFocus={() => onFocusProfile(profile.id)}
                        onEdit={() => onEditProfile(profile)}
                        onClone={() => onCloneProfile(profile)}
                        onTrash={() => onTrashProfile(profile)}
                        onRestore={() => onRestoreProfile(profile)}
                        onPurge={() => onPurgeProfile(profile)}
                      />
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

  // Cards View (airy, expressive macOS cards)
  return (
    <div className="flex-1 overflow-y-auto mac-scroll px-5 py-4 space-y-2.5">
      {profiles.map((profile) => {
        const rt = runtimeById[profile.id];
        const state = rt?.state ?? "stopped";
        const isRunning = state === "running";
        const isBusy = state === "starting" || state === "stopping";
        const isSelected = selectedProfileId === profile.id;
        const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
        const proxy = getProxyCapsule(profile);
        const cleanupBadge = getCloseCleanupBadge(profile.close_cleanup);

        return (
          <article
            key={profile.id}
            onClick={() => onSelectProfile(profile.id)}
            className={`group relative rounded-[14px] p-4 hig-transition cursor-pointer ${
              isSelected ? "hig-card-selected" : "hig-card"
            }`}
          >
            <div className="flex items-start justify-between gap-4">
              {/* Left side: Avatar + Identity + Capsules */}
              <div className="flex items-start gap-3.5 min-w-0 flex-1">
                {/* Monogram Avatar with live emerald halo */}
                <div className="relative shrink-0 mt-0.5">
                  {isRunning && (
                    <span
                      style={{ border: "2px solid var(--success)" }}
                      className="absolute -inset-1 rounded-[15px] opacity-35 animate-pulse-ring pointer-events-none"
                    />
                  )}
                  <div
                    style={{
                      background: `linear-gradient(135deg, ${palette.from}, ${palette.to})`,
                      boxShadow: isRunning
                        ? "var(--running-glow)"
                        : `0 3px 10px ${palette.shadow}`,
                    }}
                    className="w-11 h-11 rounded-[12px] flex items-center justify-center text-[14px] font-bold text-white tracking-[-0.02em] select-none"
                  >
                    {profileInitials(profile.name)}
                  </div>
                  {isRunning && (
                    <span
                      style={{
                        backgroundColor: "var(--success)",
                        boxShadow: "0 0 0 2.5px var(--bg-card)",
                      }}
                      className="absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full"
                      title="Профиль запущен"
                    />
                  )}
                </div>

                {/* Main info column */}
                <div className="min-w-0 flex-1 space-y-2">
                  {/* Title row */}
                  <div className="flex items-center flex-wrap gap-2">
                    <span className="text-[11.5px] font-semibold text-[var(--text-tertiary)] tabular-nums">
                      {formatSerial(profile.serial, profile.custom_no)}
                    </span>
                    <h3 className="text-[14.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
                      {profile.name}
                    </h3>

                    {isRunning && (
                      <span
                        style={{
                          backgroundColor: "var(--success-soft)",
                          color: "var(--success-text)",
                        }}
                        className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[11px] font-semibold"
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full"
                          style={{ backgroundColor: "var(--success)" }}
                        />
                        Запущен
                      </span>
                    )}

                    {profile.keep_open && (
                      <span
                        style={{
                          backgroundColor: "var(--accent-soft)",
                          color: "var(--accent)",
                        }}
                        className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[11px] font-semibold"
                      >
                        <Pin className="w-2.5 h-2.5" />
                        Постоянный
                      </span>
                    )}

                    {profile.block_agent_access && (
                      <span
                        title="Доступ агентам (MCP) запрещён"
                        style={{
                          backgroundColor: "var(--bg-segmented)",
                          color: "var(--text-secondary)",
                          border: "1px solid var(--border-hairline)",
                        }}
                        className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[11px] font-medium"
                      >
                        <ShieldOff className="w-2.5 h-2.5" />
                        Без MCP
                      </span>
                    )}

                    {rt?.needs_restart && (
                      <span
                        style={{
                          backgroundColor: "var(--warning-soft)",
                          color: "var(--warning-text)",
                          border: "1px solid var(--warning-border)",
                        }}
                        className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[11px] font-semibold"
                      >
                        <RefreshCw className="w-2.5 h-2.5" />
                        Нужен перезапуск
                      </span>
                    )}

                    {profile.group_name && (
                      <span
                        style={{
                          backgroundColor: "var(--bg-segmented)",
                          color: "var(--text-secondary)",
                        }}
                        className="px-2 py-[2px] rounded-md text-[11px] font-medium"
                      >
                        {profile.group_name}
                      </span>
                    )}
                  </div>

                  {/* Proxy capsule + Fingerprint strip */}
                  <div className="flex items-center flex-wrap gap-2">
                    <ProxyPill presentation={proxy} />

                    <div
                      style={{
                        backgroundColor: "var(--bg-elevated)",
                        border: "1px solid var(--border-hairline)",
                      }}
                      className="inline-flex items-center flex-wrap gap-x-2.5 gap-y-1 px-2.5 py-1 rounded-[9px] text-[11.5px] text-[var(--text-secondary)] tabular-nums"
                    >
                      <span className="inline-flex items-center gap-1 font-medium text-[var(--text-primary)]">
                        <Laptop className="w-3 h-3 text-[var(--text-tertiary)]" />
                        {platformLabel(profile.fingerprint.platform_os)}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Monitor className="w-3 h-3 text-[var(--text-tertiary)]" />
                        {profile.fingerprint.screen_width}×
                        {profile.fingerprint.screen_height}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3 text-[var(--text-tertiary)]" />
                        {profile.fingerprint.timezone}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Globe className="w-3 h-3 text-[var(--text-tertiary)]" />
                        {profile.fingerprint.locale}
                      </span>
                      <span
                        className="inline-flex items-center gap-1 font-medium"
                        style={{ color: "var(--success-text)" }}
                      >
                        <ShieldCheck className="w-3 h-3" />
                        {webrtcShortLabel(profile.webrtc_policy)}
                      </span>
                    </div>
                  </div>

                  {/* Tags, Close Cleanup Badge & Note Preview */}
                  {(cleanupBadge || profile.tags.length > 0 || profile.notes) && (
                    <div className="flex items-center flex-wrap gap-1.5 pt-0.5">
                      {cleanupBadge && (
                        <span
                          title={cleanupBadge.title}
                          style={{
                            backgroundColor: "var(--warning-soft)",
                            border: "1px solid var(--warning-border)",
                            color: "var(--warning-text)",
                          }}
                          className="inline-flex items-center gap-1 px-2 py-[1.5px] rounded-full text-[11px] font-medium"
                        >
                          <Eraser className="w-3 h-3 shrink-0" />
                          {cleanupBadge.label}
                        </span>
                      )}
                      {profile.tags.map((tag) => (
                        <span
                          key={tag}
                          style={{
                            backgroundColor: "var(--bg-hover-subtle)",
                            border: "1px solid var(--border-hairline)",
                            color: "var(--text-secondary)",
                          }}
                          className="px-2 py-[1.5px] rounded-full text-[11px] font-medium"
                        >
                          #{tag}
                        </span>
                      ))}
                      {profile.notes && (
                        <span className="text-[12px] text-[var(--text-tertiary)] truncate max-w-[460px] ml-0.5">
                          {profile.notes}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Right side: Action controls */}
              <div
                className="shrink-0 flex items-center gap-1.5 pt-0.5"
                onClick={(e) => e.stopPropagation()}
              >
                <ProfileActions
                  isRunning={isRunning}
                  isBusy={isBusy}
                  isTrashView={isTrashView}
                  onStart={() => onStartProfile(profile.id)}
                  onStop={() => onStopProfile(profile.id)}
                  onFocus={() => onFocusProfile(profile.id)}
                  onEdit={() => onEditProfile(profile)}
                  onClone={() => onCloneProfile(profile)}
                  onTrash={() => onTrashProfile(profile)}
                  onRestore={() => onRestoreProfile(profile)}
                  onPurge={() => onPurgeProfile(profile)}
                />
              </div>
            </div>

            {/* Inline diagnostic callout if proxy is quarantined */}
            {profile.proxy_error && !isTrashView && (
              <div
                style={{
                  backgroundColor: "var(--danger-soft)",
                  border: "1px solid var(--danger-border)",
                  color: "var(--danger-text)",
                }}
                className="mt-3 flex items-center gap-2 px-3 py-1.5 rounded-[9px] text-[11.5px] font-medium"
              >
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">{profile.proxy_error}</span>
              </div>
            )}
          </article>
        );
      })}
    </div>
  );
}

function ProxyPill({
  presentation,
  compact = false,
}: {
  presentation: ReturnType<typeof getProxyCapsule>;
  compact?: boolean;
}) {
  const toneStyles = {
    success: {
      dot: "var(--success)",
      badgeBg: "var(--success-soft)",
      badgeText: "var(--success-text)",
      border: "var(--border-hairline)",
    },
    warning: {
      dot: "var(--warning)",
      badgeBg: "var(--warning-soft)",
      badgeText: "var(--warning-text)",
      border: "var(--warning-border)",
    },
    danger: {
      dot: "var(--danger)",
      badgeBg: "var(--danger-soft)",
      badgeText: "var(--danger-text)",
      border: "var(--danger-border)",
    },
    neutral: {
      dot: "var(--text-tertiary)",
      badgeBg: "var(--bg-segmented)",
      badgeText: "var(--text-secondary)",
      border: "var(--border-hairline)",
    },
  }[presentation.tone];

  if (presentation.isDirect) {
    return (
      <span
        style={{
          backgroundColor: "var(--bg-elevated)",
          border: "1px solid var(--border-hairline)",
          color: "var(--text-secondary)",
        }}
        className={`inline-flex items-center gap-1.5 rounded-[9px] font-medium ${
          compact ? "px-2 py-0.5 text-[11.5px]" : "px-2.5 py-1 text-[11.5px]"
        }`}
      >
        <span className="text-[12px] leading-none">{presentation.flag}</span>
        <span>Прямой IP</span>
      </span>
    );
  }

  return (
    <span
      style={{
        backgroundColor: "var(--bg-elevated)",
        border: `1px solid ${toneStyles.border}`,
      }}
      className={`inline-flex items-center gap-1.5 rounded-[9px] tabular-nums max-w-full ${
        compact ? "px-2 py-0.5 text-[11.5px]" : "px-2.5 py-1 text-[11.5px]"
      }`}
    >
      <span className="text-[13px] leading-none shrink-0">
        {presentation.flag}
      </span>
      <span className="font-mono-tabular font-medium text-[var(--text-primary)] truncate max-w-[175px]">
        {presentation.endpoint}
      </span>
      {presentation.scheme && (
        <span
          style={{
            backgroundColor: "var(--bg-segmented)",
            color: "var(--text-tertiary)",
          }}
          className="px-1.5 py-[1px] rounded text-[10px] font-semibold tracking-[0.02em] shrink-0"
        >
          {presentation.scheme}
        </span>
      )}
      {presentation.latencyMs !== null && (
        <span className="text-[11px] text-[var(--text-tertiary)] shrink-0">
          {presentation.latencyMs} мс
        </span>
      )}
      <span
        style={{
          backgroundColor: toneStyles.badgeBg,
          color: toneStyles.badgeText,
        }}
        className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-full text-[10.5px] font-semibold shrink-0"
      >
        <span
          className="w-1.5 h-1.5 rounded-full"
          style={{ backgroundColor: toneStyles.dot }}
        />
        {presentation.badgeText}
      </span>
    </span>
  );
}

function ProfileActions({
  isRunning,
  isBusy,
  isTrashView,
  compact = false,
  onStart,
  onStop,
  onFocus,
  onEdit,
  onClone,
  onTrash,
  onRestore,
  onPurge,
}: {
  isRunning: boolean;
  isBusy: boolean;
  isTrashView: boolean;
  compact?: boolean;
  onStart: () => void;
  onStop: () => void;
  onFocus: () => void;
  onEdit: () => void;
  onClone: () => void;
  onTrash: () => void;
  onRestore: () => void;
  onPurge: () => void;
}) {
  if (isTrashView) {
    return (
      <div className="inline-flex items-center gap-1.5">
        <button
          type="button"
          onClick={onRestore}
          style={{
            backgroundColor: "var(--accent-soft)",
            color: "var(--accent)",
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold hover:brightness-95 active:scale-[0.98] hig-transition cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          Восстановить
        </button>
        <ConfirmPurgeButton
          onConfirm={onPurge}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold hover:brightness-95 active:scale-[0.98] hig-transition cursor-pointer"
        />
      </div>
    );
  }

  return (
    <div className="inline-flex items-center gap-1.5">
      {isBusy ? (
        <span
          style={{
            backgroundColor: "var(--bg-segmented)",
            color: "var(--text-secondary)",
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium"
        >
          <Loader2 className="w-3.5 h-3.5 animate-spin" />
          <span>{compact ? "…" : "Обработка…"}</span>
        </span>
      ) : isRunning ? (
        <>
          <button
            type="button"
            onClick={onFocus}
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              color: "var(--text-primary)",
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold hover:bg-[var(--bg-hover-subtle)] active:scale-[0.98] hig-transition cursor-pointer"
          >
            <AppWindow className="w-3.5 h-3.5 text-[var(--accent)]" />
            Окно
          </button>
          <button
            type="button"
            onClick={onStop}
            style={{
              backgroundColor: "var(--danger-soft)",
              color: "var(--danger-text)",
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold hover:brightness-95 active:scale-[0.98] hig-transition cursor-pointer"
          >
            <Square className="w-3 h-3 fill-current" />
            Стоп
          </button>
        </>
      ) : (
        <button
          type="button"
          onClick={onStart}
          style={{
            backgroundColor: "var(--accent)",
            boxShadow: "0 1px 3px rgba(0, 122, 255, 0.25)",
          }}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-[12px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
        >
          <Play className="w-3 h-3 fill-current" />
          Запустить
        </button>
      )}

      {/* Secondary icon actions */}
      <button
        type="button"
        onClick={onEdit}
        title="Редактировать профиль"
        aria-label="Редактировать профиль"
        className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] active:scale-[0.95] hig-transition cursor-pointer"
      >
        <Pencil className="w-3.5 h-3.5" />
      </button>
      <button
        type="button"
        onClick={onClone}
        title="Клонировать профиль"
        className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] active:scale-[0.95] hig-transition cursor-pointer"
      >
        <Copy className="w-3.5 h-3.5" />
      </button>
      <button
        type="button"
        onClick={onTrash}
        title={isRunning ? "Сначала остановите профиль" : "Переместить в корзину"}
        disabled={isRunning || isBusy}
        className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--danger)] hover:bg-[var(--danger-soft)] disabled:opacity-35 disabled:pointer-events-none active:scale-[0.95] hig-transition cursor-pointer"
      >
        <Trash2 className="w-3.5 h-3.5" />
      </button>
    </div>
  );
}
