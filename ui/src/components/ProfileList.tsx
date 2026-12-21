import {
  AlertTriangle,
  AppWindow,
  Copy,
  Loader2,
  Pencil,
  Pin,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  Square,
  Star,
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
  defaultAgentProfileId?: string | null;
  viewMode: ViewMode;
  isTrashView: boolean;
  hasActiveFilters: boolean;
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
  defaultAgentProfileId = null,
  viewMode,
  isTrashView,
  hasActiveFilters,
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
          <div className="lg-grouped-list w-14 h-14 mx-auto rounded-[16px] flex items-center justify-center mb-4">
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
                className="lg-btn lg-btn-md"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Сбросить фильтры
              </button>
            ) : !isTrashView ? (
              <button
                type="button"
                onClick={onCreateProfile}
                className="lg-btn-primary lg-btn-md"
              >
                <Plus className="w-4 h-4 stroke-[2.4]" />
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
      <div className="flex-1 overflow-y-auto mac-scroll px-5 pb-5 pt-1">
        <div className="lg-grouped-list rounded-[16px] overflow-hidden">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr
                style={{ borderBottom: "1px solid var(--border-hairline)" }}
                className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]"
              >
                <th className="py-2.5 pl-4 pr-3">Профиль</th>
                <th className="py-2.5 px-3">Прокси</th>
                <th className="py-2.5 px-3 hidden lg:table-cell">Отпечаток</th>
                <th className="py-2.5 px-3 hidden xl:table-cell">Папка</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Действия</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((profile, idx) => {
                const rt = runtimeById[profile.id];
                const state = rt?.state ?? "stopped";
                const isRunning = state === "running";
                const isBusy = state === "starting" || state === "stopping";
                const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
                const proxy = getProxyCapsule(profile);
                const cleanupBadge = getCloseCleanupBadge(profile.close_cleanup);

                return (
                  <tr
                    key={profile.id}
                    onClick={
                      !isTrashView ? () => onEditProfile(profile) : undefined
                    }
                    style={{
                      borderTop:
                        idx > 0 ? "1px solid var(--border-hairline)" : undefined,
                    }}
                    className={
                      !isTrashView
                        ? "group hig-transition hover:bg-[var(--bg-card-hover)] cursor-pointer"
                        : "group hig-transition"
                    }
                  >
                    {/* Profile */}
                    <td className="py-2.5 pl-4 pr-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="relative shrink-0">
                          <div
                            style={{
                              background: `linear-gradient(145deg, ${palette.from}, ${palette.to})`,
                              boxShadow:
                                "inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 1px 3px rgba(0, 0, 0, 0.10)",
                            }}
                            className="w-8 h-8 rounded-[9px] flex items-center justify-center text-[11.5px] font-semibold text-white tracking-tight"
                          >
                            {profileInitials(profile.name)}
                          </div>
                          {isRunning && (
                            <span
                              style={{
                                backgroundColor: "var(--success)",
                                boxShadow: "0 0 0 2px var(--bg-card-solid)",
                              }}
                              className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full"
                            />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-[11px] font-medium text-[var(--text-tertiary)] tabular-nums shrink-0">
                              {formatSerial(profile.serial, profile.custom_no)}
                            </span>
                            <span className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                              {profile.name}
                            </span>
                            {profile.keep_open && (
                              <Pin
                                className="w-3 h-3 shrink-0 text-[var(--text-tertiary)]"
                                aria-label="Постоянный профиль"
                              />
                            )}
                            {!isTrashView &&
                              defaultAgentProfileId === profile.id &&
                              !profile.block_agent_access && (
                                <span
                                  title="По умолчанию для ИИ"
                                  className="inline-flex shrink-0"
                                >
                                  <Star
                                    className="w-3 h-3 text-[var(--text-tertiary)]"
                                    aria-label="По умолчанию для ИИ"
                                  />
                                </span>
                              )}
                            {profile.block_agent_access && (
                              <ShieldOff
                                className="w-3 h-3 shrink-0 text-[var(--text-tertiary)]"
                                aria-label="Доступ агентам (MCP) запрещён"
                              />
                            )}
                            {rt?.needs_restart && (
                              <span
                                style={{ color: "var(--warning-text)" }}
                                className="text-[11px] font-medium shrink-0"
                              >
                                · Перезапуск
                              </span>
                            )}
                          </div>
                          {(cleanupBadge || profile.notes) && (
                            <p className="text-[11.5px] text-[var(--text-tertiary)] truncate max-w-[260px]">
                              {cleanupBadge ? cleanupBadge.label : profile.notes}
                            </p>
                          )}
                        </div>
                      </div>
                    </td>

                    {/* Proxy (clean inline typography) */}
                    <td className="py-2.5 px-3">
                      <ProxyInline presentation={proxy} />
                    </td>

                    {/* Fingerprint */}
                    <td className="py-2.5 px-3 hidden lg:table-cell">
                      <div className="text-[12px] text-[var(--text-secondary)] tabular-nums truncate">
                        {platformLabel(profile.fingerprint.platform_os)}
                        {" · "}
                        {profile.fingerprint.screen_width}×
                        {profile.fingerprint.screen_height}
                        {" · "}
                        {profile.fingerprint.timezone}
                      </div>
                    </td>

                    {/* Group */}
                    <td className="py-2.5 px-3 hidden xl:table-cell">
                      <span className="text-[12px] text-[var(--text-secondary)] truncate">
                        {profile.group_name || "—"}
                      </span>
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

  // Apple Passwords / macOS Tahoe Inset Grouped List
  return (
    <div className="flex-1 overflow-y-auto mac-scroll px-5 pb-5 pt-1">
      <div className="lg-grouped-list rounded-[16px] overflow-hidden">
        {profiles.map((profile, idx) => {
          const rt = runtimeById[profile.id];
          const state = rt?.state ?? "stopped";
          const isRunning = state === "running";
          const isBusy = state === "starting" || state === "stopping";
          const palette = avatarPaletteFromSeed(profile.fingerprint.seed);
          const proxy = getProxyCapsule(profile);
          const cleanupBadge = getCloseCleanupBadge(profile.close_cleanup);

          return (
            <article
              key={profile.id}
              onClick={
                !isTrashView ? () => onEditProfile(profile) : undefined
              }
              style={{
                borderTop:
                  idx > 0 ? "1px solid var(--border-hairline)" : undefined,
              }}
              className={
                !isTrashView
                  ? "group relative px-4 py-3.5 hig-transition hover:bg-[var(--bg-card-hover)] cursor-pointer"
                  : "group relative px-4 py-3.5 hig-transition"
              }
            >

              <div className="flex items-center justify-between gap-4">
                {/* Left: Squircle Avatar + Clean 2-Line Typography */}
                <div className="flex items-center gap-3.5 min-w-0 flex-1">
                  {/* Squircle Monogram Avatar (38×38) */}
                  <div className="relative shrink-0">
                    <div
                      style={{
                        background: `linear-gradient(145deg, ${palette.from}, ${palette.to})`,
                        boxShadow:
                          "inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 2px 6px rgba(0, 0, 0, 0.08)",
                      }}
                      className="w-[38px] h-[38px] rounded-[11px] flex items-center justify-center text-[13px] font-semibold text-white tracking-[-0.01em] select-none"
                    >
                      {profileInitials(profile.name)}
                    </div>
                    {isRunning && (
                      <span
                        style={{
                          backgroundColor: "var(--success)",
                          boxShadow: "0 0 0 2px var(--bg-card-solid)",
                        }}
                        className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full"
                        title="Профиль запущен"
                      />
                    )}
                  </div>

                  {/* Two Clean Typographic Levels */}
                  <div className="min-w-0 flex-1 space-y-1">
                    {/* Line 1: Serial + Name + Quiet Inline Status */}
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[11.5px] font-medium text-[var(--text-tertiary)] tabular-nums shrink-0">
                        {formatSerial(profile.serial, profile.custom_no)}
                      </span>
                      <h3 className="text-[13.5px] font-semibold tracking-[-0.012em] text-[var(--text-primary)] truncate">
                        {profile.name}
                      </h3>

                      {isRunning && (
                        <span
                          style={{ color: "var(--success-text)" }}
                          className="inline-flex items-center gap-1 text-[11.5px] font-medium shrink-0"
                        >
                          <span
                            className="w-1.5 h-1.5 rounded-full"
                            style={{ backgroundColor: "var(--success)" }}
                          />
                          Запущен
                        </span>
                      )}

                      {rt?.needs_restart && (
                        <span
                          style={{ color: "var(--warning-text)" }}
                          className="inline-flex items-center gap-1 text-[11.5px] font-medium shrink-0"
                        >
                          <RefreshCw className="w-3 h-3" />
                          Перезапуск
                        </span>
                      )}

                      {profile.keep_open && (
                        <span
                          title="Постоянный профиль (Keep Open)"
                          className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0"
                        >
                          <Pin className="w-3 h-3" />
                          <span className="hidden sm:inline">Постоянный</span>
                        </span>
                      )}

                      {!isTrashView &&
                        defaultAgentProfileId === profile.id &&
                        !profile.block_agent_access && (
                          <span
                            title="Профиль по умолчанию для ИИ-агентов (MCP)"
                            className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0"
                          >
                            <Star className="w-3 h-3" />
                            <span className="hidden sm:inline">
                              По умолчанию для ИИ
                            </span>
                          </span>
                        )}

                      {profile.block_agent_access && (
                        <span
                          title="Доступ агентам (MCP) запрещён"
                          className="inline-flex items-center gap-1 text-[11.5px] text-[var(--text-tertiary)] shrink-0"
                        >
                          <ShieldOff className="w-3 h-3" />
                          <span className="hidden sm:inline">Без MCP</span>
                        </span>
                      )}

                      {profile.group_name && (
                        <span className="hidden xl:inline text-[11.5px] text-[var(--text-tertiary)] truncate shrink-0">
                          · {profile.group_name}
                        </span>
                      )}
                    </div>

                    {/* Line 2: Single Calm Typographic Metadata Strip */}
                    <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)] tabular-nums min-w-0 truncate">
                      <ProxyInline presentation={proxy} />
                      <span className="text-[var(--text-tertiary)] opacity-60 shrink-0">
                        ·
                      </span>
                      <span className="truncate">
                        {platformLabel(profile.fingerprint.platform_os)}
                        {" · "}
                        {profile.fingerprint.screen_width}×
                        {profile.fingerprint.screen_height}
                        {" · "}
                        {profile.fingerprint.timezone}
                        {" · "}
                        {profile.fingerprint.locale}
                        {cleanupBadge ? (
                          <span title={cleanupBadge.title}>
                            {" · "}
                            {cleanupBadge.label}
                          </span>
                        ) : null}
                      </span>
                    </div>

                    {/* Inline proxy quarantine error (quiet text, only when broken) */}
                    {profile.proxy_error && !isTrashView && (
                      <div
                        style={{ color: "var(--danger-text)" }}
                        className="flex items-center gap-1.5 text-[11.5px] font-medium pt-0.5 truncate"
                      >
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                        <span className="truncate">{profile.proxy_error}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Right: Unified 28px Liquid Glass Capsule Actions */}
                <div
                  className="shrink-0 flex items-center gap-1.5"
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
            </article>
          );
        })}
      </div>
    </div>
  );
}

function ProxyInline({
  presentation,
}: {
  presentation: ReturnType<typeof getProxyCapsule>;
}) {
  if (presentation.isDirect) {
    return (
      <span className="inline-flex items-center gap-1 text-[var(--text-secondary)] shrink-0">
        <span className="text-[12px] leading-none">{presentation.flag}</span>
        <span>Прямой IP</span>
      </span>
    );
  }

  const statusColor =
    presentation.tone === "success"
      ? "var(--success-text)"
      : presentation.tone === "danger"
        ? "var(--danger-text)"
        : presentation.tone === "warning"
          ? "var(--warning-text)"
          : "var(--text-tertiary)";

  const dotColor =
    presentation.tone === "success"
      ? "var(--success)"
      : presentation.tone === "danger"
        ? "var(--danger)"
        : presentation.tone === "warning"
          ? "var(--warning)"
          : null;

  return (
    <span className="inline-flex items-center gap-1.5 shrink-0 max-w-full">
      <span className="text-[12.5px] leading-none shrink-0">
        {presentation.flag}
      </span>
      <span className="font-mono-tabular text-[var(--text-primary)] truncate max-w-[175px]">
        {presentation.endpoint}
      </span>
      {presentation.latencyMs !== null && (
        <>
          <span className="text-[var(--text-tertiary)] opacity-60">·</span>
          <span className="text-[var(--text-tertiary)] shrink-0">
            {presentation.latencyMs} мс
          </span>
        </>
      )}
      <span className="text-[var(--text-tertiary)] opacity-60">·</span>
      <span
        style={{ color: statusColor }}
        className="inline-flex items-center gap-1 font-medium shrink-0"
      >
        {(presentation.tone === "danger" || presentation.tone === "warning") &&
          dotColor && (
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{ backgroundColor: dotColor }}
            />
          )}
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
      <div
        className="inline-flex items-center gap-1.5"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onRestore();
          }}
          className="lg-btn-tinted"
        >
          <RotateCcw className="w-3 h-3" />
          Восстановить
        </button>
        <ConfirmPurgeButton onConfirm={onPurge} />
      </div>
    );
  }

  return (
    <div
      className="inline-flex items-center gap-1.5"
      onClick={(e) => e.stopPropagation()}
    >
      {isBusy ? (
        <span className="lg-btn opacity-75 pointer-events-none">
          <Loader2 className="w-3 h-3 animate-spin" />
          <span>{compact ? "…" : "Обработка…"}</span>
        </span>
      ) : isRunning ? (
        <>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onFocus();
            }}
            className="lg-btn"
          >
            <AppWindow className="w-3.5 h-3.5 text-[var(--accent-text)]" />
            Окно
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onStop();
            }}
            className="lg-btn-danger"
          >
            <Square className="w-2.5 h-2.5 fill-current" />
            Стоп
          </button>
        </>
      ) : (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onStart();
          }}
          className="lg-btn-tinted"
        >
          <Play className="w-2.5 h-2.5 fill-current" />
          Запустить
        </button>
      )}

      {/* Unified macOS Tahoe Glass Pill Cluster for Secondary Icon Actions */}
      <div className="lg-pill-group">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onEdit();
          }}
          title="Редактировать профиль"
          aria-label="Редактировать профиль"
        >
          <Pencil className="w-3 h-3" />
        </button>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onClone();
          }}
          title="Клонировать профиль"
          aria-label="Клонировать профиль"
        >
          <Copy className="w-3 h-3" />
        </button>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onTrash();
          }}
          title={
            isRunning ? "Сначала остановите профиль" : "Переместить в корзину"
          }
          aria-label={
            isRunning ? "Сначала остановите профиль" : "Переместить в корзину"
          }
          disabled={isRunning || isBusy}
          className="hover:!text-[var(--danger-text)] hover:!bg-[var(--danger-soft)]"
        >
          <Trash2 className="w-3 h-3" />
        </button>
      </div>
    </div>
  );
}
