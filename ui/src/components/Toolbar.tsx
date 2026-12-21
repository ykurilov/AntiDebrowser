import type { RefObject } from "react";
import { LayoutGrid, List, Plus, Search, Settings, X } from "lucide-react";
import type { ViewMode } from "../types";

interface ToolbarProps {
  title: string;
  subtitle?: string;
  count: number;
  searchQuery: string;
  searchPlaceholder?: string;
  viewMode: ViewMode;
  showViewSwitcher?: boolean;
  compact?: boolean;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onSearchChange: (q: string) => void;
  onViewModeChange: (mode: ViewMode) => void;
  onNewProfile: () => void;
  onOpenSettings: () => void;
}

export function Toolbar({
  title,
  subtitle,
  count,
  searchQuery,
  searchPlaceholder,
  viewMode,
  showViewSwitcher = true,
  compact = false,
  searchInputRef,
  onSearchChange,
  onViewModeChange,
  onNewProfile,
  onOpenSettings,
}: ToolbarProps) {
  return (
    <header
      data-tauri-drag-region
      className="h-[58px] shrink-0 px-5 flex items-center justify-between gap-3 select-none"
    >
      {/* Left: Section title + calm count */}
      <div
        data-tauri-drag-region
        className="flex items-center gap-2 min-w-0 shrink-0 max-w-[42%]"
      >
        <h1 className="text-[16px] font-semibold tracking-[-0.02em] text-[var(--text-primary)] truncate pointer-events-none">
          {title}
        </h1>
        <span
          style={{
            backgroundColor: "var(--bg-segmented)",
            color: "var(--text-secondary)",
          }}
          className="px-2 py-[2px] rounded-full text-[11.5px] font-medium tabular-nums shrink-0 pointer-events-none"
        >
          {count}
        </span>
        {subtitle && !compact && (
          <span className="hidden lg:inline text-[12px] text-[var(--text-tertiary)] truncate pointer-events-none">
            · {subtitle}
          </span>
        )}
      </div>

      {/* Right: Unified 32px Liquid Glass Capsules */}
      <div
        data-tauri-drag-region
        className="flex items-center justify-end gap-2 min-w-0 flex-1"
      >
        {/* Glass Search Capsule (⌘K) */}
        <div
          className={`relative min-w-[130px] flex-1 ${
            compact ? "max-w-[200px]" : "max-w-[248px]"
          }`}
        >
          <Search className="w-3.5 h-3.5 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none z-10" />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={
              searchPlaceholder ??
              (compact ? "Поиск…" : "Поиск профилей, прокси…")
            }
            className="lg-search-input w-full pl-8 pr-11 text-[12.5px]"
          />
          {searchQuery ? (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              aria-label="Очистить поиск"
              className="absolute right-2 top-1/2 -translate-y-1/2 w-5 h-5 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
            >
              <X className="w-3 h-3" />
            </button>
          ) : (
            <kbd
              style={{
                backgroundColor: "var(--bg-segmented)",
                color: "var(--text-tertiary)",
              }}
              className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 px-1.5 py-[1px] rounded-full text-[10px] font-medium font-sans"
            >
              ⌘K
            </kbd>
          )}
        </div>

        {/* Glass Segmented View Toggle: Cards / Table */}
        {showViewSwitcher && (
          <div
            className="lg-segmented h-[32px] inline-flex items-center shrink-0"
            role="group"
            aria-label="Режим отображения"
          >
            <button
              type="button"
              onClick={() => onViewModeChange("cards")}
              title="Карточки"
              data-active={viewMode === "cards" ? "true" : "false"}
              className={`lg-segmented-item h-full inline-flex items-center gap-1.5 ${
                compact ? "px-2.5" : "px-2.5"
              } text-[12px]`}
            >
              <LayoutGrid className="w-3.5 h-3.5 shrink-0" />
              {!compact && <span className="hidden xl:inline">Карточки</span>}
            </button>
            <button
              type="button"
              onClick={() => onViewModeChange("table")}
              title="Таблица"
              data-active={viewMode === "table" ? "true" : "false"}
              className={`lg-segmented-item h-full inline-flex items-center gap-1.5 ${
                compact ? "px-2.5" : "px-2.5"
              } text-[12px]`}
            >
              <List className="w-3.5 h-3.5 shrink-0" />
              {!compact && <span className="hidden xl:inline">Таблица</span>}
            </button>
          </div>
        )}

        {/* Circular Glass Settings Button (32×32) */}
        <button
          type="button"
          onClick={onOpenSettings}
          title="Движок и настройки"
          aria-label="Движок и настройки"
          className="lg-btn-icon lg-btn-icon-md"
        >
          <Settings className="w-[15px] h-[15px]" />
        </button>

        {/* Primary Glass CTA: New Profile (⌘N) */}
        <button
          type="button"
          onClick={onNewProfile}
          title="Новый профиль (⌘N)"
          className="lg-btn-primary lg-btn-md shrink-0"
        >
          <Plus className="w-3.5 h-3.5 stroke-[2.4] shrink-0" />
          <span>Новый профиль</span>
        </button>
      </div>
    </header>
  );
}
