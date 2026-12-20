import type { RefObject } from "react";
import { LayoutGrid, List, Plus, Search, Settings, X } from "lucide-react";
import type { ViewMode } from "../types";

interface ToolbarProps {
  title: string;
  subtitle?: string;
  count: number;
  searchQuery: string;
  viewMode: ViewMode;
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
  viewMode,
  searchInputRef,
  onSearchChange,
  onViewModeChange,
  onNewProfile,
  onOpenSettings,
}: ToolbarProps) {
  return (
    <header
      data-tauri-drag-region
      style={{
        height: 56,
        backgroundColor: "var(--bg-toolbar)",
        borderBottom: "1px solid var(--border-hairline)",
      }}
      className="shrink-0 px-5 flex items-center justify-between gap-4 backdrop-blur-xl select-none"
    >
      {/* Left: Section title + count */}
      <div
        data-tauri-drag-region
        className="flex items-center gap-2.5 min-w-0"
      >
        <h1 className="text-[16px] font-semibold tracking-[-0.02em] text-[var(--text-primary)] truncate pointer-events-none">
          {title}
        </h1>
        <span
          style={{
            backgroundColor: "var(--bg-segmented)",
            color: "var(--text-secondary)",
          }}
          className="px-2 py-0.5 rounded-full text-[11.5px] font-semibold tabular-nums shrink-0 pointer-events-none"
        >
          {count}
        </span>
        {subtitle && (
          <span className="hidden lg:inline text-[12px] text-[var(--text-tertiary)] truncate pointer-events-none">
            · {subtitle}
          </span>
        )}
      </div>

      {/* Right: Search + View Switcher + Settings + New Profile */}
      <div className="flex items-center gap-2.5 shrink-0">
        {/* Search Input (⌘K) */}
        <div className="relative w-[240px] lg:w-[270px]">
          <Search className="w-3.5 h-3.5 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Поиск профилей, прокси, тегов…"
            className="hig-input w-full rounded-[10px] pl-8 pr-12 py-[6px] text-[12.5px]"
          />
          {searchQuery ? (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              aria-label="Очистить поиск"
              className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-md text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          ) : (
            <kbd
              style={{
                backgroundColor: "var(--bg-segmented)",
                color: "var(--text-tertiary)",
              }}
              className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 rounded-[5px] text-[10px] font-semibold font-sans"
            >
              ⌘K
            </kbd>
          )}
        </div>

        {/* Segmented View Toggle: Cards / Table */}
        <div
          style={{ backgroundColor: "var(--bg-segmented)" }}
          className="inline-flex items-center p-[3px] rounded-[9px]"
          role="group"
          aria-label="Режим отображения"
        >
          <button
            type="button"
            onClick={() => onViewModeChange("cards")}
            title="Карточки"
            style={{
              backgroundColor:
                viewMode === "cards"
                  ? "var(--bg-segmented-active)"
                  : "transparent",
              boxShadow:
                viewMode === "cards" ? "var(--shadow-segmented)" : "none",
              color:
                viewMode === "cards"
                  ? "var(--text-primary)"
                  : "var(--text-secondary)",
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[6.5px] text-[11.5px] font-medium hig-transition cursor-pointer"
          >
            <LayoutGrid className="w-3.5 h-3.5" />
            <span className="hidden xl:inline">Карточки</span>
          </button>
          <button
            type="button"
            onClick={() => onViewModeChange("table")}
            title="Таблица"
            style={{
              backgroundColor:
                viewMode === "table"
                  ? "var(--bg-segmented-active)"
                  : "transparent",
              boxShadow:
                viewMode === "table" ? "var(--shadow-segmented)" : "none",
              color:
                viewMode === "table"
                  ? "var(--text-primary)"
                  : "var(--text-secondary)",
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[6.5px] text-[11.5px] font-medium hig-transition cursor-pointer"
          >
            <List className="w-3.5 h-3.5" />
            <span className="hidden xl:inline">Таблица</span>
          </button>
        </div>

        {/* Settings button */}
        <button
          type="button"
          onClick={onOpenSettings}
          title="Движок и настройки"
          style={{
            border: "1px solid var(--border-hairline)",
            backgroundColor: "var(--bg-card)",
          }}
          className="p-[7px] rounded-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card-hover)] hig-transition active:scale-[0.96] cursor-pointer"
        >
          <Settings className="w-4 h-4" />
        </button>

        {/* Primary CTA: New Profile (⌘N) */}
        <button
          type="button"
          onClick={onNewProfile}
          style={{
            backgroundColor: "var(--accent)",
            boxShadow: "0 1px 2px rgba(0, 122, 255, 0.28)",
          }}
          className="inline-flex items-center gap-1.5 px-3.5 py-[7px] rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 active:scale-[0.98] hig-transition cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5 stroke-[2.5]" />
          <span>Новый профиль</span>
          <kbd className="hidden xl:inline-block ml-0.5 px-1 py-0.2 rounded bg-white/20 text-[10px] font-semibold">
            ⌘N
          </kbd>
        </button>
      </div>
    </header>
  );
}
