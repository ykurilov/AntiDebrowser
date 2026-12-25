import { useState } from "react";
import { Check, Folder, FolderPlus, Globe, Layers, Pencil, Pin, PlayCircle, Puzzle, Tag, Trash2, X } from "lucide-react";
import type { GroupRecord, NavSection, RuntimeInfo } from "../types";
import { isMacPlatform } from "../utils/format";
import { BrandLogo } from "./BrandLogo";

interface SidebarProps {
  activeSection: NavSection;
  selectedGroup: string | null;
  selectedTag: string | null;
  counts: { all: number; running: number; keepOpen: number; proxies: number; extensions: number; trash: number };
  groups: GroupRecord[];
  groupCounts: Record<string, number>;
  tags: Array<{ name: string; count: number }>;
  activeRuntime: RuntimeInfo | null;
  isPreviewMode: boolean;
  onSelectSection: (section: NavSection) => void;
  onSelectGroup: (groupName: string | null) => void;
  onSelectTag: (tag: string | null) => void;
  onCreateGroup: (name: string) => Promise<void>;
  onRenameGroup: (oldName: string, newName: string) => Promise<void>;
  onDeleteGroup: (name: string) => Promise<void>;
}

export function Sidebar({
  activeSection, selectedGroup, selectedTag, counts, groups, groupCounts, tags, activeRuntime, isPreviewMode,
  onSelectSection, onSelectGroup, onSelectTag, onCreateGroup, onRenameGroup, onDeleteGroup,
}: SidebarProps) {
  const [groupEdit, setGroupEdit] = useState<{ mode: "create" | "rename"; oldName?: string; value: string } | null>(null);

  const submitGroupEdit = async () => {
    if (!groupEdit) return;
    const trimmed = groupEdit.value.trim();
    if (groupEdit.mode === "create" && trimmed) await onCreateGroup(trimmed);
    if (groupEdit.mode === "rename" && groupEdit.oldName && trimmed && trimmed !== groupEdit.oldName) {
      await onRenameGroup(groupEdit.oldName, trimmed);
    }
    setGroupEdit(null);
  };

  const navItems: Array<{ id: NavSection; label: string; count: number; icon: typeof Layers; liveGreen?: boolean }> = [
    { id: "all", label: "Все профили", count: counts.all, icon: Layers },
    { id: "running", label: "Запущенные", count: counts.running, icon: PlayCircle, liveGreen: true },
    { id: "keep_open", label: "Постоянные", count: counts.keepOpen, icon: Pin },
    { id: "proxies", label: "Прокси", count: counts.proxies, icon: Globe },
    { id: "extensions", label: "Расширения", count: counts.extensions, icon: Puzzle },
    { id: "trash", label: "Корзина", count: counts.trash, icon: Trash2 },
  ];

  const ensureProfileSection = () => {
    if (activeSection === "trash" || activeSection === "extensions" || activeSection === "proxies") onSelectSection("all");
  };

  const renderGroupInput = (withCancel: boolean) => (
    <div className="px-1.5 py-0.5 flex items-center gap-1">
      <input
        autoFocus
        type="text"
        value={groupEdit?.value ?? ""}
        onChange={(e) => setGroupEdit((cur) => (cur ? { ...cur, value: e.target.value } : cur))}
        onKeyDown={(e) => {
          if (e.key === "Enter") void submitGroupEdit();
          if (e.key === "Escape") setGroupEdit(null);
        }}
        placeholder="Название папки…"
        className="hig-input w-full rounded-full px-2.5 py-1 text-[12px]"
      />
      <button type="button" onClick={() => void submitGroupEdit()} className="lg-btn-tinted !w-6 !h-6 !p-0 shrink-0" aria-label="Сохранить папку">
        <Check className="w-3 h-3" />
      </button>
      {withCancel && (
        <button type="button" onClick={() => setGroupEdit(null)} className="lg-btn-icon !w-6 !h-6 shrink-0" aria-label="Отмена">
          <X className="w-3 h-3" />
        </button>
      )}
    </div>
  );

  const isMac = isMacPlatform();

  return (
    <aside style={{ width: 236 }} className="lg-sidebar m-2 mr-0 rounded-[16px] shrink-0 h-[calc(100%-16px)] flex flex-col select-none overflow-hidden">
      <div
        data-tauri-drag-region={isMac ? "" : undefined}
        className={`${isMac ? "pt-[42px]" : "pt-4"} px-3.5 pb-3 flex items-center gap-2.5 shrink-0`}
      >
        <BrandLogo size={28} className="shrink-0 pointer-events-none" />
        <div className="min-w-0 flex-1 pointer-events-none">
          <div className="text-[13.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">AntiDebrowser</div>
          <div className="flex items-center gap-1.5 mt-0.5">
            <span className="inline-block w-1.5 h-1.5 rounded-full" style={{ backgroundColor: activeRuntime ? "var(--success)" : "var(--warning)" }} />
            <span className="text-[11px] font-medium text-[var(--text-tertiary)] truncate">
              Chromium{isPreviewMode ? " · Preview" : ""}
            </span>
          </div>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto mac-scroll px-2 pt-0.5 pb-3.5 space-y-5">
        <nav aria-label="Разделы" className="space-y-0.5">
          {navItems.map(({ id, label, count, icon: Icon, liveGreen }) => {
            const selected = activeSection === id && !selectedGroup && !selectedTag;
            return (
              <button
                key={id}
                type="button"
                data-active={selected ? "true" : "false"}
                onClick={() => { onSelectGroup(null); onSelectTag(null); onSelectSection(id); }}
                className="lg-nav-item w-full flex items-center gap-2.5 px-2.5 py-[6.5px] rounded-[10px] text-[13px] font-medium hig-transition active:scale-[0.985] cursor-pointer"
              >
                <Icon
                  className="w-[15px] h-[15px] shrink-0"
                  style={{ color: selected ? "var(--accent-text)" : liveGreen && count > 0 ? "var(--success)" : "var(--text-secondary)" }}
                />
                <span className="flex-1 text-left truncate">{label}</span>
                {liveGreen && count > 0 ? (
                  <span className="inline-flex items-center gap-1.5 text-[11.5px] font-semibold tabular-nums" style={{ color: selected ? "var(--accent-text)" : "var(--success-text)" }}>
                    <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
                    {count}
                  </span>
                ) : (
                  <span className="text-[11.5px] font-medium tabular-nums" style={{ color: selected ? "var(--accent-text)" : "var(--text-tertiary)" }}>
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div>
          <div className="flex items-center justify-between px-2.5 mb-1.5">
            <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">Папки</span>
            <button
              type="button"
              onClick={() => setGroupEdit({ mode: "create", value: "" })}
              title="Создать папку"
              className="w-6 h-6 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] hig-transition cursor-pointer active:scale-[0.94]"
            >
              <FolderPlus className="w-3.5 h-3.5" />
            </button>
          </div>

          {groupEdit?.mode === "create" && <div className="mb-1.5">{renderGroupInput(true)}</div>}

          <div className="space-y-0.5">
            {groups.length === 0 && groupEdit?.mode !== "create" && (
              <p className="px-2.5 py-1.5 text-[12px] text-[var(--text-tertiary)]">Папок пока нет</p>
            )}
            {groups.map((group) => {
              if (groupEdit?.mode === "rename" && groupEdit.oldName === group.name) {
                return <div key={group.name}>{renderGroupInput(false)}</div>;
              }
              const selected = selectedGroup === group.name;
              return (
                <div key={group.name} className="group/row relative flex items-center">
                  <button
                    type="button"
                    data-active={selected ? "true" : "false"}
                    onClick={() => { onSelectTag(null); ensureProfileSection(); onSelectGroup(selected ? null : group.name); }}
                    className="lg-nav-item w-full flex items-center gap-2.5 px-2.5 py-[6.5px] rounded-[10px] text-[13px] font-medium hig-transition cursor-pointer"
                  >
                    <Folder className="w-[14.5px] h-[14.5px] shrink-0" style={{ color: selected ? "var(--accent-text)" : "var(--text-secondary)" }} />
                    <span className="flex-1 text-left truncate">{group.name}</span>
                    <span className="text-[11.5px] tabular-nums text-[var(--text-tertiary)] group-hover/row:opacity-0 hig-transition">
                      {groupCounts[group.name] ?? 0}
                    </span>
                  </button>
                  <div className="absolute right-1.5 flex items-center gap-0.5 opacity-0 group-hover/row:opacity-100 hig-transition">
                    <button
                      type="button"
                      title="Переименовать папку"
                      onClick={(e) => { e.stopPropagation(); setGroupEdit({ mode: "rename", oldName: group.name, value: group.name }); }}
                      className="w-6 h-6 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active-subtle)] cursor-pointer"
                    >
                      <Pencil className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      title="Удалить папку"
                      onClick={(e) => { e.stopPropagation(); void onDeleteGroup(group.name); }}
                      className="w-6 h-6 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--danger-text)] hover:bg-[var(--danger-soft)] cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {tags.length > 0 && (
          <div>
            <div className="flex items-center justify-between px-2.5 mb-2">
              <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">Теги</span>
              {selectedTag && (
                <button type="button" onClick={() => onSelectTag(null)} className="text-[11px] font-medium text-[var(--accent-text)] hover:underline cursor-pointer">
                  Сбросить
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5 px-2">
              {tags.map((t) => {
                const active = selectedTag === t.name;
                return (
                  <button
                    key={t.name}
                    type="button"
                    onClick={() => { ensureProfileSection(); onSelectTag(active ? null : t.name); }}
                    className={`inline-flex items-center gap-1 h-[23px] px-2 rounded-full text-[11px] font-medium hig-transition hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] active:scale-[0.96] cursor-pointer ${
                      active ? "lg-tone-accent" : "bg-[var(--bg-hover-subtle)] text-[var(--text-secondary)] border border-[var(--border-hairline)]"
                    }`}
                  >
                    <Tag className="w-2.5 h-2.5 opacity-70" />
                    <span>{t.name}</span>
                    <span className="tabular-nums opacity-60 text-[10px]">{t.count}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
