import { useState } from "react";
import {
  Check,
  Folder,
  FolderPlus,
  Layers,
  Pencil,
  Pin,
  PlayCircle,
  Puzzle,
  Tag,
  Trash2,
  X,
} from "lucide-react";
import type { GroupRecord, NavSection, RuntimeInfo } from "../types";
import { BrandLogo } from "./BrandLogo";

interface SidebarProps {
  activeSection: NavSection;
  selectedGroup: string | null;
  selectedTag: string | null;
  counts: {
    all: number;
    running: number;
    keepOpen: number;
    extensions: number;
    trash: number;
  };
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
  activeSection,
  selectedGroup,
  selectedTag,
  counts,
  groups,
  groupCounts,
  tags,
  activeRuntime,
  isPreviewMode,
  onSelectSection,
  onSelectGroup,
  onSelectTag,
  onCreateGroup,
  onRenameGroup,
  onDeleteGroup,
}: SidebarProps) {
  const [creatingGroup, setCreatingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [renamingGroup, setRenamingGroup] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const handleCreateGroupSubmit = async () => {
    const trimmed = newGroupName.trim();
    if (!trimmed) {
      setCreatingGroup(false);
      return;
    }
    await onCreateGroup(trimmed);
    setNewGroupName("");
    setCreatingGroup(false);
  };

  const handleRenameSubmit = async (oldName: string) => {
    const trimmed = renameValue.trim();
    if (!trimmed || trimmed === oldName) {
      setRenamingGroup(null);
      return;
    }
    await onRenameGroup(oldName, trimmed);
    setRenamingGroup(null);
  };

  const navItems: Array<{
    id: NavSection;
    label: string;
    count: number;
    icon: typeof Layers;
    liveGreen?: boolean;
  }> = [
    { id: "all", label: "Все профили", count: counts.all, icon: Layers },
    {
      id: "running",
      label: "Запущенные",
      count: counts.running,
      icon: PlayCircle,
      liveGreen: true,
    },
    { id: "keep_open", label: "Постоянные", count: counts.keepOpen, icon: Pin },
    {
      id: "extensions",
      label: "Расширения",
      count: counts.extensions,
      icon: Puzzle,
    },
    { id: "trash", label: "Корзина", count: counts.trash, icon: Trash2 },
  ];

  return (
    <aside
      style={{ width: 236 }}
      className="lg-sidebar m-2 mr-0 rounded-[16px] shrink-0 h-[calc(100%-16px)] flex flex-col select-none overflow-hidden"
    >
      {/* Safe top area for native macOS traffic lights + draggable header */}
      <div
        data-tauri-drag-region
        className="pt-[42px] px-3.5 pb-3 flex items-center gap-2.5 shrink-0"
      >
        <BrandLogo size={28} className="shrink-0 pointer-events-none" />
        <div className="min-w-0 flex-1 pointer-events-none">
          <div className="flex items-center gap-1.5">
            <span className="text-[13.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">
              AntiDebrowser
            </span>
          </div>
          <div className="flex items-center gap-1.5 mt-0.5">
            <span
              className="inline-block w-1.5 h-1.5 rounded-full"
              style={{
                backgroundColor: activeRuntime
                  ? "var(--success)"
                  : "var(--warning)",
              }}
            />
            <span className="text-[11px] font-medium text-[var(--text-tertiary)] truncate">
              Chromium{isPreviewMode ? " · Preview" : ""}
            </span>
          </div>
        </div>
      </div>

      {/* Scrollable navigation body */}
      <div className="flex-1 overflow-y-auto mac-scroll px-2 pt-0.5 pb-3.5 space-y-5">
        {/* Primary Sections */}
        <nav aria-label="Разделы" className="space-y-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isSelected =
              activeSection === item.id && !selectedGroup && !selectedTag;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectGroup(null);
                  onSelectTag(null);
                  onSelectSection(item.id);
                }}
                style={{
                  backgroundColor: isSelected
                    ? "var(--accent-soft)"
                    : "transparent",
                  color: isSelected
                    ? "var(--accent-text)"
                    : "var(--text-primary)",
                  boxShadow: isSelected
                    ? "inset 0 1px 0 rgba(255, 255, 255, 0.25)"
                    : "none",
                }}
                className="w-full flex items-center gap-2.5 px-2.5 py-[6.5px] rounded-[10px] text-[13px] font-medium hig-transition hover:bg-[var(--bg-hover-subtle)] active:scale-[0.985] cursor-pointer"
              >
                <Icon
                  className="w-[15px] h-[15px] shrink-0"
                  style={{
                    color: isSelected
                      ? "var(--accent-text)"
                      : item.liveGreen && item.count > 0
                        ? "var(--success)"
                        : "var(--text-secondary)",
                  }}
                />
                <span className="flex-1 text-left truncate">{item.label}</span>
                {item.liveGreen && item.count > 0 ? (
                  <span
                    className="inline-flex items-center gap-1.5 text-[11.5px] font-semibold tabular-nums"
                    style={{
                      color: isSelected
                        ? "var(--accent-text)"
                        : "var(--success-text)",
                    }}
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{ backgroundColor: "var(--success)" }}
                    />
                    {item.count}
                  </span>
                ) : (
                  <span
                    className="text-[11.5px] font-medium tabular-nums"
                    style={{
                      color: isSelected
                        ? "var(--accent-text)"
                        : "var(--text-tertiary)",
                    }}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Folders / Groups */}
        <div>
          <div className="flex items-center justify-between px-2.5 mb-1.5">
            <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">
              Папки
            </span>
            <button
              type="button"
              onClick={() => {
                setCreatingGroup(true);
                setNewGroupName("");
              }}
              title="Создать папку"
              className="w-6 h-6 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] hig-transition cursor-pointer active:scale-[0.94]"
            >
              <FolderPlus className="w-3.5 h-3.5" />
            </button>
          </div>

          {creatingGroup && (
            <div className="px-1.5 mb-1.5">
              <div className="flex items-center gap-1">
                <input
                  autoFocus
                  type="text"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleCreateGroupSubmit();
                    if (e.key === "Escape") setCreatingGroup(false);
                  }}
                  placeholder="Название папки…"
                  className="hig-input w-full rounded-full px-2.5 py-1 text-[12px]"
                />
                <button
                  type="button"
                  onClick={() => void handleCreateGroupSubmit()}
                  className="lg-btn-tinted !w-6 !h-6 !p-0 shrink-0"
                  aria-label="Сохранить папку"
                >
                  <Check className="w-3 h-3" />
                </button>
                <button
                  type="button"
                  onClick={() => setCreatingGroup(false)}
                  className="lg-btn-icon !w-6 !h-6 shrink-0"
                  aria-label="Отмена"
                >
                  <X className="w-3 h-3" />
                </button>
              </div>
            </div>
          )}

          <div className="space-y-0.5">
            {groups.length === 0 && !creatingGroup && (
              <p className="px-2.5 py-1.5 text-[12px] text-[var(--text-tertiary)]">
                Папок пока нет
              </p>
            )}
            {groups.map((group) => {
              const isSelected = selectedGroup === group.name;
              const count = groupCounts[group.name] ?? 0;

              if (renamingGroup === group.name) {
                return (
                  <div
                    key={group.name}
                    className="px-1.5 py-0.5 flex items-center gap-1"
                  >
                    <input
                      autoFocus
                      type="text"
                      value={renameValue}
                      onChange={(e) => setRenameValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void handleRenameSubmit(group.name);
                        if (e.key === "Escape") setRenamingGroup(null);
                      }}
                      className="hig-input w-full rounded-full px-2.5 py-1 text-[12px]"
                    />
                    <button
                      type="button"
                      onClick={() => void handleRenameSubmit(group.name)}
                      className="lg-btn-tinted !w-6 !h-6 !p-0 shrink-0"
                    >
                      <Check className="w-3 h-3" />
                    </button>
                  </div>
                );
              }

              return (
                <div
                  key={group.name}
                  className="group/row relative flex items-center"
                >
                  <button
                    type="button"
                    onClick={() => {
                      onSelectTag(null);
                      if (
                        activeSection === "trash" ||
                        activeSection === "extensions"
                      ) {
                        onSelectSection("all");
                      }
                      onSelectGroup(isSelected ? null : group.name);
                    }}
                    style={{
                      backgroundColor: isSelected
                        ? "var(--accent-soft)"
                        : "transparent",
                      color: isSelected
                        ? "var(--accent-text)"
                        : "var(--text-primary)",
                      boxShadow: isSelected
                        ? "inset 0 1px 0 rgba(255, 255, 255, 0.25)"
                        : "none",
                    }}
                    className="w-full flex items-center gap-2.5 px-2.5 py-[6.5px] rounded-[10px] text-[13px] font-medium hig-transition hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
                  >
                    <Folder
                      className="w-[14.5px] h-[14.5px] shrink-0"
                      style={{
                        color: isSelected
                          ? "var(--accent-text)"
                          : "var(--text-secondary)",
                      }}
                    />
                    <span className="flex-1 text-left truncate">
                      {group.name}
                    </span>
                    <span className="text-[11.5px] tabular-nums text-[var(--text-tertiary)] group-hover/row:opacity-0 hig-transition">
                      {count}
                    </span>
                  </button>

                  {/* Hover contextual rename/delete */}
                  <div className="absolute right-1.5 flex items-center gap-0.5 opacity-0 group-hover/row:opacity-100 hig-transition">
                    <button
                      type="button"
                      title="Переименовать папку"
                      onClick={(e) => {
                        e.stopPropagation();
                        setRenamingGroup(group.name);
                        setRenameValue(group.name);
                      }}
                      className="w-6 h-6 rounded-full inline-flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active-subtle)] cursor-pointer"
                    >
                      <Pencil className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      title="Удалить папку"
                      onClick={(e) => {
                        e.stopPropagation();
                        void onDeleteGroup(group.name);
                      }}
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

        {/* Clickable Tags */}
        {tags.length > 0 && (
          <div>
            <div className="flex items-center justify-between px-2.5 mb-2">
              <span className="text-[11px] font-semibold tracking-[0.02em] text-[var(--text-tertiary)]">
                Теги
              </span>
              {selectedTag && (
                <button
                  type="button"
                  onClick={() => onSelectTag(null)}
                  className="text-[11px] font-medium text-[var(--accent-text)] hover:underline cursor-pointer"
                >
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
                    onClick={() => {
                      if (
                        activeSection === "trash" ||
                        activeSection === "extensions"
                      ) {
                        onSelectSection("all");
                      }
                      onSelectTag(active ? null : t.name);
                    }}
                    style={{
                      backgroundColor: active
                        ? "var(--accent-soft)"
                        : "var(--bg-hover-subtle)",
                      color: active
                        ? "var(--accent-text)"
                        : "var(--text-secondary)",
                      border: active
                        ? "1px solid var(--accent-border)"
                        : "1px solid var(--border-hairline)",
                    }}
                    className="inline-flex items-center gap-1 h-[23px] px-2 rounded-full text-[11px] font-medium hig-transition hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] active:scale-[0.96] cursor-pointer"
                  >
                    <Tag className="w-2.5 h-2.5 opacity-70" />
                    <span>{t.name}</span>
                    <span className="tabular-nums opacity-60 text-[10px]">
                      {t.count}
                    </span>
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
