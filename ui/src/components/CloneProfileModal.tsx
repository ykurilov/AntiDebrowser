import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Database,
  Loader2,
  Sliders,
  X,
} from "lucide-react";
import { formatError } from "../api/client";
import type { CloneMode, Profile } from "../types";

interface CloneProfileModalProps {
  profile: Profile;
  isRunning: boolean;
  onClose: () => void;
  onClone: (
    profileId: string,
    newName: string,
    mode: CloneMode,
  ) => Promise<void>;
}

export function CloneProfileModal({
  profile,
  isRunning,
  onClose,
  onClone,
}: CloneProfileModalProps) {
  const [newName, setNewName] = useState(`${profile.name} (копия)`);
  const [mode, setMode] = useState<CloneMode>("settings_only");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newName.trim();
    if (!clean) {
      setError("Введите название нового профиля");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onClone(profile.id, clean, mode);
      onClose();
    } catch (err) {
      setError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      style={{ backgroundColor: "var(--bg-backdrop)" }}
      className="fixed inset-0 z-40 flex items-center justify-center p-5 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <form
        onSubmit={(e) => void handleSubmit(e)}
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--bg-sheet)",
          boxShadow: "var(--shadow-sheet)",
        }}
        className="w-full max-w-[460px] rounded-[18px] overflow-hidden backdrop-blur-2xl animate-sheet-in"
      >
        <div
          style={{ borderBottom: "1px solid var(--border-hairline)" }}
          className="px-5 py-4 flex items-center justify-between"
        >
          <div>
            <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
              Клонировать профиль
            </h2>
            <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 truncate max-w-[340px]">
              Исходник: {profile.name}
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

        <div className="p-5 space-y-4">
          {error && (
            <div
              style={{
                backgroundColor: "var(--danger-soft)",
                border: "1px solid var(--danger-border)",
                color: "var(--danger-text)",
              }}
              className="rounded-[10px] px-3 py-2 text-[12px] font-medium flex items-center gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0" />
              {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
              Название копии
            </label>
            <input
              autoFocus
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
            />
          </div>

          <div className="space-y-2.5">
            <span className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">
              Режим клонирования
            </span>

            {/* Option 1: Settings only */}
            <button
              type="button"
              onClick={() => setMode("settings_only")}
              style={{
                backgroundColor:
                  mode === "settings_only"
                    ? "var(--accent-soft)"
                    : "var(--bg-elevated)",
                border: `1px solid ${
                  mode === "settings_only"
                    ? "var(--accent-border)"
                    : "var(--border-hairline)"
                }`,
              }}
              className="w-full text-left rounded-[12px] p-3.5 hig-transition cursor-pointer"
            >
              <div className="flex items-start gap-3">
                <div
                  style={{
                    backgroundColor:
                      mode === "settings_only"
                        ? "var(--accent)"
                        : "var(--bg-segmented)",
                    color:
                      mode === "settings_only"
                        ? "#FFFFFF"
                        : "var(--text-secondary)",
                  }}
                  className="w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0 mt-0.5"
                >
                  <Sliders className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                      Только настройки
                    </span>
                    {mode === "settings_only" && (
                      <Check
                        className="w-4 h-4 shrink-0"
                        style={{ color: "var(--accent)" }}
                      />
                    )}
                  </div>
                  <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                    Новый уникальный отпечаток, чистые cookies и история. Переносятся прокси, папка, расширения и политика WebRTC.
                  </p>
                </div>
              </div>
            </button>

            {/* Option 2: With session data */}
            <button
              type="button"
              disabled={isRunning}
              onClick={() => {
                if (!isRunning) setMode("with_session_data");
              }}
              style={{
                backgroundColor:
                  mode === "with_session_data"
                    ? "var(--accent-soft)"
                    : "var(--bg-elevated)",
                border: `1px solid ${
                  mode === "with_session_data"
                    ? "var(--accent-border)"
                    : "var(--border-hairline)"
                }`,
              }}
              className={`w-full text-left rounded-[12px] p-3.5 hig-transition ${
                isRunning
                  ? "opacity-55 cursor-not-allowed"
                  : "cursor-pointer"
              }`}
            >
              <div className="flex items-start gap-3">
                <div
                  style={{
                    backgroundColor:
                      mode === "with_session_data"
                        ? "var(--accent)"
                        : "var(--bg-segmented)",
                    color:
                      mode === "with_session_data"
                        ? "#FFFFFF"
                        : "var(--text-secondary)",
                  }}
                  className="w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0 mt-0.5"
                >
                  <Database className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                      С cookies и сессией
                    </span>
                    {mode === "with_session_data" && (
                      <Check
                        className="w-4 h-4 shrink-0"
                        style={{ color: "var(--accent)" }}
                      />
                    )}
                  </div>
                  <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                    Переносит авторизации, Local Storage и IndexedDB с новым seed, автоматически исключая кэши и lock-файлы.
                  </p>
                  {isRunning && (
                    <div
                      style={{ color: "var(--warning-text)" }}
                      className="mt-1.5 flex items-center gap-1.5 text-[11px] font-semibold"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      Профиль сейчас запущен — остановите его для копирования сессии.
                    </div>
                  )}
                </div>
              </div>
            </button>
          </div>
        </div>

        <div
          style={{ borderTop: "1px solid var(--border-hairline)" }}
          className="px-5 py-3.5 flex items-center justify-end gap-2.5"
        >
          <button
            type="button"
            onClick={onClose}
            style={{
              backgroundColor: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
            }}
            className="px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer"
          >
            Отмена
          </button>
          <button
            type="submit"
            disabled={submitting}
            style={{ backgroundColor: "var(--accent)" }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[10px] text-[12.5px] font-semibold text-white hover:brightness-105 disabled:opacity-50 active:scale-[0.98] hig-transition cursor-pointer"
          >
            {submitting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            Создать копию
          </button>
        </div>
      </form>
    </div>
  );
}
