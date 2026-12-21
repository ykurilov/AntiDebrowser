import { useEffect, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, Check, Copy, Database, Loader2, Sliders } from "lucide-react";
import { formatError } from "../api/client";
import type { CloneMode, Profile } from "../types";
import { Callout, ModalShell } from "./ui";

interface CloneProfileModalProps {
  profile: Profile;
  isRunning: boolean;
  onClose: () => void;
  onClone: (profileId: string, newName: string, mode: CloneMode) => Promise<void>;
}

const CLONE_MODES: Array<{ id: CloneMode; title: string; hint: string; icon: typeof Sliders }> = [
  {
    id: "settings_only",
    title: "Только настройки",
    hint: "Новый уникальный отпечаток, чистые cookies и история. Переносятся прокси, папка, расширения и политика WebRTC.",
    icon: Sliders,
  },
  {
    id: "with_session_data",
    title: "С cookies и сессией",
    hint: "Переносит авторизации, Local Storage и IndexedDB с новым seed, автоматически исключая кэши и lock-файлы.",
    icon: Database,
  },
];

export function CloneProfileModal({ profile, isRunning, onClose, onClone }: CloneProfileModalProps) {
  const [newName, setNewName] = useState(`${profile.name} (копия)`);
  const [mode, setMode] = useState<CloneMode>("settings_only");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const profileIdRef = useRef(profile.id);
  profileIdRef.current = profile.id;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (isRunning && mode === "with_session_data") setMode("settings_only");
  }, [isRunning, mode]);

  const escapeHandlerRef = useRef<(e: KeyboardEvent) => void>(() => {});
  escapeHandlerRef.current = (e: KeyboardEvent) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (!submitting) onClose();
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => escapeHandlerRef.current(e);
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    const clean = newName.trim();
    if (!clean) return setError("Введите название нового профиля");
    if (mode === "with_session_data" && isRunning) {
      return setError("Остановите профиль перед копированием сессии");
    }
    const targetId = profile.id;
    const isSameInstance = () => mountedRef.current && profileIdRef.current === targetId;
    setSubmitting(true);
    setError(null);
    try {
      await onClone(targetId, clean, mode);
      if (isSameInstance()) onClose();
    } catch (err) {
      if (isSameInstance()) setError(formatError(err));
    } finally {
      if (isSameInstance()) setSubmitting(false);
    }
  };

  const handleSafeClose = () => {
    if (!submitting) onClose();
  };

  return (
    <ModalShell
      title="Клонировать профиль"
      subtitle={`Исходник: ${profile.name}`}
      maxWidthClass="max-w-[460px]"
      onClose={handleSafeClose}
      closeDisabled={submitting}
      onBackdropClick={handleSafeClose}
      onSubmit={(e) => void handleSubmit(e)}
      footer={
        <>
          <button type="button" disabled={submitting} onClick={handleSafeClose} className="lg-btn lg-btn-md">
            Отмена
          </button>
          <button type="submit" disabled={submitting} className="lg-btn-primary lg-btn-md">
            {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Copy className="w-3.5 h-3.5" />}
            Создать копию
          </button>
        </>
      }
    >
      {error && (
        <Callout tone="danger" icon={<AlertTriangle className="w-4 h-4" />} className="font-medium">
          {error}
        </Callout>
      )}

      <div className="space-y-1.5">
        <label className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Название копии</label>
        <input
          autoFocus
          type="text"
          disabled={submitting}
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          className="hig-input w-full rounded-[10px] px-3 py-2 text-[13px]"
        />
      </div>

      <div className="space-y-2.5">
        <span className="block text-[11.5px] font-semibold text-[var(--text-secondary)]">Режим клонирования</span>
        {CLONE_MODES.map(({ id, title, hint, icon: Icon }) => {
          const disabled = (id === "with_session_data" && isRunning) || submitting;
          const active = mode === id;
          return (
            <button
              key={id}
              type="button"
              disabled={disabled}
              data-active={active ? "true" : "false"}
              onClick={() => !disabled && setMode(id)}
              className={`lg-option-card w-full text-left rounded-[12px] p-3.5 hig-transition ${
                disabled ? "opacity-55 cursor-not-allowed" : "cursor-pointer"
              }`}
            >
              <div className="flex items-start gap-3">
                <div
                  style={{
                    backgroundColor: active ? "var(--accent)" : "var(--bg-segmented)",
                    color: active ? "#FFFFFF" : "var(--text-secondary)",
                  }}
                  className="w-8 h-8 rounded-[9px] flex items-center justify-center shrink-0 mt-0.5"
                >
                  <Icon className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[var(--text-primary)]">{title}</span>
                    {active && <Check className="w-4 h-4 shrink-0" style={{ color: "var(--accent)" }} />}
                  </div>
                  <p className="text-[11.5px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">{hint}</p>
                  {id === "with_session_data" && isRunning && (
                    <div style={{ color: "var(--warning-text)" }} className="mt-1.5 flex items-center gap-1.5 text-[11px] font-semibold">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      Профиль сейчас запущен — остановите его для копирования сессии.
                    </div>
                  )}
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </ModalShell>
  );
}
