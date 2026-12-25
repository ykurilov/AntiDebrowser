import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangle, Archive, Cookie, History, KeyRound, LayoutGrid, Loader2, Plus, RotateCcw, Trash2,
} from "lucide-react";
import { api, formatError } from "../api/client";
import type { BackupKind, Profile, ProfileBackupInfo, ToastMessage } from "../types";
import { formatBytes, formatTimestamp } from "../utils/format";
import { Callout, ModalShell } from "./ui";

interface ProfileBackupsModalProps {
  profile: Profile;
  isRunning: boolean;
  onClose: () => void;
  onRestored?: (stoppedRunning: boolean) => void;
  onNotify: (kind: ToastMessage["kind"], title: string, description?: string) => void;
}

const KIND_META: Record<BackupKind, { label: string; className: string }> = {
  auto: {
    label: "Авто",
    className: "bg-[var(--bg-segmented)] text-[var(--text-secondary)]",
  },
  manual: {
    label: "Вручную",
    className: "bg-[var(--accent-soft)] text-[var(--accent-text)]",
  },
  pre_restore: {
    label: "До отката",
    className: "lg-tone-warning",
  },
};

export function ProfileBackupsModal({
  profile,
  isRunning,
  onClose,
  onRestored,
  onNotify,
}: ProfileBackupsModalProps) {
  const [backups, setBackups] = useState<ProfileBackupInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [creating, setCreating] = useState(false);
  const [confirmRestoreId, setConfirmRestoreId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const busy = creating || restoringId !== null || deletingId !== null;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadBackups = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listProfileBackups(profile.id);
      if (mountedRef.current) setBackups(list);
    } catch (err) {
      if (mountedRef.current) setError(formatError(err));
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [profile.id]);

  useEffect(() => {
    void loadBackups();
  }, [loadBackups]);

  const escapeHandlerRef = useRef<(e: KeyboardEvent) => void>(() => {});
  escapeHandlerRef.current = (e: KeyboardEvent) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (confirmDeleteId && !busy) {
      setConfirmDeleteId(null);
      return;
    }
    if (confirmRestoreId && !busy) {
      setConfirmRestoreId(null);
      return;
    }
    if (!busy) onClose();
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => escapeHandlerRef.current(e);
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setCreating(true);
    setError(null);
    try {
      const created = await api.createProfileBackup(profile.id, note.trim() || null);
      if (!mountedRef.current) return;
      setNote("");
      await loadBackups();
      onNotify("success", "Снимок профиля создан", `${profile.name} · ${formatBytes(created.size_bytes)}`);
    } catch (err) {
      const msg = formatError(err);
      if (mountedRef.current) setError(msg);
      onNotify("error", "Не удалось создать снимок", msg);
    } finally {
      if (mountedRef.current) setCreating(false);
    }
  };

  const handleConfirmRestore = async (backupId: string) => {
    if (busy) return;
    setRestoringId(backupId);
    setError(null);
    try {
      const res = await api.restoreProfileBackup(profile.id, backupId);
      if (!mountedRef.current) return;
      setConfirmRestoreId(null);
      await loadBackups();
      onRestored?.(res.stopped_running_profile);
      const details = [
        res.safety_backup_id ? "текущее состояние сохранено в «До отката»" : null,
        res.stopped_running_profile ? "профиль был временно закрыт" : null,
      ]
        .filter(Boolean)
        .join(", ");
      onNotify("success", "Профиль откачен к снимку", details || profile.name);
    } catch (err) {
      const msg = formatError(err);
      if (mountedRef.current) setError(msg);
      onNotify("error", "Не удалось откатить профиль", msg);
    } finally {
      if (mountedRef.current) setRestoringId(null);
    }
  };

  const handleDelete = async (backupId: string) => {
    if (busy) return;
    setDeletingId(backupId);
    setError(null);
    try {
      await api.deleteProfileBackup(profile.id, backupId);
      if (!mountedRef.current) return;
      if (confirmRestoreId === backupId) setConfirmRestoreId(null);
      if (confirmDeleteId === backupId) setConfirmDeleteId(null);
      await loadBackups();
      onNotify("info", "Снимок удалён", profile.name);
    } catch (err) {
      const msg = formatError(err);
      if (mountedRef.current) setError(msg);
      onNotify("error", "Не удалось удалить снимок", msg);
    } finally {
      if (mountedRef.current) setDeletingId(null);
    }
  };

  const handleSafeClose = () => {
    if (!busy) onClose();
  };

  return (
    <ModalShell
      title="Снимки профиля"
      subtitle={`${profile.name} · куки, пароли, вкладки и настройки (без кэша)`}
      maxWidthClass="max-w-[600px]"
      sheetClassName="max-h-[82vh]"
      onClose={handleSafeClose}
      closeDisabled={busy}
      onBackdropClick={handleSafeClose}
      footer={
        <button type="button" disabled={busy} onClick={handleSafeClose} className="lg-btn lg-btn-md">
          Закрыть
        </button>
      }
    >
      {error && (
        <Callout tone="danger" icon={<AlertTriangle className="w-4 h-4" />} className="font-medium">
          {error}
        </Callout>
      )}

      <form onSubmit={(e) => void handleCreate(e)} className="space-y-2">
        <div className="flex items-center gap-2">
          <input
            type="text"
            disabled={busy || isRunning}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Короткая заметка (необязательно)…"
            maxLength={120}
            className="hig-input flex-1 rounded-[10px] px-3 py-2 text-[13px]"
          />
          <button
            type="submit"
            disabled={busy || isRunning}
            title={isRunning ? "Закройте профиль перед созданием снимка" : undefined}
            className="lg-btn-primary lg-btn-md shrink-0"
          >
            {creating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5 stroke-[2.3]" />}
            Сделать снимок
          </button>
        </div>
        {isRunning && (
          <p className="text-[11.5px] text-[var(--warning-text)]">
            Закройте профиль перед созданием снимка, чтобы вкладки и данные сайтов сохранились целиком.
          </p>
        )}
      </form>

      {loading ? (
        <div className="py-12 flex flex-col items-center justify-center gap-2.5 text-[var(--text-secondary)]">
          <Loader2 className="w-5 h-5 animate-spin text-[var(--accent)]" />
          <span className="text-[12.5px]">Загрузка снимков…</span>
        </div>
      ) : backups.length === 0 ? (
        <div className="lg-grouped-list rounded-[14px] py-10 px-6 text-center">
          <div className="w-11 h-11 mx-auto rounded-[13px] bg-[var(--bg-segmented)] flex items-center justify-center mb-3">
            <Archive className="w-5 h-5 text-[var(--text-tertiary)]" />
          </div>
          <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">Снимков пока нет</div>
          <p className="mt-1 text-[12px] text-[var(--text-secondary)] leading-relaxed max-w-sm mx-auto">
            Ежедневные автоснимки создаются при запуске профиля. Вы также можете сделать ручной снимок прямо сейчас.
          </p>
        </div>
      ) : (
        <div className="lg-grouped-list rounded-[14px] overflow-hidden">
          {backups.map((bk, idx) => {
            const meta = KIND_META[bk.kind];
            const isConfirming = confirmRestoreId === bk.id;
            const isConfirmingDelete = confirmDeleteId === bk.id;
            const isRestoring = restoringId === bk.id;
            const isDeleting = deletingId === bk.id;
            const skippedPaths = bk.skipped_paths ?? [];

            return (
              <div
                key={bk.id}
                className={`px-3.5 py-3 space-y-2.5 ${idx > 0 ? "lg-hairline-t" : ""}`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-[13px] font-semibold text-[var(--text-primary)] tabular-nums">
                        {formatTimestamp(bk.created_at)}
                      </span>
                      <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${meta.className}`}>
                        {meta.label}
                      </span>
                      <span className="text-[11.5px] text-[var(--text-tertiary)] tabular-nums">
                        {formatBytes(bk.size_bytes)}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap text-[11px] text-[var(--text-secondary)]">
                      {bk.has_cookies && (
                        <span className="inline-flex items-center gap-1">
                          <Cookie className="w-3 h-3 text-[var(--text-tertiary)]" />
                          Куки
                        </span>
                      )}
                      {bk.has_logins && (
                        <span className="inline-flex items-center gap-1">
                          <KeyRound className="w-3 h-3 text-[var(--text-tertiary)]" />
                          Пароли
                        </span>
                      )}
                      {bk.has_sessions && (
                        <span className="inline-flex items-center gap-1">
                          <LayoutGrid className="w-3 h-3 text-[var(--text-tertiary)]" />
                          Вкладки
                        </span>
                      )}
                      {!bk.has_cookies && !bk.has_logins && !bk.has_sessions && (
                        <span className="inline-flex items-center gap-1 text-[var(--text-tertiary)]">
                          <History className="w-3 h-3" />
                          Настройки профиля
                        </span>
                      )}
                    </div>

                    {bk.note && (
                      <p className="text-[12px] text-[var(--text-secondary)] break-words leading-snug">
                        {bk.note}
                      </p>
                    )}

                    {skippedPaths.length > 0 && (
                      <p className="inline-flex items-start gap-1 text-[11px] text-[var(--warning-text)] leading-snug">
                        <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
                        <span>
                          Часть данных не попала в снимок (папки крупнее 64 МБ или файлы были заняты): {skippedPaths.join(", ")}. При откате пропущенные пути не стираются.
                        </span>
                      </p>
                    )}
                  </div>

                  <div className="shrink-0 flex items-center gap-1.5">
                    {isConfirmingDelete ? (
                      <div className="flex items-center gap-1.5 bg-[var(--danger-soft)] px-2.5 py-1 rounded-full">
                        <span className="text-[11.5px] font-medium text-[var(--danger-text)]">Удалить снимок?</span>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDelete(bk.id)}
                          className="lg-btn-danger !h-6 !px-2.5 !text-[11.5px]"
                        >
                          {isDeleting ? <Loader2 className="w-3 h-3 animate-spin" /> : "Да"}
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmDeleteId(null)}
                          className="lg-btn !h-6 !px-2 !text-[11.5px]"
                        >
                          Нет
                        </button>
                      </div>
                    ) : (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setConfirmDeleteId(null);
                            setConfirmRestoreId(isConfirming ? null : bk.id);
                          }}
                          className="lg-btn-tinted"
                        >
                          {isRestoring ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <RotateCcw className="w-3 h-3" />
                          )}
                          Откатить
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setConfirmRestoreId(null);
                            setConfirmDeleteId(bk.id);
                          }}
                          title="Удалить снимок"
                          aria-label="Удалить снимок"
                          className="lg-btn-icon hover:!text-[var(--danger-text)] hover:!bg-[var(--danger-soft)]"
                        >
                          {isDeleting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5" />}
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {isConfirming && (
                  <Callout tone="warning" icon={<AlertTriangle className="w-4 h-4" />}>
                    <div className="space-y-2">
                      <p className="text-[12px] leading-relaxed">
                        Текущее состояние профиля предварительно сохранится как снимок <strong>«До отката»</strong> — при необходимости вы сможете вернуться назад.
                        {isRunning && " Профиль сейчас открыт и будет временно закрыт на время отката."}
                      </p>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleConfirmRestore(bk.id)}
                          className="lg-btn-primary"
                        >
                          {isRestoring ? <Loader2 className="w-3 h-3 animate-spin" /> : <RotateCcw className="w-3 h-3" />}
                          Подтвердить откат
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmRestoreId(null)}
                          className="lg-btn"
                        >
                          Отмена
                        </button>
                      </div>
                    </div>
                  </Callout>
                )}
              </div>
            );
          })}
        </div>
      )}
    </ModalShell>
  );
}
