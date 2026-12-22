import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import type { ToastMessage } from "../types";

const TOAST_META = {
  success: { icon: CheckCircle2, color: "var(--success)" },
  error: { icon: AlertCircle, color: "var(--danger)" },
  warning: { icon: AlertTriangle, color: "var(--warning)" },
  info: { icon: Info, color: "var(--accent)" },
};

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}) {
  if (toasts.length === 0) return null;

  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-[360px] pointer-events-none" aria-live="polite">
      {toasts.map((toast) => {
        const { icon: Icon, color } = TOAST_META[toast.kind];
        return (
          <div
            key={toast.id}
            style={{ boxShadow: "var(--shadow-toast)" }}
            className="lg-glass-surface pointer-events-auto animate-sheet-in flex items-start gap-2.5 rounded-[16px] px-3.5 py-2.5"
          >
            <Icon className="w-4 h-4 shrink-0 mt-0.5" style={{ color }} />
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-semibold leading-snug text-[var(--text-primary)]">{toast.title}</p>
              {toast.description && (
                <p className="mt-0.5 text-[11.5px] leading-snug text-[var(--text-secondary)] break-words">
                  {toast.description}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="lg-btn-icon !w-6 !h-6 shrink-0"
              aria-label="Закрыть уведомление"
            >
              <X className="w-3 h-3" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
