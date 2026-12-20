import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;

  return (
    <div
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-[360px] pointer-events-none"
      aria-live="polite"
    >
      {toasts.map((toast) => {
        const iconColor =
          toast.kind === "success"
            ? "var(--success)"
            : toast.kind === "error"
              ? "var(--danger)"
              : toast.kind === "warning"
                ? "var(--warning)"
                : "var(--accent)";

        const Icon =
          toast.kind === "success"
            ? CheckCircle2
            : toast.kind === "error"
              ? AlertCircle
              : toast.kind === "warning"
                ? AlertTriangle
                : Info;

        return (
          <div
            key={toast.id}
            style={{
              backgroundColor: "var(--bg-sheet)",
              boxShadow: "var(--shadow-toast)",
            }}
            className="pointer-events-auto animate-sheet-in flex items-start gap-2.5 rounded-2xl px-3.5 py-2.5 backdrop-blur-xl"
          >
            <Icon
              className="w-4 h-4 shrink-0 mt-0.5"
              style={{ color: iconColor }}
            />
            <div className="min-w-0 flex-1">
              <p className="text-[12.5px] font-semibold leading-snug text-[var(--text-primary)]">
                {toast.title}
              </p>
              {toast.description && (
                <p className="mt-0.5 text-[11.5px] leading-snug text-[var(--text-secondary)] break-words">
                  {toast.description}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="p-0.5 rounded-md text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] hig-transition cursor-pointer"
              aria-label="Закрыть уведомление"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
