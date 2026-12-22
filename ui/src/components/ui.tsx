import type { FormEvent, ReactNode } from "react";
import { X } from "lucide-react";
import { avatarPaletteFromSeed, profileInitials } from "../utils/format";
import { AppleSwitch } from "./AppleSwitch";

export type UiTone = "accent" | "success" | "warning" | "danger";

interface ModalShellProps {
  title: string;
  subtitle?: ReactNode;
  closeLabel?: string;
  maxWidthClass?: string;
  sheetClassName?: string;
  bodyClassName?: string;
  headerExtra?: ReactNode;
  banner?: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  closeDisabled?: boolean;
  onBackdropClick?: () => void;
  onSubmit?: (e: FormEvent) => void;
  children: ReactNode;
}

export function ModalShell({
  title, subtitle, closeLabel = "Закрыть", maxWidthClass = "max-w-[640px]",
  sheetClassName = "", bodyClassName = "p-5 space-y-4", headerExtra, banner, footer,
  onClose, closeDisabled = false, onBackdropClick, onSubmit, children,
}: ModalShellProps) {
  const inner = (
    <>
      <div className="lg-hairline-b px-5 pt-4 pb-3.5 space-y-3 shrink-0">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] truncate">{title}</h2>
            {typeof subtitle === "string" ? <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 truncate">{subtitle}</p> : subtitle}
          </div>
          <button type="button" onClick={onClose} disabled={closeDisabled} aria-label={closeLabel} className="lg-btn-icon shrink-0">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
        {headerExtra}
      </div>
      {banner}
      <div className={`flex-1 overflow-y-auto mac-scroll ${bodyClassName}`}>{children}</div>
      {footer && <div className="lg-hairline-t px-5 py-3.5 flex items-center justify-end gap-2 shrink-0">{footer}</div>}
    </>
  );

  const sheetCls = `lg-sheet w-full ${maxWidthClass} flex flex-col overflow-hidden animate-sheet-in ${sheetClassName}`;
  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center p-5 backdrop-blur-sm animate-fade-in bg-[var(--bg-backdrop)]"
      onClick={onBackdropClick ?? onClose}
    >
      {onSubmit ? (
        <form onSubmit={onSubmit} onClick={(e) => e.stopPropagation()} className={sheetCls}>{inner}</form>
      ) : (
        <div onClick={(e) => e.stopPropagation()} className={sheetCls}>{inner}</div>
      )}
    </div>
  );
}

export function Callout({ tone, icon, className = "", children }: { tone: UiTone; icon?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <div className={`lg-tone-${tone} rounded-[11px] px-3 py-2 text-[12px] flex items-start gap-2 leading-snug ${className}`}>
      {icon && <span className="shrink-0 mt-0.5">{icon}</span>}
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

export function ProfileAvatar({
  name, seed, running, size = "md", dotRing = "var(--bg-card-solid)",
}: {
  name: string; seed: number; running?: boolean; size?: "sm" | "md"; dotRing?: string;
}) {
  const palette = avatarPaletteFromSeed(seed);
  const dim = size === "sm" ? "w-8 h-8 rounded-[9px] text-[11.5px]" : "w-[38px] h-[38px] rounded-[11px] text-[13px]";
  return (
    <div className="relative shrink-0">
      <div
        style={{ background: `linear-gradient(145deg, ${palette.from}, ${palette.to})`, boxShadow: "inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 2px 6px rgba(0, 0, 0, 0.08)" }}
        className={`${dim} flex items-center justify-center font-semibold text-white tracking-[-0.01em] select-none`}
      >
        {profileInitials(name)}
      </div>
      {running && (
        <span
          style={{ backgroundColor: "var(--success)", boxShadow: `0 0 0 2px ${dotRing}` }}
          className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full"
          title="Профиль запущен"
        />
      )}
    </div>
  );
}

export function SwitchRow({
  label, hint, icon, checked, disabled, onChange, className = "",
}: {
  label: string; hint?: string; icon?: ReactNode; checked: boolean; disabled?: boolean;
  onChange: (next: boolean) => void; className?: string;
}) {
  return (
    <div className={`flex items-start justify-between gap-3 ${className}`}>
      <div className="min-w-0 space-y-0.5">
        <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-primary)] leading-snug">
          {icon}
          <span>{label}</span>
        </div>
        {hint && <p className="text-[11.5px] leading-relaxed text-[var(--text-secondary)]">{hint}</p>}
      </div>
      <AppleSwitch checked={checked} disabled={disabled} ariaLabel={label} onChange={onChange} />
    </div>
  );
}

export function KvRow({ label, value, mono = false, stacked = false }: { label: string; value: string; mono?: boolean; stacked?: boolean }) {
  const valCls = `text-[11.5px] text-[var(--text-primary)] break-words select-text ${mono ? "font-mono-tabular" : ""}`;
  return stacked ? (
    <div className="px-3.5 py-2.5 space-y-1">
      <div className="text-[11px] font-medium text-[var(--text-tertiary)]">{label}</div>
      <div className={`${valCls} leading-relaxed`}>{value}</div>
    </div>
  ) : (
    <div className="px-3.5 py-2.5 flex items-start justify-between gap-3">
      <span className="text-[11.5px] text-[var(--text-tertiary)] shrink-0">{label}</span>
      <span className={`${valCls} text-right leading-snug`}>{value}</span>
    </div>
  );
}
