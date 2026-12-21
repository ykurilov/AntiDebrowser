import { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import type { ProxySpec } from "../types";
import { maskProxyForDisplay, serializeProxyForInput } from "../utils/proxy";

interface ProxyInputProps {
  value: string;
  onChange: (next: string) => void;
  /** Proxy currently stored in the profile; its password stays hidden until revealed. */
  savedProxy: ProxySpec | null;
  disabled?: boolean;
  placeholder: string;
  className: string;
}

/**
 * Proxy address field. While the text equals the saved proxy and that proxy has a password,
 * the password is shown as dots and the field is read-only until the user reveals it.
 */
export function ProxyInput({
  value,
  onChange,
  savedProxy,
  disabled = false,
  placeholder,
  className,
}: ProxyInputProps) {
  const [revealed, setRevealed] = useState(false);
  const savedRaw = serializeProxyForInput(savedProxy);
  const hasSavedPassword = Boolean(savedProxy?.password);
  const untouched = hasSavedPassword && value === savedRaw;
  const masked = untouched && !revealed;

  useEffect(() => {
    setRevealed(false);
  }, [savedRaw]);

  return (
    <div className="flex items-center gap-1.5 flex-1 min-w-0">
      <input
        type="text"
        disabled={disabled}
        readOnly={masked}
        value={masked && savedProxy ? maskProxyForDisplay(savedProxy) : value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={`${className} flex-1 min-w-0`}
      />
      {untouched && !disabled && (
        <button
          type="button"
          onClick={() => setRevealed((v) => !v)}
          title={masked ? "Показать пароль и изменить прокси" : "Скрыть пароль"}
          aria-label={
            masked ? "Показать пароль и изменить прокси" : "Скрыть пароль"
          }
          className="p-1.5 rounded-lg text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover-subtle)] cursor-pointer shrink-0"
        >
          {masked ? (
            <Eye className="w-3.5 h-3.5" />
          ) : (
            <EyeOff className="w-3.5 h-3.5" />
          )}
        </button>
      )}
    </div>
  );
}
