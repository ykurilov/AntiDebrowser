import { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import type { ProxySpec } from "../types";
import { maskProxyForDisplay, serializeProxyForInput } from "../utils/proxy";

interface ProxyInputProps {
  value: string;
  onChange: (next: string) => void;
  savedProxy: ProxySpec | null;
  disabled?: boolean;
  placeholder: string;
  className: string;
}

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
  const untouched = Boolean(savedProxy?.password) && value === savedRaw;
  const masked = untouched && !revealed;

  useEffect(() => setRevealed(false), [savedRaw]);

  const toggleLabel = masked ? "Показать пароль и изменить прокси" : "Скрыть пароль";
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
          title={toggleLabel}
          aria-label={toggleLabel}
          className="lg-btn-icon shrink-0"
        >
          {masked ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
        </button>
      )}
    </div>
  );
}
