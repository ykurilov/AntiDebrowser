import { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import type { ProxyScheme, ProxySpec } from "../types";
import { maskProxyForDisplay, serializeProxyForInput } from "../utils/proxy";

interface ProxyInputProps {
  value: string;
  onChange: (next: string) => void;
  savedProxy: ProxySpec | null;
  defaultScheme?: ProxyScheme;
  resetKey?: string;
  disabled?: boolean;
  placeholder: string;
  className: string;
}

const SCHEME_RE = /^(https?|socks5):\/\//i;
const stripScheme = (raw: string) => raw.trim().replace(SCHEME_RE, "");
const schemeFromRaw = (raw: string, fallback: ProxyScheme): ProxyScheme => {
  const m = raw.trim().match(SCHEME_RE);
  return m ? (m[1]!.toLowerCase() as ProxyScheme) : fallback;
};

export function ProxyInput({
  value,
  onChange,
  savedProxy,
  defaultScheme,
  resetKey = "",
  disabled = false,
  placeholder,
  className,
}: ProxyInputProps) {
  const [revealed, setRevealed] = useState(false);
  const savedRaw = serializeProxyForInput(savedProxy);
  const savedBody = savedProxy?.password ? stripScheme(savedRaw) : null;
  const hasSavedPassword = Boolean(savedBody && value.trim() && stripScheme(value) === savedBody);
  const masked = hasSavedPassword && !revealed;

  useEffect(() => setRevealed(false), [savedRaw, resetKey]);
  useEffect(() => { if (!value.trim()) setRevealed(false); }, [value]);

  const displayValue =
    masked && savedProxy
      ? maskProxyForDisplay({ ...savedProxy, scheme: schemeFromRaw(value, defaultScheme ?? savedProxy.scheme) })
      : value;

  const toggleLabel = masked ? "Показать пароль и изменить прокси" : "Скрыть пароль";
  return (
    <div className="flex items-center gap-1.5 flex-1 min-w-0">
      <input
        type="text"
        disabled={disabled}
        readOnly={masked}
        value={displayValue}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={`${className} flex-1 min-w-0`}
      />
      {hasSavedPassword && !disabled && (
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
