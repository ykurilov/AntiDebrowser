import { useEffect, useRef, useState } from "react";
import { Eye, EyeOff, Pencil, RotateCcw } from "lucide-react";
import type { ProxyScheme, ProxySpec } from "../types";
import { isRedactedSavedProxy, maskProxyForDisplay, serializeProxyForInput } from "../utils/proxy";

interface ProxyInputProps {
  value: string;
  onChange: (next: string) => void;
  savedProxy: ProxySpec | null;
  keepingSavedProxy?: boolean;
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

const REDACTED_PLACEHOLDER = "Пароль сохранён — оставьте без изменений или введите новый прокси";

export function ProxyInput({
  value,
  onChange,
  savedProxy,
  keepingSavedProxy = false,
  defaultScheme,
  resetKey = "",
  disabled = false,
  placeholder,
  className,
}: ProxyInputProps) {
  const [revealed, setRevealed] = useState(false);
  const [editingRedacted, setEditingRedacted] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const redactedSaved = Boolean(keepingSavedProxy && savedProxy && isRedactedSavedProxy(savedProxy));
  const savedRaw = serializeProxyForInput(savedProxy);
  const savedBody = savedProxy?.password ? stripScheme(savedRaw) : null;
  const hasSavedPassword = Boolean(savedBody && value.trim() && stripScheme(value) === savedBody);
  const maskedLegacy = hasSavedPassword && !revealed;
  const maskedRedacted = redactedSaved && !editingRedacted;
  const masked = maskedRedacted || maskedLegacy;

  useEffect(() => {
    setRevealed(false);
    setEditingRedacted(false);
  }, [savedRaw, resetKey]);
  useEffect(() => {
    if (!value.trim()) setRevealed(false);
  }, [value]);
  useEffect(() => {
    if (!redactedSaved && !value.trim()) setEditingRedacted(false);
  }, [redactedSaved, value]);

  const displayValue =
    maskedRedacted && savedProxy
      ? maskProxyForDisplay({ ...savedProxy, scheme: defaultScheme ?? savedProxy.scheme })
      : maskedLegacy && savedProxy
        ? maskProxyForDisplay({ ...savedProxy, scheme: schemeFromRaw(value, defaultScheme ?? savedProxy.scheme) })
        : value;

  const effectivePlaceholder =
    redactedSaved && editingRedacted ? REDACTED_PLACEHOLDER : placeholder;

  const toggleLabel = maskedLegacy ? "Показать пароль и изменить прокси" : "Скрыть пароль";
  return (
    <div className="flex items-center gap-1.5 flex-1 min-w-0">
      <input
        ref={inputRef}
        type="text"
        disabled={disabled}
        readOnly={masked}
        value={displayValue}
        onChange={(e) => onChange(e.target.value)}
        placeholder={effectivePlaceholder}
        className={`${className} flex-1 min-w-0`}
      />
      {redactedSaved && !disabled && (
        maskedRedacted ? (
          <button
            type="button"
            onClick={() => {
              setEditingRedacted(true);
              window.requestAnimationFrame(() => inputRef.current?.focus());
            }}
            title="Изменить прокси"
            aria-label="Изменить прокси"
            className="lg-btn-icon shrink-0"
          >
            <Pencil className="w-3.5 h-3.5" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setEditingRedacted(false)}
            title="Оставить сохранённый прокси"
            aria-label="Оставить сохранённый прокси"
            className="lg-btn-icon shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        )
      )}
      {!redactedSaved && hasSavedPassword && !disabled && (
        <button
          type="button"
          onClick={() => setRevealed((v) => !v)}
          title={toggleLabel}
          aria-label={toggleLabel}
          className="lg-btn-icon shrink-0"
        >
          {maskedLegacy ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
        </button>
      )}
    </div>
  );
}
