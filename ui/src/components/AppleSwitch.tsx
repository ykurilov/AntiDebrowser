interface AppleSwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
  tone?: "accent" | "success";
}

export function AppleSwitch({
  checked,
  onChange,
  disabled = false,
  ariaLabel,
  tone = "accent",
}: AppleSwitchProps) {
  const activeBg = tone === "success" ? "var(--success)" : "var(--accent)";

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        if (!disabled) onChange(!checked);
      }}
      style={{
        backgroundColor: checked ? activeBg : "var(--border-strong)",
      }}
      className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full p-[2px] hig-transition cursor-pointer active:scale-[0.97] ${
        disabled ? "opacity-45 cursor-not-allowed" : ""
      }`}
    >
      <span
        style={{
          transform: checked ? "translateX(16px)" : "translateX(0px)",
          boxShadow: "0 1px 3px rgba(0, 0, 0, 0.28)",
        }}
        className="inline-block h-[18px] w-[18px] rounded-full bg-white hig-transition"
      />
    </button>
  );
}
