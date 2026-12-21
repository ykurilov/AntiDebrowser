import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";

const CONFIRM_WINDOW_MS = 4000;

export function ConfirmPurgeButton({
  onConfirm,
  className = "",
}: {
  onConfirm: () => void;
  className?: string;
}) {
  const [armed, setArmed] = useState(false);

  useEffect(() => {
    if (!armed) return;
    const timer = window.setTimeout(() => setArmed(false), CONFIRM_WINDOW_MS);
    return () => window.clearTimeout(timer);
  }, [armed]);

  return (
    <button
      type="button"
      onClick={() => {
        if (!armed) return setArmed(true);
        setArmed(false);
        onConfirm();
      }}
      onBlur={() => setArmed(false)}
      className={`${armed ? "lg-btn-danger-solid" : "lg-btn-danger"} ${className}`.trim()}
    >
      <Trash2 className="w-3 h-3" />
      {armed ? "Точно удалить?" : "Удалить навсегда"}
    </button>
  );
}
