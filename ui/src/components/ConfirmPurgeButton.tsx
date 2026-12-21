import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";

const CONFIRM_WINDOW_MS = 4000;

interface ConfirmPurgeButtonProps {
  onConfirm: () => void;
  className: string;
}

/**
 * Two-step destructive button: the first click arms it for four seconds,
 * the second click inside that window performs the irreversible purge.
 */
export function ConfirmPurgeButton({
  onConfirm,
  className,
}: ConfirmPurgeButtonProps) {
  const [armed, setArmed] = useState(false);

  useEffect(() => {
    if (!armed) return;
    const timer = window.setTimeout(() => setArmed(false), CONFIRM_WINDOW_MS);
    return () => window.clearTimeout(timer);
  }, [armed]);

  const handleClick = () => {
    if (!armed) {
      setArmed(true);
      return;
    }
    setArmed(false);
    onConfirm();
  };

  return (
    <button
      type="button"
      onClick={handleClick}
      onBlur={() => setArmed(false)}
      style={
        armed
          ? { backgroundColor: "var(--danger)", color: "#FFFFFF" }
          : {
              backgroundColor: "var(--danger-soft)",
              color: "var(--danger-text)",
            }
      }
      className={className}
    >
      <Trash2 className="w-3.5 h-3.5" />
      {armed ? "Точно удалить?" : "Удалить навсегда"}
    </button>
  );
}
