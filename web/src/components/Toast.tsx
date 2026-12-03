import type { ToastItem } from "../types";
import { CloseIcon } from "./Icons";

interface ToastStackProps {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;

  return (
    <div class="toast-stack" aria-live="polite" aria-atomic="false">
      {toasts.map((t) => (
        <div key={t.id} class={`toast toast-${t.tone}`}>
          <span class="toast-dot" />
          <span class="toast-msg">{t.message}</span>
          <button
            type="button"
            class="toast-close"
            onClick={() => onDismiss(t.id)}
            aria-label="Dismiss notification"
          >
            <CloseIcon size={12} />
          </button>
        </div>
      ))}
    </div>
  );
}
