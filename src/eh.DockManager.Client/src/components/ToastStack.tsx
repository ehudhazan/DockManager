// File: src/eh.DockManager.Client/src/components/ToastStack.tsx
import { useCallback, useEffect, useRef, useState } from 'react';
import { Icon, type IconName } from '../icons';
import { classNames } from '../ui';

export interface ToastItem {
  id: number;
  text: string;
  tone: 'info' | 'success' | 'error';
  durationMs?: number;
  createdAt: number;
}

const EXIT_MS = 200;

function ToastCard({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  const [leaving, setLeaving] = useState(false);
  const [paused, setPaused] = useState(false);
  const duration = item.durationMs ?? (item.tone === 'error' ? 5400 : 3600);
  const remainingRef = useRef(duration);
  const startedAtRef = useRef<number | null>(null);

  const triggerLeave = useCallback(() => {
    setLeaving(true);
  }, []);

  useEffect(() => {
    if (duration <= 0 || paused || leaving) return undefined;
    startedAtRef.current = Date.now();
    const timer = window.setTimeout(triggerLeave, Math.max(0, remainingRef.current));
    return () => {
      window.clearTimeout(timer);
      if (startedAtRef.current !== null) {
        remainingRef.current = Math.max(0, remainingRef.current - (Date.now() - startedAtRef.current));
        startedAtRef.current = null;
      }
    };
  }, [duration, paused, leaving, triggerLeave]);

  useEffect(() => {
    if (!leaving) return undefined;
    const timer = window.setTimeout(() => onDismiss(item.id), EXIT_MS);
    return () => window.clearTimeout(timer);
  }, [leaving, item.id, onDismiss]);

  const toneClass =
    item.tone === 'error'
      ? 'border-red-900/70'
      : item.tone === 'success'
        ? 'border-emerald-800/70'
        : 'border-ink-700';

  const iconName: IconName =
    item.tone === 'error' ? 'circleAlert' : item.tone === 'success' ? 'circleCheck' : 'info';

  const iconColor =
    item.tone === 'error' ? 'text-red-300' : item.tone === 'success' ? 'text-emerald-300' : 'text-accent';

  return (
    <div
      role={item.tone === 'error' ? 'alert' : 'status'}
      aria-live={item.tone === 'error' ? 'assertive' : 'polite'}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      className={classNames(
        'pointer-events-auto flex items-start gap-2.5 rounded-xl border bg-ink-850 px-3.5 py-2.5 text-sm shadow-2xl',
        leaving ? 'animate-toastOut motion-reduce:animate-none' : 'animate-toastIn motion-reduce:animate-none',
        toneClass
      )}
    >
      <Icon name={iconName} className={classNames('mt-0.5 h-4 w-4 shrink-0', iconColor)} />
      <span className="min-w-0 flex-1 break-words text-xs leading-relaxed text-fg-primary sm:text-sm">{item.text}</span>
      <button
        type="button"
        className="mt-0.5 shrink-0 rounded p-0.5 text-fg-muted transition-colors hover:bg-ink-800 hover:text-fg-primary"
        onClick={triggerLeave}
        aria-label="Dismiss notification"
      >
        <Icon name="x" className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

export function ToastStack({
  toasts,
  onDismiss
}: {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-label="Notifications"
      className="pointer-events-none fixed bottom-20 left-3 right-3 z-[70] flex flex-col gap-2 md:bottom-5 md:left-auto md:right-5 md:w-[24rem]"
    >
      {toasts.map((item) => (
        <ToastCard key={item.id} item={item} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
