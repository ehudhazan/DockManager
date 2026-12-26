// File: src/eh.DockManager.Client/src/components/KeyboardShortcutsModal.tsx
import { Modal } from '../ui';

const GROUPS: { title: string; items: { keys: string; desc: string }[] }[] = [
  {
    title: 'Global',
    items: [
      { keys: 'Ctrl / ⌘ + K', desc: 'Open Command Palette (also supports verbs: restart, logs, exec)' },
      { keys: 'Ctrl / ⌘ + J', desc: 'Toggle Contextual AI Assistant drawer' },
      { keys: '/', desc: 'Focus search filter on the current view' },
      { keys: '?', desc: 'Open this Keyboard Shortcuts cheat sheet' },
      { keys: 'Esc', desc: 'Close topmost dialog, drawer, or palette' }
    ]
  },
  {
    title: 'Quick Navigation (press g then key)',
    items: [
      { keys: 'g p', desc: 'Go to App Portal' },
      { keys: 'g d', desc: 'Go to Dashboard' },
      { keys: 'g c', desc: 'Go to Containers' },
      { keys: 'g s', desc: 'Go to Compose Stacks' },
      { keys: 'g r', desc: 'Go to Docker Resources (Images / Volumes / Networks / Topology)' },
      { keys: 'g v', desc: 'Go to Secret Vault' },
      { keys: 'g m', desc: 'Go to Monitor' },
      { keys: 'g a', desc: 'Go to Activity Log' },
      { keys: 'g u', desc: 'Go to App Updates & Changelog' },
      { keys: 'g n', desc: 'Go to Push Notifications' }
    ]
  },
  {
    title: 'Stack YAML Editor',
    items: [
      { keys: 'Ctrl / ⌘ + Space', desc: 'Open schema-aware key & value completions' },
      { keys: 'Ctrl / ⌘ + S', desc: 'Validate & save current stack' },
      { keys: 'Tab / Shift+Tab', desc: 'Indent / outdent selected lines' }
    ]
  }
];

export function KeyboardShortcutsModal({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Keyboard Shortcuts" onClose={onClose} wide>
      <div className="grid gap-4 sm:grid-cols-2">
        {GROUPS.map((g) => (
          <div key={g.title} className="space-y-2 rounded-xl border border-ink-800 bg-ink-900/40 p-3">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-300">{g.title}</div>
            <div className="space-y-1.5">
              {g.items.map((it) => (
                <div key={it.keys} className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-slate-300">{it.desc}</span>
                  <kbd className="shrink-0 rounded border border-ink-700 bg-ink-950 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                    {it.keys}
                  </kbd>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Modal>
  );
}
