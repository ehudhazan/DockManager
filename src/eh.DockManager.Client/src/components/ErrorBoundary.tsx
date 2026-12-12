// File: src/eh.DockManager.Client/src/components/ErrorBoundary.tsx
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Icon } from '../icons';

interface ErrorBoundaryProps {
  scope: 'app' | 'view';
  resetKey?: string;
  onBackHome?: () => void;
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
  copied: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null, copied: false };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error, copied: false };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null, copied: false });
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // eslint-disable-next-line no-console
    console.error(`[ErrorBoundary:${this.props.scope}]`, error, info.componentStack);
  }

  private handleCopy = async () => {
    const err = this.state.error;
    if (!err) return;
    const text = `${err.name}: ${err.message}\n${err.stack ?? ''}`.trim();
    try {
      await navigator.clipboard?.writeText(text);
      this.setState({ copied: true });
      window.setTimeout(() => this.setState({ copied: false }), 2000);
    } catch {
      /* ignore clipboard error in restricted contexts */
    }
  };

  render(): ReactNode {
    const { error, copied } = this.state;
    if (!error) return this.props.children;

    const isApp = this.props.scope === 'app';

    return (
      <div className={isApp ? 'flex min-h-[100dvh] items-center justify-center bg-ink-950 p-4 text-fg-primary' : 'py-8'}>
        <div
          role="alert"
          className="card mx-auto max-w-lg border p-5 shadow-lg"
          style={{ borderColor: 'var(--tone-bad-border)' }}
        >
          <div className="flex items-start gap-3">
            <span
              className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border tone-bad"
              aria-hidden="true"
            >
              <Icon name="alertTriangle" className="h-5 w-5" />
            </span>
            <div className="min-w-0 flex-1 space-y-1.5">
              <h2 className="text-sm font-semibold text-fg-primary">
                {isApp ? 'Application error' : 'This view encountered a problem'}
              </h2>
              <p className="text-xs leading-relaxed text-fg-muted">
                {isApp
                  ? 'An unexpected rendering error stopped the control plane UI. Your containers and server state are unaffected.'
                  : 'Something went wrong while rendering this panel. Other views and running containers remain unaffected.'}
              </p>
              <div className="rounded-lg border border-ink-800 bg-ink-950/75 px-2.5 py-2 font-mono text-[11px] text-fg-secondary break-words">
                {error.message || 'Unknown error'}
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-2">
                <button
                  type="button"
                  className="btn-primary text-xs"
                  onClick={() => this.setState({ error: null, copied: false })}
                >
                  <Icon name="refreshCw" className="h-3.5 w-3.5" /> Retry
                </button>
                {!isApp && this.props.onBackHome && (
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={() => {
                      this.setState({ error: null, copied: false });
                      this.props.onBackHome?.();
                    }}
                  >
                    <Icon name="gauge" className="h-3.5 w-3.5" /> Go to Dashboard
                  </button>
                )}
                {isApp && (
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={() => window.location.reload()}
                  >
                    <Icon name="refreshCw" className="h-3.5 w-3.5" /> Reload application
                  </button>
                )}
                <button
                  type="button"
                  className="btn-ghost text-xs"
                  onClick={() => void this.handleCopy()}
                >
                  <Icon name={copied ? 'check' : 'copy'} className="h-3.5 w-3.5" />
                  {copied ? 'Copied' : 'Copy details'}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }
}
