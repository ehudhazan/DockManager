// File: src/eh.DockManager.Client/src/components/AppTemplatesModal.tsx
import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { AppTemplateItem } from '../types';
import { Field, Modal, classNames, type Notify } from '../ui';

export function AppTemplatesModal({
  onClose,
  onSelectYaml,
  notify
}: {
  onClose: () => void;
  onSelectYaml: (stackName: string, yaml: string) => void;
  notify: Notify;
}) {
  const [templates, setTemplates] = useState<AppTemplateItem[]>([]);
  const [customUrl, setCustomUrl] = useState('');
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('All');
  const [selected, setSelected] = useState<AppTemplateItem | null>(null);
  const [stackName, setStackName] = useState('');
  const [values, setValues] = useState<Record<string, string>>({});
  const [rendering, setRendering] = useState(false);

  const load = () => {
    api.templates()
      .then((res) => {
        setTemplates(res.templates ?? []);
        setCustomUrl(res.config?.customCatalogUrl ?? '');
      })
      .catch((e) => notify((e as Error).message, 'error'));
  };

  useEffect(load, []);

  const queryMatched = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return templates;
    return templates.filter((t) =>
      `${t.name} ${t.description} ${t.category} ${t.id}`.toLowerCase().includes(q)
    );
  }, [templates, query]);

  const categories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of templates) {
      counts.set(t.category, 0);
    }
    for (const t of queryMatched) {
      counts.set(t.category, (counts.get(t.category) ?? 0) + 1);
    }
    const sorted = Array.from(counts.keys()).sort((a, b) => a.localeCompare(b));
    return [
      { name: 'All', count: queryMatched.length },
      ...sorted.map((name) => ({ name, count: counts.get(name) ?? 0 }))
    ];
  }, [templates, queryMatched]);

  const filtered = useMemo(
    () => (category === 'All' ? queryMatched : queryMatched.filter((t) => t.category === category)),
    [queryMatched, category]
  );

  const pickTemplate = (tpl: AppTemplateItem) => {
    setSelected(tpl);
    setStackName(tpl.defaultStackName);
    const defaults: Record<string, string> = {};
    for (const v of tpl.variables) defaults[v.key] = v.defaultValue;
    setValues(defaults);
  };

  const applyTemplate = async () => {
    if (!selected) return;
    setRendering(true);
    try {
      const res = await api.renderTemplate(selected.id, values);
      onSelectYaml(stackName.trim() || res.stackName, res.yaml);
      notify(`Loaded '${selected.name}' into YAML editor`, 'success');
      onClose();
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setRendering(false);
    }
  };

  const hasFilters = category !== 'All' || query.trim().length > 0;

  return (
    <Modal title="App Template Catalog" onClose={onClose} wide>
      {!selected ? (
        <div className="space-y-3">
          <div className="space-y-2">
            <div className="relative w-full">
              <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="search"
                className="input w-full pl-9 pr-9 text-xs"
                placeholder="Search templates (e.g. Zabbix, Jellyfin, Grafana, Postgres)…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setQuery('')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md p-1 text-slate-400 hover:bg-ink-800 hover:text-slate-200"
                >
                  <Icon name="x" className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Template categories">
              {categories.map(({ name: c, count }) => {
                const active = category === c;
                return (
                  <button
                    key={c}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setCategory(c)}
                    className={classNames(
                      'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors',
                      active
                        ? 'border-accent/60 bg-accent/20 text-white'
                        : 'border-ink-800 bg-ink-900/80 text-slate-400 hover:border-ink-700 hover:text-slate-200',
                      !active && count === 0 && 'opacity-50'
                    )}
                  >
                    <span>{c}</span>
                    <span
                      className={classNames(
                        'rounded-full px-1.5 py-0.2 text-[10px] font-semibold tabular-nums',
                        active ? 'bg-accent/30 text-sky-100' : 'bg-ink-800 text-slate-300'
                      )}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
              <span className="tabular-nums">
                Showing <strong className="text-slate-200">{filtered.length}</strong> of {templates.length} template{templates.length === 1 ? '' : 's'}
                {category !== 'All' ? ` in ${category}` : ''}
              </span>
              {hasFilters && (
                <button
                  type="button"
                  onClick={() => { setCategory('All'); setQuery(''); }}
                  className="text-accent hover:underline"
                >
                  Reset filters
                </button>
              )}
            </div>
          </div>

          {filtered.length > 0 ? (
            <div className="grid max-h-[50vh] gap-2.5 overflow-auto pr-0.5 sm:grid-cols-2 lg:grid-cols-3">
              {filtered.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => pickTemplate(tpl)}
                  className="card group flex flex-col items-start gap-2 p-3 text-left transition-colors hover:border-accent/50"
                >
                  <div className="flex w-full items-start justify-between gap-2">
                    <span className="text-sm font-semibold leading-snug text-fg-primary group-hover:text-accent">{tpl.name}</span>
                    <span className="badge shrink-0 border border-ink-700 bg-ink-900 text-[10px] text-slate-300">{tpl.category}</span>
                  </div>
                  <p className="line-clamp-2 text-xs leading-relaxed text-slate-400">{tpl.description}</p>
                  <div className="mt-auto flex w-full items-center justify-between gap-2 pt-1 text-[10px] text-slate-400">
                    <span className="truncate font-mono text-slate-500">{tpl.defaultStackName}</span>
                    <span className="shrink-0 text-slate-300 group-hover:text-accent">
                      {tpl.variables.length} var{tpl.variables.length === 1 ? '' : 's'} →
                    </span>
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-ink-800 bg-ink-900/40 py-10 text-center text-xs text-slate-400">
              <span>No templates match the current filter.</span>
              {hasFilters && (
                <button
                  type="button"
                  className="btn-ghost text-xs"
                  onClick={() => { setCategory('All'); setQuery(''); }}
                >
                  Clear filters
                </button>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-end gap-2 border-t border-ink-800 pt-3">
            <div className="min-w-[14rem] flex-1">
              <Field label="Optional custom JSON catalog URL" hint="Extend built-in templates with your own team catalog.">
                <input
                  className="input font-mono text-xs"
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder="https://example.com/dockmanager-templates.json"
                />
              </Field>
            </div>
            <button
              type="button"
              className="btn-ghost text-xs"
              onClick={async () => {
                try {
                  await api.saveTemplatesConfig({ enabled: true, customCatalogUrl: customUrl.trim() || null });
                  notify('Template catalog URL saved', 'success');
                  load();
                } catch (e) {
                  notify((e as Error).message, 'error');
                }
              }}
            >
              Save catalog URL
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="text-sm font-semibold text-fg-primary">{selected.name}</div>
              <p className="text-slate-400">{selected.description}</p>
            </div>
            <button type="button" className="btn-ghost text-xs" onClick={() => setSelected(null)}>
              ← Back to catalog
            </button>
          </div>
          <Field label="Stack name">
            <input className="input font-mono text-xs" value={stackName} onChange={(e) => setStackName(e.target.value)} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            {selected.variables.map((v) => (
              <Field key={v.key} label={v.label} hint={v.hint ?? undefined}>
                <input
                  type={v.isSecret ? 'password' : 'text'}
                  className="input font-mono text-xs"
                  value={values[v.key] ?? ''}
                  onChange={(e) => setValues((prev) => ({ ...prev, [v.key]: e.target.value }))}
                  placeholder={v.isSecret ? 'Leave blank to auto-generate…' : v.defaultValue}
                />
              </Field>
            ))}
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn-ghost" onClick={onClose}>Cancel</button>
            <button type="button" className="btn-primary" disabled={rendering} onClick={applyTemplate}>
              <Icon name={rendering ? 'loader' : 'template'} className={`h-3.5 w-3.5${rendering ? ' animate-spin' : ''}`} />
              Load into YAML Editor
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}
