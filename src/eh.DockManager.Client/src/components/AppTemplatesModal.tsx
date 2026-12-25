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

  const categories = useMemo(
    () => ['All', ...Array.from(new Set(templates.map((t) => t.category))).sort()],
    [templates]
  );

  const filtered = useMemo(
    () =>
      templates.filter((t) => {
        if (category !== 'All' && t.category !== category) return false;
        return `${t.name} ${t.description} ${t.category}`.toLowerCase().includes(query.trim().toLowerCase());
      }),
    [templates, category, query]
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

  return (
    <Modal title="App Template Catalog" onClose={onClose} wide>
      {!selected ? (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <input
              className="input min-w-[12rem] flex-1 text-xs"
              placeholder="Search templates (e.g. Jellyfin, Grafana, Postgres)…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <div className="flex flex-wrap gap-1">
              {categories.map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setCategory(c)}
                  className={classNames(
                    'rounded-full border px-2.5 py-1 text-xs',
                    category === c
                      ? 'border-accent/60 bg-accent/20 text-white'
                      : 'border-ink-800 bg-ink-900 text-slate-400 hover:text-slate-200'
                  )}
                >
                  {c}
                </button>
              ))}
            </div>
          </div>

          <div className="grid max-h-[52vh] gap-2.5 overflow-auto sm:grid-cols-2">
            {filtered.map((tpl) => (
              <button
                key={tpl.id}
                type="button"
                onClick={() => pickTemplate(tpl)}
                className="card group flex flex-col items-start gap-1.5 p-3 text-left transition-colors hover:border-accent/50"
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-fg-primary group-hover:text-accent">{tpl.name}</span>
                  <span className="badge border border-ink-700 bg-ink-900 text-[10px] text-slate-300">{tpl.category}</span>
                </div>
                <p className="text-xs text-slate-400">{tpl.description}</p>
              </button>
            ))}
          </div>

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
