// File: src/eh.DockManager.Client/src/theme.ts
import { useCallback, useEffect, useState } from 'react';

export type ThemeMode = 'dark' | 'light' | 'system';
export type EffectiveTheme = 'dark' | 'light';
export type DensityMode = 'compact' | 'comfortable';

export const THEME_STORAGE_KEY = 'ehdm.theme';
export const DENSITY_STORAGE_KEY = 'ehdm.density';

export function normalizeThemeMode(raw?: string | null): ThemeMode {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === 'light' || v === 'system' || v === 'dark') return v;
  return 'dark';
}

export function normalizeDensityMode(raw?: string | null): DensityMode {
  const v = (raw ?? '').trim().toLowerCase();
  return v === 'comfortable' ? 'comfortable' : 'compact';
}

export function resolveEffectiveTheme(mode: ThemeMode, systemPrefersLight: boolean): EffectiveTheme {
  if (mode === 'system') return systemPrefersLight ? 'light' : 'dark';
  return mode;
}

export function systemPrefersLightTheme(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  return window.matchMedia('(prefers-color-scheme: light)').matches;
}

export function applyThemeToDom(mode: ThemeMode): EffectiveTheme {
  const effective = resolveEffectiveTheme(mode, systemPrefersLightTheme());
  if (typeof document !== 'undefined') {
    const root = document.documentElement;
    root.classList.remove('dark', 'light');
    root.classList.add(effective);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', effective === 'light' ? '#f8fafc' : '#06080d');
  }
  return effective;
}

export function applyDensityToDom(density: DensityMode): void {
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-density', density);
  }
}

function readStoredString(key: string): string | null {
  try {
    return typeof window !== 'undefined' && window.localStorage ? window.localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeStoredString(key: string, value: string): void {
  try {
    if (typeof window !== 'undefined' && window.localStorage) window.localStorage.setItem(key, value);
  } catch {
    /* ignore storage quota / privacy mode failures */
  }
}

export function useTheme(serverDefault?: string | null) {
  const [mode, setModeState] = useState<ThemeMode>(() => {
    const stored = readStoredString(THEME_STORAGE_KEY);
    return stored ? normalizeThemeMode(stored) : normalizeThemeMode(serverDefault);
  });
  const [effective, setEffective] = useState<EffectiveTheme>(() =>
    resolveEffectiveTheme(mode, systemPrefersLightTheme())
  );

  // Respect server default until the user makes a local override.
  useEffect(() => {
    if (!serverDefault) return;
    if (readStoredString(THEME_STORAGE_KEY)) return;
    setModeState(normalizeThemeMode(serverDefault));
  }, [serverDefault]);

  useEffect(() => {
    setEffective(applyThemeToDom(mode));
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    const onChange = () => setEffective(applyThemeToDom(mode));
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [mode]);

  const setMode = useCallback((next: ThemeMode) => {
    const normalized = normalizeThemeMode(next);
    writeStoredString(THEME_STORAGE_KEY, normalized);
    setModeState(normalized);
  }, []);

  const cycleMode = useCallback(() => {
    const order: ThemeMode[] = ['dark', 'light', 'system'];
    setMode(order[(order.indexOf(mode) + 1) % order.length]);
  }, [mode, setMode]);

  return { mode, effective, setMode, cycleMode };
}

export function useDensity(serverDefault?: string | null) {
  const [density, setDensityState] = useState<DensityMode>(() => {
    const stored = readStoredString(DENSITY_STORAGE_KEY);
    return stored ? normalizeDensityMode(stored) : normalizeDensityMode(serverDefault);
  });

  useEffect(() => {
    if (!serverDefault) return;
    if (readStoredString(DENSITY_STORAGE_KEY)) return;
    setDensityState(normalizeDensityMode(serverDefault));
  }, [serverDefault]);

  useEffect(() => {
    applyDensityToDom(density);
  }, [density]);

  const setDensity = useCallback((next: DensityMode) => {
    const normalized = normalizeDensityMode(next);
    writeStoredString(DENSITY_STORAGE_KEY, normalized);
    setDensityState(normalized);
  }, []);

  const toggleDensity = useCallback(() => {
    setDensity(density === 'compact' ? 'comfortable' : 'compact');
  }, [density, setDensity]);

  return { density, setDensity, toggleDensity };
}
