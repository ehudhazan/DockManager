// File: src/eh.DockManager.Client/src/components/vaultHelpers.ts

export function detectPlaintextEnvHints(yaml: string, envText: string): string[] {
  const hints = new Set<string>();
  const keyPattern = /^(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::|=)\s*(.+)$/;
  const secretKey = /(PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|DATABASE_URL|REDIS_URL|JWT_)/i;

  for (const line of `${yaml}\n${envText}`.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const m = keyPattern.exec(trimmed);
    if (!m) continue;
    const key = m[1];
    const val = m[2].trim();
    if (!val || val === '""' || val === "''") continue;
    if (key.endsWith('_FILE') || key.endsWith('__FILE')) continue;
    if (val.startsWith('${VAULT:') || val.startsWith('/run/secrets/')) continue;
    if (secretKey.test(key)) hints.add(key);
  }
  return Array.from(hints).slice(0, 6);
}

export function expiryCountdown(iso?: string | null, nowMs: number = Date.now()): string | null {
  if (!iso) return null;
  const ms = new Date(iso).getTime() - nowMs;
  if (Number.isNaN(ms)) return null;
  const days = Math.ceil(ms / (24 * 3600 * 1000));
  if (ms <= 0) return 'Expired';
  if (days <= 1) return '<1d left';
  return `${days}d left`;
}
