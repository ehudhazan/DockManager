// File: src/eh.DockManager.Client/src/components/aiMessageFormat.ts

export type MdInline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'bold'; children: MdInline[] }
  | { type: 'italic'; children: MdInline[] }
  | { type: 'link'; label: string; href: string };

export type MdBlock =
  | { type: 'heading'; level: 1 | 2 | 3 | 4; children: MdInline[] }
  | { type: 'paragraph'; lines: MdInline[][] }
  | { type: 'code'; lang: string; code: string }
  | { type: 'ul'; items: MdInline[][] }
  | { type: 'ol'; items: MdInline[][] }
  | { type: 'blockquote'; lines: MdInline[][] }
  | { type: 'table'; headers: MdInline[][]; rows: MdInline[][][] }
  | { type: 'hr' };

const THINK_BLOCK_RE = /<(think|thought|reasoning|antThinking|reflection)\b[^>]*>[\s\S]*?<\/\1>/gi;
const UNCLOSED_THINK_RE = /<(think|thought|reasoning|antThinking|reflection)\b[^>]*>[\s\S]*$/gi;
const WRAPPED_CALLS_RE = /<(?:function_calls|minimax:tool_call|｜DSML｜function_calls)\b[^>]*>[\s\S]*?<\/(?:function_calls|minimax:tool_call|｜DSML｜function_calls)>/gi;
const TOOL_TAG_BLOCK_RE = /<(tool_call|function_call|tool_use|tool_response|toolcall)\b[^>]*>[\s\S]*?<\/\1>/gi;
const INVOKE_BLOCK_RE = /<invoke\b[^>]*\bname\s*=\s*["'][A-Za-z0-9_.\-:]+["'][^>]*>[\s\S]*?<\/invoke>/gi;
const UNCLOSED_TOOL_RE = /<(?:tool_call|function_call|function_calls|tool_use|tool_response|toolcall|minimax:tool_call|invoke|｜DSML｜function_calls)\b[\s\S]*$/gi;
const ORPHAN_PROTOCOL_RE = /<\/?(?:tool_call|arg_key|arg_value|function_call|function_calls|tool_use|tool_response|toolcall|minimax:tool_call|invoke|parameter|think|thought|reasoning|antThinking|reflection)(?:\s[^>]*)?>/gi;
const EXCESS_NEWLINES_RE = /\n{3,}/g;

/**
 * Strips leaked LLM reasoning and inline tool-call protocol markup (e.g. GLM `<tool_call>`,
 * `<arg_key>`, `<arg_value>`, `<invoke>`, `<think>`) while preserving legitimate text such as
 * `<VAULT:SECRET_NAME>` or `<host>`.
 */
export function sanitizeAiDisplayText(raw: string): string {
  if (!raw) return '';
  let s = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  s = s.replace(THINK_BLOCK_RE, '');
  s = s.replace(UNCLOSED_THINK_RE, '');
  s = s.replace(WRAPPED_CALLS_RE, '');
  s = s.replace(TOOL_TAG_BLOCK_RE, '');
  s = s.replace(INVOKE_BLOCK_RE, '');
  s = s.replace(UNCLOSED_TOOL_RE, '');
  s = s.replace(ORPHAN_PROTOCOL_RE, '');
  s = s.replace(EXCESS_NEWLINES_RE, '\n\n');
  return s.trim();
}

function isSafeHttpUrl(url: string): boolean {
  return /^https?:\/\/\S+$/i.test(url.trim());
}

/**
 * Parses inline Markdown spans (`code`, `**bold**`, `*italic*`, `[label](https://...)`).
 * Deliberately does NOT treat `_..._` as italic so snake_case MCP/Docker identifiers such as
 * `list_vault_secrets` and `eufy_security_ws` render intact.
 */
export function parseMarkdownInlines(text: string): MdInline[] {
  if (!text) return [];
  const out: MdInline[] = [];
  let buf = '';
  let i = 0;

  const flushText = () => {
    if (buf.length > 0) {
      out.push({ type: 'text', text: buf });
      buf = '';
    }
  };

  while (i < text.length) {
    const ch = text[i];

    if (ch === '`') {
      const rest = text.slice(i);
      const m = /^`([^`\n]+)`/.exec(rest);
      if (m) {
        flushText();
        out.push({ type: 'code', text: m[1] });
        i += m[0].length;
        continue;
      }
    }

    if (ch === '[') {
      const rest = text.slice(i);
      const m = /^\[([^\]\n]+)\]\(([^)\s]+)\)/.exec(rest);
      if (m) {
        flushText();
        const label = m[1];
        const href = m[2].trim();
        if (isSafeHttpUrl(href)) {
          out.push({ type: 'link', label, href });
        } else {
          out.push({ type: 'text', text: label });
        }
        i += m[0].length;
        continue;
      }
    }

    if (ch === '*' && text[i + 1] === '*') {
      const rest = text.slice(i);
      const m = /^\*\*([^*\n]+(?:\*(?!\*)[^*\n]+)*)\*\*/.exec(rest);
      if (m && m[1].trim().length > 0) {
        flushText();
        out.push({ type: 'bold', children: parseMarkdownInlines(m[1]) });
        i += m[0].length;
        continue;
      }
    }

    if (ch === '*' && text[i + 1] !== '*') {
      const rest = text.slice(i);
      const m = /^\*(?!\s)([^*\n]*?\S)\*/.exec(rest);
      if (m) {
        flushText();
        out.push({ type: 'italic', children: parseMarkdownInlines(m[1]) });
        i += m[0].length;
        continue;
      }
    }

    buf += ch;
    i += 1;
  }

  flushText();
  return out;
}

function splitPipeRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map((c) => c.trim());
}

function isTableSeparatorLine(line: string, expectedCols: number): boolean {
  if (!line.includes('|')) return false;
  const cells = splitPipeRow(line);
  if (cells.length === 0 || cells.length !== expectedCols) return false;
  return cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function isBlockStart(lines: string[], idx: number): boolean {
  const line = lines[idx];
  if (/^\s*$/.test(line)) return true;
  if (/^```/.test(line)) return true;
  if (/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(line)) return true;
  if (/^#{1,4}\s+.+$/.test(line)) return true;
  if (/^\s*>\s?.*$/.test(line)) return true;
  if (/^\s*[-*•]\s+.+$/.test(line)) return true;
  if (/^\s*\d+[.)]\s+.+$/.test(line)) return true;
  if (line.includes('|') && idx + 1 < lines.length) {
    const hdr = splitPipeRow(line);
    if (hdr.length >= 1 && isTableSeparatorLine(lines[idx + 1], hdr.length)) return true;
  }
  return false;
}

/**
 * Sanitizes an assistant reply and parses a safe subset of Markdown blocks
 * (headings, fenced code, lists, blockquotes, GFM tables, horizontal rules, and paragraphs).
 */
export function parseMarkdownBlocks(raw: string): MdBlock[] {
  const clean = sanitizeAiDisplayText(raw);
  if (!clean) return [];

  const lines = clean.split('\n');
  const blocks: MdBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (/^\s*$/.test(line)) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fenceMatch = /^```([A-Za-z0-9_+\-.]*)\s*$/.exec(line);
    if (fenceMatch) {
      const lang = fenceMatch[1] || '';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && /^```\s*$/.test(lines[i])) i += 1;
      blocks.push({ type: 'code', lang, code: codeLines.join('\n') });
      continue;
    }

    // Horizontal rule
    if (/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(line)) {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    // Heading
    const headMatch = /^(#{1,4})\s+(.+?)\s*#*$/.exec(line);
    if (headMatch) {
      const level = headMatch[1].length as 1 | 2 | 3 | 4;
      blocks.push({ type: 'heading', level, children: parseMarkdownInlines(headMatch[2]) });
      i += 1;
      continue;
    }

    // GFM Table
    if (line.includes('|') && i + 1 < lines.length) {
      const headerCells = splitPipeRow(line);
      if (headerCells.length >= 1 && isTableSeparatorLine(lines[i + 1], headerCells.length)) {
        const headers = headerCells.map(parseMarkdownInlines);
        const rows: MdInline[][][] = [];
        i += 2;
        while (
          i < lines.length &&
          !/^\s*$/.test(lines[i]) &&
          lines[i].includes('|') &&
          !/^```|^#{1,4}\s/.test(lines[i])
        ) {
          const cells = splitPipeRow(lines[i]);
          const normalized: string[] = [];
          for (let c = 0; c < headerCells.length; c += 1) {
            normalized.push(cells[c] ?? '');
          }
          rows.push(normalized.map(parseMarkdownInlines));
          i += 1;
        }
        blocks.push({ type: 'table', headers, rows });
        continue;
      }
    }

    // Blockquote
    if (/^\s*>\s?.*$/.test(line)) {
      const qLines: MdInline[][] = [];
      while (i < lines.length) {
        const qm = /^\s*>\s?(.*)$/.exec(lines[i]);
        if (!qm) break;
        qLines.push(parseMarkdownInlines(qm[1]));
        i += 1;
      }
      blocks.push({ type: 'blockquote', lines: qLines });
      continue;
    }

    // Unordered list
    if (/^\s*[-*•]\s+(.+)$/.test(line)) {
      const itemsText: string[] = [];
      while (i < lines.length) {
        const um = /^\s*[-*•]\s+(.+)$/.exec(lines[i]);
        if (um) {
          itemsText.push(um[1]);
          i += 1;
          continue;
        }
        if (itemsText.length > 0 && /^\s{2,}\S/.test(lines[i]) && !isBlockStart(lines, i)) {
          itemsText[itemsText.length - 1] += ' ' + lines[i].trim();
          i += 1;
          continue;
        }
        break;
      }
      blocks.push({ type: 'ul', items: itemsText.map(parseMarkdownInlines) });
      continue;
    }

    // Ordered list
    if (/^\s*\d+[.)]\s+(.+)$/.test(line)) {
      const itemsText: string[] = [];
      while (i < lines.length) {
        const om = /^\s*\d+[.)]\s+(.+)$/.exec(lines[i]);
        if (om) {
          itemsText.push(om[1]);
          i += 1;
          continue;
        }
        if (itemsText.length > 0 && /^\s{2,}\S/.test(lines[i]) && !isBlockStart(lines, i)) {
          itemsText[itemsText.length - 1] += ' ' + lines[i].trim();
          i += 1;
          continue;
        }
        break;
      }
      blocks.push({ type: 'ol', items: itemsText.map(parseMarkdownInlines) });
      continue;
    }

    // Paragraph
    const pLines: MdInline[][] = [];
    while (i < lines.length && !isBlockStart(lines, i)) {
      pLines.push(parseMarkdownInlines(lines[i]));
      i += 1;
    }
    if (pLines.length > 0) {
      blocks.push({ type: 'paragraph', lines: pLines });
    } else {
      blocks.push({ type: 'paragraph', lines: [parseMarkdownInlines(lines[i])] });
      i += 1;
    }
  }

  return blocks;
}

export interface ParsedToolScalarField {
  key: string;
  label: string;
  value: string;
  isSecret: boolean;
}

export interface ParsedToolMultilineBlock {
  key: string;
  label: string;
  lang: string;
  content: string;
}

export interface ParsedToolArguments {
  scalarFields: ParsedToolScalarField[];
  multilineBlocks: ParsedToolMultilineBlock[];
  prettyJson: string;
}

export type DiffDisplayRow =
  | { type: 'same' | 'add' | 'del'; text: string; oldLine: number | null; newLine: number | null }
  | { type: 'skip'; count: number };

const SECRET_ARG_KEY_RE = /(password|passwd|secret|token|apikey|api_key|privatekey|private_key|passphrase|credential)/i;
const MULTILINE_ARG_KEY_RE = /^(yaml|composeyaml|manifest|content|script|dockerfile|compose|env|body|command)$/i;

export function formatToolTitle(toolName: string): string {
  return (toolName || '')
    .split(/[_\-]+/)
    .filter(Boolean)
    .map((part) => {
      if (part.toLowerCase() === 'k8s') return 'K8s';
      if (part.toLowerCase() === 'mcp') return 'MCP';
      if (part.toLowerCase() === 'oidc') return 'OIDC';
      if (part.toLowerCase() === 'saml') return 'SAML';
      if (part.toLowerCase() === 'acme') return 'ACME';
      return part.charAt(0).toUpperCase() + part.slice(1);
    })
    .join(' ');
}

function humanizeArgKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-]+/g, ' ')
    .trim()
    .replace(/^./, (c) => c.toUpperCase());
}

function inferArgLang(key: string, content: string): string {
  const k = key.toLowerCase();
  if (k.includes('yaml') || k.includes('compose') || k.includes('manifest')) return 'yaml';
  if (k.includes('json')) return 'json';
  if (k.includes('script') || k.includes('command') || k === 'cmd') return 'sh';
  if (k === 'env') return 'env';
  const trimmed = content.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  return 'text';
}

export function prettyPrintJson(raw: string): string {
  if (!raw || !raw.trim()) return '{}';
  try {
    const parsed = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

export function parseToolArgumentsForDisplay(argumentsJson: string, toolName = ''): ParsedToolArguments {
  const prettyJson = prettyPrintJson(argumentsJson);
  const scalarFields: ParsedToolScalarField[] = [];
  const multilineBlocks: ParsedToolMultilineBlock[] = [];

  try {
    const parsed = JSON.parse(argumentsJson);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const isSecretTool = /secret|password|credential/i.test(toolName);
      for (const [key, val] of Object.entries(parsed as Record<string, unknown>)) {
        if (val === undefined || val === null) continue;
        const isSecret = SECRET_ARG_KEY_RE.test(key) || (isSecretTool && key.toLowerCase() === 'value');
        const label = humanizeArgKey(key);

        if (isSecret) {
          scalarFields.push({ key, label, value: '••••••••', isSecret: true });
          continue;
        }

        if (typeof val === 'string') {
          if (val.includes('\n') || val.length > 96 || MULTILINE_ARG_KEY_RE.test(key)) {
            multilineBlocks.push({
              key,
              label,
              lang: inferArgLang(key, val),
              content: val
            });
          } else {
            scalarFields.push({ key, label, value: val, isSecret: false });
          }
        } else if (typeof val === 'number' || typeof val === 'boolean') {
          scalarFields.push({ key, label, value: String(val), isSecret: false });
        } else {
          multilineBlocks.push({
            key,
            label,
            lang: 'json',
            content: JSON.stringify(val, null, 2)
          });
        }
      }
    }
  } catch {
    if (argumentsJson.trim()) {
      multilineBlocks.push({
        key: 'arguments',
        label: 'Arguments',
        lang: 'text',
        content: argumentsJson
      });
    }
  }

  return { scalarFields, multilineBlocks, prettyJson };
}

/**
 * Collapses long unchanged spans of a line diff into `{ type: 'skip', count }` separators
 * while retaining `contextLines` lines around every added/removed line.
 */
export function buildDiffHunks(
  lines: ReadonlyArray<{ type: 'same' | 'add' | 'del'; text: string }>,
  contextLines = 3
): DiffDisplayRow[] {
  if (lines.length === 0) return [];

  const numbered: Array<{ type: 'same' | 'add' | 'del'; text: string; oldLine: number | null; newLine: number | null }> = [];
  let oldNum = 1;
  let newNum = 1;
  for (const l of lines) {
    if (l.type === 'same') {
      numbered.push({ type: 'same', text: l.text, oldLine: oldNum++, newLine: newNum++ });
    } else if (l.type === 'del') {
      numbered.push({ type: 'del', text: l.text, oldLine: oldNum++, newLine: null });
    } else {
      numbered.push({ type: 'add', text: l.text, oldLine: null, newLine: newNum++ });
    }
  }

  const changedIndices: number[] = [];
  for (let i = 0; i < numbered.length; i += 1) {
    if (numbered[i].type !== 'same') changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];

  const keep = new Uint8Array(numbered.length);
  for (const idx of changedIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(numbered.length - 1, idx + contextLines);
    for (let k = start; k <= end; k += 1) keep[k] = 1;
  }

  const out: DiffDisplayRow[] = [];
  let i = 0;
  while (i < numbered.length) {
    if (keep[i]) {
      out.push(numbered[i]);
      i += 1;
    } else {
      let skipCount = 0;
      while (i < numbered.length && !keep[i]) {
        skipCount += 1;
        i += 1;
      }
      out.push({ type: 'skip', count: skipCount });
    }
  }
  return out;
}
