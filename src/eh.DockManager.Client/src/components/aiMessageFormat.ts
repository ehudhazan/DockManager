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
