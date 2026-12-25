// File: src/eh.DockManager.Client/tests/ai-format.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildDiffHunks,
  formatToolTitle,
  parseMarkdownBlocks,
  parseMarkdownInlines,
  parseToolArgumentsForDisplay,
  prettyPrintJson,
  sanitizeAiDisplayText
} from '../.test-build/aiMessageFormat.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('sanitizeAiDisplayText strips GLM <tool_call> and <arg_key>/<arg_value> markup from user report', () => {
  const raw1 =
    "The vault secret mount source isn't materialized. Let me check the vault side:<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy</arg_value></tool_call>";
  assert.equal(
    sanitizeAiDisplayText(raw1),
    "The vault secret mount source isn't materialized. Let me check the vault side:"
  );

  const raw2 =
    'Checking files now.\n<tool_call>list_container_files<arg_key>id</arg_key><arg_value>eufy-security-ws</arg_value><arg_key>path</arg_key><arg_value>/data</arg_value></tool_call>';
  assert.equal(sanitizeAiDisplayText(raw2), 'Checking files now.');
});

test('sanitizeAiDisplayText strips <think>, <invoke>, and unclosed trailing tool markup while preserving <VAULT:...> and <host>', () => {
  const raw = [
    '<think>Internal reasoning about <tool_call>fake</tool_call></think>',
    'Use <VAULT:DB_PW> on <host> for `eufy_security_ws`.',
    '<function_calls><invoke name="list_stacks"><parameter name="filter">eufy</parameter></invoke></function_calls>',
    '<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy'
  ].join('\n');

  assert.equal(sanitizeAiDisplayText(raw), 'Use <VAULT:DB_PW> on <host> for `eufy_security_ws`.');
});

test('parseMarkdownInlines handles bold, italic, inline code, safe https links, rejects javascript links, and preserves snake_case', () => {
  const inlines = parseMarkdownInlines(
    '**Root Cause:** `list_vault_secrets` on eufy_security_ws with *missing* mount, see [Docs](https://example.com/docs) and [Bad](javascript:alert(1)).'
  );
  assert.equal(inlines[0].type, 'bold');
  assert.equal(inlines.some((n) => n.type === 'code' && n.text === 'list_vault_secrets'), true);
  assert.equal(inlines.some((n) => n.type === 'text' && n.text.includes('eufy_security_ws')), true);
  assert.equal(inlines.some((n) => n.type === 'italic'), true);
  assert.equal(inlines.some((n) => n.type === 'link' && n.href === 'https://example.com/docs'), true);
  assert.equal(inlines.some((n) => n.type === 'link' && n.href.includes('javascript')), false);
  assert.equal(inlines.some((n) => n.type === 'text' && n.text.includes('Bad')), true);
});

test('parseMarkdownBlocks parses headings, lists, fenced code blocks, and GFM tables cleanly', () => {
  const md = [
    '### Root Cause',
    '',
    '1. Verify vault secrets',
    '2. Sync stack mounts',
    '',
    '- Check `eufy-security-ws`',
    '- Check `/run/secrets`',
    '',
    '| Service | Status |',
    '| --- | --- |',
    '| eufy-security-ws | exited |',
    '',
    '```yaml',
    'secrets:',
    '  - eufy_pw',
    '```'
  ].join('\n');

  const blocks = parseMarkdownBlocks(md);
  assert.deepEqual(
    blocks.map((b) => b.type),
    ['heading', 'ol', 'ul', 'table', 'code']
  );
  assert.equal(blocks[0].level, 3);
  assert.equal(blocks[1].items.length, 2);
  assert.equal(blocks[2].items.length, 2);
  assert.equal(blocks[3].headers.length, 2);
  assert.equal(blocks[3].rows.length, 1);
  assert.equal(blocks[4].lang, 'yaml');
  assert.ok(blocks[4].code.includes('eufy_pw'));
});

test('AiAssistantDrawer uses word wrap (break-words) instead of mid-word break-all and supports aborting in-flight requests', () => {
  const src = readFileSync(new URL('../src/components/AiAssistantDrawer.tsx', import.meta.url), 'utf8');
  assert.equal(src.includes('break-all'), false, 'AiAssistantDrawer must not use break-all');
  assert.equal(src.includes('break-words'), true, 'AiAssistantDrawer must use break-words');
  assert.equal(src.includes('AbortController'), true, 'AiAssistantDrawer must support AbortController cancellation');
  assert.equal(src.includes('Stop AI response'), true, 'AiAssistantDrawer must expose a Stop button while working');
});

test('parseToolArgumentsForDisplay extracts multiline YAML, masks secrets, and pretty-prints JSON', () => {
  const raw = JSON.stringify({
    name: 'eufy',
    yaml: 'services:\n  web:\n    image: nginx:1.27\n',
    apiKey: 'sk-super-secret-123'
  });
  const parsed = parseToolArgumentsForDisplay(raw, 'save_stack');
  assert.equal(parsed.scalarFields.some((f) => f.key === 'name' && f.value === 'eufy'), true);
  assert.equal(parsed.scalarFields.some((f) => f.key === 'apiKey' && f.isSecret && f.value === '••••••••'), true);
  assert.equal(parsed.multilineBlocks.length, 1);
  assert.equal(parsed.multilineBlocks[0].lang, 'yaml');
  assert.ok(parsed.multilineBlocks[0].content.includes('\n  web:\n'));
  assert.ok(prettyPrintJson(raw).includes('\n  "name": "eufy"'));
  assert.equal(formatToolTitle('apply_k8s_manifest'), 'Apply K8s Manifest');
});

test('buildDiffHunks collapses long unchanged spans with context lines and line numbers', () => {
  const lines = [];
  for (let i = 1; i <= 12; i += 1) lines.push({ type: 'same', text: `line ${i}` });
  lines.push({ type: 'del', text: 'image: nginx:1.25' });
  lines.push({ type: 'add', text: 'image: nginx:1.27' });
  for (let i = 14; i <= 25; i += 1) lines.push({ type: 'same', text: `line ${i}` });

  const hunks = buildDiffHunks(lines, 2);
  assert.equal(hunks[0].type, 'skip');
  assert.equal(hunks[0].count, 10);
  assert.equal(hunks.some((r) => r.type === 'del' && r.oldLine === 13 && r.newLine === null), true);
  assert.equal(hunks.some((r) => r.type === 'add' && r.oldLine === null && r.newLine === 13), true);
  assert.equal(hunks[hunks.length - 1].type, 'skip');
  assert.equal(hunks[hunks.length - 1].count, 10);
});

console.log(`ai-format.test.mjs: ${passed} checks passed`);
