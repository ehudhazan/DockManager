// File: src/eh.DockManager.Client/tests/ai-format.test.mjs
import assert from 'node:assert/strict';
import {
  parseMarkdownBlocks,
  parseMarkdownInlines,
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

console.log(`ai-format.test.mjs: ${passed} checks passed`);
