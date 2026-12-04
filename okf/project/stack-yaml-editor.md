---
type: Reference
title: Stack YAML editor
description: How the Stacks view YAML editor validates a compose document, offers keyboard-driven key and value completions, and indents lists and mappings intelligently, and the schema validator endpoint behind it.
tags: [stacks, compose, yaml, editor, validation, ux, api, mcp]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-04T21:04:35Z }
sources:
  - id: validator
    resource: ../../src/eh.DockManager.Server/Stacks/ComposeSchemaValidator.cs
    title: ComposeSchemaValidator.cs — schema, enum and port validation with source locations
  - id: compose-stacks
    resource: ../../src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs
    title: ComposeAndConverters.cs — StackYamlRevision capture, deduplication, restore, and delete
  - id: engine
    resource: ../../src/eh.DockManager.Client/src/yaml.ts
    title: yaml.ts — schema tree, completion engine, smart Enter and local enum lint
  - id: editor
    resource: ../../src/eh.DockManager.Client/src/ui.tsx
    title: ui.tsx — YamlEditor component
  - id: history-ui
    resource: ../../src/eh.DockManager.Client/src/components/StackYamlHistoryPanel.tsx
    title: StackYamlHistoryPanel.tsx & stackHistoryUtils.ts — YAML change history diff, restore & delete UI
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — POST /api/stacks/validate and /api/stacks/{name}/yaml-history endpoints
  - id: mcp
    resource: ../../src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs
    title: McpAndWebhookEngine.cs — the validate_stack tool
  - id: tests
    resource: ../../src/eh.DockManager.Client/tests/yaml.test.mjs
    title: yaml.test.mjs — engine and editor key-handling checks
---

# Goal

Manual stack editing must be as safe and quick as an IDE: a wrong enum or a broken port mapping should be
flagged before saving, the known-good keys and values should be one keystroke away, and Enter should keep
the document's structure so nobody has to count spaces.[^editor]

# Validation — `POST /api/stacks/validate`

Admin-only. Body `{ "yaml": "…" }`; the response is
`{ valid, name, serviceCount, issues: [{ line, column, message, severity, path }] }`.[^validator]

| Check | Severity | Notes |
|-------|----------|-------|
| YAML parse error | error | the line/column come from YamlDotNet's `YamlException` |
| missing `services` / not a mapping / empty | error | |
| a service without `image` or `build` | warning | may be built by a `build:` sibling |
| unknown top-level key | warning | `x-*` extensions are ignored |
| unknown service / network / volume key | warning | warns without blocking forward-compatible fields |
| invalid `restart`, `network_mode`, `pull_policy` | error | e.g. `unless-stopped`, `on-failure:3` |
| invalid `depends_on.*.condition`, `logging.driver`, `networks.*.driver`, `deploy.*.condition/mode` | error | |
| invalid `volumes.*.type` / `consistency` | error | long syntax only |
| invalid `secrets:` `target` traversal (`..`) or non-octal `mode` | error | validates both top-level `secrets:` and service `secrets:` declarations |
| invalid `healthcheck.test` verb | error | `CMD`, `CMD-SHELL`, `NONE` |
| invalid port mapping | error | `[host:]container[/tcp\|udp\|sctp]`, accepting Compose variable interpolation (`${VAR:-default}`, `$VAR`) |
| obsolete top-level `version` | warning | ignored by the Compose Specification |

Because the YAML object model loses source positions, the validator **re-attaches a line** for any finding
that names a property or a literal: it searches the source for the property line, and for a literal it also
scans the list items under that property, so a bad `ports` entry points at the `- "…"` line, not the
`ports:` header. Findings without a path (parse errors) keep their own position.

`valid` is `false` only when at least one **error** exists; warnings never block a save.

# Completions — schema-driven, keyboard-first

`yaml.ts` holds a `SchemaNode` tree (`COMPOSE_SCHEMA`) covering the top level (`name`, `version`,
`services`, `networks`, `volumes`, `configs`, `secrets`) and the service properties DockManager supports
(including service `secrets:` items with `source`, `target`, `uid`, `gid`, `mode`, `x-vault`,
`x-vault-env`, `x-vault-env-bridge`, `x-vault-pull`, plus live `vaultSecretNames` completions loaded from
`/api/vault/secrets` in `YamlEditor`). Each node records its `kind` (`map`/`sequence`/`scalar`), a
description, a set of **known valid values** for enums, and an example for freeform scalars.[^engine]

* **Path analysis** — `pathAt` walks the lines above the caret and returns the enclosing key chain, so the
  editor knows whether it is inside `services.web.ports` or `volumes.data.driver`. Sequence items
  contribute their parent key, so list nesting does not confuse it.
* **Key completions** — when the caret is at a key position, the child keys of the resolved node are
  offered (filtered by the typed prefix), each with a description and its kind.
* **Value completions** — for a scalar with `values` (e.g. `restart`) the valid set is offered; for a
  sequence the list-item template is offered; for a freeform scalar an example is offered.
* **Keyboard** — `Ctrl/⌘+Space` opens the list (or it opens automatically once a prefix is typed at a key
  position or on a closed-set enum value); `↑`/`↓` move, `Enter`/`Tab` apply, `Esc` dismisses. Mouse users
  can click an entry. The panel is anchored to the caret line, shows the resolved path
  (e.g. `services → web → ports`), and never covers the hint/issue rows under the editor.
* **Empty values** — completing `key:` with nothing after the colon puts a mapping child or a list item on
  the next line at the right indent (`ports:` → `- "8080:80"`; `healthcheck:` → `test: `), and a scalar
  value gets its separating space (`restart:` → `restart: always`), so a completion never produces
  `restart:always` or `ports:- …`.
* **Offsets are absolute** — `suggest()` returns the document offset (`replaceFrom`) to splice at, never a
  line-relative one, so applying a completion anywhere in the file leaves the text above it untouched.

# Smart Enter and Tab

`enterInsertion` returns the text to insert so structure is preserved:[^engine]

| Situation | Result |
|-----------|--------|
| `key:` with an empty value that names a sequence (`ports`, `volumes`, `environment`, `command`, …) | new line at `indent + 2` starting with `- ` |
| `key:` with an empty value that names a mapping (`healthcheck`, `logging`, …) | new line at `indent + 2` |
| `key: value` | new line at the same indent |
| `- value` (scalar list item) | new line with another `- ` at the same indent |
| `- key:` (map inside a list, e.g. long-syntax `volumes`) | new line at `indent + 2`, continuing properties |
| `- key: value` (mapping entry inside a list item) | new line at `indent + 2`; only when the colon is followed by a space, so `- ./data:/data` and `- "8080:80"` still continue the list |
| blank line | matches the previous non-empty line's indent |

`Tab` inserts two spaces (compose's convention); with a multi-line selection it indents every selected
line, and `Shift+Tab` outdents.

# Local lint

`lintEnums` runs on every keystroke and flags the same closed-set enums the server checks
(`restart`, `network_mode`, `pull_policy`, `condition`, `driver`, volume `type`/`consistency`,
`healthcheck.test`) with the **exact** offending line, so feedback is instant and the server round-trip
only adds the schema-level findings. The editor merges and de-duplicates the two sets.

# UI

The Stacks view renders `YamlEditor` in place of the old `<textarea>`: the source on the left, a status
line (`Ctrl/⌘ Space` hint, indent hint, error/warning count or "schema ok"), and a clickable issue list
where selecting a finding focuses the editor and selects that line. The editor area is a bounded flex
region, so those hint and issue labels always sit *below* the source instead of being overlapped by the
textarea or the completion list. The toolbar keeps **Save** (blocked while errors exist, naming the first
one) and adds **Validate**; the live diff view is unchanged.[^editor]

# MCP

The same validator is exposed to agents as the `validate_stack` MCP tool (`stack:read`): pass `yaml`, or a
saved stack `name`, and it returns `{ valid, name, serviceCount, issues[] }` with the same located
line/column findings — so an agent editing a stack gets the editor's checks without a browser. A key
without `stack:read` gets JSON-RPC `-32003` naming the missing grant; see
[MCP server permissions & audit](/project/mcp.md).[^mcp]

# Tests

`src/eh.DockManager.Client/tests/yaml.test.mjs` (`npm test` in the client) bundles `yaml.ts` with esbuild
and runs dependency-free checks over the engine and the editor's exact key handling: absolute completion
offsets (applying a completion never deletes earlier text), empty-value child insertion, bare list items,
smart Enter (including `- key: value`), `Tab`/`Shift+Tab` indentation, and the enum lint. It mirrors
`YamlEditor`'s `apply`/`enter`/`tab` handlers, so a change to the component's splicing must change the test
with it.[^tests]

# YAML change history

Compose YAML revisions (`StackYamlRevision`) are stored in SQLite WAL (`StackYamlRevisions`, capped at 100 revisions per stack) — storing `compose.yaml` only and never `.env` secrets:[^compose-stacks][^program-cs]

* **Automatic capture & deduplication:** `ComposeStackService.SaveAsync` computes a SHA-256 `ContentHash`. When an existing file on disk differs from the latest stored revision (or has no prior tracked revision), it records a `baseline` or `external` snapshot before overwriting, and skips duplicate rows when `ContentHash` is unchanged. Deleting a stack (`DeleteAsync`) also purges its `StackYamlRevisions`.
* **Admin REST endpoints & MCP allowlist:**
  * `GET /api/stacks/{name}/yaml-history` (`?limit=`, default `50`) — lists stored revisions and current on-disk `currentHash`.
  * `POST /api/stacks/{name}/yaml-history/{id:long}/restore` — accepts `{ deploy?, hostId? }`, writes the selected revision back to disk, appends a new `restore` revision (`"Restored from v{N}"`), optionally deploys, and audits `stack.yaml.restore`.
  * `DELETE /api/stacks/{name}/yaml-history/{id:long}` — deletes a single revision scoped strictly to `Id` + `StackName` and audits `stack.yaml.history.delete`.
  * `DELETE /api/stacks/{name}/yaml-history` — TOTP step-up guarded (`RequireStepUpResultAsync`), clears all history rows for the stack, and audits `stack.yaml.history.clear`.
  * All four routes are excluded from MCP in `route-tool-allowlist.json` (`save_stack` remains the MCP mutation tool).
* **Stacks UI (`StackYamlHistoryPanel.tsx` & `stackHistoryUtils.ts`):** Exposed via the **YAML history** editor tab and toolbar shortcut inside `StacksView`, providing revision metadata (`vN`, `Current` badge, `Saved`/`Restored`/`Imported`/`Vault migrated`/`Baseline`/`Disk / External` tags, actor, service count, byte size), LCS line diff vs. current YAML (`computeLineDiff`) or full YAML copy, **Load in editor**, **Restore YAML**, **Restore & Deploy**, per-item **Delete**, and **Clear history**.[^history-ui]

# Related

* [UI & UX conventions](/project/ui-ux.md) — where the editor sits and the surrounding controls.
* [Built-in Secret Vault](/project/vault.md) — how Compose `secrets:` maps to RAM `/run/secrets` mounts and Env-to-Vault migration.
* [Delivered implementation](/project/implementation-status.md) — the pass that added it.

[^validator]: ComposeSchemaValidator.cs — schema, enum and port validation with source locations
[^compose-stacks]: ComposeAndConverters.cs — StackYamlRevision capture, deduplication, restore, and delete
[^engine]: yaml.ts — schema tree, completion engine, smart Enter and local enum lint
[^editor]: ui.tsx — YamlEditor component
[^history-ui]: StackYamlHistoryPanel.tsx & stackHistoryUtils.ts — YAML change history diff, restore & delete UI
[^program-cs]: Program.cs — POST /api/stacks/validate and /api/stacks/{name}/yaml-history endpoints
[^mcp]: McpAndWebhookEngine.cs — the validate_stack tool
[^tests]: yaml.test.mjs — engine and editor key-handling checks
