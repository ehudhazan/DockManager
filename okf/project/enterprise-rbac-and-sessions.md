---
type: Security
title: Enterprise RBAC and revocable user sessions
description: How DockManager manages revocable cookie-backed user sessions and resolves enterprise RBAC effective scopes from base roles, custom roles, and teams.
tags: [rbac, sessions, auth, security, enterprise, users, teams]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-04T08:45:30Z }
sources:
  - id: rbac-service
    resource: ../../src/eh.DockManager.Server/Security/RbacService.cs
    title: RbacService — effective custom role and team scope resolution
  - id: domain-models
    resource: ../../src/eh.DockManager.Server/Models/DomainModels.cs
    title: UserSession, CustomRole, and Team domain models
  - id: ui-panels
    resource: ../../src/eh.DockManager.Client/src/components/SessionAndRbacPanels.tsx
    title: MySessionsPanel and RbacManagementPanel
---

# Revocable user sessions (`UserSessions`)

* **Session ledger:** logins issue cookies bound to SQLite `UserSession` rows (`SessionId` / `jti`,
  `UserId`, `Username`, `IpAddress`, `UserAgent`, `AuthMethod`, `CreatedAt`, `LastSeenAt`,
  `ExpiresAt`, `RevokedAt`) so cookie validity can be ended immediately server-side instead of waiting
  for cookie expiry.[^domain-models]
* **Self-service & admin controls:** Users inspect and revoke their own browser sessions via
  `GET /api/auth/sessions` and `DELETE /api/auth/sessions/{sid}` (`MySessionsPanel` in
  Security & SSO); administrators inspect and revoke individual sessions or all sessions for a user via
  `GET /api/users/{id}/sessions`, `DELETE /api/users/{id}/sessions/{sid}`, and
  `DELETE /api/users/{id}/sessions`.[^ui-panels]
* **MCP boundary:** Session management routes are explicitly excluded from MCP
  (`route-tool-allowlist.json`) so external bearer keys cannot inspect or disrupt interactive logins.

# Enterprise RBAC (`CustomRole` & `Team`)

* **Models & API:** Administrators define reusable scope bundles via `CustomRole` (`/api/rbac/roles`)
  and group memberships via `Team` (`/api/rbac/teams`) using `RbacManagementPanel` in Users & Access
  (`#users`) and can assign a `CustomRoleId` directly to a user.[^rbac-service][^ui-panels]
* **Effective scope resolution:** `RbacService.ResolveEffectiveAsync` computes `EffectiveRbacInfo`
  (`ScopeString`, `CustomRoleName`, `TeamNames`, `McpScopes`):
  * `Admin` resolves unconditionally to `*:*`.
  * `Pending`, unapproved, or disabled users resolve to empty scopes `""`.
  * Approved `Viewer` / non-admin accounts receive baseline `portal:read;system:read` combined with
    their assigned `CustomRole.Scopes`, every member `Team.Scopes`, and any `Team.RoleId` custom role.
* **MCP visibility vs mutation guard:** `list_rbac_roles` and `list_rbac_teams` are exposed as
  read-only MCP inspection tools, while `POST`/`PUT`/`DELETE` on `/api/rbac/roles` and
  `/api/rbac/teams` are excluded from MCP by security policy to prevent privilege escalation.

# Related

* [MCP server permissions & audit](/project/mcp.md) — `McpScopes` parser and read-only RBAC inspection tools.
* [Operation guards across UI, MCP and server](/project/operation-guards.md) — Admin step-up TOTP enforcement.

[^rbac-service]: RbacService.cs — RbacService effective custom role and team scope resolution
[^domain-models]: DomainModels.cs — UserSession, CustomRole, and Team domain models
[^ui-panels]: SessionAndRbacPanels.tsx — MySessionsPanel and RbacManagementPanel
