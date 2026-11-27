---
type: Reference
title: SAML 2.0 SSO (SP & IdP)
description: How DockManager acts as a SAML 2.0 Service Provider and Identity Provider, the dedicated signing certificate each side persists, why AuthnRequests need an explicit flag, and the trimming prerequisite for XML-DSig.
tags: [security, saml, sso, certificates, trimming]
status: stable
generated: { by: opencode/gemini-4-neon, at: 2026-11-27T22:16:00Z }
sources:
  - id: auth-engine
    resource: ../../src/eh.DockManager.Server/Security/AuthAndSsoEngine.cs
    title: SamlSpService and SamlIdpService
  - id: csproj
    resource: ../../src/eh.DockManager.Server/eh.DockManager.Server.csproj
    title: TrimmerRootDescriptor for SignedXml
  - id: illink-descriptor
    resource: ../../src/eh.DockManager.Server/ILLink.Descriptors.xml
    title: ILLink descriptor preserving the XML-DSig hash algorithms
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: SAML SP/IdP endpoints and config stores
---

# Overview

DockManager ships a SAML 2.0 **Service Provider** (`SamlSpService`) so an operator can connect
Microsoft Entra ID, Google Workspace, Okta or JumpCloud, and a SAML 2.0 **Identity Provider**
(`SamlIdpService`) so DockManager can itself federate users into downstream apps. Both live in
`Security/AuthAndSsoEngine.cs` and are built on `ITfoxtec.Identity.Saml2`.[^auth-engine]

# Endpoints

| Endpoint | Auth | Purpose |
|----------|------|---------|
| `GET /api/auth/saml2/metadata` | anonymous | The signed SP metadata document the IdP imports |
| `GET /api/auth/saml2/login` | anonymous | SP-initiated login: builds and redirects a signed AuthnRequest |
| `POST /api/auth/saml2/acs` | anonymous | Assertion Consumer Service: validates the IdP response |
| `GET /api/saml/idp/metadata` | anonymous | The IdP metadata document downstream apps import |
| `GET`/`PUT /api/security/saml/sp` | admin | Read/save `SamlSpConfig` (stored under the `saml.sp` config key) |
| `GET`/`PUT /api/security/saml/idp` | admin | Read/save `SamlIdpConfig` (stored under the `saml.idp` config key) |

# Signing certificates

Each side persists a **dedicated** signing certificate under `/data/certs`, deliberately
separate from the portal TLS certificate (`tls.pfx`) and from each other, so rotating TLS
never invalidates SAML trust and vice versa.[^auth-engine]

| Side | File | Password | Fallback chain |
|------|------|----------|----------------|
| SP | `sp-signing.pfx` | `CryptoVault.DeriveSubkeyHex("saml-sp")` (legacy fallback `eh-dockmanager-sp`) | operator `SpSigningCertPfxBase64`/`SpSigningCertPassword` (encrypted in SQLite) → existing `sp-signing.pfx` → generate |
| IdP | `idp-signing.pfx` | `CryptoVault.DeriveSubkeyHex("saml-idp")` (legacy fallback `eh-dockmanager-idp`) | existing `idp-signing.pfx` → generate |

`SamlSpService.LoadOrCreateSpSigningCertificate` reuses the persisted SP PFX when it is more
than seven days from expiry, otherwise issues a fresh 2048-bit RSA self-signed certificate
(`CN=eh.DockManager SAML SP, O=eh.DockManager`, five-year validity) and writes it atomically with
`0600` permissions via `CryptoVault.WriteRestrictedBytes`. The certificate is created lazily, the
first time the SP is enabled. `GET /api/security/saml/sp` redacts `SpSigningCertPfxBase64` and
`SpSigningCertPassword` (returning `hasSpSigningCert`).

# Hardening & validation

* **SP `InResponseTo` & replay protection**: `/api/auth/saml2/login` derives the ACS URL from the
  configured `PortalDomain` (ignoring untrusted `Host` headers) and stores the request ID encrypted
  with ASP.NET Core Data Protection in `__Host-eh_saml_req`. `/api/auth/saml2/acs` requires and
  clears that cookie, verifies `InResponseTo` matches, enforces a 512 KB cap on decoded/deflated
  payloads before `GuardXml`, and records both the response ID and request ID in
  `SamlAssertionReplayProtector` (which checks SQLite across restarts and fails closed on errors).
* **IdP SP allowlist & `AudienceRestriction`**: `SamlIdpConfig.AllowedSps` lists trusted Service
  Providers (`EntityId` + exact `https://` `AcsUrl`). `/api/saml/idp/sso` rejects any request whose
  ACS URL is not registered, always sets `<AudienceRestriction>` to the matched `EntityId`, and
  uses a per-request CSP nonce script instead of an inline `onload` handler. The **Security & SSO**
  view (`SAML 2.0 Identity Provider` section) manages `enabled`, `entityId`, `ssoUrl`,
  `assertionLifetimeMinutes`, and the `allowedSps` list directly.

# AuthnRequest signing

Two settings must both be present for a redirect-bound AuthnRequest to be signed:

* `SigningCertificate` — the dedicated SP PFX, and
* `SignAuthnRequest = true`.

`Saml2RedirectBinding` signs only when `Config.SignAuthnRequest` is set for a
`Saml2AuthnRequest`; with the certificate but without the flag the SP would advertise
`AuthnRequestsSigned="true"` in its metadata yet send an **unsigned** request. DockManager
sets the flag whenever it has loaded the SP certificate, so SP-initiated login is signed by
default with the dedicated PFX. The signed redirect carries `SigAlg` and `Signature` query
parameters, and the metadata document itself is signed with the same certificate.[^auth-engine]

# Trimming prerequisite

`SignedXml` resolves its digest and signature algorithms through `CryptoConfig` at run time,
which the trimmer cannot see. Under `PublishTrimmed` the managed shims are removed and any
signing call fails with:

```
System.Security.Cryptography.CryptographicException: Could not create hash algorithm object.
If the application has been trimmed, ensure the required algorithm implementations are preserved.
```

`ILLink.Descriptors.xml` (wired via `<TrimmerRootDescriptor>` in
`eh.DockManager.Server.csproj`) preserves exactly the types `CryptoConfig` resolves for the
XML-DSig digest URIs — `SHA1Managed`, `SHA256Managed`, `SHA384Managed`, `SHA512Managed`,
`RSAPKCS1SignatureFormatter` and `RSAPKCS1SignatureDeformatter` — rather than rooting the
whole `System.Security.Cryptography` assembly (see dotnet/runtime#97274).[^csproj][^illink-descriptor]

# Related

* [Stack constraints](/project/stack-constraints.md) — the audited `ITfoxtec.Identity.Saml2` and
  `System.Security.Cryptography.Xml` dependencies and the trimming rules.
* [UI & UX conventions](/project/ui-ux.md) — the SAML Service Provider section labels.
* [Server identity & hostname settings](/project/server-identity.md) — the portal hostname that
  drives the SP entity id and the ACS URL.

[^auth-engine]: `src/eh.DockManager.Server/Security/AuthAndSsoEngine.cs`
[^csproj]: `src/eh.DockManager.Server/eh.DockManager.Server.csproj`
[^illink-descriptor]: `src/eh.DockManager.Server/ILLink.Descriptors.xml`
[^program-cs]: `src/eh.DockManager.Server/Program.cs`
