# Ephemeral audit access and historical evidence

## Decision

Keep the existing per-tenant process as an explicitly labelled legacy deployment during migration. The future tenant-agnostic deployment must use operator authentication with server-assigned tenant access, a separate privileged provisioning service, and per-session certificate credentials. A tenant ID is an identifier, never a credential. This increment implements catalogue-driven read-only permission planning and optional encrypted historical snapshots for the existing tenant. It keeps privileged provisioning routes absent.

## Supported Microsoft workflow

A platform administrator registers a multi-tenant confidential bootstrap application with an exact HTTPS callback URI and configures its client authentication separately from audit identities. The customer may have to grant delegated consent and allow the bootstrap app through its application and Conditional Access policies. Microsoft-hosted authorisation code with PKCE and OIDC allows interactive authentication and MFA. The broker must bind tenant, issuer, audience, nonce, expiry, one-time state and the exact displayed manifest to the authorisation result. The platform must discard any returned refresh token without using it. Device code or user credentials are outside this design. [Microsoft authorisation code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)

Microsoft documents app registration and service principal creation. Application creation supports delegated `AppRegistration.Create`; the full broker needs to verify the union of delegated permissions for certificate registration, service-principal lifecycle and deletion. Graph app-role grant requires `AppRoleAssignment.ReadWrite.All` with `Application.Read.All` or a documented higher alternative. Privileged Role Administrator is the least privileged documented role for granting Microsoft Graph app roles. Activation through tenant PIM remains a customer administrative step. A future broker must treat approval of the exact manifest and planned deletion as separate from initial sign-in. Never assign the broker's provisioning privileges to an audit application. [Application creation](https://learn.microsoft.com/en-us/graph/api/application-post-applications?view=graph-rest-1.0) · [Grant permissions](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-approleassignedto?view=graph-rest-1.0) · [Application lifecycle](https://learn.microsoft.com/en-us/graph/tutorial-applications-basics)

Before enabling a broker, configure its callback and client credentials, tenant-specific test operator access and explicit authorisation to create and delete a test application. Use the customer's supported administrative workflow when policy prevents onboarding. Automatic creation and cleanup remain unimplemented in this increment.

## Threat model and operating responsibilities

| Risk | Implemented boundary or required migration control |
|---|---|
| Stolen MCP bearer, compromised client | TLS and exact host/origin checks. The legacy bearer grants full access to its single tenant's MCP functions, including history when enabled. Rotate it when compromised. Multi-tenant mode needs independently authorised per-operator history and audit actions. |
| Callback manipulation, tenant substitution or consent replay | Future broker must validate state, nonce, issuer, tenant and audience and consume authorisation exactly once. Bind approval to a digest of the versioned permission manifest. |
| Compromised provisioning service or privileged token | Future isolated broker holds short-lived delegated access in memory only. The audit token has neither broker scopes nor the ability to grant additional roles. |
| Stolen temporary audit key and residual tokens | Future broker must register a unique certificate for at most 24 hours and destroy it locally at completion or cancellation. Previously issued access tokens can outlive remote deletion for a service-dependent interval. |
| Interrupted provisioning or cleanup | Future durable non-secret lifecycle records must preserve creation and grant IDs. Require explicit reauthorisation when needed. Missing verification means cleanup remains pending. |
| Tenant text as instructions | Treat all collector and historical values as untrusted data. Only fixed provider routes and approved projections are available. |
| Historical evidence leakage and backup remnants | Snapshot records are AES-GCM encrypted with tenant and snapshot IDs as associated data. Protect key material separately from backups. An operator with host access and the key can decrypt evidence. |
| Tampering and replay | Modified snapshot ciphertext fails integrity verification. Filesystem or backup rollback of a previously valid snapshot is outside AES-GCM detection. Keep backup restore access audited. |

Every temporary-session report must include the exact application name, immutable identifiers, creation and credential expiry, cleanup verification and outstanding actions. Legacy snapshots describe legacy evidence without asserting that a temporary identity was created or removed.
