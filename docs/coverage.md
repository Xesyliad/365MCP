# Configuration coverage

## Initial scope

| Workload | Coverage | Initial evidence |
|---|---|---|
| Entra ID | Partial | Conditional Access policy IDs, state, selected grant control types and group/role references |
| Intune | Partial | Legacy device configuration inventory by policy ID and compliance policy IDs with explicit password requirement where present |
| Defender XDR | Unimplemented | Secure Score and security configuration deferred |
| Exchange Online | Unimplemented | Mail protection, rule precedence and transport configuration deferred |
| Purview | Unimplemented | Configuration deferred |
| SharePoint Online | Unimplemented | Configuration deferred |
| OneDrive | Unimplemented | Configuration deferred |
| Teams | Unimplemented | Configuration deferred |
| Microsoft 365 tenant-wide | Unimplemented | Configuration deferred |

Collection `complete` applies to the selected query and projection. `partial` conveys retained evidence with a collection limitation. `unavailable` conveys a failed operation without usable evidence. Limited collection is never promoted to a passing control. The Entra rule examines the configured state of one selected policy. The Intune rule examines one explicit boolean. Missing settings, missing objects and access failures are `not_assessed`. Conflict, exception, unlicensed and applicability statuses are reserved for controls with supporting evidence.

The initial milestone had no Settings Catalog collector, assignment resolution, licensing discovery, raw export retrieval, historical snapshots or claims about effective MFA or device compliance.

## Phase 2 Entra domains

| Area | Status | Evidence and limits |
|---|---|---|
| Conditional Access | Partial | User/group/role and resource targeting, guest settings, risk, network locations, platforms, device/app filters, flows, grants, strengths, sessions and timestamps. The projection enumerates supported fields and omits raw descriptions. New Microsoft properties require coverage review. |
| Authentication | Partial | Methods policy and its expanded method configurations, including TAP, FIDO2/passkey and Microsoft Authenticator fields exposed by Graph. Registration and capability flags, security defaults, and separate beta per-user MFA state. Password protection, complete SSPR policy, and runtime authentication use remain gaps. |
| Application security | Partial | Registered apps, active/disabled service principals, ownership, credential expiry, federation metadata, delegated grants, application role grants, publisher and assignment requirements. Define excess and high impact with the approved business baseline. |
| Directory privileges | Partial | Role definitions, role assignment objects, separate active and eligible schedules, directory-role PIM settings and approval rules, privileged group schedules and administrative unit metadata. Multiple membership and scope joins remain manual. |
| External identities | Partial | Default and partner cross-tenant settings, inbound trust, guest invitation and user consent settings, permission grant policy conditions and tenant restrictions where returned. Partner inheritance and interactions with Conditional Access require explicit correlation. |
| Reference resolution | Partial | Tenant-scoped object lookups and bounded transitive group membership. Group types identify dynamic membership. Policy comparison and user targeting report static observations. Hidden membership, conditional predicates and actual sign-in decisions require further evidence. |

The previous workload table remains applicable to Intune and the other Microsoft 365 workloads. See the [Phase 2 MCP guide](mcp.md) for paging, evidence states and examples.
