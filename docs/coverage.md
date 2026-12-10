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

## Phase 3 increment

| Area | Implemented coverage | Remaining work |
|---|---|---|
| Resource permissions | Bounded targeted application role and delegated scope definitions, enabled state and tenant-local cache. Grants and requested permissions retain their own evidence sources. | Deleted definitions need historical corroboration. Bulk grant-to-definition and consent joins remain external. |
| Inventory integrity | Smaller application pages, continuation across output and page budgets, duplicate detection, retry resumption and distinct inventory and property completeness indicators. | Nested property overflow is reported at the projected root. Recover other fields with selected projections. Nested arrays have no offset cursor. A Graph response above its byte ceiling is irrecoverably incomplete for that query. |
| Directory roles and applications | Direct role-definition ID resolution alongside template lookup. Configurable key and secret lifetime observations preserve credential metadata only. | Principal classification, role scope joins, live assignment path analysis, duplicate app detection and optional sign-in evidence remain outstanding. |
| Intune configuration and compliance | Traditional profile metadata and selected typed security, compliance and update-ring settings. Beta modern policy inventory includes Endpoint Security families available on that route, template references and nested settings. String-valued simple settings are withheld. | Setting definition names and option descriptions, reusable settings, rich custom/OMA-URI settings, ADMX, baseline defaults, modern compliance and platform-specific completeness remain outstanding. |
| Assignments and status | Group, exclusion, all-user/all-device and filter references. Separate filter definitions, traditional device deployment and compliance status. | Filter evaluation, membership/applicability resolution, modern deployment, per-setting and user status, conflict analysis and independent enforcement remain outstanding. |
| Intune device inventory | Bounded managed-device metadata with Entra device ID, OS, ownership, dates, management, enrolment, encryption and compliance. A separate Entra device collector supplies the correlation key and join type. | Entra device correlation, device health and management coverage conclusions, additional update policies, apps, enrolment and Intune RBAC remain outstanding. |
| Controls | Three traditional Defender settings and three Windows compliance configuration checks. | Broader Endpoint Security controls, cross-workload correlation and authoritative compliance framework mappings remain outstanding. |
| Orchestration | Explicit-target jobs, bounded pages, progress, cancellation and resume while state is retained. | Persistent snapshots, automatic target discovery, comprehensive audit profiles and permission preflight remain outstanding. |

Use the [external acceptance prompt](acceptance-phase3.md) to verify these collectors against a configured tenant. Report unavailable endpoints and missing permissions separately from successful empty results.

## Phase 4 increment

| Area | Implemented | Outstanding |
|---|---|---|
| Intune setting integrity | Nested typed values, distinct resource truncation and simple-value redaction, individual setting retrieval with a larger output budget, and cached definition lookup with exact option ID matching. | Arbitrary nested subsetting, guaranteed recovery of arrays exceeding projection limits, full units and option metadata, default reconciliation across templates. |
| Intune deployment | Traditional configuration and compliance per-setting state summaries, preserving service-reported conflict counts separately from static configuration. | Modern Settings Catalog and Endpoint Security deployment, affected identity and device joins, filter evaluation, static overlap analysis, tenant-wide compliance settings and remaining administrative collectors. |
| Audit jobs | Renewed page/time budgets, retained checkpoints and completed pages, explicit outstanding targets and limits. | Durable snapshots, process restart recovery, automatic workload profiles and historical drift. |
| Defender for Endpoint | Commercial global device inventory, sensor and onboarding metadata, device risk, and three deterministic device observations. | Antivirus runtime health, ASR events, firewall telemetry, patch policy comparison and coverage assessment at population scale. |
| Defender Vulnerability Management | Software catalogue, CVEs, device/software exposure associations, and recommendation metadata. | Lifecycle, complete remediation advice, exception details and broader patch correlations. Exposure, exploit availability, and actual compromise remain distinct. |
| Defender XDR | Bounded incident and alert metadata, one opt-in sensor presence hunting template. | Associated detailed artefacts, arbitrary date and status filters, incident assurance controls, and workload-specific Office, Identity and Cloud Apps configuration. |
| Secure Score | Score history, control scores and profiles through Microsoft Graph. | Historical causal attribution, cross-checks against operational evidence, maturity or compliance evaluation. |
| Device correlation | Bounded exact Entra device ID matching across three inventories with ambiguity and scope disclosure. | Correlation beyond the initial 50-row bounded scan, vulnerability and alert joins, and policy delivery conclusions. |
| Access diagnostics | Read-only list probes distinguish successful access and available failure codes. | Token claim inspection, independent differentiation of missing consent and licensing, regional Defender endpoints and sovereign clouds. |

See the [external Phase 4 acceptance prompt](acceptance-phase4.md).

## Phase 4.5 increment

- Defender software inventory accepts opaque printable provider identifiers. Defender Antivirus health uses its dedicated endpoint. Secure Score detail accepts the service's composite score IDs and projects up to 500 nested control scores within a byte ceiling. Oversized control properties remain explicitly incomplete.
- Discovery derives implemented workload names from registered collectors. Permission probes can invoke the existing fixed hunting template, supported singleton endpoints and named targeted endpoints, and return access metadata.
- Permission planning deduplicates selected collector roles by API resource and resolves enabled application-role IDs. It works in the existing authenticated tenant deployment and performs no provisioning.
- Encrypted historical snapshots of completed jobs are opt-in. Comparison conservatively reports observable differences for equivalent complete projections. Incomplete scopes report unavailable comparison. This is a legacy migration increment.
- Tenant-agnostic operation, interactive administrator sign-in, the provisioning broker, session enforcement, 24-hour certificate issuance, automated cleanup and temporary-app reporting remain outstanding. Modern Intune per-setting deployment remains an evidence gap.

The optional separate Microsoft sign-in broker now supports interactive Microsoft identity verification through `manage_audit_session`. It does not provision, grant, issue audit credentials, or clean up tenant applications. The current MCP still scopes initiation to its legacy tenant bearer.

Interactive deployments now gate live collection on broker-authorized tenant sessions, provide explicit browser approval for the selected read-only collector permissions, and track temporary application and service principal cleanup in a durable journal. A lost Graph creation response remains an explicit manual reconciliation case. Provisioning and destructive cleanup are exercised with synthetic Microsoft responses until separately authorised for a live tenant. The transport remains scoped to one configured tenant per deployment.

Interactive session readiness now checks temporary application token claims and probes a selected approved collector per permission where possible. Claims-only scope and bounded retry exhaustion are explicit. At least one approved read-only probe per provider must succeed. Readiness verifies fresh post-grant Entra acquisition and permits bounded 330-second timestamp backdating. Collection and readiness reports retain sanitized Graph error codes and request IDs. End-to-end propagation behaviour requires a fresh authorized live integration test.

### Profile audits

The comprehensive profile collects Entra configuration, Intune policies and
device posture, Defender endpoints and exposures, and Secure Score history and
control profiles. The orchestrator discovers policy settings and assignments,
Intune catalog definitions, and Secure Score detail from returned IDs. Defender
collection starts with tenant device/software vulnerability relationships and
requests metadata only for distinct observed CVEs. Recommendation evidence
includes the provider's recommendation name. Profile and snapshot limits are
documented in [MCP workflows](mcp.md#comprehensive-session-audit).

### Production profile coverage

The expanded Entra profile includes named locations, authentication strengths,
method configuration and registration signals, cross-tenant settings,
administrative consent, effective application and delegated grants, ownership,
federated credentials, and PIM assignments and policies. Explicit Conditional
Access references drive scoped lookups. Privileged-group lookups start from
resolved Conditional Access group references, so this does not establish a
tenant-wide privileged-group inventory. Registration-driven legacy MFA collection
is bounded and uses the beta endpoint. Retained evidence distinguishes
configured policy, declared application access and provider-observed grants.
Missing or truncated evidence does not establish absence.

### Historical control mappings

Historical findings include bounded Conditional Access overlap observations,
MFA configuration and built-in phishing-resistant strength identification,
tenant-wide delegated administrative grants, role overlap, exact directory
device ID matches, stale endpoint telemetry and divergent password settings
on compliance policies assigned to the same explicit group. The versioned MFA
mapping links to ASD Essential Eight and Microsoft Entra guidance as supporting
configuration evidence. It does not assign an Essential Eight maturity level.
CIS control mappings remain pending a licensing and version review.

## Phase 3 first workload

`sharepoint.tenant_settings` captures tenant-configured external sharing and
domain restrictions, invitation and resharing settings, legacy authentication,
idle sign-out, site creation, OneDrive sync restrictions and deleted personal
site retention. It exposes neither site overrides nor effective enforcement.
The collector uses one Graph GET and the existing evidence model. See the
[Phase 3 workload matrix](workload-design.md).

The explicit `licensing` workload captures tenant subscription identifiers and
reported service plan provisioning states. It does not read user assignments,
seat consumption, or individual service configurations. The aggregate reports
tenant subscription evidence separately from observed API access. SharePoint
findings identify tenant-configured properties, unknown values, and available
related workload evidence without inferring effective exposure.
