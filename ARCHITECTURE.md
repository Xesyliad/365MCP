# Architecture

## Phase 2 production baseline

Each Compose project serves one configured tenant. The auditor checks the tenant
UUID on every tool call and uses a tenant-scoped evidence key and storage
namespace. The deployment bearer authorizes the MCP connection. The interactive
Microsoft administrator identity authorizes provisioning for a single live
session. History access is a separate deployment authorization boundary.
Legacy credential mode remains a migration path. An interactive deployment
uses only the approved temporary application for live audit requests.

The browser shows the consolidated manifest before the administrator continues.
The broker verifies OAuth state, PKCE, browser binding and tenant. It creates a
tenant-specific temporary application and service principal with a unique
24-hour certificate, using separate delegated authorization for provisioning.
The broker verifies the assigned roles, checks fresh tokens and runs approved
readiness probes. The auditor uses read-only provider tokens bound to the
session, with a lease shorter than the credential lifetime. Credentials and
tokens stay outside MCP results and historical evidence.

The collector registry owns fixed hosts, audiences, methods, routes, permissions
and field allowlists. Continuations bind the observed tenant, route, scope,
projection and cursor. Profile orchestration completes core inventory first,
paces providers independently and saves encrypted checkpoints. Recovery can
resume while the original broker lease survives. A broker restart removes live
credentials and can leave cleanup pending reconciliation. Cleanup uses journaled
immutable identifiers and verifies absence. Snapshots use authenticated
encryption and retain their original evidence hash. Post-cleanup receipts bind
to that hash separately. The current supported concurrency remains one profile
audit per auditor deployment.

Phase 2 acceptance on `3ee36c1` verified 1,406 completed targets, 1,584 retained
pages, a single approval, verified cleanup, and historical comparison. Five
targets retained projection limitations. License-dependent and truncated
evidence remains incomplete. See the [roadmap](ROADMAP.md).

## Phase 3 provider and evidence contracts

A workload selection expands only registered collector dependencies and
deduplicates provider roles. The broker independently resolves the approved
scope before writes, and the auditor checks the scoped lease before collection.
The named comprehensive profile remains the Phase 2 baseline. Explicit
selection adds a workload only after review and approval. A provider needing
additional audiences, delegated roles or cleanup artefacts requires its own
threat model and lifecycle tests before implementation.

Each piece of evidence records tenant, workload, collector, API version,
permission, source, request ID, timestamps, projection, and completeness.
Configured policy, assigned scope, effective evaluation and telemetry remain
distinct evidence categories. Unavailable evidence, unsupported APIs,
unlicensed features, and absent settings have separate meanings. Only a
complete applicable observation supports an absence claim. Findings carry a
versioned rule, reference to retained evidence, applicability, confidence and
coverage limits. Assess tenant settings separately from site or user overrides.
Secure Score remains provider telemetry. Historical formats are additive, and
older envelopes and receipts remain readable without mutation.

## Per-engineer access and production scheduling design

1. Replace the shared bearer, for production engineers, with a trusted OIDC
   gateway that validates issuer, audience, expiry and subject. Map immutable
   subject and issuer to a registered tenant and explicit operations such as
   planning, live audit, history read, history delete and reconciliation. Check
   those grants server-side for each call. Keep the Microsoft approver separate
   from the initiating engineer. Bind both identities and the exact approved
   scope to the audit ID. Record both in restricted administrative audit logs.
2. Keep one deployment and evidence key per tenant until independently enforced
   tenant partitions are proven. Partition queues, snapshots, caches and
   reconciliation by tenant and session. Test forged tenant IDs and cross-tenant
   snapshot, cursor and cleanup identifiers through every normal entry point.
3. Use an authenticated durable queue with atomic claims and worker leases
   before enabling concurrent audits. Enforce tenant and provider concurrency,
   storage and request budgets and fair queueing under throttling. Continue
   independent core inventories, save progress before retries and preserve a
   cleanup time reserve. Prevent another worker from issuing writes or deleting
   objects after its lease ends.
4. Enforce configurable retention for snapshots, checkpoints and receipts,
   document register and backup retention, and give operators scoped deletion
   with audit records. Consider per-snapshot data keys for cryptographic erasure
   and test restore/deletion semantics before claiming it. Current deletion
   removes encrypted local records and does not establish backup erasure.
5. Keep reconciliation separate from collector access. Journal write intent
   before mutation, verify immutable returned IDs, record uncertain writes and
   reconcile only verified session-owned objects. Fence operations by worker
   lease and recheck cleanup after interruptions. When the delegated grant is
   unavailable, send a tenant-scoped reconciliation task to an authorized
   administrator. Automatic cleanup cannot infer object identity from names.

See [ADR 0003](docs/adr/0003-ephemeral-audits.md) for the ephemeral audit design
and the [workload matrix](docs/workload-design.md) for provider-specific gates.
