# Architecture

Each Compose project runs one stateless MCP process per tenant. The process sees a single read-only credential directory. The MCP bearer authorizes that deployment and each tool validates its explicit tenant UUID against immutable startup configuration. The same startup UUID drives the MSAL authority and the collection provenance. The MSAL cache lives only in that process. There is no tenant registry that can select another deployment, shared evidence database, shared token cache, or mounted Docker socket. Docker's default per-project bridge and container log streams are distinct. Host and Docker administrators are trusted.

The application separates transport and tenant authorization, certificate token acquisition, the collection registry, a reusable Graph reader, and versioned assessment rules. The registry supplies fixed Graph v1.0 routes and application permissions. The Graph reader restricts continuation URLs to the same HTTPS host and path with a narrow cursor query allowlist. Evidence contains the tenant, workload, domain, API location and version, required permission, collection time/status and per-record object and request IDs. Controlled projections preserve selected typed settings and references while omitting arbitrary tenant-authored text. The result envelope carries limitations and live freshness. A targeted lookup scans the bounded list route and returns when the original policy ID matches.

Configured settings are the initial evidence layer. Assigned scope, deployment state and effectiveness will have distinct evidence and provenance. A future normalized model can join tenant-scoped original IDs across principals, groups, role assignments, policies, settings, filters, licenses and devices. Policy resolution will need workload-specific precedence, inclusion, exclusion, filter and membership semantics. PostgreSQL is deferred until snapshots or longitudinal queries are required. Tenant-specific databases or databases with independently enforceable tenant boundaries should be evaluated before adding persistence.

Versioned control IDs and a list of benchmark mappings support a future many-to-many crosswalk. Benchmark labels, technical evidence and business-approved exceptions have separate roles. The initial controls assert specific configured properties. Scope resolution and effectiveness require independent evidence.

TLS terminates in Uvicorn on a dedicated port. A future secure tunnel or authentication gateway can connect to the same tenant-specific MCP entry point with an explicit host and credential. The current LAN deployment uses pre-shared bearer authentication.

## Phase 2 collection and analysis

The registry now defines list, singleton, expanded-collection and fixed-template object operations. It owns the application permission, API version, static query, parent requirements and field allowlists. The projection layer bounds strings, arrays and serialized output and retains credential metadata fields explicitly. References and control rules build on the same Graph reader and evidence schema. Static targeting observations preserve inclusion and exclusion context. Runtime enforcement requires sign-in evidence and Microsoft evaluation semantics outside this milestone.

Live pagination state holds at most 128 opaque continuations per tenant process for up to five minutes of validity. Each carries an upstream URL and offset bound to the exact tenant, collector, parent, filter and projection scope. Graph continuation URLs must match the original Microsoft host, route and server-controlled query. Continuations are lost on restart. Evidence remains live and unpersisted.

The legacy per-user MFA setting uses an isolated Microsoft Graph beta reader with method-specific scope and the same safety boundaries as v1.0. This endpoint can change independently of the stable collectors.

## Phase 3 evidence integrity and jobs

Collections separately report traversal of a scoped inventory and completeness of the requested property projection. Cursors track emitted source IDs and upstream page URLs across responses within bounded storage. Graph access shares process-level request concurrency and a separate Intune limit. Transient failures retain partial results and an opaque resume cursor. Targeted permission lookups keep a small process-local resource cache keyed by tenant and resource route. Its records preserve original request provenance and expire after five minutes.

Explicit collector targets drive in-memory jobs using the same Graph reader and projections as individual calls. Four jobs can be retained in a tenant process, each with a maximum of 24 evidence pages. One job executes at a time. Jobs expire after ten minutes. Container restart clears jobs, cursors and permission caches. Persistent historical snapshots remain outside this increment.

## Phase 4 providers and checkpoints

The collector registry binds each source to a fixed provider host and OAuth audience. Graph and Defender for Endpoint use distinct resource-scoped token acquisition tasks, while the tenant's confidential client retains its audience-scoped MSAL cache. The reader validates continuation origin and resource path and applies a separate Endpoint request pool. A fixed read-only Graph hunting POST shares the bounded reader with a one-request hunting pool. Other collection operations use GET.

Jobs now retain their own scoped cursor through job expiry. Page and time slice exhaustion pauses work and preserves the completed target index. The deployment remains read-only and memory-only. Data-at-rest snapshots and restart recovery need a separate storage design.

## Phase 4.5 migration boundary

Long-term operation requires tenant-agnostic, interactive, disposable audit access as defined in [ADR 0003](docs/adr/0003-ephemeral-audits.md). The existing process remains explicitly in legacy tenant mode during migration. It supports read-only permission planning and opt-in encrypted history. The privileged broker, interactive callback, temporary certificate lifecycle and cleanup verification are pending. No existing credentials are inherited into an ephemeral session.
