# Roadmap

## Phase 2 accepted

The comprehensive Entra, Intune, Defender for Endpoint and Secure Score audit
passed live acceptance on commit `3ee36c1`. One administrator approval and one
temporary application covered 59 collectors and 21 read-only application roles.
Readiness succeeded on attempt 3. All 1,406 discovered targets finished, with
1,401 successful targets, five truncated targets, zero failures and zero
outstanding targets. The auditor sealed 1,584 evidence pages. Enterprise
application, Intune policy settings and Secure Score inventory recovered.
Historical comparison, authenticated cleanup receipt verification and
post-cleanup access denial passed.

Keep this comprehensive profile as the production regression baseline.
Its collection and dependency caps still apply, including 400 Intune definitions
and 300 CVE metadata lookups. Evidence completeness depends on licensing,
provider responses and field projections. Configured controls and Secure Score
do not establish runtime enforcement. The shared deployment bearer and
operator-assisted broker reconciliation remain production readiness work.

## Phase 3 milestones

1. **SharePoint Online and OneDrive tenant settings.** Ship the Graph-based,
   app-only collector as a separate workload selection. Run the single-approval
   live acceptance checklist before considering any baseline expansion.
2. **Teams configuration.** Validate a bounded inventory and team settings
   profile with no conversations. Review effective assignment and tenant
   policy coverage separately.
3. **Exchange Online and Defender for Office 365.** Validate a fixed read-only
   administrative command adapter, constrained RBAC and lifecycle cleanup in
   isolated fixtures. Keep Graph telemetry separate from policy evidence.
4. **Purview and site-specific evidence.** Establish supported commands,
   scoped grants, projection and cleanup before any live test. Defer
   content access and audit queries that create persistent search objects.
5. **Production access and lifecycle.** Phase in per-engineer authentication,
   fair concurrent auditing, retention enforcement, deletion and independently
   verifiable broker reconciliation. Require negative authorization tests
   and failure-injection tests before opening a multi-tenant deployment.

See the [workload matrix and acceptance gates](docs/workload-design.md) and the
[architecture](ARCHITECTURE.md).
