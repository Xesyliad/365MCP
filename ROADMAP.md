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

## Phase 3 SharePoint and OneDrive acceptance

The tenant-settings pilot passed the live collection and cleanup gates on
`ca7fcb9`. A single Microsoft approval granted only
`SharePointTenantSettings.Read.All`. Readiness succeeded on attempt 1.
One target and one evidence page completed with zero failed, truncated or
outstanding targets. Verified application and service principal absence,
the authenticated snapshot receipt and post-cleanup denial passed.
The Graph result did not establish invited-user identity matching, which
remains unknown. Independent SharePoint admin center corroboration is pending.
This is tenant-level configuration evidence. It does not record actual
sharing, site or OneDrive overrides, or runtime enforcement.

## Phase 3 milestones

1. **SharePoint Online and OneDrive tenant settings.** Ship the Graph-based,
   app-only collector and versioned historical findings as a separate workload.
   Validate the combined opt-in licensing pilot and complete admin center
   corroboration before considering any baseline expansion.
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

The combined SharePoint, OneDrive and licensing pilot passed live collection
and cleanup on `592ec39`. One approval granted exactly two roles. Both
targets finished, retaining six subscription records and one settings record.
Independent SharePoint admin center corroboration remains pending.

The licensing projection correction passed integration acceptance on
`3ae1ac0`. Both selected collectors completed without failures, truncation or
outstanding targets. Six subscription records retained 110 service-plan
entries, including all 102 E5 entries, with 109 distinct IDs, one repeated
ID and zero invalid IDs. Independent counting, SharePoint comparison and
findings, the authenticated cleanup receipt and post-cleanup denial passed.
Licensing is accepted. Reopen only if new evidence identifies a defect.
