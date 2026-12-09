# External Codex acceptance prompt for Phase 4.5

Test using the approved MCP endpoint and tenant scope. Report aggregate counts, test outcome and limitation codes. Keep credentials, raw security evidence and tenant-specific identifiers out of the report.

## Implemented increment

1. Confirm TLS, bearer authentication and cross-tenant denial. Verify the deployment advertises legacy access explicitly.
2. Run `plan_audit` with several collectors sharing permissions across Graph and Defender. Verify deduplication and GUID resolution. Confirm that planning never creates an application or adds a grant.
3. Traverse Defender software inventory, checking unusual provider IDs and continuation. Collect Defender Antivirus health and check the reported Microsoft machine identifier, AV versions, mode and scan state when present.
4. Retrieve Secure Score history then the detail for one composite ID. Check nested control scores and any explicit incompleteness. Probe the fixed hunting template and a singleton. Verify probe results have access metadata only.
5. On a storage-enabled test deployment, finish a multi-domain audit job, seal it, retrieve a bounded page, restart the service and retrieve it again. Verify scope denial for another tenant. Compare two complete equivalent snapshots and a pair with a missing or unavailable scope. Confirm deletion through the history tool.

## Interactive provisioning and cleanup acceptance gate

Run this gate only after the broker is implemented and an owner has expressly authorised application creation and deletion in a disposable test tenant. Its absence is a failed release gate for full Phase 4.5, not a reason to modify the legacy tenant.

1. Start without customer credentials. Supply a tenant and scope as an authorised operator and open the Microsoft-hosted HTTPS authorisation link. Complete MFA and approve the exact read-only permission manifest and planned cleanup. Try wrong tenant, expired state and repeated callback paths.
2. Verify one new temporary application, immutable object IDs, a unique 24-hour certificate and separate Graph and Defender tokens. Verify scope bypass and unexpected grants are rejected. Confirm that an authorised read-only job starts only after verification.
3. Complete collection and verify the exact temporary application registration, service principal and granted permissions are removed. Attempt cleanup after delegated authorisation expires and verify a fresh Microsoft auth flow or explicit pending status. Ensure unrelated and legacy applications remain untouched.
4. Confirm private keys and tokens are unavailable after closure, history remains accessible to the authorised caller, and new live collection requires fresh authorisation. Compare successive snapshots without counting temporary audit objects as unexplained drift.
5. Confirm report metadata includes the exact temporary application name, identifiers, credential expiry, verified cleanup outcome and the prominent engineer reminder.
