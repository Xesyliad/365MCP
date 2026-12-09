# Configuration coverage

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

The first milestone has no Settings Catalog collector, assignment resolution, licensing discovery, raw export retrieval, historical snapshots or claims about effective MFA or device compliance.
