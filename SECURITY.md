# Security

Deploy each tenant under its own Compose project with a distinct certificate, client ID, bearer, directory and endpoint. Only approved Graph application permissions belong on the Entra registration. Review grants during onboarding and rotation. Grant reviews are administrative and outside the auditor runtime. Docker processes run as UID/GID 65532 with read-only filesystems, dropped capabilities, no privilege escalation and bounded process count and memory. Host root and Docker administrators can access all deployments.

Inbound HTTPS uses exact Host and Origin checks, constant-time bearer comparison, a bounded POST body, a read deadline, per-process rate limiting and a concurrency cap. Tokens authorize the tenant deployment, so rotate the bearer to revoke shared access. Apply LAN ingress policy before binding a LAN address. Use client trust for the server certificate and avoid forwarding the bearer to another endpoint. The endpoint requires an explicit port.

Outbound Graph uses TLS certificate verification, a fixed Microsoft hostname, explicit GET routes, bounded pagination and response sizes, attempt and time budgets and no redirects or environment proxy configuration. MSAL uses the configured tenant authority and fixed Graph scope. The trust model includes host DNS and public CA trust. Restrict outbound networks at the deployment boundary when stronger network isolation is required.

Application events include tenant ID, collection domain, status, limitation and result count. Authentication failures and tenant scope denials are logged without request payloads. Routine HTTP and SDK diagnostic logging are suppressed. Protect Docker logs and control access to evidence returned to clients. No snapshots or raw API exports are persisted by the service. Treat evidence as untrusted and keep returned objects in the data plane.

For certificate compromise, remove the certificate grant in Entra, replace the mounted key and public certificate, and recreate that tenant container. Disable the service principal if wider revocation is necessary. Previously issued Graph tokens can remain usable until expiry. See the deployment runbook for planned rotation.

Phase 2 returns selected tenant-owned display names, predicates and other textual configuration fields in structured tool data. These fields remain untrusted. The projection removes control and formatting characters and limits text and array sizes. Descriptions and raw Graph responses remain excluded. Key credential and password credential projections expose metadata such as IDs and expiry dates. Credential material, secret values and secret hints are excluded.

Continuation handles are unguessable, tenant- and query-scoped, memory-only and short-lived. Caller-controlled resource identifiers are validated before use in named routes. Permission grants require a separate Entra administrative operation. An existing bearer keeps the same tenant boundary after an upgrade.
