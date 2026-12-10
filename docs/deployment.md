# Deployment and first tenant onboarding

1. Confirm approval for the target tenant and its application permissions. In the Microsoft Entra admin center, open **App registrations → New registration**. Choose **Accounts in this organizational directory only**, leave the redirect URI empty and register. Record the **Directory (tenant) ID** and **Application (client) ID**.
2. Generate an RSA certificate in a protected working directory outside the repository. Upload only the public certificate under **Certificates & secrets → Certificates → Upload certificate**.

   ```sh
   umask 077
   openssl req -x509 -newkey rsa:3072 -sha256 -noenc -days 365 \
     -subj '/CN=365MCP Tenant Reader' -keyout entra.key -out entra.crt
   openssl rand -hex 32
   ```

3. Under **API permissions → Add a permission → Microsoft Graph → Application permissions**, add only `Policy.Read.All` and `DeviceManagementConfiguration.Read.All` for the full milestone. Grant tenant administrator consent and review the resulting permissions. Use only the first permission for an Entra-only deployment.
4. Create a protected per-tenant directory outside the source tree with `entra.key`, `entra.crt`, `tls.crt` and `tls.key`. The TLS certificate must include the MCP hostname or IP in its SAN and be trusted by the client. Set the directory to mode 0750 and sensitive files to mode 0440 with ownership `root:65532` for rootful Compose without user namespace remapping. For remapped Docker, use the mapped group. Create `tenant.json` in that directory with the same ownership and mode.

   ```json
   {
     "tenant_id": "00000000-0000-0000-0000-000000000001",
     "client_id": "00000000-0000-0000-0000-000000000002",
     "host": "127.0.0.1",
     "port": 19443,
     "bearer": "<paste the 64 lowercase hex characters>"
   }
   ```

5. Copy `.env.example` to a protected environment file outside the source tree. Set `TENANT_DIR` to the dedicated directory. For LAN clients, use `BIND_IP=10.0.0.11` and set `host` in tenant.json to that address or a private DNS name resolving to it. Match `MCP_PORT` to `port`. Verify private routing and ingress restrictions before starting a LAN listener. Use a distinct Compose project and port for each tenant.

   ```sh
   docker compose --env-file /secure/path/tenant.env -p 365mcp-tenant1 config --quiet
   docker compose --env-file /secure/path/tenant.env -p 365mcp-tenant1 up -d --build
   ```

6. Connect an MCP Streamable HTTP client to `https://<host>:<port>/mcp` with `Authorization: Bearer <token>` configured through its secret store. Initialize the session and run `discover_tenant`, `get_audit_coverage` and a limited `get_configuration` for each approved collector. Verify tenant ID and collection status. Keep evidence out of Git and operational logs.

For planned Entra certificate rotation, upload a new certificate while the old one is valid. Replace the key and public certificate together and recreate just the selected tenant service. Verify an authenticated Graph collection with the new key, then remove the old certificate in Entra. Recreate the service on a TLS or bearer change as well.

## Phase 2 upgrade

Use the same Compose project name, environment file and mounted tenant directory. The new image accepts the existing TLS, bearer, Entra certificate and tenant JSON.

```sh
docker compose --env-file /etc/365mcp/tenant1.env -p 365mcp-tenant1 config --quiet
docker compose --env-file /etc/365mcp/tenant1.env -p 365mcp-tenant1 up -d --build
```

Confirm authentication and compatibility first with an existing Conditional Access and Intune query. Then validate each approved Entra permission through a targeted collector. A running container can expose discovery and metadata even when Graph permissions for a collector are missing. Review the [permission matrix](permissions.md) before changing app grants. Use the [external acceptance prompt](acceptance.md) for read-only checks.

## Phase 3 upgrade and rollback

Preserve the existing environment file and tenant credential directory. Before upgrading, capture the running image ID and give it a local rollback tag. Build and start the new version with the existing Compose project and environment file. Check external connectivity and read-only evidence using the [Phase 3 acceptance prompt](acceptance-phase3.md). If rollback is required, stop the replacement service, retag the saved image to the Compose service image name, and run the original Compose invocation with `up -d --no-build`. Upgrades and rollback clear all in-memory jobs and continuations. The managed-device collector requires the optional administrator-approved grants documented in the permission matrix.

## Phase 4 upgrade

Retain and tag the running image for rollback before recreating the existing tenant service using its existing Compose project and environment file. The existing tenant JSON and credential files are accepted. The optional `job_retention_seconds` setting controls in-memory evidence and checkpoint retention. Restart and rollback expire existing work. The Defender permissions are optional by domain and require administrator consent under the exact API resource in the [permission matrix](permissions.md). Verify access and feature availability through the [Phase 4 external acceptance prompt](acceptance-phase4.md).

## Phase 4.5 history and migration

Upgrade the existing Compose tenant using its original credential mount, project name and environment file. It reports legacy access mode. Prior to recreation, tag the currently deployed image for rollback. This increment does not create, delete or retire any Entra application.

History is opt-in. A platform administrator provisions a dedicated private host evidence directory writable by container UID/GID 65532 and a separate 32-byte AES key file named `snapshot.key` readable by the container under the existing read-only tenant mount. Start the service with both `-f compose.yaml -f compose.history.yaml` and set `HISTORY_DIR` in the protected environment file. Validate the combined configuration first. The tenant JSON optionally sets `snapshot_retention_days` between 1 and 365, default 30. The storage ceiling is 16 snapshots and 64 MiB per tenant. Expiry is enforced lazily on history operations. A snapshot can be exported through bounded MCP pages or deleted through the history tool.

Back up ciphertext separately from the key. Restore into a private offline directory and verify with the original key and tenant partition before returning it to service. Snapshot files are immutable after sealing. Backup retention and key custody are infrastructure responsibilities. Recreating the service does not remove the external snapshot volume. A rollback to the pre-Phase-4.5 image disables historical access.

Keep the existing application until an explicitly authorised test tenant has independently validated the future provisioning and cleanup workflow. Retire the legacy application only as a separately authorised Entra administrative operation. [External acceptance prompt](acceptance-phase45.md)

## Microsoft sign-in broker

The optional `compose.broker.yaml` starts a separate certificate-authenticated Microsoft identity broker. Configure `BROKER_RUNTIME_DIR` with private mounts for `registration.json`, `broker.key`, `broker.crt`, and `control.key`. Give only the broker container access to the certificate private key. Configure `BROKER_CONTROL_FILE` with the same internal control credential and `BROKER_PUBLIC_HOST` with the exact registered callback hostname. The auditor relays only the browser launch and callback GET routes from the existing HTTPS origin. Leave OAuth paths out of gateway access logs or redact their path and query strings. Keep the internal broker HTTP API off the public gateway.

The Entra bootstrap client requires the exact Web redirect URI and matching uploaded certificate. Browser sign-in uses tenant-specific Microsoft authorization code flow with PKCE, one-time state, nonce validation and a Secure browser cookie. A successful sign-in proves identity, and grants no audit or administrative authority. Microsoft customer policy can still block sign-in. Temporary provisioning and cleanup are separate outstanding release gates.

For interactive mode set `AUDIT_ACCESS_MODE=interactive_session` in the Compose broker overlay and set `BROKER_STATE_DIR` to a dedicated private writable directory for the single-replica SQLite cleanup journal. Mount only tenant connectivity configuration, front-end TLS files and the optional historical evidence key in the auditor's tenant directory. Keep legacy Microsoft keys outside that mount. The broker runtime still needs the platform certificate and internal control credential. Its delegated Microsoft Graph scopes are `Application.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All`, requested only in the second browser interaction or cleanup reauthorization. Customer tenant consent and sufficient administrator role are required for that interaction. Do not give these permissions to the temporary identity.

Back up the non-secret cleanup journal as sensitive operational metadata. Run one broker worker per journal. After an outage validate pending cleanup before declaring a session closed. Existing legacy Entra applications may remain registered during the transition and are outside the cleanup workflow.

### Build revisions

Set `SOURCE_REVISION=$(git rev-parse HEAD)` when building the auditor and broker from a clean checkout. Compose stamps the revision in the image label and an image file. `discover_tenant.build_revisions` reports each running service independently. A null revision means the image was built without a source stamp or the broker could not be queried.
