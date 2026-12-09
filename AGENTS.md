# Repository instructions

- Follow the read-only, explicit endpoint and per-tenant isolation boundaries in SECURITY.md.
- Use synthetic data in automated tests and verify Microsoft documentation before changing collectors or permissions.
- Keep the coverage register and API permissions documentation aligned with implementation.
- Run the validation commands in CONTRIBUTING.md before implementation commits.
- Keep credentials and tenant evidence outside the repository.

## Ephemeral audit architecture

New production audit flows must start tenant-agnostic and carry no standing customer tenant access. Each new live audit requires fresh interactive Microsoft authorisation, a tenant-specific temporary application, and unique certificate credentials valid for 24 hours. Keep administrative provisioning and cleanup separate from the read-only audit identity. Never collect administrator passwords or expose authentication credentials to the AI. Use supported Microsoft workflows, confine cleanup to immutable identifiers created in the authorised session, and verify cleanup before marking it complete.

Collate historical evidence by tenant ID and authorise access independently of Microsoft 365 live access. Reports for temporary audit sessions must prominently identify the exact application name and remind the engineer to confirm its removal. Routine audit workflows must require no engineer shell access. Existing persistent customer credentials are a legacy migration path only.
