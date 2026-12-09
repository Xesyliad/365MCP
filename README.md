# 365MCP

A read-only Microsoft 365 configuration auditor for authenticated MCP clients. Each deployment serves one explicitly named Entra tenant. Deploy additional Compose projects to audit additional tenants.

365MCP collects live Microsoft Graph evidence for Entra Conditional Access, authentication, applications, privileged roles, external collaboration, and selected Intune policies. Versioned controls assess configured properties and grant relationships. The coverage register describes where runtime enforcement and tenant-wide conclusions require further evidence.

| MCP tool | Purpose |
|---|---|
| `discover_tenant` | Confirm the deployment's tenant UUID |
| `get_audit_coverage` | List supported collectors, permissions and coverage gaps |
| `get_configuration` | Collect a bounded inventory or locate a specific policy by UUID |
| `resolve_references` | Resolve policy and directory references or name application permissions |
| `compare_policy_targets` | Identify matching projected conditions and potential overlap |
| `inspect_policy_user_target` | Inspect configured user inclusion and exclusion scope |
| `evaluate_control` | Assess a configured property with fresh evidence |

Each tool requires `tenant_id`. Use an MCP Streamable HTTP client with an Authorization bearer header and a trusted TLS certificate. The deployment template binds to `https://127.0.0.1:19443/mcp` by default.

- [Deployment and tenant onboarding](docs/deployment.md)
- [Microsoft Graph permissions](docs/permissions.md)
- [Configuration coverage register](docs/coverage.md)
- [Phase 2 MCP interface and acceptance](docs/mcp.md)
- [Architecture](ARCHITECTURE.md)
- [Security](SECURITY.md)
- [Contributing and validation](CONTRIBUTING.md)
- [Roadmap](ROADMAP.md)
