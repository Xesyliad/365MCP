# 365MCP

A read-only Microsoft 365 configuration auditor for authenticated MCP clients. Each deployment serves one explicitly named Entra tenant. Deploy additional Compose projects to audit additional tenants.

The first milestone collects live configuration projections from Microsoft Graph v1.0 for Conditional Access, Intune device configuration and Intune device compliance. Two versioned rules assess a selected policy's configured state or password requirement.

| MCP tool | Purpose |
|---|---|
| `discover_tenant` | Confirm the deployment's tenant UUID |
| `get_audit_coverage` | List supported collectors, permissions and coverage gaps |
| `get_configuration` | Collect a bounded inventory or locate a specific policy by UUID |
| `evaluate_control` | Assess a configured property with fresh evidence |

Each tool requires `tenant_id`. Use an MCP Streamable HTTP client with an Authorization bearer header and a trusted TLS certificate. The deployment template binds to `https://127.0.0.1:19443/mcp` by default.

- [Deployment and tenant onboarding](docs/deployment.md)
- [Microsoft Graph permissions](docs/permissions.md)
- [Configuration coverage register](docs/coverage.md)
- [Architecture](ARCHITECTURE.md)
- [Security](SECURITY.md)
- [Contributing and validation](CONTRIBUTING.md)
- [Roadmap](ROADMAP.md)
