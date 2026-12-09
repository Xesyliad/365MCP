# Microsoft API permissions

Use Microsoft Graph **application** permissions with tenant administrator consent. The runtime uses the global cloud and certificate client credentials with `https://graph.microsoft.com/.default`. Remove any default delegated grant from a fresh app registration if present. Maintain a dedicated registration and consent only the selected workload permissions.

| Collector | Microsoft Graph v1.0 API | Application permission |
|---|---|---|
| Conditional Access | [List policies](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) | `Policy.Read.All` |
| Intune profiles | [List deviceConfigurations](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-deviceconfiguration-list?view=graph-rest-1.0) | `DeviceManagementConfiguration.Read.All` |
| Intune compliance | [List deviceCompliancePolicies](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0) | `DeviceManagementConfiguration.Read.All` |

Intune Graph APIs require an active Intune license for the tenant. Conditional Access feature entitlement depends on scenario, with Entra ID P1 generally required and risk-based policies requiring P2. An access-denied response establishes an access failure and leaves the cause unresolved. [Intune documentation](https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access) · [Conditional Access licensing](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) · [MSAL certificate credentials](https://learn.microsoft.com/en-us/entra/msal/python/advanced/client-credentials)
