# Microsoft API permissions

Use Microsoft Graph **application** permissions with tenant administrator consent. The runtime uses the global cloud and certificate client credentials with `https://graph.microsoft.com/.default`. Remove any default delegated grant from a fresh app registration if present. Maintain a dedicated registration and consent only the selected workload permissions.

| Collector | Microsoft Graph v1.0 API | Application permission |
|---|---|---|
| Conditional Access | [List policies](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) | `Policy.Read.All` |
| Intune profiles | [List deviceConfigurations](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-deviceconfiguration-list?view=graph-rest-1.0) | `DeviceManagementConfiguration.Read.All` |
| Intune compliance | [List deviceCompliancePolicies](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0) | `DeviceManagementConfiguration.Read.All` |

Intune Graph APIs require an active Intune license for the tenant. Conditional Access feature entitlement depends on scenario, with Entra ID P1 generally required and risk-based policies requiring P2. An access-denied response establishes an access failure and leaves the cause unresolved. [Intune documentation](https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access) · [Conditional Access licensing](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) · [MSAL certificate credentials](https://learn.microsoft.com/en-us/entra/msal/python/advanced/client-credentials)

## Phase 2 Entra collectors

All permissions below are Microsoft Graph **application** permissions requiring tenant administrator consent. Review and consent by workload. Existing grants can also satisfy some endpoints. In particular, Microsoft lists `Policy.Read.All` as an alternative for the authentication methods policy and authentication strengths. Confirm each endpoint through live collection. The auditor never grants permissions.

Routes are relative to `https://graph.microsoft.com/v1.0` unless marked beta.

| Evidence | GET routes | Application permission |
|---|---|---|
| Conditional Access and named locations | `/identity/conditionalAccess/{policies,namedLocations}` | [Policy.Read.All](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-namedlocations?view=graph-rest-1.0) |
| Authentication contexts | `/identity/conditionalAccess/authenticationContextClassReferences` | [AuthenticationContext.Read.All](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-authenticationcontextclassreferences?view=graph-rest-1.0) |
| Authentication strengths | `/policies/authenticationStrengthPolicies` | [Policy.Read.AuthenticationMethod](https://learn.microsoft.com/en-us/graph/api/authenticationstrengthroot-list-policies?view=graph-rest-1.0) |
| Authentication methods and method configurations | `/policies/authenticationMethodsPolicy`, including its automatically expanded configuration collection | [Policy.Read.AuthenticationMethod](https://learn.microsoft.com/en-us/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0) |
| Authentication registration and SSPR registration/capability signals | `/reports/authenticationMethods/userRegistrationDetails` | [AuditLog.Read.All](https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) |
| Legacy per-user MFA state | **Beta** `/users/{id}/authentication/requirements` | [Policy.Read.All](https://learn.microsoft.com/en-us/graph/api/authentication-get?view=graph-rest-beta) |
| Admin consent request workflow | `/policies/adminConsentRequestPolicy` | [Policy.Read.All](https://learn.microsoft.com/en-us/graph/api/adminconsentrequestpolicy-get?view=graph-rest-1.0) |
| Security defaults and authorization policy | `/policies/identitySecurityDefaultsEnforcementPolicy`, `/policies/authorizationPolicy` | [Policy.Read.All](https://learn.microsoft.com/en-us/graph/api/authorizationpolicy-get?view=graph-rest-1.0) |
| User and group references | `/users/{id}`, `/groups/{id}` | [User.Read.All](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0), [Group.Read.All](https://learn.microsoft.com/en-us/graph/api/group-get?view=graph-rest-1.0) respectively |
| Bounded nested group membership | `/groups/{id}/transitiveMembers` | [GroupMember.ReadBasic.All](https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0). Hidden membership requires separate approval and `Member.Read.Hidden`. |
| Applications, service principals, owners and federated identity metadata | `/applications`, `/servicePrincipals`, `/servicePrincipals/{id}`, `/applications/{id}/owners`, `/servicePrincipals/{id}/owners`, `/applications/{id}/federatedIdentityCredentials` | [Application.Read.All](https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0) |
| API application permission grants | `/servicePrincipals/{id}/appRoleAssignments` | [Application.Read.All](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0) |
| Delegated permission grants | `/oauth2PermissionGrants` | [Directory.Read.All](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0). Broad scope, so consent only if delegated grant auditing is approved. |
| Directory role definitions and current role assignment objects | `/roleManagement/directory/{roleDefinitions,roleAssignments}` | [RoleManagement.Read.Directory](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0) |
| Active and eligible directory role schedules | `/roleManagement/directory/{roleAssignmentScheduleInstances,roleEligibilityScheduleInstances}` | [RoleAssignmentSchedule.Read.Directory](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0), [RoleEligibilitySchedule.Read.Directory](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0) respectively. Microsoft also lists `RoleManagement.Read.Directory` for both. |
| Privileged group active schedule instances and eligibility schedules | `/identityGovernance/privilegedAccess/group/{assignmentScheduleInstances,eligibilitySchedules}`, filtered by group ID | [PrivilegedAssignmentSchedule.Read.AzureADGroup](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-assignmentscheduleinstances?view=graph-rest-1.0), [PrivilegedEligibilitySchedule.Read.AzureADGroup](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-eligibilityschedules?view=graph-rest-1.0) respectively |
| PIM directory role settings, assignments and rules | `/policies/{roleManagementPolicies,roleManagementPolicyAssignments}` scoped to directory roles, `/policies/roleManagementPolicies/{id}/rules` | [RoleManagementPolicy.Read.Directory](https://learn.microsoft.com/en-us/graph/api/unifiedrolemanagementpolicy-list-rules?view=graph-rest-1.0). Microsoft also lists `RoleManagement.Read.Directory` for these directory role endpoints. |
| Administrative unit metadata | `/directory/administrativeUnits` | [AdministrativeUnit.Read.All](https://learn.microsoft.com/en-us/graph/api/directory-list-administrativeunits?view=graph-rest-1.0) |
| Permission grant policies and condition sets | `/policies/permissionGrantPolicies`, `/policies/permissionGrantPolicies/{id}/{includes,excludes}` | [Policy.Read.PermissionGrant](https://learn.microsoft.com/en-us/graph/api/permissiongrantpolicy-list?view=graph-rest-1.0) |
| Default and partner cross-tenant settings | `/policies/crossTenantAccessPolicy/{default,partners}` | [Policy.Read.All](https://learn.microsoft.com/en-us/graph/api/crosstenantaccesspolicyconfigurationdefault-get?view=graph-rest-1.0) |

PIM and registration reporting depend on tenant entitlement. Collection errors alone do not distinguish licensing, consent, service configuration, or propagation delays. Delegated grant scope names arrive in Graph's `scope` property. For application role GUIDs, resolve against the resource service principal's `appRoles`, including for Microsoft Graph itself.

## Phase 3 increment

| Evidence | GET routes | Application permission |
|---|---|---|
| Targeted resource permission definitions | `/servicePrincipals/{id}`, `/servicePrincipals(appId='{id}')` | [Application.Read.All](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0) |
| Targeted directory role definition | `/roleManagement/directory/roleDefinitions/{id}` | [RoleManagement.Read.Directory](https://learn.microsoft.com/en-us/graph/api/unifiedroledefinition-get?view=graph-rest-1.0) |
| Modern configuration inventory, settings and assignments | **Beta** `/deviceManagement/configurationPolicies`, `/deviceManagement/configurationPolicies/{id}/{settings,assignments}` | [DeviceManagementConfiguration.Read.All](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfigv2-devicemanagementconfigurationpolicy?view=graph-rest-beta) |
| Traditional configuration and compliance assignments and reported device status | `/deviceManagement/{deviceConfigurations,deviceCompliancePolicies}/{id}/{assignments,deviceStatuses}` | [DeviceManagementConfiguration.Read.All](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-deviceconfigurationdevicestatus-list?view=graph-rest-1.0) |
| Managed device inventory | `/deviceManagement/managedDevices` | [DeviceManagementManagedDevices.Read.All](https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0) |
| Assignment filter definitions | **Beta** `/deviceManagement/assignmentFilters` | [DeviceManagementConfiguration.Read.All](https://learn.microsoft.com/en-us/graph/api/intune-policyset-deviceandappmanagementassignmentfilter-list?view=graph-rest-beta) |
| Entra device inventory | `/devices` | [Device.Read.All](https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0) |

Device inventories introduce two optional application permissions. A tenant administrator must consent to `DeviceManagementManagedDevices.Read.All` and `Device.Read.All` if the corresponding grants are absent. The other rows reuse the documented permissions. All Intune routes require active tenant Intune entitlement. Beta contracts may change. Successful collection independently establishes service access for that route. An access failure alone cannot distinguish consent, entitlement and service configuration.

## Phase 4 permissions by API resource

Configure only the **application** permissions for the evidence domains you intend to use. Each new grant requires tenant administrator consent. The auditor requests the named resource audience using the existing tenant certificate registration. Consent and licensing are separate from token acquisition.

| API resource and token audience | Application permission | Evidence and API |
|---|---|---|
| Microsoft Graph · `https://graph.microsoft.com` | `DeviceManagementConfiguration.Read.All` (existing) | Intune Configuration Settings definitions and individual settings (beta), and conventional configuration and compliance setting summaries (v1.0). [Definitions](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfigv2-devicemanagementconfigurationsettingdefinition-get?view=graph-rest-beta) · [State summaries](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-settingstatedevicesummary-list?view=graph-rest-1.0) |
| Microsoft Graph · `https://graph.microsoft.com` | `SecurityIncident.Read.All` | Seven-day incident metadata (v1.0). [Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/security-list-incidents?view=graph-rest-1.0) |
| Microsoft Graph · `https://graph.microsoft.com` | `SecurityAlert.Read.All` | Seven-day alert metadata (v1.0). [Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0) |
| Microsoft Graph · `https://graph.microsoft.com` | `SecurityEvents.Read.All` | Secure Score history and control profiles (v1.0). [Scores](https://learn.microsoft.com/en-us/graph/api/security-list-securescores?view=graph-rest-1.0) · [Profiles](https://learn.microsoft.com/en-us/graph/api/security-list-securescorecontrolprofiles?view=graph-rest-1.0) |
| Microsoft Graph · `https://graph.microsoft.com` | `ThreatHunting.Read.All` | Explicit seven-day DeviceInfo sensor presence template (v1.0). [Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0) |
| WindowsDefenderATP · `https://api.securitycenter.microsoft.com` | `Machine.Read.All` | Defender for Endpoint inventory and sensor metadata. [Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines) |
| WindowsDefenderATP · `https://api.securitycenter.microsoft.com` | `Vulnerability.Read.All` | Vulnerabilities and device/software exposure associations. [Vulnerabilities](https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities) · [Associations](https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities-by-machines) |
| WindowsDefenderATP · `https://api.securitycenter.microsoft.com` | `Software.Read.All` | Organisation software inventory. [Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/get-software) |
| WindowsDefenderATP · `https://api.securitycenter.microsoft.com` | `SecurityRecommendation.Read.All` | Defender Vulnerability Management recommendations. [Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-recommendations) |

Defender for Endpoint calls use the global host `api.security.microsoft.com` and the documented legacy token audience. Machine inventory depends on an eligible Defender for Endpoint or Defender for Business subscription and sensor retention. Vulnerability Management, incident, alert, and hunting evidence depend on the relevant enabled workload, license and telemetry. Secure Score reflects participating Microsoft services. Verify eligibility for each deployed feature using the linked endpoint documentation. `probe_permissions` reports access verified through a live list response or its bounded failure code. Authentication failures and service denials alone leave consent, entitlement, audience and feature configuration unresolved. [Defender app-only authentication](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp)

## Phase 4.5 correction and planning

`defender.antivirus_health` reads the documented Defender for Endpoint `GET /api/deviceavinfo` endpoint using the existing WindowsDefenderATP `Machine.Read.All` application permission and Defender audience. It exposes selected AV mode, version, freshness and scan metadata. `secure_score.detail` uses the existing Graph `SecurityEvents.Read.All` permission. No additional collect-only grants are needed. [Defender AV health export](https://learn.microsoft.com/en-us/defender-endpoint/api/device-health-export-antivirus-health-report-api) · [Secure Score endpoints](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview?view=graph-rest-1.0)

`plan_audit` resolves selected collector permissions using the existing Graph `Application.Read.All` grant to read the fixed Graph and WindowsDefenderATP resource service principals. It returns enabled application-role GUIDs and marks unresolved entries. It performs no grants. See [ADR 0003](adr/0003-ephemeral-audits.md) for bootstrap permissions and administrator role requirements that apply to the future provisioning service.

### Consolidated profile approval

Profile planning deduplicates roles by provider and permission across all
approved root and dependent collectors. Defender CVE metadata uses the same
Defender for Endpoint `Vulnerability.Read.All` app role as tenant machine
vulnerability relationships. The browser displays the plan before Microsoft
sign-in and explicit provisioning approval. Profile execution requires the
broker lease's exact approved collector set.

### Expanded Entra profile

The comprehensive and Entra profiles now include registration and legacy MFA,
Conditional Access references, application owners and effective grants, consent
and cross-tenant policy, and role and privileged-group schedules. The plan
retains distinct permission rows for all roles actually requested. When a
selected role already covers another collector's documented permission,
the broker reuses it. Examples are directory role management for PIM directory
schedules and rules, and group read access for transitive membership.
The existing broker delegated provisioning scopes are unchanged. Review
`plan_audit` for the exact live manifest. PIM and authentication reporting
depend on tenant entitlement.

## Phase 3 opt-in scope

| Collector | Read route | Application permission |
| --- | --- | --- |
| `sharepoint.tenant_settings` | `GET /v1.0/admin/sharepoint/settings` | Microsoft Graph `SharePointTenantSettings.Read.All`. [Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0) |

SharePoint Online and OneDrive tenant settings share the role and one collector.
The named `comprehensive` profile keeps its accepted 21-role manifest.
Explicit workload selection expands dependencies and deduplicates application
roles. Planning exposes entitlement notes and requests no license-discovery
role. No site, drive, file or mailbox permissions are included.

The opt-in `licensing` profile uses Microsoft Graph
`GET /v1.0/subscribedSkus` with `LicenseAssignment.Read.All`. An independently
required `Directory.Read.All` role can also satisfy the documented API
requirement when workloads are combined. The comprehensive baseline does not
include tenant subscription collection. [Microsoft Graph subscribed SKUs](https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0)
