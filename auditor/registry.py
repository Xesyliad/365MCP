from dataclasses import dataclass
from enum import StrEnum


class Domain(StrEnum):
    CONDITIONAL_ACCESS = "entra.conditional_access"
    NAMED_LOCATIONS = "entra.named_locations"
    AUTH_STRENGTHS = "entra.authentication_strengths"
    AUTH_CONTEXTS = "entra.authentication_contexts"
    AUTH_METHODS = "entra.authentication_methods"
    AUTH_CONFIGS = "entra.authentication_method_configurations"
    AUTH_REGISTRATION = "entra.authentication_registration"
    LEGACY_MFA = "entra.legacy_per_user_mfa"
    SECURITY_DEFAULTS = "entra.security_defaults"
    USERS = "entra.users"
    GROUPS = "entra.groups"
    GROUP_MEMBERS = "entra.group_members"
    APPLICATIONS = "entra.applications"
    SERVICE_PRINCIPALS = "entra.service_principals"
    RESOURCE_PRINCIPAL = "entra.resource_service_principal"
    APPLICATION_OWNERS = "entra.application_owners"
    PRINCIPAL_OWNERS = "entra.service_principal_owners"
    FEDERATED_CREDENTIALS = "entra.federated_credentials"
    DELEGATED_GRANTS = "entra.delegated_grants"
    APP_ROLE_GRANTS = "entra.application_role_grants"
    ROLE_DEFINITIONS = "entra.role_definitions"
    ROLE_ASSIGNMENTS = "entra.role_assignments"
    ACTIVE_SCHEDULES = "entra.active_role_schedules"
    ELIGIBLE_SCHEDULES = "entra.eligible_role_schedules"
    PRIVILEGED_GROUP_ACTIVE = "entra.privileged_group_active"
    PRIVILEGED_GROUP_ELIGIBLE = "entra.privileged_group_eligible"
    ADMINISTRATIVE_UNITS = "entra.administrative_units"
    ROLE_POLICIES = "entra.role_management_policies"
    ROLE_POLICY_ASSIGNMENTS = "entra.role_policy_assignments"
    ROLE_POLICY_RULES = "entra.role_policy_rules"
    ADMIN_CONSENT = "entra.admin_consent_request_policy"
    AUTHORIZATION = "entra.authorization_policy"
    CONSENT_INCLUDES = "entra.permission_grant_includes"
    CONSENT_EXCLUDES = "entra.permission_grant_excludes"
    CONSENT_POLICIES = "entra.permission_grant_policies"
    CROSS_TENANT = "entra.cross_tenant_default"
    CROSS_TENANT_PARTNERS = "entra.cross_tenant_partners"
    DEVICE_CONFIGURATION = "intune.device_configuration"
    DEVICE_COMPLIANCE = "intune.device_compliance"


@dataclass(frozen=True)
class Collector:
    path: str
    permission: str
    fields: str
    mode: str = "list"
    select: str = ""
    query_filter: str = ""
    limitation: str | None = None
    collection_property: str = "value"
    parent_filter: str = ""

    @property
    def version(self) -> str:
        return self.path.split("/")[1]

    @property
    def workload(self) -> str:
        return (
            "Intune" if self.path.startswith("/v1.0/deviceManagement/") else "Entra ID"
        )


def entra(path, permission, fields, **options):
    return Collector(f"/v1.0/{path}", permission, fields, **options)


CA = "identity/conditionalAccess/"
POLICIES = "policies/"
DIRECTORY_ROLES = "roleManagement/directory/"
POLICY = "Policy.Read.All"
METHOD = "Policy.Read.AuthenticationMethod"
APP = "Application.Read.All"
ROLE = "RoleManagement.Read.Directory"
ROLE_POLICY = "RoleManagementPolicy.Read.Directory"
INTUNE = "DeviceManagementConfiguration.Read.All"
CROSS = POLICY
CROSS_FIELDS = (
    "isServiceDefault b2bCollaborationInbound b2bCollaborationOutbound b2bDirectConnectInbound "
    "b2bDirectConnectOutbound inboundTrust tenantRestrictions automaticUserConsentSettings"
)
ROLE_ASSIGNMENT = "principalId roleDefinitionId directoryScopeId appScopeId"
ROLE_SCHEDULE = ROLE_ASSIGNMENT + " startDateTime endDateTime memberType"
PRINCIPAL_FIELDS = "displayName appId accountEnabled appRoleAssignmentRequired servicePrincipalType appOwnerOrganizationId verifiedPublisher publisherName appRoles oauth2PermissionScopes keyCredentials passwordCredentials"
APP_FIELDS = "displayName appId createdDateTime signInAudience verifiedPublisher publisherDomain requiredResourceAccess keyCredentials passwordCredentials"
USERS = "displayName accountEnabled userType"
GROUPS = "displayName groupTypes membershipRuleProcessingState securityEnabled isAssignableToRole visibility"
ENTRA_PIM = "PIM evidence requires the relevant Microsoft Entra ID P2 or ID Governance licensing."
CONSENT_FIELDS = "permissionClassification permissionType resourceApplication permissions clientApplicationIds clientApplicationTenantIds clientApplicationPublisherIds clientApplicationsFromVerifiedPublisherOnly"
GROUP_SCHEDULE_FIELDS = (
    "principalId groupId accessId memberType startDateTime endDateTime"
)
DIRECTORY_SCOPE = "scopeId eq '/' and scopeType eq 'DirectoryRole'"
REGISTRY = {
    Domain.CONDITIONAL_ACCESS: entra(
        CA + "policies",
        POLICY,
        "displayName state createdDateTime modifiedDateTime conditions grantControls sessionControls",
    ),
    Domain.NAMED_LOCATIONS: entra(
        CA + "namedLocations",
        POLICY,
        "displayName @odata.type createdDateTime modifiedDateTime isTrusted ipRanges countriesAndRegions includeUnknownCountriesAndRegions countryLookupMethod",
    ),
    Domain.AUTH_STRENGTHS: entra(
        POLICIES + "authenticationStrengthPolicies",
        METHOD,
        "displayName policyType requirementsSatisfied allowedCombinations createdDateTime modifiedDateTime",
    ),
    Domain.AUTH_CONTEXTS: entra(
        CA + "authenticationContextClassReferences",
        "AuthenticationContext.Read.All",
        "displayName isAvailable",
    ),
    Domain.AUTH_METHODS: entra(
        POLICIES + "authenticationMethodsPolicy",
        METHOD,
        "policyMigrationState lastModifiedDateTime registrationEnforcement reconfirmationInDays",
        mode="singleton",
    ),
    Domain.AUTH_CONFIGS: entra(
        POLICIES + "authenticationMethodsPolicy",
        METHOD,
        "@odata.type state includeTargets excludeTargets isAttestationEnforced isSelfServiceRegistrationAllowed keyRestrictions "
        "isUsableOnce minimumLifetimeInMinutes maximumLifetimeInMinutes defaultLifetimeInMinutes featureSettings",
        collection_property="authenticationMethodConfigurations",
    ),
    Domain.AUTH_REGISTRATION: entra(
        "reports/authenticationMethods/userRegistrationDetails",
        "AuditLog.Read.All",
        "isAdmin isMfaRegistered isMfaCapable isPasswordlessCapable isSsprEnabled isSsprRegistered isSsprCapable methodsRegistered lastUpdatedDateTime",
        limitation="Registration report excludes disabled users and requires the relevant Entra reporting license.",
    ),
    Domain.LEGACY_MFA: Collector(
        "/beta/users/{object}/authentication/requirements",
        POLICY,
        "perUserMfaState",
        mode="object",
        limitation="Isolated Microsoft Graph beta endpoint; per-user MFA state is separate from Conditional Access.",
    ),
    Domain.SECURITY_DEFAULTS: entra(
        POLICIES + "identitySecurityDefaultsEnforcementPolicy",
        POLICY,
        "isEnabled",
        mode="singleton",
    ),
    Domain.USERS: entra(
        "users/{object}", "User.Read.All", USERS, mode="object", select=USERS
    ),
    Domain.GROUPS: entra(
        "groups/{object}", "Group.Read.All", GROUPS, mode="object", select=GROUPS
    ),
    Domain.GROUP_MEMBERS: entra(
        "groups/{parent}/transitiveMembers",
        "GroupMember.ReadBasic.All",
        "@odata.type",
        select="",
        limitation="Hidden membership requires Member.Read.Hidden. Directory objects may be returned with IDs and types only.",
    ),
    Domain.APPLICATIONS: entra("applications", APP, APP_FIELDS, select=APP_FIELDS),
    Domain.SERVICE_PRINCIPALS: entra(
        "servicePrincipals", APP, PRINCIPAL_FIELDS, select=PRINCIPAL_FIELDS
    ),
    Domain.RESOURCE_PRINCIPAL: entra(
        "servicePrincipals/{object}",
        APP,
        "displayName appId accountEnabled appRoles oauth2PermissionScopes",
        mode="object",
        select="displayName appId accountEnabled appRoles oauth2PermissionScopes",
    ),
    Domain.APPLICATION_OWNERS: entra(
        "applications/{parent}/owners", APP, "@odata.type"
    ),
    Domain.PRINCIPAL_OWNERS: entra(
        "servicePrincipals/{parent}/owners", APP, "@odata.type"
    ),
    Domain.FEDERATED_CREDENTIALS: entra(
        "applications/{parent}/federatedIdentityCredentials",
        APP,
        "name issuer subject audiences",
    ),
    Domain.DELEGATED_GRANTS: entra(
        "oauth2PermissionGrants",
        "Directory.Read.All",
        "clientId consentType principalId resourceId scope",
    ),
    Domain.APP_ROLE_GRANTS: entra(
        "servicePrincipals/{parent}/appRoleAssignments",
        APP,
        "principalId principalType resourceId appRoleId createdDateTime",
    ),
    Domain.ROLE_DEFINITIONS: entra(
        DIRECTORY_ROLES + "roleDefinitions",
        ROLE,
        "displayName templateId isBuiltIn isEnabled",
    ),
    Domain.ROLE_ASSIGNMENTS: entra(
        DIRECTORY_ROLES + "roleAssignments", ROLE, ROLE_ASSIGNMENT
    ),
    Domain.ACTIVE_SCHEDULES: entra(
        DIRECTORY_ROLES + "roleAssignmentScheduleInstances",
        "RoleAssignmentSchedule.Read.Directory",
        ROLE_SCHEDULE + " assignmentType roleAssignmentOriginId",
        limitation=ENTRA_PIM,
    ),
    Domain.ELIGIBLE_SCHEDULES: entra(
        DIRECTORY_ROLES + "roleEligibilityScheduleInstances",
        "RoleEligibilitySchedule.Read.Directory",
        ROLE_SCHEDULE,
        limitation=ENTRA_PIM,
    ),
    Domain.PRIVILEGED_GROUP_ACTIVE: entra(
        "identityGovernance/privilegedAccess/group/assignmentScheduleInstances",
        "PrivilegedAssignmentSchedule.Read.AzureADGroup",
        GROUP_SCHEDULE_FIELDS + " assignmentType",
        parent_filter="groupId",
        limitation=ENTRA_PIM,
    ),
    Domain.PRIVILEGED_GROUP_ELIGIBLE: entra(
        "identityGovernance/privilegedAccess/group/eligibilitySchedules",
        "PrivilegedEligibilitySchedule.Read.AzureADGroup",
        "principalId groupId accessId memberType status createdDateTime scheduleInfo",
        parent_filter="groupId",
        limitation=ENTRA_PIM,
    ),
    Domain.ADMINISTRATIVE_UNITS: entra(
        "directory/administrativeUnits",
        "AdministrativeUnit.Read.All",
        "displayName visibility isMemberManagementRestricted membershipType membershipRuleProcessingState",
    ),
    Domain.ROLE_POLICIES: entra(
        POLICIES + "roleManagementPolicies",
        ROLE_POLICY,
        "displayName scopeId scopeType isOrganizationDefault",
        limitation=ENTRA_PIM,
        query_filter=DIRECTORY_SCOPE,
    ),
    Domain.ROLE_POLICY_ASSIGNMENTS: entra(
        POLICIES + "roleManagementPolicyAssignments",
        ROLE_POLICY,
        "policyId roleDefinitionId scopeId scopeType",
        limitation=ENTRA_PIM,
        query_filter=DIRECTORY_SCOPE,
    ),
    Domain.ROLE_POLICY_RULES: entra(
        POLICIES + "roleManagementPolicies/{parent}/rules",
        ROLE_POLICY,
        "@odata.type target enabledRules isApprovalRequired isExpirationRequired maximumDuration setting claimValue notifications",
        limitation=ENTRA_PIM,
    ),
    Domain.ADMIN_CONSENT: entra(
        POLICIES + "adminConsentRequestPolicy",
        POLICY,
        "isEnabled notifyReviewers remindersEnabled requestDurationInDays reviewers",
        mode="singleton",
    ),
    Domain.AUTHORIZATION: entra(
        POLICIES + "authorizationPolicy",
        POLICY,
        "allowInvitesFrom guestUserRoleId allowedToSignUpEmailBasedSubscriptions allowedToUseSspr defaultUserRolePermissions",
        mode="singleton",
    ),
    Domain.CONSENT_INCLUDES: entra(
        POLICIES + "permissionGrantPolicies/{parent}/includes",
        "Policy.Read.PermissionGrant",
        CONSENT_FIELDS,
    ),
    Domain.CONSENT_EXCLUDES: entra(
        POLICIES + "permissionGrantPolicies/{parent}/excludes",
        "Policy.Read.PermissionGrant",
        CONSENT_FIELDS,
    ),
    Domain.CONSENT_POLICIES: entra(
        POLICIES + "permissionGrantPolicies",
        "Policy.Read.PermissionGrant",
        "displayName includes excludes",
    ),
    Domain.CROSS_TENANT: entra(
        POLICIES + "crossTenantAccessPolicy/default",
        CROSS,
        CROSS_FIELDS,
        mode="singleton",
    ),
    Domain.CROSS_TENANT_PARTNERS: entra(
        POLICIES + "crossTenantAccessPolicy/partners",
        CROSS,
        "tenantId " + CROSS_FIELDS,
    ),
    Domain.DEVICE_CONFIGURATION: Collector(
        "/v1.0/deviceManagement/deviceConfigurations", INTUNE, ""
    ),
    Domain.DEVICE_COMPLIANCE: Collector(
        "/v1.0/deviceManagement/deviceCompliancePolicies", INTUNE, "passwordRequired"
    ),
}
