from dataclasses import dataclass
from enum import StrEnum


class Provider(StrEnum):
    GRAPH = "microsoft_graph"
    ENDPOINT = "defender_for_endpoint"

    @property
    def host(self):
        return (
            "api.security.microsoft.com"
            if self is Provider.ENDPOINT
            else "graph.microsoft.com"
        )

    @property
    def audience(self):
        if self is Provider.ENDPOINT:
            return "https://api.securitycenter.microsoft.com"
        return "https://graph.microsoft.com"


class Domain(StrEnum):
    SERVICE_ENTITLEMENTS = "m365.service_entitlements"
    SHAREPOINT_SETTINGS = "sharepoint.tenant_settings"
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
    RESOURCE_BY_APP = "entra.resource_service_principal_by_app_id"
    ROLE_DEFINITION = "entra.role_definition"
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
    CATALOG_SETTING = "intune.configuration_policy_setting"
    CATALOG_DEFINITION = "intune.configuration_setting_definition"
    CATALOG_POLICIES = "intune.configuration_policies"
    CATALOG_SETTINGS = "intune.configuration_policy_settings"
    CATALOG_ASSIGNMENTS = "intune.configuration_policy_assignments"
    CONFIG_ASSIGNMENTS = "intune.legacy_configuration_assignments"
    COMPLIANCE_ASSIGNMENTS = "intune.compliance_assignments"
    CONFIG_STATUS = "intune.configuration_device_status"
    COMPLIANCE_STATUS = "intune.compliance_device_status"
    ASSIGNMENT_FILTERS = "intune.assignment_filters"
    ENTRA_DEVICES = "entra.devices"
    MANAGED_DEVICES = "intune.managed_devices"
    ENDPOINT_MACHINES = "defender.endpoint_machines"
    VULNERABILITY_DETAIL = "defender.vulnerability_detail"
    VULNERABILITIES = "defender.vulnerabilities"
    DEVICE_VULNERABILITIES = "defender.device_vulnerabilities"
    SOFTWARE = "defender.software"
    RECOMMENDATIONS = "defender.recommendations"
    HUNTING_SENSORS = "defender.hunting_sensor_presence"
    INCIDENTS = "defender.incidents"
    ALERTS = "defender.alerts"
    SECURE_SCORE_DETAIL = "secure_score.detail"
    ANTIVIRUS_HEALTH = "defender.antivirus_health"
    SECURE_SCORES = "secure_score.history"
    SECURE_SCORE_PROFILES = "secure_score.control_profiles"
    CONFIG_SETTING_STATUS = "intune.configuration_setting_status"
    COMPLIANCE_SETTING_STATUS = "intune.compliance_setting_status"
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
    evidence_category: str = "configured"
    object_requires_uuid: bool = True
    provider: Provider = Provider.GRAPH
    workload_name: str | None = None
    top: int | None = None
    recent_days: int | None = None

    @property
    def version(self) -> str:
        return (
            "unversioned"
            if self.provider is Provider.ENDPOINT
            else self.path.split("/")[1]
        )

    @property
    def workload(self) -> str:
        return self.workload_name or (
            "Intune" if "/deviceManagement/" in self.path else "Entra ID"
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
ROLE_DEFINITION_FIELDS = "displayName templateId isBuiltIn isEnabled"
RESOURCE_FIELDS = "displayName appId accountEnabled appRoles oauth2PermissionScopes"
INTUNE_METADATA = "displayName @odata.type createdDateTime lastModifiedDateTime version roleScopeTagIds"
MANAGED_DEVICE_FIELDS = (
    "azureADDeviceId operatingSystem osVersion managedDeviceOwnerType deviceEnrollmentType "
    "complianceState isEncrypted lastSyncDateTime enrolledDateTime managementAgent"
)
INTUNE_BETA = "Requires an active Intune license. Microsoft Graph beta may change."
INTUNE_LICENSE = "Requires an active Intune license."


def intune(path, fields, *, beta=False, permission=INTUNE, **options):
    version = "beta" if beta else "v1.0"
    return Collector(
        f"/{version}/deviceManagement/{path}",
        permission,
        fields,
        limitation=INTUNE_BETA if beta else INTUNE_LICENSE,
        **options,
    )


def endpoint(path, permission, fields, category, *, vulnerability_management=False):
    workload = (
        "Defender Vulnerability Management"
        if vulnerability_management
        else "Defender for Endpoint"
    )
    return Collector(
        f"/api/{path}",
        permission,
        fields,
        provider=Provider.ENDPOINT,
        workload_name=workload,
        top=50,
        evidence_category=category,
        limitation="Requires applicable Defender entitlement and available telemetry. Commercial global endpoint.",
    )


REGISTRY = {
    Domain.SERVICE_ENTITLEMENTS: entra(
        "subscribedSkus",
        "LicenseAssignment.Read.All",
        "skuId skuPartNumber capabilityStatus appliesTo servicePlans",
        select="skuId skuPartNumber capabilityStatus appliesTo servicePlans",
        workload_name="Microsoft 365 Licensing",
        evidence_category="subscribed_service_entitlement",
        limitation="Tenant subscription and service plan states as reported by Graph. User assignment, service access and effective enforcement require separate evidence.",
    ),
    Domain.SHAREPOINT_SETTINGS: entra(
        "admin/sharepoint/settings",
        "SharePointTenantSettings.Read.All",
        "sharingCapability sharingDomainRestrictionMode sharingAllowedDomainList sharingBlockedDomainList "
        "isLegacyAuthProtocolsEnabled isRequireAcceptingUserToMatchInvitedUserEnabled "
        "isResharingByExternalUsersEnabled idleSessionSignOut "
        "isUnmanagedSyncAppForTenantRestricted allowedDomainGuidsForSyncApp "
        "isSiteCreationEnabled deletedUserPersonalSiteRetentionPeriodInDays",
        mode="singleton",
        workload_name="SharePoint Online and OneDrive",
        limitation="Tenant configuration only. Requires a provisioned SharePoint Online service. Per-site settings, actual sharing and runtime enforcement are outside this evidence.",
    ),
    Domain.ENDPOINT_MACHINES: endpoint(
        "machines",
        "Machine.Read.All",
        "aadDeviceId osPlatform osBuild version osArchitecture healthStatus onboardingStatus "
        "riskScore exposureLevel firstSeen lastSeen rbacGroupId isAadJoined deviceValue",
        "sensor_reported",
    ),
    Domain.VULNERABILITIES: endpoint(
        "vulnerabilities",
        "Vulnerability.Read.All",
        "name severity cvssV3 cvssVector epss exposedMachines publishedOn updatedOn firstDetected "
        "publicExploit exploitVerified exploitInKit cveSupportability status",
        "exposure_reported",
        vulnerability_management=True,
    ),
    Domain.VULNERABILITY_DETAIL: Collector(
        "/api/vulnerabilities/{object}",
        "Vulnerability.Read.All",
        "name severity cvssV3 cvssVector epss exposedMachines publishedOn updatedOn firstDetected "
        "publicExploit exploitVerified exploitInKit cveSupportability status",
        mode="object",
        object_requires_uuid=False,
        provider=Provider.ENDPOINT,
        workload_name="Defender Vulnerability Management",
        evidence_category="exposure_reported",
        limitation="Targeted vulnerability metadata for a documented CVE identifier.",
    ),
    Domain.DEVICE_VULNERABILITIES: endpoint(
        "vulnerabilities/machinesVulnerabilities",
        "Vulnerability.Read.All",
        "machineId cveId fixingKbId productName productVendor productVersion severity",
        "device_exposure_reported",
        vulnerability_management=True,
    ),
    Domain.SOFTWARE: endpoint(
        "Software",
        "Software.Read.All",
        "name vendor weaknesses exposedMachines impactScore publicExploit activeAlert",
        "software_inventory",
        vulnerability_management=True,
    ),
    Domain.RECOMMENDATIONS: endpoint(
        "recommendations",
        "SecurityRecommendation.Read.All",
        "recommendationName productName vendor recommendationCategory subCategory recommendedVersion severityScore "
        "remediationType status totalMachineCount exposedMachinesCount configScoreImpact exposureImpact",
        "provider_recommendation",
        vulnerability_management=True,
    ),
    Domain.HUNTING_SENSORS: entra(
        "security/runHuntingQuery",
        "ThreatHunting.Read.All",
        "Timestamp AadDeviceId OSPlatform OSBuild OnboardingStatus SensorHealthState",
        workload_name="Defender XDR",
        evidence_category="sensor_telemetry",
        limitation="Fixed DeviceInfo template v1, seven days, at most 50 rows. Requires Defender hunting and DeviceInfo telemetry.",
    ),
    Domain.INCIDENTS: entra(
        "security/incidents",
        "SecurityIncident.Read.All",
        "status severity classification determination createdDateTime lastUpdateDateTime isAssigned",
        workload_name="Defender XDR",
        evidence_category="incident_reported",
        top=10,
        recent_days=7,
        limitation="Requires Defender XDR entitlement and available incidents in the seven-day collection window.",
    ),
    Domain.ALERTS: entra(
        "security/alerts_v2",
        "SecurityAlert.Read.All",
        "incidentId serviceSource detectionSource severity category status classification determination "
        "createdDateTime lastUpdateDateTime resolvedDateTime firstActivityDateTime lastActivityDateTime mitreTechniques",
        workload_name="Defender XDR",
        evidence_category="alert_reported",
        top=10,
        recent_days=7,
        limitation="Requires applicable Defender workload entitlement. Raw alert artefacts are excluded.",
    ),
    Domain.ANTIVIRUS_HEALTH: endpoint(
        "deviceavinfo",
        "Machine.Read.All",
        "machineId osPlatform osVersion avMode avSignatureVersion avEngineVersion avPlatformVersion "
        "lastSeenTime quickScanResult quickScanTime fullScanResult fullScanTime "
        "avIsSignatureUpToDate avIsEngineUpToDate avIsPlatformUpToDate",
        "antivirus_health_reported",
    ),
    Domain.SECURE_SCORE_DETAIL: entra(
        "security/secureScores/{object}",
        "SecurityEvents.Read.All",
        "createdDateTime currentScore maxScore enabledServices controlScores",
        mode="object",
        object_requires_uuid=False,
        workload_name="Microsoft Secure Score",
        evidence_category="provider_score",
        limitation="Use the exact score identifier from the history collector.",
    ),
    Domain.SECURE_SCORES: entra(
        "security/secureScores",
        "SecurityEvents.Read.All",
        "createdDateTime currentScore maxScore enabledServices controlScores",
        workload_name="Microsoft Secure Score",
        evidence_category="provider_score",
        top=5,
        limitation="Provider scores depend on applicable service coverage and scoring methodology.",
    ),
    Domain.SECURE_SCORE_PROFILES: entra(
        "security/secureScoreControlProfiles",
        "SecurityEvents.Read.All",
        "title actionType controlCategory service maxScore rank deprecated lastModifiedDateTime remediation",
        workload_name="Microsoft Secure Score",
        evidence_category="provider_score_definition",
        top=20,
        limitation="Profiles describe Microsoft scoring controls and can change independently of tenant configuration.",
    ),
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
        RESOURCE_FIELDS,
        mode="object",
        select=RESOURCE_FIELDS,
    ),
    Domain.RESOURCE_BY_APP: entra(
        "servicePrincipals(appId='{object}')",
        APP,
        RESOURCE_FIELDS,
        mode="object",
        select=RESOURCE_FIELDS,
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
        ROLE_DEFINITION_FIELDS,
    ),
    Domain.ROLE_DEFINITION: entra(
        DIRECTORY_ROLES + "roleDefinitions/{object}",
        ROLE,
        ROLE_DEFINITION_FIELDS,
        mode="object",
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
    Domain.DEVICE_CONFIGURATION: intune(
        "deviceConfigurations",
        INTUNE_METADATA
        + " defenderRequireRealTimeMonitoring defenderRequireBehaviorMonitoring "
        "defenderRequireCloudProtection defenderPotentiallyUnwantedAppAction defenderFilesAndFoldersToExclude "
        "defenderProcessesToExclude defenderFileExtensionsToExclude firewallBlockStatefulFTP "
        "encryptionRequireDeviceEncryption qualityUpdatesDeferralPeriodInDays featureUpdatesDeferralPeriodInDays "
        "qualityUpdatesPaused featureUpdatesPaused",
    ),
    Domain.DEVICE_COMPLIANCE: intune(
        "deviceCompliancePolicies",
        INTUNE_METADATA + " passwordRequired passwordMinimumLength "
        "passwordRequiredType osMinimumVersion osMaximumVersion storageRequireEncryption bitLockerEnabled "
        "secureBootEnabled codeIntegrityEnabled activeFirewallRequired antivirusRequired antiSpywareRequired "
        "defenderEnabled deviceThreatProtectionEnabled deviceThreatProtectionRequiredSecurityLevel "
        "securityBlockJailbrokenDevicesRequired securityBlockRootedDevices",
    ),
    Domain.CATALOG_POLICIES: intune(
        "configurationPolicies",
        "name platforms technologies createdDateTime lastModifiedDateTime "
        "settingCount roleScopeTagIds templateReference isAssigned",
        beta=True,
    ),
    Domain.CATALOG_SETTING: intune(
        "configurationPolicies/{parent}/settings/{object}",
        "settingInstance",
        beta=True,
        mode="object",
        object_requires_uuid=False,
    ),
    Domain.CATALOG_DEFINITION: intune(
        "configurationSettings/{object}",
        "@odata.type name displayName description version "
        "applicability baseUri offsetUri defaultOptionId options",
        beta=True,
        mode="object",
        object_requires_uuid=False,
        evidence_category="setting_definition",
    ),
    Domain.CATALOG_SETTINGS: intune(
        "configurationPolicies/{parent}/settings",
        "settingInstance",
        beta=True,
    ),
    Domain.CATALOG_ASSIGNMENTS: intune(
        "configurationPolicies/{parent}/assignments",
        "assignmentTarget target",
        beta=True,
        evidence_category="assigned",
    ),
    Domain.CONFIG_ASSIGNMENTS: intune(
        "deviceConfigurations/{parent}/assignments",
        "target",
        evidence_category="assigned",
    ),
    Domain.COMPLIANCE_ASSIGNMENTS: intune(
        "deviceCompliancePolicies/{parent}/assignments",
        "target",
        evidence_category="assigned",
    ),
    Domain.CONFIG_SETTING_STATUS: intune(
        "deviceConfigurations/{parent}/deviceSettingStateSummaries",
        "settingName compliantDeviceCount nonCompliantDeviceCount conflictDeviceCount errorDeviceCount notApplicableDeviceCount",
        evidence_category="deployment_reported",
    ),
    Domain.COMPLIANCE_SETTING_STATUS: intune(
        "deviceCompliancePolicies/{parent}/deviceSettingStateSummaries",
        "settingName compliantDeviceCount nonCompliantDeviceCount conflictDeviceCount errorDeviceCount notApplicableDeviceCount",
        evidence_category="compliance_measured",
    ),
    Domain.CONFIG_STATUS: intune(
        "deviceConfigurations/{parent}/deviceStatuses",
        "status lastReportedDateTime",
        evidence_category="deployment_reported",
    ),
    Domain.COMPLIANCE_STATUS: intune(
        "deviceCompliancePolicies/{parent}/deviceStatuses",
        "status lastReportedDateTime",
        evidence_category="compliance_measured",
    ),
    Domain.ASSIGNMENT_FILTERS: intune(
        "assignmentFilters",
        "displayName platform rule roleScopeTags assignmentFilterManagementType "
        "createdDateTime lastModifiedDateTime",
        beta=True,
    ),
    Domain.ENTRA_DEVICES: entra(
        "devices",
        "Device.Read.All",
        "deviceId operatingSystem operatingSystemVersion trustType "
        "accountEnabled isManaged isCompliant approximateLastSignInDateTime",
        select="deviceId operatingSystem operatingSystemVersion trustType accountEnabled "
        "isManaged isCompliant approximateLastSignInDateTime",
        evidence_category="device_inventory",
    ),
    Domain.MANAGED_DEVICES: intune(
        "managedDevices",
        MANAGED_DEVICE_FIELDS,
        select=MANAGED_DEVICE_FIELDS,
        permission="DeviceManagementManagedDevices.Read.All",
        evidence_category="device_inventory",
    ),
}
