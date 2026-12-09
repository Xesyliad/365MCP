"""Bounded, allowlisted projections of untrusted Microsoft Graph objects."""

import re
import unicodedata

from auditor.registry import Domain

IDENTIFIER = r"^[A-Za-z0-9_-][A-Za-z0-9_.=-]{0,255}$"
MAX_VALUES = 100
MAX_TEXT = 2048
MAX_FIELDS_BYTES = 12_000

NESTED_FIELDS = {
    "conditions": "users applications userRiskLevels signInRiskLevels servicePrincipalRiskLevels platforms locations devices clientAppTypes authenticationFlows clientApplications insiderRisk",
    "users": "includeUsers excludeUsers includeGroups excludeGroups includeRoles excludeRoles includeGuestsOrExternalUsers excludeGuestsOrExternalUsers",
    "includeGuestsOrExternalUsers": "guestOrExternalUserTypes externalTenants",
    "excludeGuestsOrExternalUsers": "guestOrExternalUserTypes externalTenants",
    "externalTenants": "@odata.type membershipKind members",
    "applications": "includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter",
    "clientApplications": "includeServicePrincipals excludeServicePrincipals servicePrincipalFilter",
    "platforms": "includePlatforms excludePlatforms",
    "locations": "includeLocations excludeLocations",
    "devices": "deviceFilter includeDeviceStates excludeDeviceStates",
    "deviceFilter": "mode rule",
    "applicationFilter": "mode rule",
    "servicePrincipalFilter": "mode rule",
    "authenticationFlows": "transferMethods",
    "grantControls": "operator builtInControls customAuthenticationFactors termsOfUse authenticationStrength",
    "authenticationStrength": "id displayName policyType requirementsSatisfied allowedCombinations",
    "sessionControls": "applicationEnforcedRestrictions cloudAppSecurity signInFrequency persistentBrowser continuousAccessEvaluation disableResilienceDefaults secureSignInSession",
    "applicationEnforcedRestrictions": "isEnabled",
    "cloudAppSecurity": "isEnabled cloudAppSecurityType",
    "signInFrequency": "isEnabled value type authenticationType frequencyInterval",
    "persistentBrowser": "isEnabled mode",
    "continuousAccessEvaluation": "mode",
    "secureSignInSession": "isEnabled",
    "ipRanges": "@odata.type cidrAddress",
    "verifiedPublisher": "displayName verifiedPublisherId addedDateTime",
    "appRoles": "id value displayName allowedMemberTypes isEnabled",
    "oauth2PermissionScopes": "id value type isEnabled",
    "requiredResourceAccess": "resourceAppId resourceAccess",
    "resourceAccess": "id type",
    "keyCredentials": "keyId displayName type usage startDateTime endDateTime",
    "passwordCredentials": "keyId displayName startDateTime endDateTime",
    "defaultUserRolePermissions": "allowedToCreateApps allowedToCreateSecurityGroups allowedToCreateTenants allowedToReadBitlockerKeysForOwnedDevice allowedToReadOtherUsers permissionGrantPoliciesAssigned",
    "reviewers": "query queryType queryRoot",
    "registrationEnforcement": "authenticationMethodsRegistrationCampaign",
    "authenticationMethodsRegistrationCampaign": "state snoozeDurationInDays enforceRegistrationAfterAllowedSnoozes includeTargets excludeTargets",
    "includeTargets": "id targetType isRegistrationRequired authenticationMode targetedAuthenticationMethod",
    "excludeTargets": "id targetType",
    "keyRestrictions": "isEnforced enforcementType aaGuids",
    "featureSettings": "displayAppInformationRequired displayLocationInformationRequired numberMatchingRequired companionAppAllowed",
    "displayAppInformationRequired": "state includeTarget excludeTarget",
    "displayLocationInformationRequired": "state includeTarget excludeTarget",
    "numberMatchingRequired": "state includeTarget excludeTarget",
    "companionAppAllowed": "state includeTarget excludeTarget",
    "includeTarget": "id targetType",
    "excludeTarget": "id targetType",
    "scheduleInfo": "startDateTime expiration recurrence",
    "expiration": "type endDateTime duration",
    "recurrence": "pattern range",
    "pattern": "type interval month dayOfMonth daysOfWeek firstDayOfWeek index",
    "range": "type startDate endDate recurrenceTimeZone numberOfOccurrences",
    "target": "caller operations level inheritableSettings enforcedSettings",
    "setting": "isApprovalRequired isApprovalRequiredForExtension isRequestorJustificationRequired approvalMode approvalStages",
    "approvalStages": "approvalStageTimeOutInDays isApproverJustificationRequired escalationTimeInMinutes isEscalationEnabled primaryApprovers escalationApprovers",
    "primaryApprovers": "@odata.type id userId groupId isBackup",
    "escalationApprovers": "@odata.type id userId groupId isBackup",
    "includes": "id permissionClassification permissionType resourceApplication permissions clientApplicationIds clientApplicationTenantIds clientApplicationPublisherIds clientApplicationsFromVerifiedPublisherOnly",
    "excludes": "id permissionClassification permissionType resourceApplication permissions clientApplicationIds clientApplicationTenantIds clientApplicationPublisherIds clientApplicationsFromVerifiedPublisherOnly",
    "inboundTrust": "isMfaAccepted isCompliantDeviceAccepted isHybridAzureADJoinedDeviceAccepted",
    "automaticUserConsentSettings": "inboundAllowed outboundAllowed",
    "tenantRestrictions": "usersAndGroups applications",
    "usersAndGroups": "accessType targets",
    "targets": "target targetType",
}
for key in (
    "b2bCollaborationInbound",
    "b2bCollaborationOutbound",
    "b2bDirectConnectInbound",
    "b2bDirectConnectOutbound",
):
    NESTED_FIELDS[key] = "usersAndGroups applications"


def project(item, fields, truncated, parent=""):
    result = {}
    for key in fields.split():
        if key not in item:
            continue
        nested = NESTED_FIELDS.get(key, "")
        if key == "applications" and parent != "conditions":
            nested = "accessType targets"
        result[key] = bounded(item[key], nested, truncated, key)
    return result


def bounded(value, fields, truncated, key):
    if isinstance(value, dict):
        if not fields:
            truncated.add(key)
            return None
        return project(value, fields, truncated, key)
    if isinstance(value, list):
        if len(value) > MAX_VALUES or any(
            isinstance(element, list) for element in value[:MAX_VALUES]
        ):
            truncated.add(key)
        return [
            bounded(element, fields, truncated, key)
            for element in value[:MAX_VALUES]
            if not isinstance(element, list)
        ]
    if isinstance(value, str):
        if len(value) > MAX_TEXT:
            truncated.add(key)
        return "".join(
            char
            for char in value[:MAX_TEXT]
            if unicodedata.category(char) not in {"Cc", "Cf", "Cs"}
        )
    if isinstance(value, float):
        truncated.add(key)
        return None
    return value


def configured(domain, item, fields):
    truncated = set()
    result = project(item, fields, truncated)
    if domain is Domain.CONDITIONAL_ACCESS:
        grants = result.get("grantControls")
        if isinstance(grants, dict) and isinstance(grants.get("builtInControls"), list):
            result["builtInControls"] = grants["builtInControls"]
        conditions = result.get("conditions")
        users = conditions.get("users") if isinstance(conditions, dict) else None
        if isinstance(users, dict):
            for key in (
                "includeGroups",
                "excludeGroups",
                "includeRoles",
                "excludeRoles",
            ):
                values = users.get(key)
                if isinstance(values, list):
                    result[key] = [
                        value
                        for value in values
                        if isinstance(value, str) and re.fullmatch(IDENTIFIER, value)
                    ]
    return result, truncated
