"""Bounded, allowlisted projections of untrusted Microsoft Graph objects."""

import math
import re
import unicodedata

from auditor.registry import Domain

IDENTIFIER = r"^[A-Za-z0-9_-][A-Za-z0-9_.=-]{0,255}$"
MAX_VALUES = 100
MAX_TEXT = 2048
MAX_FIELDS_BYTES = 12_000
MAX_SERVICE_PLANS_PER_SKU = 256

NESTED_FIELDS = {
    "servicePlans": "servicePlanId servicePlanName provisioningStatus appliesTo",
    "idleSessionSignOut": "isEnabled warnAfterInSeconds signOutAfterInSeconds",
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
SETTING_INSTANCE = (
    "@odata.type settingDefinitionId settingInstanceTemplateReference choiceSettingValue simpleSettingValue "
    "choiceSettingCollectionValue simpleSettingCollectionValue groupSettingCollectionValue groupSettingValue"
)
SETTING_VALUE = "@odata.type value children settingValueTemplateReference"
NESTED_FIELDS.update(
    {
        "settingInstance": SETTING_INSTANCE,
        "children": SETTING_INSTANCE,
        "choiceSettingValue": SETTING_VALUE,
        "choiceSettingCollectionValue": SETTING_VALUE,
        "simpleSettingValue": SETTING_VALUE,
        "simpleSettingCollectionValue": SETTING_VALUE,
        "groupSettingCollectionValue": SETTING_VALUE,
        "groupSettingValue": SETTING_VALUE,
        "settingInstanceTemplateReference": "@odata.type settingInstanceTemplateId",
        "settingValueTemplateReference": "@odata.type settingValueTemplateId useTemplateDefault",
        "templateReference": "templateId templateFamily templateDisplayName templateDisplayVersion",
        "applicability": "@odata.type platform deviceMode technologies",
        "options": "@odata.type itemId name displayName description optionValue",
        "optionValue": "@odata.type value",
        "controlScores": "controlName controlCategory score",
        "assignmentTarget": "@odata.type groupId collectionId deviceAndAppManagementAssignmentFilterType deviceAndAppManagementAssignmentFilterId",
    }
)
for key in (
    "b2bCollaborationInbound",
    "b2bCollaborationOutbound",
    "b2bDirectConnectInbound",
    "b2bDirectConnectOutbound",
):
    NESTED_FIELDS[key] = "usersAndGroups applications"


def project(item, fields, truncated, redacted, path=(), control_limit=100):
    parent = path[-1] if path else ""
    result = {}
    for key in fields.split():
        if key not in item:
            continue
        nested = NESTED_FIELDS.get(key, "")
        if key == "applications" and parent != "conditions":
            nested = "accessType targets"
        if (
            key == "target"
            and parent == ""
            and (isinstance(item[key], dict) and "@odata.type" in item[key])
        ):
            nested = NESTED_FIELDS["assignmentTarget"]
        if key == "value" and (
            parent
            in {
                "simpleSettingValue",
                "simpleSettingCollectionValue",
                "optionValue",
                "defaultValue",
                "defaultSettingValue",
            }
            and (
                not isinstance(item[key], (bool, int, float, type(None)))
                or "secret" in str(item.get("@odata.type", "")).lower()
            )
        ):
            redacted.add(path[0])
            continue
        field_truncations = set()
        result[key] = bounded(
            item[key], nested, field_truncations, redacted, (*path, key), control_limit
        )
        if field_truncations:
            truncated.update(field_truncations)
            truncated.add(key)
    return result


def bounded(value, fields, truncated, redacted, path, control_limit):
    key = path[-1]
    if isinstance(value, dict):
        if not fields or len(path) >= 24:
            truncated.add(key)
            return None
        if key in SETTING_INSTANCE.split() or key == "settingInstance":
            allowed = set(fields.split())
            if any(
                name not in allowed and data is not None for name, data in value.items()
            ):
                truncated.add(key)
        return project(value, fields, truncated, redacted, path, control_limit)
    if isinstance(value, list):
        limit = {
            "controlScores": control_limit,
            "servicePlans": MAX_SERVICE_PLANS_PER_SKU,
            "appRoles": 1000,
            "oauth2PermissionScopes": 1000,
        }.get(key, MAX_VALUES)
        if len(value) > limit or any(
            isinstance(element, list) for element in value[:limit]
        ):
            truncated.add(key)
        return [
            bounded(element, fields, truncated, redacted, path, control_limit)
            for element in value[:limit]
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
    if isinstance(value, float) and not math.isfinite(value):
        truncated.add(key)
        return None
    return value


def configured(domain, item, fields, *, redacted=None):
    truncated = set()
    if redacted is None:
        redacted = set()
    result = project(
        item,
        fields,
        truncated,
        redacted,
        control_limit=500
        if domain in (Domain.SECURE_SCORE_DETAIL, Domain.SECURE_SCORES)
        else MAX_VALUES,
    )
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
