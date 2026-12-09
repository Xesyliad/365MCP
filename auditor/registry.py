from dataclasses import dataclass
from enum import StrEnum


class Domain(StrEnum):
    CONDITIONAL_ACCESS = "entra.conditional_access"
    DEVICE_CONFIGURATION = "intune.device_configuration"
    DEVICE_COMPLIANCE = "intune.device_compliance"


@dataclass(frozen=True)
class Collector:
    workload: str
    path: str
    permission: str


REGISTRY = {
    Domain.CONDITIONAL_ACCESS: Collector(
        "Entra ID",
        "/v1.0/identity/conditionalAccess/policies",
        "Policy.Read.All",
    ),
    Domain.DEVICE_CONFIGURATION: Collector(
        "Intune",
        "/v1.0/deviceManagement/deviceConfigurations",
        "DeviceManagementConfiguration.Read.All",
    ),
    Domain.DEVICE_COMPLIANCE: Collector(
        "Intune",
        "/v1.0/deviceManagement/deviceCompliancePolicies",
        "DeviceManagementConfiguration.Read.All",
    ),
}
