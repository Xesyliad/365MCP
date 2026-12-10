"""Tenant-limited Exchange delegated authorization checks and private worker client."""

import base64
import json
import time
from uuid import UUID

import httpx

from auditor.exchange_pilot import EXCHANGE_RESOURCE

TEST_TENANT = UUID("4af80bf5-210e-4028-b4ad-177751047147")
DELEGATED_SCOPE = "Exchange.Manage"
SCOPE = f"https://outlook.office365.com/{DELEGATED_SCOPE}"
AUDIENCES = {
    "https://outlook.office365.com",
    "https://outlook.office.com",
    str(EXCHANGE_RESOURCE),
}
CONSENT_REQUIREMENTS = {
    "api": "Office 365 Exchange Online",
    "resource_application_id": str(EXCHANGE_RESOURCE),
    "type": "delegated",
    "permission": DELEGATED_SCOPE,
    "configured_role_required": "Existing Exchange RBAC for the requested read-only discovery commands",
    "consent_changes_performed": False,
}


def verify_delegated_token(token, tenant, operator, client_id):
    """Sanity-check claims on the directly acquired token; Exchange validates it."""
    try:
        if len(token) > 32768:
            return False
        _, segment, _ = token.split(".")
        claims = json.loads(
            base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        )
        return (
            isinstance(claims, dict)
            and claims.get("tid") == str(tenant)
            and claims.get("oid") == operator
            and claims.get("iss")
            in {
                f"https://sts.windows.net/{tenant}/",
                f"https://login.microsoftonline.com/{tenant}/v2.0",
            }
            and claims.get("aud") in AUDIENCES
            and any(claims.get(key) == str(client_id) for key in ("appid", "azp"))
            and all(
                claims[key] == str(client_id)
                for key in ("appid", "azp")
                if key in claims
            )
            and type(claims.get("exp")) is int
            and claims["exp"] > time.time()
            and type(claims.get("nbf", 0)) is int
            and claims.get("nbf", 0) <= time.time()
            and claims.get("scp", "").split() == [DELEGATED_SCOPE]
            and claims.get("idtyp") != "app"
        )
    except (AttributeError, TypeError, ValueError, RecursionError):
        return False


async def run_worker(internal_key, tenant, upn, token, role_group_id):
    async with (
        httpx.AsyncClient(
            trust_env=False, follow_redirects=False, timeout=40
        ) as client,
        client.stream(
            "POST",
            "http://exchange-preflight:8080/preflight",
            headers={"Authorization": f"Bearer {internal_key}"},
            json={
                "tenant_id": str(tenant),
                "upn": upn,
                "access_token": token,
                "role_group_id": role_group_id,
            },
        ) as response,
    ):
        response.raise_for_status()
        payload = bytearray()
        async for chunk in response.aiter_bytes():
            payload.extend(chunk)
            if len(payload) > 128 * 1024:
                raise ValueError("Exchange preflight evidence exceeds limit")
    evidence = json.loads(payload)
    if not isinstance(evidence, dict) or evidence.get("tenant_id") != str(tenant):
        raise ValueError("Exchange worker tenant mismatch")
    return evidence
