"""Bounded application-token and provider readiness checks after a verified grant."""

import asyncio
import base64
import json
import random
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from auditor.config import DirectSession
from auditor.graph import Graph
from auditor.planning import RESOURCE_IDS
from auditor.registry import REGISTRY, Domain, Provider

TIMESTAMP_TOLERANCE_SECONDS = 330
READINESS_SECONDS = 90
BACKOFF = (1, 2, 4, 8, 16, 30)
TEMPORARY_TOKEN_ERRORS = {"temporarily_unavailable", "server_error", "invalid_client"}
AMBIGUOUS_DENIALS = {
    "",
    "accessdenied",
    "authorization_requestdenied",
    "forbidden",
    "access_denied",
}


class TokenTimingSession(DirectSession):
    """Capture only timestamps from a direct Entra token POST."""

    last_exchange = None

    def request(self, method, url, **kwargs):
        started = time.time()
        response = super().request(method, url, **kwargs)
        if method.upper() == "POST" and urlsplit(url).path.endswith(
            "/oauth2/v2.0/token"
        ):
            completed = time.time()
            try:
                server_clock = parsedate_to_datetime(
                    response.headers.get("Date", "")
                ).timestamp()
            except (ValueError, OverflowError, TypeError):
                server_clock = None
            self.last_exchange = {
                "broker_request_started_unix": started,
                "broker_response_received_unix": round(completed, 3),
                "entra_response_date_unix": server_clock,
                "entra_date_minus_broker_midpoint_seconds": (
                    round(server_clock - (started + completed) / 2, 3)
                    if server_clock is not None
                    else None
                ),
            }
        return response


class ReadinessError(ValueError):
    def __init__(self, reason, *, retryable=False, **details):
        super().__init__(reason)
        self.details = {"reason": reason, "retryable": retryable, **details}


def application_token(
    token, tenant, record, provider, expected_roles, *, acquisition=None
):
    """Check claims on tokens obtained directly from MSAL; the resource authorizes use."""
    try:
        if len(token) > 32_768:
            raise ValueError
        pieces = token.split(".")
        if len(pieces) != 3:
            raise ValueError
        payload = pieces[1]
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
        if not isinstance(claims, dict):
            raise TypeError
    except (AttributeError, TypeError, ValueError, RecursionError):
        raise ReadinessError("token_claims_unavailable") from None

    tenant_id = str(tenant)
    audience = claims.get("aud")
    app_id = record["app_client_id"]
    issuers = {
        f"https://sts.windows.net/{tenant_id}/",
        f"https://login.microsoftonline.com/{tenant_id}/v2.0",
    }
    if (
        claims.get("tid") != tenant_id
        or not isinstance(claims.get("iss"), str)
        or claims["iss"] not in issuers
        or not isinstance(audience, str)
        or audience.rstrip("/") not in {provider.audience, RESOURCE_IDS[provider]}
        or claims.get("appid", claims.get("azp")) != app_id
        or ("azp" in claims and claims["azp"] != app_id)
        or ("appid" in claims and claims["appid"] != app_id)
        or (record.get("principal_id") and claims.get("oid") != record["principal_id"])
        or "scp" in claims
    ):
        raise ReadinessError("token_identity_or_audience_mismatch")
    expiration, issued = claims.get("exp"), claims.get("iat")
    broker_now = time.time()
    created = datetime.fromisoformat(record["created_at"]).timestamp()

    def timestamp(name):
        value = claims.get(name)
        return value if type(value) is int and 0 <= value <= 253402300799 else None

    nbf = timestamp("nbf")
    request_started = (acquisition or {}).get("broker_request_started_unix")
    freshness_reference = (
        max(created, request_started) if request_started is not None else created
    )
    timestamps = {
        "application_creation_reference_unix": created,
        "timestamp_freshness_reference_unix": freshness_reference,
        "timestamp_tolerance_seconds": TIMESTAMP_TOLERANCE_SECONDS,
        "timestamp_tolerance_applied": type(issued) is int
        and (
            freshness_reference - TIMESTAMP_TOLERANCE_SECONDS
            <= issued
            < freshness_reference
        ),
        "token_iat_unix": timestamp("iat"),
        "token_nbf_unix": timestamp("nbf"),
        "token_exp_unix": timestamp("exp"),
        "broker_validation_unix": round(broker_now, 3),
        "iat_minus_application_creation_seconds": timestamp("iat") - created
        if timestamp("iat") is not None
        else None,
        "iat_minus_broker_validation_seconds": round(timestamp("iat") - broker_now, 3)
        if timestamp("iat") is not None
        else None,
    } | (acquisition or {})
    if (
        type(expiration) is not int
        or type(issued) is not int
        or expiration <= broker_now
        or expiration <= issued
        or issued > broker_now + 5
        or ("nbf" in claims and (nbf is None or nbf > broker_now or nbf >= expiration))
    ):
        raise ReadinessError("token_expired_or_invalid", token_timing=timestamps)
    if issued < freshness_reference - TIMESTAMP_TOLERANCE_SECONDS:
        raise ReadinessError(
            "token_timestamp_outside_tolerance",
            retryable=True,
            token_timing=timestamps,
        )
    raw_roles = claims.get("roles", [])
    if not isinstance(raw_roles, list) or not all(
        isinstance(role, str) for role in raw_roles
    ):
        raise ReadinessError("invalid_role_claims")
    roles = set(raw_roles)
    if roles - expected_roles:
        raise ReadinessError("unexpected_token_roles", token_timing=timestamps)
    if expected_roles - roles:
        raise ReadinessError(
            "expected_token_roles_missing", retryable=True, token_timing=timestamps
        )
    return timestamps


async def probe_domain(tenant, domain, token):
    graph = Graph(lambda: token, endpoint_token=lambda: token)
    return await graph.collect(tenant, domain, 1, None, deadline_seconds=5)


async def wait_for_readiness(
    tenant,
    record,
    permissions,
    create_client,
    active,
    publish,
    *,
    probe=probe_domain,
    delays=BACKOFF,
    deadline=None,
):
    if deadline is None:
        deadline = time.monotonic() + READINESS_SECONDS
    history = []
    last_retry = None
    created = datetime.fromisoformat(record["created_at"]).timestamp()

    def record_event(event):
        history.append(event)
        publish(event | {"attempt_history": list(history)})

    def check_active():
        if not active():
            raise ReadinessError("audit_session_ended")
        if time.monotonic() >= deadline:
            raise ReadinessError("permission_readiness_deadline")

    for index in range(len(delays) + 1):
        attempt = index + 1
        context = {
            "attempt": attempt,
            "elapsed_since_provisioning_seconds": round(time.time() - created, 3),
        }
        scope_only = []
        verified_probes = []
        token_timing = {}
        provider = domain = None
        try:
            check_active()
            publish(context | {"state": "checking", "attempt_history": list(history)})
            # A fresh MSAL client with an empty token cache for every attempt.
            audit = create_client()
            for entry in sorted({item["provider"] for item in permissions}):
                provider = Provider(entry)
                domain = None
                required = {
                    item["permission"]
                    for item in permissions
                    if item["provider"] == provider
                }
                transport = getattr(audit, "token_timing_transport", None)
                if transport is not None:
                    transport.last_exchange = None
                response = await asyncio.to_thread(
                    audit.acquire_token_for_client,
                    scopes=[f"{provider.audience}/.default"],
                )
                raw = response.get("access_token")
                if not raw:
                    error = response.get("error")
                    codes = response.get("error_codes", [])
                    # AADSTS700016 can be observed before a new app is visible to the token endpoint.
                    transient = error in TEMPORARY_TOKEN_ERRORS - {
                        "invalid_client"
                    } or (
                        error == "invalid_client"
                        and isinstance(codes, list)
                        and 700016 in codes
                    )
                    raise ReadinessError(
                        "application_token_not_issued", retryable=transient
                    )
                source = response.get("token_source")
                if source not in ("cache", "identity_provider", "broker"):
                    source = None
                exchange = getattr(transport, "last_exchange", None)
                exchange = exchange if isinstance(exchange, dict) else {}
                request_started = exchange.get("broker_request_started_unix")
                roles_verified = record.get("roles_verified_at_unix")
                acquisition = {
                    "msal_token_source": source,
                    "role_assignments_verified_unix": roles_verified,
                } | exchange
                if (
                    source != "identity_provider"
                    or type(request_started) not in (int, float)
                    or type(roles_verified) not in (int, float)
                    or not roles_verified <= request_started <= time.time()
                ):
                    raise ReadinessError(
                        "fresh_post_grant_identity_provider_exchange_required",
                        retryable=True,
                        token_timing=acquisition,
                    )
                timing = application_token(
                    raw, tenant, record, provider, required, acquisition=acquisition
                )
                token_timing[provider] = timing
                for permission in (
                    item for item in permissions if item["provider"] == provider
                ):
                    candidates = sorted(
                        Domain(domain) for domain in permission["domains"]
                    )
                    eligible = [
                        domain
                        for domain in candidates
                        if REGISTRY[domain].mode != "object"
                        and not REGISTRY[domain].parent_filter
                        and "{parent}" not in REGISTRY[domain].path
                        and domain != Domain.HUNTING_SENSORS
                    ]
                    if not eligible:
                        scope_only.extend(candidates)
                        continue
                    domain = eligible[0]
                    check_active()
                    observation = await probe(tenant, domain, raw)
                    if observation.limitation == "permission_or_service_access_denied":
                        code = (observation.upstream_error_code or "").lower()
                        ambiguous = (
                            observation.upstream_http_status == 403
                            and code in AMBIGUOUS_DENIALS
                        )
                        principal_created = record.get("principal_created_at_unix")
                        identity_replication = (
                            provider is Provider.GRAPH
                            and observation.upstream_http_status == 401
                            and code == "authorization_identitynotfound"
                            and record.get("state") == "checking_permissions"
                            and bool(record.get("principal_id"))
                            and type(principal_created) in (int, float)
                            and 0
                            <= time.time() - principal_created
                            <= READINESS_SECONDS
                        )
                        raise ReadinessError(
                            "graph_identity_replication_pending"
                            if identity_replication
                            else "provider_access_not_ready"
                            if ambiguous
                            else "permanent_provider_denial",
                            retryable=identity_replication or ambiguous,
                            domain=domain,
                            token_timing=timing,
                            graph_error_code=observation.upstream_error_code,
                            http_status=observation.upstream_http_status,
                            request_ids=[
                                str(value) for value in observation.request_ids
                            ],
                        )
                    if observation.pages_read == 0 or observation.limitation not in {
                        None,
                        "result_limit",
                        "page_limit",
                        "output_size_limit",
                        "projection_truncated",
                    }:
                        raise ReadinessError(
                            "provider_probe_failed",
                            retryable=observation.retryable,
                            domain=domain,
                            token_timing=timing,
                            graph_error_code=observation.upstream_error_code,
                            http_status=observation.upstream_http_status,
                            request_ids=[
                                str(value) for value in observation.request_ids
                            ],
                        )
                    scope_only.extend(
                        candidate for candidate in candidates if candidate != domain
                    )
                    verified_probes.append(
                        {
                            "domain": domain,
                            "provider": provider,
                            "request_ids": [
                                str(value) for value in observation.request_ids
                            ],
                        }
                    )
            probed_providers = {item["provider"] for item in verified_probes}
            if {item["provider"] for item in permissions} - probed_providers:
                raise ReadinessError(
                    "readiness_probe_unavailable",
                    claims_only_domains=scope_only,
                    token_timing_by_provider=token_timing,
                )
            check_active()
            record_event(
                context
                | {
                    "state": "ready",
                    "retry_classification": "none",
                    "last_retry": last_retry,
                    "claims_only_domains": scope_only,
                    "verified_probes": verified_probes,
                    "token_timing_by_provider": token_timing,
                }
            )
            return audit
        except asyncio.CancelledError:
            publish(
                context
                | {
                    "state": "checking",
                    "provider": provider,
                    "domain": domain,
                    "token_timing_by_provider": token_timing,
                    "verified_probes": verified_probes,
                    "elapsed_since_provisioning_seconds": round(
                        time.time() - created, 3
                    ),
                    "attempt_history": list(history),
                }
            )
            raise
        except ReadinessError as error:
            classification = "transient" if error.details["retryable"] else "terminal"
            details = (
                context
                | error.details
                | {
                    "provider": provider,
                    "retry_classification": classification,
                    "elapsed_since_provisioning_seconds": round(
                        time.time() - created, 3
                    ),
                    "token_timing_by_provider": token_timing,
                    "verified_probes": verified_probes,
                }
            )
            retry = error.details["retryable"] and index < len(delays)
            delay = delays[index] * random.uniform(0.8, 1.2) if retry else 0
            deadline_reached = retry and time.monotonic() + delay >= deadline
            if not retry or deadline_reached:
                reason = (
                    "permission_readiness_deadline"
                    if deadline_reached
                    else "readiness_retry_exhausted"
                    if error.details["retryable"]
                    else str(error)
                )
                record_event(
                    details
                    | {
                        "state": "failed",
                        "reason": reason,
                        "last_reason": str(error),
                        "retryable": False,
                    }
                )
                raise ReadinessError(reason) from None
            retry_event = details | {
                "state": "retrying",
                "retry_after_seconds": round(delay, 3),
            }
            last_retry = retry_event
            record_event(retry_event)
            await asyncio.sleep(delay)
