"""Isolated, tenant-bound Microsoft sign-in broker."""

import asyncio
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
import msal
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from starlette.routing import Route

from auditor.build_info import build_revision
from auditor.config import DirectSession
from auditor.exchange_pilot import verified_cleanup
from auditor.exchange_preflight import (
    CONSENT_REQUIREMENTS,
    TEST_TENANT,
    verify_delegated_token,
)
from auditor.exchange_preflight import (
    SCOPE as EXCHANGE_SCOPE,
)
from auditor.exchange_preflight import (
    run_worker as run_exchange_worker,
)
from auditor.profiles import profile_domains
from auditor.provisioning import ELEVATED_SCOPES, Journal, MicrosoftOperations, plan
from auditor.readiness import (
    READINESS_SECONDS,
    TokenTimingSession,
    application_token,
    wait_for_readiness,
)
from auditor.registry import Provider

TTL = 600
MAX_SESSIONS = 32
COOKIE = "__Secure-365mcp-oauth"
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
MICROSOFT_LOGIN = "login.microsoftonline.com"
LOG = logging.getLogger("uvicorn.error")


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    client_id: UUID
    home_tenant_id: UUID
    redirect_uri: str

    @field_validator("redirect_uri")
    @classmethod
    def verify_redirect(cls, value):
        url = urlsplit(value)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.path != "/oauth/callback"
            or url.query
            or url.fragment
            or url.port not in (None, 443)
        ):
            raise ValueError("Expected an exact HTTPS OAuth callback")
        return value


@dataclass
class Session:
    tenant: UUID
    launch: str | None
    expires: float
    status: str = "awaiting_browser"
    browser: str | None = None
    flow: dict | None = None
    purpose: str = "identity"
    operator: str | None = None
    verified_identity: dict[str, str] | None = None
    permissions: list | None = None
    admin_token: str | None = None
    client: object | None = None
    credential_expires_at: str | None = None
    readiness: dict | None = None
    preflight: dict | None = None
    preflight_group: str | None = None
    preflight_silent: bool = False


def create_broker(
    registration: Registration,
    internal_key: str,
    make_client,
    *,
    journal=None,
    make_audit_client=None,
    microsoft=MicrosoftOperations,
    readiness_check=wait_for_readiness,
    exchange_worker=None,
):
    if not re.fullmatch(r"[a-f0-9]{64}", internal_key):
        raise ValueError("Invalid broker control credential")
    sessions: dict[UUID, Session] = {}
    operations = asyncio.Semaphore(2)
    background = set()
    origin = registration.redirect_uri.removesuffix("/oauth/callback")
    expected_host = urlsplit(origin).netloc
    authorization = f"Bearer {internal_key}".encode()

    async def terminate(identifier, session):
        session.client = None
        token, session.admin_token = session.admin_token, None
        record = journal.get(session.tenant, identifier) if journal else None
        if not record:
            session.status = "cancelled"
            return
        if record["state"] == "cleaned":
            session.status = "cleaned"
            return
        session.status = "cleanup_pending"
        if token:

            def cleanup():
                with microsoft(token) as api:
                    return api.cleanup(session.tenant, identifier, journal)

            try:
                if await asyncio.to_thread(cleanup):
                    session.status = "cleaned"
            except (ValueError, OSError, KeyError, httpx.HTTPError):
                pass

    async def expiry_worker():
        while True:
            await asyncio.sleep(5)
            for identifier, session in list(sessions.items()):
                if session.expires <= time.monotonic() and session.status not in {
                    "provisioning",
                    "checking_permissions",
                    "cancellation_requested",
                }:
                    if session.client or session.admin_token:
                        await terminate(identifier, session)
                    sessions.pop(identifier, None)

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(expiry_worker())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    def current():
        now = time.monotonic()
        for identifier, session in list(sessions.items()):
            if (
                session.expires <= now
                and not session.client
                and not session.admin_token
                and session.status
                not in {
                    "provisioning",
                    "checking_permissions",
                    "cancellation_requested",
                }
            ):
                del sessions[identifier]

    def authenticated(request):
        headers = request.headers.getlist("authorization")
        return len(headers) == 1 and hmac.compare_digest(
            headers[0].encode(), authorization
        )

    def result(session, identifier):
        return {
            "session_id": str(identifier),
            "tenant_id": str(session.tenant),
            "state": session.status,
            "expires_in_seconds": max(0, int(session.expires - time.monotonic())),
            "scope": session.purpose,
            "exchange_preflight": session.preflight,
            **(
                {"verified_identity": session.verified_identity}
                if session.status == "identity_verified" and session.verified_identity
                else {}
            ),
            "broker_application_id": str(registration.client_id),
            "live_audit_authorized": session.status == "ready"
            and session.client is not None
            and session.expires > time.monotonic(),
            "approved_domains": sorted(
                {
                    domain
                    for permission in (session.permissions or [])
                    for domain in permission["domains"]
                }
            ),
            "cleanup": cleanup_report(session.tenant, identifier),
            "permission_readiness": session.readiness,
        }

    def cleanup_report(tenant, identifier):
        record = journal.get(tenant, identifier) if journal else None
        if not record:
            return None
        return {
            key: value
            for key, value in record.items()
            if key not in {"operator", "permission_readiness"}
        } | {
            "engineer_reminder": f"Confirm removal of {record['application_name']} and its enterprise application and grants."
        }

    async def build_identity(request: Request):
        if not authenticated(request):
            return JSONResponse(
                {"error": "unauthorized"}, status_code=401, headers=HEADERS
            )
        return JSONResponse({"revision": build_revision()}, headers=HEADERS)

    async def manage(request: Request):
        if not authenticated(request):
            return JSONResponse(
                {"error": "unauthorized"}, status_code=401, headers=HEADERS
            )
        current()
        tenant = request.path_params["tenant"]
        if request.method == "POST" and "session_id" not in request.path_params:
            if len(sessions) >= MAX_SESSIONS:
                return JSONResponse(
                    {"error": "capacity"}, status_code=429, headers=HEADERS
                )
            options = bytearray()
            async for chunk in request.stream():
                options.extend(chunk)
                if len(options) > 1024:
                    return JSONResponse(
                        {"error": "plan_too_large"}, status_code=413, headers=HEADERS
                    )
            permissions = None
            preflight = False
            group = None
            if options:
                try:
                    body = json.loads(options)
                    if not isinstance(body, dict):
                        raise TypeError("Invalid audit scope")
                    if (
                        set(body)
                        in (
                            {"exchange_preflight"},
                            {"exchange_preflight", "role_group_id"},
                        )
                        and body.get("exchange_preflight") is True
                    ):
                        if tenant != TEST_TENANT or exchange_worker is None:
                            return JSONResponse(
                                {"error": "exchange_preflight_unavailable"},
                                status_code=403,
                                headers=HEADERS,
                            )
                        preflight = True
                        if "role_group_id" in body:
                            group = str(UUID(body["role_group_id"]))
                    elif set(body) in ({"audit_profile"}, {"workloads"}):
                        permissions = plan(
                            profile_domains(
                                body.get("audit_profile"), body.get("workloads")
                            )
                        )
                    else:
                        raise ValueError("Invalid audit scope")
                except (ValueError, TypeError, KeyError):
                    return JSONResponse(
                        {"error": "invalid_audit_profile"},
                        status_code=400,
                        headers=HEADERS,
                    )
                if not preflight and not journal:
                    return JSONResponse(
                        {"error": "provisioning_disabled"},
                        status_code=409,
                        headers=HEADERS,
                    )
            identifier = uuid4()
            launch = secrets.token_urlsafe(32)
            session = Session(tenant, launch, time.monotonic() + TTL)
            if preflight:
                session.purpose = "exchange_preflight"
                session.preflight_group = group
                session.preflight = {
                    "state": "identity_required",
                    "requirements": CONSENT_REQUIREMENTS,
                }
            if permissions is not None:
                session.purpose = "provision"
                session.status = "awaiting_approval"
                session.permissions = permissions
            sessions[identifier] = session
            return JSONResponse(
                result(session, identifier)
                | {
                    "permission_plan": permissions,
                    "authorization_url": f"{origin}/oauth/start/{identifier}/{launch}",
                },
                status_code=201,
                headers=HEADERS,
            )
        identifier = request.path_params["session_id"]
        session = sessions.get(identifier)
        record = journal.get(tenant, identifier) if journal else None
        if request.method == "POST":
            if session and session.purpose == "exchange_preflight":
                return JSONResponse(
                    {"error": "exchange_preflight_read_only"},
                    status_code=409,
                    headers=HEADERS,
                )
            action = request.path_params["action"]
            if not journal:
                return JSONResponse(
                    {"error": "provisioning_disabled"}, status_code=409, headers=HEADERS
                )
            if action == "approve":
                if (
                    not session
                    or session.tenant != tenant
                    or session.status != "identity_verified"
                ):
                    return JSONResponse(
                        {"error": "identity_required"}, status_code=409, headers=HEADERS
                    )
                body = bytearray()
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > 4096:
                        return JSONResponse(
                            {"error": "plan_too_large"}, status_code=413
                        )
                try:
                    domains = json.loads(body)["domains"]
                    if not isinstance(domains, list) or not 1 <= len(domains) <= 32:
                        raise ValueError("Invalid domain list")
                    session.permissions = plan(domains)
                except (ValueError, KeyError, TypeError):
                    return JSONResponse(
                        {"error": "invalid_audit_plan"}, status_code=400
                    )
            elif action == "reconcile":
                if (
                    not record
                    or record["state"] != "cleanup_pending"
                    or len(sessions) >= MAX_SESSIONS
                ):
                    return JSONResponse(
                        {"error": "cleanup_unavailable"}, status_code=409
                    )
                exchange = record.get("exchange")
                if exchange is not None and not verified_cleanup(exchange):
                    return JSONResponse(
                        {
                            "error": "exchange_reconciliation_requires_workload_administrator"
                        },
                        status_code=409,
                        headers=HEADERS,
                    )
                session = sessions[identifier] = Session(
                    tenant, None, time.monotonic() + TTL
                )
                session.operator = record["operator"]
            else:
                return JSONResponse({"error": "invalid_action"}, status_code=404)
            session.purpose = "provision" if action == "approve" else "cleanup"
            session.status = "awaiting_approval"
            session.expires = time.monotonic() + TTL
            session.launch = secrets.token_urlsafe(32)
            return JSONResponse(
                result(session, identifier)
                | {
                    "permission_plan": session.permissions,
                    "authorization_url": f"{origin}/oauth/start/{identifier}/{session.launch}",
                },
                headers=HEADERS,
            )
        if session is None or session.tenant != tenant:
            if record and request.method == "GET":
                return JSONResponse(
                    {
                        "session_id": str(identifier),
                        "state": record["state"],
                        "live_audit_authorized": False,
                        "permission_readiness": record.get("permission_readiness"),
                        "cleanup": cleanup_report(tenant, identifier),
                    },
                    headers=HEADERS,
                )
            return JSONResponse(
                {"error": "session_unavailable"}, status_code=404, headers=HEADERS
            )
        if request.method == "DELETE":
            if session.status in {"provisioning", "cancellation_requested"}:
                session.status = "cancellation_requested"
                return JSONResponse(result(session, identifier), headers=HEADERS)
            session.launch = session.browser = session.flow = None
            await terminate(identifier, session)
        return JSONResponse(result(session, identifier), headers=HEADERS)

    async def audit_token(request: Request):
        if not authenticated(request):
            return JSONResponse(
                {"error": "unauthorized"}, status_code=401, headers=HEADERS
            )
        session = sessions.get(request.path_params["session_id"])
        try:
            provider = Provider(request.path_params["provider"])
        except ValueError:
            return JSONResponse({"error": "invalid_provider"}, status_code=404)
        if (
            not session
            or session.tenant != request.path_params["tenant"]
            or session.status != "ready"
            or not session.client
            or session.expires <= time.monotonic()
            or not any(
                provider == item["provider"] for item in session.permissions or []
            )
        ):
            return JSONResponse(
                {"error": "audit_access_denied"}, status_code=403, headers=HEADERS
            )
        try:
            async with operations:
                token = await asyncio.to_thread(
                    session.client.acquire_token_for_client,
                    scopes=[f"{provider.audience}/.default"],
                )
            if (
                session.status != "ready"
                or not session.client
                or session.expires <= time.monotonic()
            ):
                raise ValueError("Audit lease ended")
            record = journal.get(session.tenant, request.path_params["session_id"])
            roles = {
                item["permission"]
                for item in session.permissions
                if item["provider"] == provider
            }
            access_token = token["access_token"]
            application_token(access_token, session.tenant, record, provider, roles)
            return JSONResponse({"access_token": access_token}, headers=HEADERS)
        except (ValueError, KeyError, OSError):
            return JSONResponse(
                {"error": "audit_token_unavailable"}, status_code=503, headers=HEADERS
            )

    def browser_host(request):
        return request.headers.getlist("host") == [expected_host]

    def cookie_name(state):
        return f"{COOKIE}-{hashlib.sha256(state.encode()).hexdigest()[:16]}"

    def browser_event(request, route, status, reason, identifier=None):
        request_id = request.headers.get("x-365mcp-request-id", "")
        LOG.info(
            "oauth_broker route=%s method=%s session=%s status=%s reason=%s request_id=%s",
            route,
            request.method,
            identifier or "-",
            status,
            reason,
            request_id if re.fullmatch(r"[0-9a-f]{32}", request_id) else "-",
        )

    async def start(request: Request):
        identifier = request.path_params["session_id"]
        if not browser_host(request):
            browser_event(request, "launch", 400, "invalid_host", identifier)
            return PlainTextResponse(
                "Invalid callback host.", status_code=400, headers=HEADERS
            )
        current()
        session = sessions.get(request.path_params["session_id"])
        launch = request.path_params["launch"]
        if (
            not session
            or not session.launch
            or not hmac.compare_digest(session.launch.encode(), launch.encode())
        ):
            browser_event(request, "launch", 404, "launch_unavailable", identifier)
            return PlainTextResponse(
                "Sign-in link expired or already used.",
                status_code=404,
                headers=HEADERS,
            )
        if request.method == "HEAD":
            return PlainTextResponse("", headers=HEADERS)
        if request.method == "GET":
            entries = "".join(
                f"<li>{html.escape(str(item['provider']))}: {html.escape(item['permission'])}</li>"
                for item in session.permissions or []
            )
            collector_list = ""
            if session.permissions:
                fields = sorted(
                    {
                        domain
                        for permission in session.permissions
                        for domain in permission["domains"]
                    }
                )
                collector_list = (
                    "<h2>Approved collectors</h2><ul>"
                    + "".join(
                        f"<li>{html.escape(str(domain))}</li>" for domain in fields
                    )
                    + "</ul>"
                )
            purpose = {
                "identity": "Verify your Microsoft identity.",
                "exchange_preflight": "Verify your identity and check existing Exchange authorization for read-only RBAC discovery.",
                "provision": "Approve creation and eventual deletion of one temporary audit application with the listed permissions.",
                "cleanup": "Approve cleanup of the temporary application recorded for this session.",
            }[session.purpose]
            return HTMLResponse(
                f"<h1>365MCP Microsoft sign-in</h1><p>{purpose}</p><ul>{entries}</ul>{collector_list}"
                '<form method="post"><button type="submit">Continue to Microsoft</button></form>',
                headers=HEADERS
                | {
                    "Content-Security-Policy": (
                        f"default-src 'none'; form-action 'self' https://{MICROSOFT_LOGIN}; "
                        "frame-ancestors 'none'; base-uri 'none'"
                    )
                },
            )
        session.status, session.launch = "starting", None

        def initiate():
            return make_client(session.tenant).initiate_auth_code_flow(
                ELEVATED_SCOPES if session.purpose in {"provision", "cleanup"} else [],
                redirect_uri=registration.redirect_uri,
                prompt="login",
                response_mode="query",
            )

        try:
            async with operations:
                flow = await asyncio.to_thread(initiate)
            target = urlsplit(flow["auth_uri"])
            if (
                target.scheme != "https"
                or target.netloc != MICROSOFT_LOGIN
                or target.path != f"/{session.tenant}/oauth2/v2.0/authorize"
            ):
                raise ValueError("Unexpected Microsoft authorization host")
            if session.status != "starting" or session.expires <= time.monotonic():
                browser_event(request, "launch", 404, "session_ended", identifier)
                return PlainTextResponse(
                    "Sign-in session unavailable.", status_code=404, headers=HEADERS
                )
            session.flow = flow
            session.browser = secrets.token_urlsafe(32)
            session.status = "awaiting_microsoft"
            response = RedirectResponse(
                flow["auth_uri"], status_code=303, headers=HEADERS
            )
            response.set_cookie(
                cookie_name(flow["state"]),
                session.browser,
                max_age=TTL,
                secure=True,
                httponly=True,
                samesite="lax",
                path="/oauth/callback",
            )
            browser_event(request, "launch", 303, "microsoft_redirect", identifier)
            return response
        except Exception:  # noqa: BLE001 - protocol errors may contain sensitive values
            if session.status == "starting":
                session.status = "failed"
            browser_event(request, "launch", 502, "oauth_start_failed", identifier)
            return PlainTextResponse(
                "Microsoft sign-in could not be started.",
                status_code=502,
                headers=HEADERS,
            )

    async def callback(request: Request):
        if not browser_host(request) or len(request.scope["query_string"]) > 8192:
            browser_event(request, "callback", 400, "invalid_host_or_query_limit")
            return PlainTextResponse(
                "Invalid OAuth response.", status_code=400, headers=HEADERS
            )
        current()
        params = request.query_params
        if len(params.getlist("state")) != 1 or (
            len(params.getlist("code")) + len(params.getlist("error")) != 1
        ):
            browser_event(request, "callback", 400, "invalid_oauth_parameters")
            return PlainTextResponse(
                "Invalid OAuth response.", status_code=400, headers=HEADERS
            )
        state = params["state"]
        cookie = request.cookies.get(cookie_name(state), "")
        for identifier, session in sessions.items():
            if (
                session.flow
                and hmac.compare_digest(session.flow["state"].encode(), state.encode())
                and session.browser
                and hmac.compare_digest(session.browser.encode(), cookie.encode())
            ):
                break
        else:
            browser_event(request, "callback", 400, "state_or_browser_binding_invalid")
            return PlainTextResponse(
                "Sign-in response expired or invalid.", status_code=400, headers=HEADERS
            )
        flow, session.flow = session.flow, None
        session.status, session.browser = "verifying", None

        delegated_error = None

        def verify():
            nonlocal delegated_error
            if "error" in params:
                return False
            response = make_client(session.tenant).acquire_token_by_auth_code_flow(
                flow,
                {"state": state, "code": params["code"]},
            )
            if session.purpose == "exchange_preflight" and session.preflight_silent:
                codes = response.get("error_codes")
                error = response.get("error")
                if isinstance(codes, list) and 65001 in codes:
                    delegated_error = "consent_required"
                elif isinstance(error, str) and error in {
                    "consent_required",
                    "login_required",
                    "interaction_required",
                    "account_selection_required",
                }:
                    delegated_error = error
            claims = response.get("id_token_claims", {})
            valid = (
                claims.get("tid") == str(session.tenant)
                and claims.get("aud") == str(registration.client_id)
                and claims.get("iss")
                == f"https://login.microsoftonline.com/{session.tenant}/v2.0"
                and bool(claims.get("oid"))
                and (session.operator is None or claims.get("oid") == session.operator)
            )
            if valid and session.purpose == "identity":
                oid = claims["oid"]
                if not isinstance(oid, str) or str(UUID(oid)) != oid:
                    return None
            return (claims, response) if valid else None

        try:
            async with operations:
                verified = await asyncio.to_thread(verify)
        except Exception:  # noqa: BLE001 - never expose authorization payloads
            verified = False
        if session.purpose == "exchange_preflight":

            def preflight_result(outcome, **details):
                session.status = outcome
                session.preflight = {
                    "state": outcome,
                    "requirements": CONSENT_REQUIREMENTS,
                    **details,
                }
                response = PlainTextResponse(
                    "Exchange preflight updated. Return to the audit client for results.",
                    headers=HEADERS,
                )
                response.delete_cookie(
                    cookie_name(state),
                    path="/oauth/callback",
                    secure=True,
                    httponly=True,
                    samesite="lax",
                )
                browser_event(request, "callback", 200, outcome, identifier)
                return response

            if session.status != "verifying" or session.expires <= time.monotonic():
                return PlainTextResponse(
                    "Sign-in session unavailable.", status_code=400, headers=HEADERS
                )
            if session.preflight_silent:
                error = delegated_error or params.get("error")
                if not verified:
                    description = params.get("error_description", "")
                    consent = (
                        error == "consent_required" or "AADSTS65001:" in description
                    )
                    if consent:
                        return preflight_result(
                            "consent_required", silent_authorization="failed"
                        )
                    if error in {
                        "login_required",
                        "interaction_required",
                        "account_selection_required",
                    }:
                        return preflight_result(
                            "interaction_required", silent_authorization="failed"
                        )
                    return preflight_result(
                        "exchange_authorization_failed", silent_authorization="failed"
                    )
                claims, token_result = verified
                token = token_result.get("access_token")
                upn = claims.get("preferred_username")
                if (
                    not isinstance(upn, str)
                    or not re.fullmatch(r"[^\s@]{1,128}@[^\s@]{1,128}", upn)
                    or not verify_delegated_token(
                        token, session.tenant, session.operator, registration.client_id
                    )
                ):
                    return preflight_result(
                        "exchange_token_rejected", silent_authorization="failed"
                    )
                if session.expires - time.monotonic() < 40:
                    return preflight_result(
                        "exchange_preflight_expiring", silent_authorization="verified"
                    )
                reply = preflight_result(
                    "exchange_discovery_running", silent_authorization="verified"
                )

                async def discover():
                    if session.status != "exchange_discovery_running":
                        return
                    details = {}
                    try:
                        async with asyncio.timeout(38):
                            details["evidence"] = await exchange_worker(
                                internal_key,
                                session.tenant,
                                upn,
                                token,
                                session.preflight_group,
                            )
                        outcome = (
                            "exchange_preflight_complete"
                            if details["evidence"].get("status")
                            == "read_only_discovery_observed"
                            else "exchange_discovery_unavailable"
                        )
                    except (TimeoutError, httpx.HTTPError, ValueError, OSError):
                        outcome = "exchange_worker_unavailable"
                    if (
                        session.status == "exchange_discovery_running"
                        and session.expires > time.monotonic()
                    ):
                        session.status = outcome
                        session.preflight = {
                            "state": outcome,
                            "requirements": CONSENT_REQUIREMENTS,
                            "silent_authorization": "verified",
                            **details,
                        }

                task = asyncio.create_task(discover())
                background.add(task)
                task.add_done_callback(background.discard)
                return reply

            if not verified:
                return preflight_result("identity_verification_failed")
            claims, _ = verified
            if not isinstance(claims.get("oid"), str):
                return preflight_result("identity_verification_failed")
            session.operator = claims["oid"]
            try:
                async with operations:
                    continuation = await asyncio.to_thread(
                        lambda: make_client(session.tenant).initiate_auth_code_flow(
                            [EXCHANGE_SCOPE],
                            redirect_uri=registration.redirect_uri,
                            prompt="none",
                            response_mode="query",
                            login_hint=claims.get("preferred_username"),
                        )
                    )
                location = continuation["auth_uri"]
                endpoint = urlsplit(location)
                if (endpoint.scheme, endpoint.netloc, endpoint.path) != (
                    "https",
                    MICROSOFT_LOGIN,
                    f"/{session.tenant}/oauth2/v2.0/authorize",
                ):
                    raise ValueError("Invalid Exchange authorization redirect")
            except Exception:  # noqa: BLE001 - never expose authorization payloads
                return preflight_result("exchange_authorization_failed")
            if session.status != "verifying" or session.expires <= time.monotonic():
                return PlainTextResponse(
                    "Sign-in session unavailable.", status_code=400, headers=HEADERS
                )
            session.preflight_silent = True
            session.flow = continuation
            session.browser = secrets.token_urlsafe(32)
            session.status = "awaiting_exchange_silent"
            session.preflight = {
                "state": session.status,
                "requirements": CONSENT_REQUIREMENTS,
            }
            response = RedirectResponse(location, status_code=303, headers=HEADERS)
            response.delete_cookie(
                cookie_name(state),
                path="/oauth/callback",
                secure=True,
                httponly=True,
                samesite="lax",
            )
            response.set_cookie(
                cookie_name(continuation["state"]),
                session.browser,
                max_age=TTL,
                secure=True,
                httponly=True,
                samesite="lax",
                path="/oauth/callback",
            )
            return response

        if session.status != "verifying" or session.expires <= time.monotonic():
            verified = False
        elif verified:
            claims, token_result = verified
            session.operator = claims["oid"]
            if session.purpose == "identity":
                session.verified_identity = {"oid": claims["oid"], "tid": claims["tid"]}
                session.status = "identity_verified"
            else:
                token = token_result.get("access_token")
                granted = {
                    scope.rsplit("/", 1)[-1]
                    for scope in token_result.get("scope", "").split()
                }
                if not token or not set(ELEVATED_SCOPES).issubset(granted):
                    session.status, verified = "failed", False
                else:
                    session.admin_token = token
                    session.expires = time.monotonic() + max(
                        0, min(int(token_result.get("expires_in", 0)) - 120, 23 * 3600)
                    )
                    if (
                        session.purpose == "cleanup"
                        or session.expires <= time.monotonic()
                    ):
                        await terminate(identifier, session)
                    else:
                        session.status = "provisioning"

                        def provision():
                            with microsoft(token) as api:
                                return api.provision(
                                    session.tenant,
                                    identifier,
                                    session.permissions,
                                    journal,
                                    session.operator,
                                )

                        async def provision_and_verify():
                            try:
                                async with operations:
                                    record, key = await asyncio.to_thread(provision)
                                if (
                                    session.status != "provisioning"
                                    or session.expires <= time.monotonic()
                                ):
                                    raise ValueError(
                                        "Session ended during provisioning"
                                    )
                                session.status = "checking_permissions"

                                def active():
                                    return (
                                        session.status == "checking_permissions"
                                        and session.expires > time.monotonic()
                                    )

                                def publish(details):
                                    if session.status == "checking_permissions":
                                        session.readiness = details
                                        record["permission_readiness"] = details
                                        journal.put(session.tenant, identifier, record)

                                deadline = min(
                                    time.monotonic() + READINESS_SECONDS,
                                    session.expires,
                                )
                                try:
                                    async with asyncio.timeout(
                                        max(0, deadline - time.monotonic())
                                    ):
                                        audit = await readiness_check(
                                            session.tenant,
                                            record,
                                            session.permissions,
                                            lambda: make_audit_client(
                                                session.tenant,
                                                record["app_client_id"],
                                                key,
                                            ),
                                            active,
                                            publish,
                                            deadline=deadline,
                                        )
                                except TimeoutError:
                                    latest = dict(session.readiness or {})
                                    history = latest.pop("attempt_history", [])
                                    terminal = latest | {
                                        "state": "failed",
                                        "reason": "permission_readiness_deadline",
                                        "retry_classification": "terminal",
                                        "retryable": False,
                                    }
                                    if latest.get("state") == "checking":
                                        history.append(terminal)
                                    publish(terminal | {"attempt_history": history})
                                    raise
                                if not active():
                                    raise ValueError(
                                        "Session ended during verification"
                                    )
                                record["state"] = "ready"
                                journal.put(session.tenant, identifier, record)
                                session.client = audit
                                session.credential_expires_at = record[
                                    "credential_expires_at"
                                ]
                                session.status = "ready"
                            except Exception:  # noqa: BLE001 - partial writes require safe cleanup
                                await terminate(identifier, session)

                        task = asyncio.create_task(provision_and_verify())
                        background.add(task)
                        task.add_done_callback(background.discard)

        else:
            session.status = "failed"
        response = PlainTextResponse(
            "Microsoft sign-in verified. Return to the audit client for session status."
            if verified
            else "Microsoft sign-in could not be verified.",
            status_code=200 if verified else 400,
            headers=HEADERS,
        )
        browser_event(
            request,
            "callback",
            response.status_code,
            "verified" if verified else "verification_failed",
            identifier,
        )
        response.delete_cookie(
            cookie_name(state),
            path="/oauth/callback",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    return Starlette(
        routes=[
            Route("/internal/build", build_identity, methods=["GET"]),
            Route("/internal/{tenant:uuid}/sessions", manage, methods=["POST"]),
            Route(
                "/internal/{tenant:uuid}/sessions/{session_id:uuid}",
                manage,
                methods=["GET", "DELETE"],
            ),
            Route(
                "/internal/{tenant:uuid}/sessions/{session_id:uuid}/{action}",
                manage,
                methods=["POST"],
            ),
            Route(
                "/internal/{tenant:uuid}/sessions/{session_id:uuid}/tokens/{provider}",
                audit_token,
                methods=["POST"],
            ),
            Route(
                "/oauth/start/{session_id:uuid}/{launch}",
                start,
                methods=["GET", "POST"],
            ),
            Route("/oauth/callback", callback, methods=["GET"]),
        ],
        lifespan=lifespan,
    )


def from_files():
    for logger in ("msal", "requests", "urllib3"):
        logging.getLogger(logger).setLevel(logging.CRITICAL)
    root = Path("/run/broker")
    try:
        registration = Registration.model_validate_json(
            (root / "registration.json").read_bytes()
        )
        certificate = x509.load_pem_x509_certificate((root / "broker.crt").read_bytes())
        credential = {
            "private_key": (root / "broker.key").read_text(),
            "thumbprint": certificate.fingerprint(hashes.SHA1()).hex(),
        }
        internal_key = (root / "control.key").read_text().strip()
    except (OSError, ValueError, ValidationError):
        raise RuntimeError("Broker bootstrap configuration is unavailable") from None

    def client(tenant):
        return msal.ConfidentialClientApplication(
            str(registration.client_id),
            client_credential=credential,
            authority=f"https://login.microsoftonline.com/{tenant}",
            instance_discovery=False,
            http_client=DirectSession(),
            exclude_scopes=["offline_access"],
            token_cache=msal.TokenCache(),
        )

    directory = Path("/run/broker-state")
    journal = Journal(directory / "cleanup.sqlite3") if directory.is_dir() else None
    if journal:
        journal.recover()

    def audit_client(tenant, client_id, key):
        transport = TokenTimingSession()
        client = msal.ConfidentialClientApplication(
            client_id,
            client_credential=key,
            authority=f"https://login.microsoftonline.com/{tenant}",
            instance_discovery=False,
            http_client=transport,
            token_cache=msal.TokenCache(),
        )
        client.token_timing_transport = transport
        return client

    return create_broker(
        registration,
        internal_key,
        client,
        journal=journal,
        make_audit_client=audit_client,
        exchange_worker=run_exchange_worker
        if os.environ.get("EXCHANGE_PREFLIGHT_ENABLED") == "1"
        else None,
    )
