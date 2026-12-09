"""Isolated, tenant-bound Microsoft sign-in broker."""

import asyncio
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import msal
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from auditor.config import DirectSession

TTL = 600
MAX_SESSIONS = 32
COOKIE = "__Secure-365mcp-oauth"
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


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


def create_broker(registration: Registration, internal_key: str, make_client):
    if not re.fullmatch(r"[a-f0-9]{64}", internal_key):
        raise ValueError("Invalid broker control credential")
    sessions: dict[UUID, Session] = {}
    operations = asyncio.Semaphore(2)
    origin = registration.redirect_uri.removesuffix("/oauth/callback")
    expected_host = urlsplit(origin).netloc
    authorization = f"Bearer {internal_key}".encode()

    def current():
        now = time.monotonic()
        for identifier, session in list(sessions.items()):
            if session.expires <= now:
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
            "scope": "microsoft_identity_only",
            "live_audit_authorized": False,
        }

    async def manage(request: Request):
        if not authenticated(request):
            return JSONResponse(
                {"error": "unauthorized"}, status_code=401, headers=HEADERS
            )
        current()
        tenant = request.path_params["tenant"]
        if request.method == "POST":
            if len(sessions) >= MAX_SESSIONS:
                return JSONResponse(
                    {"error": "capacity"}, status_code=429, headers=HEADERS
                )
            identifier = uuid4()
            launch = secrets.token_urlsafe(32)
            session = Session(tenant, launch, time.monotonic() + TTL)
            sessions[identifier] = session
            return JSONResponse(
                result(session, identifier)
                | {"authorization_url": f"{origin}/oauth/start/{identifier}/{launch}"},
                status_code=201,
                headers=HEADERS,
            )
        identifier = request.path_params["session_id"]
        session = sessions.get(identifier)
        if session is None or session.tenant != tenant:
            return JSONResponse(
                {"error": "session_unavailable"}, status_code=404, headers=HEADERS
            )
        if request.method == "DELETE":
            session.status, session.launch, session.browser, session.flow = (
                "cancelled",
                None,
                None,
                None,
            )
        return JSONResponse(result(session, identifier), headers=HEADERS)

    def browser_host(request):
        return request.headers.getlist("host") == [expected_host]

    async def start(request: Request):
        if not browser_host(request):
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
            return PlainTextResponse(
                "Sign-in link expired or already used.",
                status_code=404,
                headers=HEADERS,
            )
        session.status, session.launch = "starting", None

        def initiate():
            return make_client(session.tenant).initiate_auth_code_flow(
                [],
                redirect_uri=registration.redirect_uri,
                prompt="login",
                response_mode="query",
            )

        try:
            async with operations:
                flow = await asyncio.to_thread(initiate)
            target = urlsplit(flow["auth_uri"])
            if target.scheme != "https" or target.netloc != "login.microsoftonline.com":
                raise ValueError("Unexpected Microsoft authorization host")
            if session.status != "starting" or session.expires <= time.monotonic():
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
                COOKIE,
                session.browser,
                max_age=TTL,
                secure=True,
                httponly=True,
                samesite="lax",
                path="/oauth/callback",
            )
            return response
        except Exception:  # noqa: BLE001 - protocol errors may contain sensitive values
            if session.status == "starting":
                session.status = "failed"
            return PlainTextResponse(
                "Microsoft sign-in could not be started.",
                status_code=502,
                headers=HEADERS,
            )

    async def callback(request: Request):
        if not browser_host(request) or len(request.scope["query_string"]) > 8192:
            return PlainTextResponse(
                "Invalid OAuth response.", status_code=400, headers=HEADERS
            )
        current()
        params = request.query_params
        if len(params.getlist("state")) != 1 or (
            len(params.getlist("code")) + len(params.getlist("error")) != 1
        ):
            return PlainTextResponse(
                "Invalid OAuth response.", status_code=400, headers=HEADERS
            )
        state = params["state"]
        cookie = request.cookies.get(COOKIE, "")
        for session in sessions.values():
            if (
                session.flow
                and hmac.compare_digest(session.flow["state"].encode(), state.encode())
                and session.browser
                and hmac.compare_digest(session.browser.encode(), cookie.encode())
            ):
                break
        else:
            return PlainTextResponse(
                "Sign-in response expired or invalid.", status_code=400, headers=HEADERS
            )
        flow, session.flow = session.flow, None
        session.status, session.browser = "verifying", None

        def verify():
            if "error" in params:
                return False
            response = make_client(session.tenant).acquire_token_by_auth_code_flow(
                flow,
                {"state": state, "code": params["code"]},
            )
            claims = response.get("id_token_claims", {})
            return (
                claims.get("tid") == str(session.tenant)
                and claims.get("aud") == str(registration.client_id)
                and claims.get("iss")
                == f"https://login.microsoftonline.com/{session.tenant}/v2.0"
                and bool(claims.get("oid"))
            )

        try:
            async with operations:
                verified = await asyncio.to_thread(verify)
        except Exception:  # noqa: BLE001 - never expose authorization payloads
            verified = False
        if session.status != "verifying" or session.expires <= time.monotonic():
            verified = False
        else:
            session.status = "identity_verified" if verified else "failed"
        response = PlainTextResponse(
            "Microsoft identity verified. Return to the audit client."
            if verified
            else "Microsoft sign-in could not be verified.",
            status_code=200 if verified else 400,
            headers=HEADERS,
        )
        response.delete_cookie(
            COOKIE, path="/oauth/callback", secure=True, httponly=True, samesite="lax"
        )
        return response

    return Starlette(
        routes=[
            Route("/internal/{tenant:uuid}/sessions", manage, methods=["POST"]),
            Route(
                "/internal/{tenant:uuid}/sessions/{session_id:uuid}",
                manage,
                methods=["GET", "DELETE"],
            ),
            Route("/oauth/start/{session_id:uuid}/{launch}", start, methods=["GET"]),
            Route("/oauth/callback", callback, methods=["GET"]),
        ]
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

    return create_broker(registration, internal_key, client)
