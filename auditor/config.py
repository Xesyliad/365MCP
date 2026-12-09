import re
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID

import msal
import requests
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from auditor.registry import Provider


class Tenant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant_id: UUID
    client_id: UUID
    host: str = Field(pattern=r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
    port: int = Field(strict=True, ge=1024, le=65535)
    bearer: SecretStr
    snapshot_retention_days: int = Field(default=30, ge=1, le=365)
    job_retention_seconds: int = Field(default=600, ge=60, le=3600)

    @field_validator("bearer")
    @classmethod
    def validate_bearer(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[0-9a-f]{64}", value.get_secret_value()):
            raise ValueError("MCP bearer must be 32 bytes encoded in lowercase hex")
        return value


class DirectSession(requests.Session):
    def __init__(self):
        super().__init__()
        self.trust_env = False

    def request(self, method, url, **kwargs):
        destination = urlsplit(url)
        if (
            destination.scheme != "https"
            or destination.netloc != "login.microsoftonline.com"
        ):
            raise ValueError("Disallowed token endpoint")
        kwargs["allow_redirects"] = False
        kwargs["timeout"] = (3.0, 5.0)
        kwargs["stream"] = True
        response = super().request(method, url, **kwargs)
        with response:
            body = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                body.extend(chunk)
                if len(body) > 128 * 1024:
                    raise ValueError("Token response size limit")
            response._content = bytes(body)
        return response


class CertificateToken:
    def __init__(self, tenant: Tenant, key: Path, certificate: Path):
        self.tenant = tenant
        self.credential = {
            "private_key": key.read_text(),
            "public_certificate": certificate.read_text(),
        }
        self.app = None
        self.lock = Lock()

    def __call__(self, provider: Provider = Provider.GRAPH) -> str:
        with self.lock:
            return self.acquire(provider)

    def acquire(self, provider: Provider = Provider.GRAPH) -> str:
        if self.app is None:
            self.app = msal.ConfidentialClientApplication(
                str(self.tenant.client_id),
                authority=f"https://login.microsoftonline.com/{self.tenant.tenant_id}",
                client_credential=self.credential,
                instance_discovery=False,
                timeout=(3.0, 5.0),
                http_client=DirectSession(),
            )
        result = self.app.acquire_token_for_client(
            scopes=[f"{provider.audience}/.default"]
        )
        return result["access_token"]
