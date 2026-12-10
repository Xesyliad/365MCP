"""Private single-request gateway for the pinned, read-only Exchange worker."""

import hmac
import json
import re
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from uuid import UUID

TENANT = UUID("4af80bf5-210e-4028-b4ad-177751047147")


def preflight_payload(body):
    if not isinstance(body, dict) or set(body) != {
        "tenant_id",
        "upn",
        "access_token",
        "role_group_id",
    }:
        raise ValueError("Invalid worker request")
    if body["tenant_id"] != str(TENANT):
        raise ValueError("Invalid worker tenant")
    if not re.fullmatch(r"[^\s@]{1,128}@[^\s@]{1,128}", body["upn"]):
        raise ValueError("Invalid Exchange operator")
    if (
        not isinstance(body["access_token"], str)
        or not 1 <= len(body["access_token"]) <= 32768
    ):
        raise ValueError("Invalid Exchange token")
    if body["role_group_id"] is not None:
        UUID(body["role_group_id"])
    return json.dumps(body).encode()


class Worker(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != "/preflight":
            self.send_error(404)
            return
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not hmac.compare_digest(
            headers[0].encode(), self.server.authorization
        ):
            self.send_error(401)
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if (
                len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
                or self.headers.get("Transfer-Encoding")
            ):
                raise ValueError("Invalid length")
            length = int(lengths[0])
            if not 1 <= length <= 40000:
                raise ValueError("Invalid size")
            payload = preflight_payload(json.loads(self.rfile.read(length)))
        except (ValueError, TypeError, OSError, AttributeError, RecursionError):
            self.send_error(400)
            return
        try:
            with tempfile.TemporaryFile() as output:
                result = subprocess.run(
                    [
                        "/opt/pwsh/pwsh",
                        "-NoProfile",
                        "-NonInteractive",
                        "-File",
                        "/worker/exchange_preflight_worker.ps1",
                    ],
                    input=payload,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    timeout=32,
                    check=False,
                )
                output.seek(0)
                body = output.read(128 * 1024 + 1)
            if result.returncode or len(body) > 128 * 1024:
                body = json.dumps(
                    {
                        "tenant_id": str(TENANT),
                        "status": "exchange_discovery_unavailable",
                    }
                ).encode()
            else:
                evidence = json.loads(body)
                if not isinstance(evidence, dict) or evidence.get("tenant_id") != str(
                    TENANT
                ):
                    raise ValueError("Invalid worker response")
                body = json.dumps(
                    {
                        "tenant_id": str(TENANT),
                        "status": "read_only_discovery_observed",
                        "rbac": evidence,
                    }
                ).encode()
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8080), Worker) as server:
        secret = Path("/run/exchange-preflight/control.key").read_bytes().strip()
        if not re.fullmatch(rb"[0-9a-f]{64}", secret):
            raise ValueError("Invalid worker control key")
        server.authorization = b"Bearer " + secret
        server.serve_forever()
