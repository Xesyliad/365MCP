FROM ghcr.io/astral-sh/uv:0.12.3@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc AS uv
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV UV_PROJECT_ENVIRONMENT=/app/.venv UV_PYTHON_DOWNLOADS=never PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/app/.venv/bin:$PATH
WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-cache
COPY auditor/ auditor/
ARG SOURCE_REVISION=unknown
RUN printf '%s\n' "$SOURCE_REVISION" > /app/BUILD_REVISION
LABEL org.opencontainers.image.revision="$SOURCE_REVISION"
USER 65532:65532
CMD ["uvicorn", "auditor.server:from_files", "--factory", "--host", "0.0.0.0", "--port", "8443", "--ssl-certfile", "/run/auditor/tls.crt", "--ssl-keyfile", "/run/auditor/tls.key", "--no-proxy-headers", "--no-access-log", "--limit-concurrency", "24", "--timeout-keep-alive", "5"]
