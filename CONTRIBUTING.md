# Contributing

Use Python 3.13 and uv. Run from the project root.

```sh
uv sync --locked
uv run --locked python -m pytest
uv run --locked ruff check auditor tests
uv run --locked ruff format --check auditor tests
uv export --locked --no-dev --no-emit-project --quiet -o /tmp/365mcp-requirements.txt
uv run --locked pip-audit --require-hashes -r /tmp/365mcp-requirements.txt
TENANT_DIR=/tmp docker compose config --quiet
```

Use synthetic Microsoft responses. When adding a collector, verify its endpoint and app-only permission, define a bounded projection, exercise unavailable and incomplete collection cases, and update the coverage register.
