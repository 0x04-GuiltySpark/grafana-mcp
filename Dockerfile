FROM grafana/mcp-grafana:2.3.0@sha256:c27248b5919d09d64ea273ca1b128b32902c6796f6e2dfcd11849d4f1363f9ed AS upstream
FROM ghcr.io/astral-sh/uv:0.12.7 AS uv

FROM python:3.12-slim AS source

LABEL org.opencontainers.image.title="Streaming Tech Grafana MCP" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/grafana-mcp"

COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY LICENSE.md UPSTREAM-LICENSE server.py ./
COPY src ./src
COPY helper_scripts ./helper_scripts
RUN chmod -R a+rX LICENSE.md UPSTREAM-LICENSE server.py src helper_scripts

FROM source AS test
COPY tests ./tests
RUN uv sync --locked --no-install-project \
    && chmod -R a+rX tests /app/.venv
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUFF_CACHE_DIR=/tmp/ruff-cache
USER 1000:1000
RUN /app/.venv/bin/ruff format --check server.py src helper_scripts tests/test_investigation.py tests/test_helpers.py \
    && /app/.venv/bin/ruff check server.py src helper_scripts tests/test_investigation.py tests/test_helpers.py \
    && /app/.venv/bin/pytest -q -o cache_dir=/tmp/pytest-cache tests/test_investigation.py tests/test_helpers.py

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="Streaming Tech Grafana MCP" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/grafana-mcp"

WORKDIR /app
COPY --from=source /app/.venv /app/.venv
COPY --from=upstream /app/mcp-grafana /app/mcp-grafana
COPY --from=source /app/UPSTREAM-LICENSE /usr/share/doc/mcp-grafana/LICENSE
COPY --from=source /app/LICENSE.md /app/server.py ./
COPY --from=source /app/src ./src
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000
USER 1000:1000
RUN /app/.venv/bin/python -c "import server"
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import os; from urllib.request import urlopen; urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=3).close()"]
CMD ["/app/.venv/bin/python", "/app/server.py"]
