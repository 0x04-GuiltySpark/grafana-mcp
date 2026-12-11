# Streaming Tech Grafana MCP development

This Python service exposes Grafana investigation tools over stateless Streamable HTTP, combining a pinned read-only allowlist of upstream `grafana/mcp-grafana` tools with built-in Alertmanager, observability, SQL and generic datasource diagnostics. `server.py` starts the FastMCP ASGI service and manages the private `mcp-grafana` stdio child process; `src/investigation_client.py` enforces fixed-origin transport, route validation, redaction and generic vs strict read-only datasource bounds; `src/investigation_tools.py` implements the built-in diagnostic tools; `resource_server.py` implements the optional separate resource administration sidecar (`Dockerfile.resources`); and `helper_scripts/` provides offline JSON summary parsers. See [README.md](README.md) for setup, [docs/tools.md](docs/tools.md) for investigation contracts and [docs/resources.md](docs/resources.md) for the optional resource sidecar.

Use Docker from the repository root:

```bash
docker build --target test -t grafana-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/grafana-mcp:latest .
docker build --target test -f Dockerfile.resources -t grafana-mcp-resources:test .
```

The test targets run Ruff formatting, Ruff linting and pytest as the non-root runtime user. The runtime targets import the applications as that user.

Follow the Ruff and pytest configuration in `pyproject.toml`: Python 3.12+, LF line endings, 100-character line length and locked `uv.lock` dependencies. Add focused pytest coverage for changed behaviour, using mocked `httpx` responses and local HTTP checks without live Grafana credentials. Make focused changes and preserve unrelated work.

Before publishing a branch or PR, review every proposed commit for code quality and plain language, including identifiers, comments, documentation, test names and commit messages. Describe the actual operation or behaviour and remove vague claims and unnecessary terminology. Keep PR descriptions brief and focused on the problem and solution.

Keep the implementation, documentation, examples, tests, tool descriptions and MCP server instructions independent of specific customers, deployments, agent harnesses, skills and operational workflows.

Document service capabilities, configuration, tool contracts, permissions, technical usage and security boundaries. Business rules, monitoring thresholds, reporting formats, escalation policies, scheduled tasks and organisation-specific workflows belong in the consuming application.

Do not assume that MCP clients have shell access, local filesystem access, persistent memory or an interactive human operator. Document any optional capabilities that require these features separately.

Keep tests and examples free of real Grafana URLs or tokens. Preserve fixed-origin credentials, disabled HTTP redirects, `--disable-write --disable-proxied --usage-stats disabled` on the upstream child process, explicit upstream tool allowlisting, DNS-rebinding protection, webhook/token/YAML redaction, strict read-only enforcement when `GRAFANA_ALLOW_GENERIC_DATASOURCES=false` and dry-run/revision checks in `resource_server.py`.
