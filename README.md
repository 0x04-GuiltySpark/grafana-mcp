# Streaming Tech Grafana MCP

Connect an MCP client to a Grafana installation over stateless Streamable HTTP. Grafana credentials stay inside the container; clients get a pinned, read-only allowlist of tools from Grafana's official [`mcp-grafana`](https://github.com/grafana/mcp-grafana) binary alongside additional observability, Alertmanager, rule provisioning, dashboard revision, SQL and configurable datasource inspection tools.

Grafana configuration inspection is read-only; datasource access is governed by backend permissions and the configured mode (`GRAFANA_ALLOW_GENERIC_DATASOURCES`). The service runs in Docker as a non-root user with a read-only root filesystem, enforces DNS-rebinding protection and credential/webhook redaction across configuration reads and logs, disables upstream telemetry and proxied MCP auto-discovery, and includes an optional separate policy-controlled resource administration sidecar (`Dockerfile.resources`).

## Requirements

- Docker Engine with Docker Compose.
- A Grafana installation reachable over HTTP(S) and a dedicated Grafana Service Account token with the minimum permissions required for your workflow.
- An MCP client supporting Streamable HTTP.
- Outbound network access to your Grafana origin, plus GHCR (or PyPI for source builds).

## Why it exists

Grafana publishes the official [Grafana MCP Server](https://github.com/grafana/mcp-grafana) (`grafana/mcp-grafana`). That binary is a strong foundation for standard Grafana dashboard, Prometheus, Loki, Pyroscope and alerting queries, and this container embeds its pinned release binary (`2.3.0`) directly without vendoring or modifying its Go source.

Streaming Tech Grafana MCP provides containerised MCP access to Grafana, combining pinned upstream tools with additional observability, datasource and configuration inspection capabilities, alongside optional resource administration:

| Dimension | Streaming Tech Grafana MCP | Official `grafana/mcp-grafana` |
| --- | --- | --- |
| **Observability & Alertmanager depth** | **Pro:** Adds ~27 built-in diagnostic tools covering label-only and rule-specific silences, Alertmanager alerts/groups/status/config history, receiver runtime status, notification templates, full rule/group provisioning exports, dashboard revisions, library panels, Loki log context, Prometheus scrape targets/exemplars/series, Graphite, Tempo TraceQL, SQL and `explain_alert_notifications`. | **Con:** Exposes core Grafana, Prometheus, Loki, Pyroscope and alerting rule/routing tools; lacks deep Alertmanager inspection, Loki log context windows, Graphite, Tempo TraceQL, SQL and panel query replay. |
| **Generic vs strict read-only datasource modes** | **Pro:** Supports both generic datasource plugin queries/proxy/resources (`GRAFANA_ALLOW_GENERIC_DATASOURCES=true`, default, governed by backend permissions) and a strict read-only observability/SQL allowlist (`GRAFANA_ALLOW_GENERIC_DATASOURCES=false`) for high-isolation deployments. | **Mixed:** Relies on category flags and `--disable-write`; does not provide a unified plugin-agnostic `/api/ds/query` or datasource proxy/resource wrapper with fixed-origin enforcement. |
| **Fail-closed upstream pinning & redaction** | **Pro:** Runs `mcp-grafana` privately over stdio with `--disable-write --disable-proxied --usage-stats disabled`, filters tools through an explicit read-only allowlist, validates datasource types, blocks per-call URL/token overrides, redacts tokens, webhook URLs and embedded Alertmanager YAML, and caps payloads at 4 MiB / 45s. | **Con:** Upstream releases can add new tools or proxied capabilities automatically, and configuration/webhook responses are returned without a wrapper-level redaction layer. |
| **Controlled resource administration** | **Pro:** Includes an optional, separate `Dockerfile.resources` sidecar for opt-in dashboard/alert export & import (with dry-run diffs and revision checks), silence management and contact-point/notification-policy updates without mixing Grafana configuration writes into the investigation sidecar. | **Con:** Write operations are enabled globally by omitting `--disable-write` on the same server. |
| **Upstream lag & scope** | **Con:** New upstream `mcp-grafana` tools require an explicit allowlist update before clients can discover them, and browser-only Grafana plugin JavaScript/transformations are not executed. | **Pro:** Exposes newly added upstream Grafana MCP features immediately on upgrade. |

Choose the official `grafana/mcp-grafana` binary directly when you want raw upstream features with minimal moving parts. Choose Streaming Tech Grafana MCP when you want containerised MCP access across one or more Grafana instances with fail-closed upstream pinning, extended Alertmanager/observability diagnostics, webhook/token redaction and configurable generic or strict read-only datasource boundaries.

## Configure Grafana authentication

The service authenticates to one fixed Grafana origin and organisation using a Grafana Service Account token:

1. In Grafana, open **Administration -> Users and access -> Service accounts** and create a dedicated service account (for example `grafana-mcp-readonly`).
2. Assign the narrowest Grafana role that fits your use case:
   - **Viewer** (recommended default) for dashboard, datasource, Prometheus, Loki, Tempo, Graphite and alert-rule reads.
   - Add granular RBAC permissions only if you need Alertmanager configuration, provisioning exports, folder permissions or library-panel connections.
   - If you query SQL datasources, configure the Grafana SQL datasource itself with a **read-only database user**; the database enforces the SQL write boundary.
3. Click **Add service account token**, set an expiry appropriate to your policy, and copy the generated `glsa_...` token.
4. Keep the token inside your private `.env` file (`chmod 600 .env`); the MCP client container never needs access to it.

Per-call URL, header and token overrides are always disabled (`GRAFANA_ALLOW_URL_OVERRIDE=false`). Deploy one container instance per Grafana server or organisation.

## Configure Docker

Use the image `ghcr.io/streaming-tech/grafana-mcp:latest`, published from [Streaming-Tech/grafana-mcp](https://github.com/Streaming-Tech/grafana-mcp).

Create a `.env` file next to your Compose file (`chmod 600 .env`):

```dotenv
GRAFANA_URL=https://grafana.example.com
GRAFANA_SERVICE_ACCOUNT_TOKEN=glsa_your_token_here
GRAFANA_ORG_ID=1
GRAFANA_ALLOW_GENERIC_DATASOURCES=true
PORT=8000
```

Set `GRAFANA_ALLOW_GENERIC_DATASOURCES=false` for strict read-only deployments where `query_datasource` and `request_datasource` should not be registered and datasource queries should be limited to Prometheus, Loki, Graphite, Tempo and SQL read-only allowlists.

### Run on a Docker host

Use [docker-compose.yml](docker-compose.yml) when your MCP client runs on the host. It publishes the port on loopback so your host client can connect to **`http://127.0.0.1:8000/mcp`**.

```bash
docker compose up -d
```

### Run as a sidecar

Use [docker-compose.sidecar.yml](docker-compose.sidecar.yml) when your MCP client runs in a Docker stack. Attach the client to the template's private `mcp` network and connect to **`http://grafana-mcp:8000/mcp`**. The template sets `hostname: grafana-mcp` so DNS rebinding protection accepts the service DNS name.

```bash
docker compose -f docker-compose.sidecar.yml up -d
```

If your Compose stack uses a different service DNS name without matching `hostname`, add that name to `GRAFANA_MCP_ALLOWED_HOSTS` (for example `GRAFANA_MCP_ALLOWED_HOSTS=grafana:8000`).

The endpoint trusts connected clients. Keep access on loopback or a private agent network; use an authenticated TLS gateway for access from another host.

## Configuration

Configuration is read at startup. Recreate the container after changing environment variables.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8000` | HTTP listening port (`1`–`65535`); Compose templates use it for host mapping and health |
| `GRAFANA_URL` | Required | Fixed Grafana HTTP(S) base URL without embedded credentials, query string or fragment |
| `GRAFANA_SERVICE_ACCOUNT_TOKEN` | Required | Grafana Service Account token (`glsa_...`) kept private inside the container |
| `GRAFANA_ORG_ID` | `1` | Positive Grafana organisation ID sent via `X-Grafana-Org-Id` |
| `GRAFANA_ALLOW_GENERIC_DATASOURCES` | `true` | Set `false` for strict read-only mode (disables `query_datasource`/`request_datasource` and enforces observability/SQL allowlists) |
| `GRAFANA_MCP_ALLOWED_HOSTS` | Unset | Optional comma-separated extra `host` or `host:port` values allowed by DNS rebinding protection |
| `GRAFANA_ALLOW_URL_OVERRIDE` | `false` | Always forced `false` for the embedded upstream `mcp-grafana` child process |

## Connect and verify

Add the appropriate `/mcp` URL to your client's Streamable HTTP configuration. For a client running on the Docker host, a typical entry is:

```json
{
  "mcpServers": {
    "grafana": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Client configuration formats vary; use `http://grafana-mcp:8000/mcp` when the client runs on the sidecar Docker network.

1. Check container status with `docker compose ps` and request `curl --fail http://127.0.0.1:8000/health`. HTTP 200 reports `{"status": "ok"}`.
2. Connect through your MCP client and call `get_grafana_diagnostics(operation="health")` and `get_datasource_capabilities`.
3. Call `list_datasources` or `search_dashboards` to verify pinned upstream `mcp-grafana` tools are discovered and working.

For a sidecar deployment, check `/health` from the shared client network; the example also provides a Docker health check. Inspect startup errors with `docker compose logs --tail 50 grafana-mcp`.

## Tools, resource administration and troubleshooting

- See the [tools guide](docs/tools.md) for the complete diagnostic tool catalogue, generic vs strict read-only datasource behaviour, alert annotation guidance, resolved-notification inspection and optional standalone `helper_scripts/` utilities.
- See the [resource administration guide](docs/resources.md) if you want to build and deploy the separate `Dockerfile.resources` sidecar for opt-in dashboard/alert exports & imports, silence writes and contact-point/notification-policy updates.

| Symptom | Check |
| --- | --- |
| Startup fails with `Invalid Grafana connection configuration` | Verify `GRAFANA_URL` is a clean HTTP(S) origin with no credentials/query, `GRAFANA_SERVICE_ACCOUNT_TOKEN` is non-empty and `GRAFANA_ORG_ID >= 1` |
| `Grafana HTTP 401` / `403` | Confirm the Service Account token is valid, belongs to `GRAFANA_ORG_ID`, and holds Grafana RBAC permission for the requested resource |
| `421 Misdirected Request` / Host error | Match container `hostname` to the Compose service name or set `GRAFANA_MCP_ALLOWED_HOSTS` |
| `Unknown or unavailable tool` for `query_datasource` / `request_datasource` | `GRAFANA_ALLOW_GENERIC_DATASOURCES` is set to `false` (strict read-only mode) |
| `Response exceeds 4 MiB` | Narrow the time window, add label/stream filters, or lower `limit` / `max_rows` |
| Empty `get_alert_state_history` or `get_notification_history` | Confirm alert-state or notification-history ingestion is configured on the target Grafana/Loki server |

## Build and development

Docker is the development environment. Run these commands from the project directory:

```bash
docker build --target test -t grafana-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/grafana-mcp:latest .
```

To build and test the optional resource administration image:

```bash
docker build --target test -f Dockerfile.resources -t grafana-mcp-resources:test .
docker build --target runtime -f Dockerfile.resources -t ghcr.io/streaming-tech/grafana-mcp-resources:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest as the non-root runtime user. The runtime target verifies the application imports cleanly as that user.

For local Python iteration with `uv`:

```bash
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked pytest -q tests/test_investigation.py tests/test_helpers.py
```

## Licence

Copyright 2026 Streaming Tech. Licensed under the [Functional Source License, Version 1.1, Apache 2.0 Future License](LICENSE.md). Each version becomes available under Apache 2.0 two years after its release. The embedded upstream [`grafana/mcp-grafana`](https://github.com/grafana/mcp-grafana) binary is licensed under the [Apache License 2.0](UPSTREAM-LICENSE); other dependencies retain their respective licences.
