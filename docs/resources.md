# Optional Grafana resource administration MCP

`Dockerfile.resources` builds a separate, policy-controlled MCP sidecar (`resource_server.py`), published as `ghcr.io/streaming-tech/grafana-mcp-resources:latest`, for explicit Grafana administration operations: dashboard and alert-rule-group exports/imports, silence management, existing contact-point updates and organisation notification-policy updates. Keeping administration in its own container separates Grafana configuration write authority from read-only investigation sidecars.

It wraps the pinned public [`sync_grafana_resources.py`](https://github.com/Josh5/grafana-docker-swarm/blob/25b7d4b692f5d38ff5cfed5ce8e6ebd6bc29fa3b/scripts/sync_grafana_resources.py) script (downloaded and SHA-256 verified at image build time) alongside MCP-specific silence and notification handlers.

## Configuration

Only operations explicitly listed in `GRAFANA_RESOURCE_OPERATIONS` are registered on the MCP server.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8000` | HTTP listening port (`1`–`65535`) |
| `GRAFANA_URL` | Required | Fixed Grafana HTTP(S) base URL without credentials, query or fragment |
| `GRAFANA_AUTH` | Required | Grafana authorisation credential (`Bearer <token>` / `glsa_...` or basic auth supported by `sync_grafana_resources.py`) |
| `GRAFANA_ORG_ID` | `1` | Positive Grafana organisation ID |
| `GRAFANA_RESOURCE_OPERATIONS` | `export_dashboard,export_alert_rule_group` | Comma-separated allowlist of enabled operations from the catalogue below |
| `GRAFANA_RESOURCE_FOLDER_UIDS` | Unset (unrestricted) | Optional comma-separated allowlist of permitted folder UIDs (`general` for the General folder) |
| `GRAFANA_RESOURCE_DASHBOARD_UIDS` | Unset (unrestricted) | Optional comma-separated allowlist of permitted dashboard UIDs |
| `GRAFANA_RESOURCE_MCP_HOSTS` / `GRAFANA_MCP_ALLOWED_HOSTS` | Container hostname + loopback | Optional extra `host` or `host:port` values allowed by DNS rebinding protection |

## Operations catalogue

### Dashboards and alert rule groups

- `export_dashboard(uid, for_sharing_externally=false)` — exports one explicit dashboard UID (enabling external sharing produces portable datasource inputs).
- `export_alert_rule_group(folder_uid, rule_group)` — exports one alert rule group in an explicit folder.
- `import_dashboard(document, folder_uid, dry_run=true, overwrite=false, expected_revision="")` — previews or imports a dashboard JSON string into an explicit folder.
- `import_alert_rule_group(document, folder_uid, dry_run=true, overwrite=false, expected_revision="")` — previews or imports a provisioning alert-rule-group JSON string; cannot remove existing rules or move rule UIDs across folders/groups.

Imports default to `dry_run=true` and return a diff plus the current `revision`. Overwriting an existing resource requires `dry_run=false`, `overwrite=true` and the matching `expected_revision`. Alert imports send `X-Disable-Provenance: true` so groups remain editable in the Grafana UI.

### Silences and notification configuration

All write tools below default to `dry_run=true` and require the preview's `revision` before updating or expiring an existing object:

- `list_silences(rule_uid="")` and `get_silence` — inspect organisation silences (restricted to rule-scoped silences within allowed folders when `GRAFANA_RESOURCE_FOLDER_UIDS` is set).
- `create_silence`, `update_silence`, `expire_silence` — create, update or expire label-based or rule-scoped silences with explicit UTC timestamps, reason and creator. Label-only silences are rejected when a folder allowlist is configured.
- `list_contact_points` and `update_contact_point` — inspect existing receivers (with secret fields redacted) and merge updates into existing settings (such as `disableResolveMessage`) while preserving hidden secrets inside Grafana. Replacing redacted fields or creating/deleting receivers is rejected.
- `get_notification_policy` and `update_notification_policy` — inspect and update the organisation-wide notification routing tree (cannot be enabled when `GRAFANA_RESOURCE_FOLDER_UIDS` is restricted).

## Security boundaries and limits

- Fixes upstream URL, organisation ID and credentials at startup; per-call overrides, filesystem paths and HTTP redirects are rejected.
- Enforces optional folder and dashboard allowlists before reads and writes, including both source and destination folders for existing dashboards.
- Caps JSON documents and upstream responses at `4 MiB` with a `30`-second per-request timeout, and withholds raw upstream error bodies and credentials.
- Exposes Streamable HTTP at `/mcp` and liveness at `/health` with DNS-rebinding protection enabled.

## Build and test

```bash
docker build --target test -f Dockerfile.resources -t grafana-mcp-resources:test .
docker build --target runtime -f Dockerfile.resources -t ghcr.io/streaming-tech/grafana-mcp-resources:latest .
```
