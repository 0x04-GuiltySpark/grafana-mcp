# Investigation tools and contracts

The main Grafana MCP sidecar exposes Streamable HTTP at `/mcp` and liveness at `/health`. It starts the pinned `grafana/mcp-grafana` binary privately over stdio with `--disable-write --disable-proxied --usage-stats disabled` and combines an explicit allowlist of read-only upstream tools with built-in diagnostic tools.

## Pinned upstream tools (`mcp-grafana`)

Only explicitly allowlisted read-only upstream tools are forwarded (any newly introduced upstream tool or tool missing `readOnlyHint=True` fails closed):

- **Search, dashboards and folders:** `search_dashboards`, `search_folders`, `get_dashboard_by_uid`, `get_dashboard_panel_queries`, `get_dashboard_property`, `get_dashboard_summary`, `generate_deeplink`
- **Datasources:** `list_datasources`, `get_datasource`
- **Prometheus:** `query_prometheus`, `list_prometheus_metric_metadata`, `list_prometheus_metric_names`, `list_prometheus_label_names`, `list_prometheus_label_values`, `query_prometheus_histogram`
- **Loki:** `query_loki_logs`, `list_loki_label_names`, `list_loki_label_values`, `query_loki_stats`, `query_loki_patterns`
- **Alerting reads:** `alerting_rules_read` (`list`, `get`, `versions` only), `alerting_manage_routing` (`get_notification_policies`, `get_contact_points`, `get_contact_point`, `get_time_intervals`, `get_time_interval` only)
- **Pyroscope:** `query_pyroscope`, `list_pyroscope_label_names`, `list_pyroscope_label_values`, `list_pyroscope_profile_types`
- **Annotations:** `get_annotations`, `get_annotation_tags`

Configuration-bearing upstream tools redact credentials and webhook URLs before returning results. Per-call `url`, `grafana_url`, `headers`, `authorization` and `token` overrides are rejected, and datasource UIDs are verified against expected backend types before forwarding.

## Built-in diagnostic tools

| Area | Tools | Notes |
| --- | --- | --- |
| **Alertmanager & silences** | `list_silences`, `get_silence`, `list_alertmanager_alerts`, `list_alertmanager_groups`, `get_alertmanager_status`, `get_alertmanager_config`, `get_alertmanager_config_history`, `get_receiver_status`, `explain_alert_notifications` | Supports built-in `grafana` and external Alertmanager datasource UIDs; includes label-only silences and suppressed alerts; redacts credentials and embedded YAML |
| **Provisioning & history** | `get_notification_templates`, `get_alert_rule_config`, `export_alert_rule`, `get_alert_rule_group`, `get_alert_state_history`, `get_notification_history` | Read-only configuration inspection and alert/notification history queries |
| **Dashboards, folders & Grafana** | `get_dashboard_versions`, `get_resource_permissions`, `get_folder`, `get_library_panels`, `get_grafana_diagnostics` | Read-only metadata, revisions and sanitised Grafana health/plugin/permission diagnostics |
| **Datasources & panels** | `get_datasource_health`, `get_datasource_capabilities`, `query_datasource`*, `request_datasource`*, `query_sql_datasource`, `query_observability_datasource`, `run_panel_query` | `*` registered only when `GRAFANA_ALLOW_GENERIC_DATASOURCES=true` |
| **Prometheus & Loki** | `inspect_prometheus`, `get_prometheus_series`, `get_metric_exemplars`, `inspect_loki`, `get_log_context` | Scrape targets/errors, series, exemplars, detected fields and nanosecond log context windows |
| **Graphite & Tempo** | `query_graphite`, `find_graphite_metrics`, `search_traces`, `get_trace`, `get_trace_tags`, `query_trace_metrics` | Read-only Graphite JSON queries and Tempo TraceQL search/trace/metric inspection |

## Generic vs strict read-only datasource modes

### Generic datasource mode (`GRAFANA_ALLOW_GENERIC_DATASOURCES=true`, default)

- `query_datasource(queries, start, end)` forwards query models unchanged to `/api/ds/query` for any plugin type, supporting multi-datasource requests, server-side expressions and relative times (`now-1h`, `now`).
- `request_datasource(datasource_uid, path, method="GET", route="proxy", params={}, body="", content_type="application/json", body_encoding="text")` calls any datasource-relative `proxy` or plugin `resources` path while preventing path traversal or escape into Grafana management APIs. Responses return `status_code`, `content_type`, `data` and `encoding` (`json`, `text`, or `base64`) with the sidecar's own token redacted from raw bytes.
- `query_observability_datasource`, `query_sql_datasource`, `get_datasource_health` and `run_panel_query` accept any plugin type, preserve backend `$__` SQL macros, and submit visible panel targets together.
- Tool annotations mark datasource operations with `readOnlyHint=False, destructiveHint=True` because backend effects depend on the datasource's own permissions. Prefer read-only operations unless explicitly instructed to write.

### Strict read-only mode (`GRAFANA_ALLOW_GENERIC_DATASOURCES=false`)

- `query_datasource` and `request_datasource` are not registered and fail closed if called.
- `query_observability_datasource` and `run_panel_query` restrict queries to verified `prometheus`, `loki` and `graphite` datasources and explicit allowlisted query fields (`MODEL_FIELDS`).
- `query_sql_datasource` restricts queries to `mysql`, `grafana-postgresql-datasource` and `mssql` datasources (the database account must enforce read-only SQL grants).
- Proxy reads enforce explicit read-only route allowlists (`PROXY_READ_ROUTES`) for Prometheus, Loki, Graphite and Tempo, and `get_datasource_health` verifies the datasource belongs to a known observability, SQL, Pyroscope or Alertmanager type.

## Operational bounds and diagnostic tips

- **Limits:** 30-second upstream HTTP timeout, 45-second per-call MCP timeout, 4 concurrent calls, 4 MiB request and response ceiling, HTTP redirects disabled, and no automatic retries.
- **Alert annotations:** Use `get_annotations` with `type="alert"`, epoch-millisecond `from`/`to` values, a small `limit` (for example 20) and optional `alertUid` to inspect recorded firing/recovery transitions.
- **Resolved notifications:** Notification receiver configuration, including `disableResolveMessage`, can be inspected using the notification routing and contact-point tools (`alerting_manage_routing` with `get_notification_policies` and `get_contact_point`). Webhook URLs are redacted automatically.

## Optional standalone helper scripts

The `helper_scripts/` directory contains optional standalone offline Python CLI utilities (`format_logs.py`, `parse_cpu.py`, `parse_memory.py`, `parse_uptime.py`, `parse_cadvisor_uptime.py`, `parse_node_history.py`) for locally summarising exported Prometheus or Loki JSON files without making network calls. They are not required to use the MCP service, and MCP clients do not need repository clones or local shell/filesystem access to call Grafana MCP tools.

- `parse_cpu.py` and `parse_memory.py` print min/max/average statistics for each metric series; pass `--threshold <value>` optionally to list samples exceeding a caller-supplied threshold (no default threshold is assumed).
- `format_logs.py` accepts flattened log lists or Loki `data.result` stream JSON. For structured JSON log lines it recognises `message`, `level`, `method`, `path`, `status` and a configurable duration field (`--duration-field`, default `duration_in_ms`), and resolves host labels via `--host-labels` (default `source_hostname,host,instance`).
