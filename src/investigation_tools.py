"""Diagnostic tools registered on every Grafana investigation MCP sidecar."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Annotated, Literal

from pydantic import Field

from src.investigation_client import (
    MODEL_FIELDS,
    QUERY_TYPES,
    SQL_TYPES,
    GrafanaReadClient,
    ReadError,
    name_segment,
    page,
    redact,
    time_range,
    uid,
)

Limit = Annotated[int, Field(ge=1, le=1000)]
Offset = Annotated[int, Field(ge=0)]
AMState = Literal["active", "pending", "expired"]
# These entry points forward datasource operations whose effects depend on the backend.
DATASOURCE_OPERATIONS = frozenset(
    {
        "query_datasource",
        "request_datasource",
        "query_sql_datasource",
        "query_observability_datasource",
        "run_panel_query",
    }
)
GENERIC_ONLY_TOOLS = frozenset({"query_datasource", "request_datasource"})


class InvestigationTools:
    def __init__(self, client: GrafanaReadClient):
        self.client = client

    def configuration(self, value) -> dict:
        return {"data": redact(value, self.client.settings.token)}

    async def list_silences(
        self,
        alertmanager_uid: str = "grafana",
        state: AMState | None = None,
        matchers: list[str] | None = None,
        rule_uid: str = "",
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Read silences, including label-only silences. Select the built-in or datasource
        Alertmanager.

        matchers filter silence labels at Alertmanager. rule_uid restricts to an exact rule
        matcher. State is active/pending/expired. Follow next_offset; no state filter includes
        retained expiry.
        """
        root = await self.client.alertmanager_path(alertmanager_uid)
        params = [("filter", item) for item in (matchers or [])]
        values = await self.client.get(root + "/api/v2/silences", params)
        if state:
            values = [item for item in values if item["status"]["state"] == state]
        if rule_uid:
            uid(rule_uid)
            values = [
                item
                for item in values
                if any(
                    m["name"] == "__alert_rule_uid__"
                    and m["value"] == rule_uid
                    and not m["isRegex"]
                    and m.get("isEqual", True)
                    for m in item["matchers"]
                )
            ]
        return page(sorted(values, key=lambda item: item["id"]), limit, offset)

    async def get_silence(self, silence_id: str, alertmanager_uid: str = "grafana") -> dict:
        """Read matchers, status, reason, creator and times for one saved silence."""
        root = await self.client.alertmanager_path(alertmanager_uid)
        return {"data": await self.client.get(root + f"/api/v2/silence/{uid(silence_id)}")}

    async def list_alertmanager_alerts(
        self,
        alertmanager_uid: str = "grafana",
        matchers: list[str] | None = None,
        receiver: str = "",
        active: bool = True,
        silenced: bool = True,
        inhibited: bool = True,
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Read notification-side alert instances, receivers and silencedBy/inhibitedBy references.

        Includes suppressed alerts by default, including generated DatasourceNoData/Error
        alerts. This is separate from rule evaluation state. matchers use Alertmanager label
        syntax.
        """
        root = await self.client.alertmanager_path(alertmanager_uid)
        params = [("filter", item) for item in (matchers or [])]
        params.extend(
            [
                ("active", str(active).lower()),
                ("silenced", str(silenced).lower()),
                ("inhibited", str(inhibited).lower()),
            ]
        )
        if receiver:
            params.append(("receiver", receiver))
        values = await self.client.get(root + "/api/v2/alerts", params)
        return page(sorted(values, key=lambda item: item["fingerprint"]), limit, offset)

    async def list_alertmanager_groups(
        self,
        alertmanager_uid: str = "grafana",
        matchers: list[str] | None = None,
        receiver: str = "",
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Read current notification groups and receivers; this is not delivery history."""
        root = await self.client.alertmanager_path(alertmanager_uid)
        params = [("filter", item) for item in (matchers or [])]
        if receiver:
            params.append(("receiver", receiver))
        values = await self.client.get(root + "/api/v2/alerts/groups", params)
        return page(values, limit, offset)

    async def get_alertmanager_status(self, alertmanager_uid: str = "grafana") -> dict:
        """Read Alertmanager health/version/cluster status, with embedded configuration redacted."""
        root = await self.client.alertmanager_path(alertmanager_uid)
        return self.configuration(await self.client.get(root + "/api/v2/status"))

    async def get_alertmanager_config(self, alertmanager_uid: str = "grafana") -> dict:
        """Read structured routes, receivers, templates and inhibition configuration with secrets
        redacted.

        Reads Grafana's Alertmanager configuration API; a datasource implementation may not
        support it.
        """
        root = await self.client.alertmanager_path(alertmanager_uid)
        return self.configuration(await self.client.get(root + "/config/api/v1/alerts"))

    async def get_alertmanager_config_history(self, limit: Limit = 20) -> dict:
        """Read retained Grafana Alertmanager configuration revisions with credentials redacted."""
        return self.configuration(
            await self.client.get("/api/alertmanager/grafana/config/history", {"limit": limit})
        )

    async def get_receiver_status(self) -> dict:
        """Read Grafana receiver runtime status, including last notify attempts/errors where
        available.
        """
        return self.configuration(
            await self.client.get("/api/alertmanager/grafana/config/api/v1/receivers")
        )

    async def get_notification_templates(self, name: str = "") -> dict:
        """Read all notification template groups or one named group; never renders or sends a
        message.
        """
        path = "/api/v1/provisioning/templates"
        if name:
            path += "/" + name_segment(name)
        return self.configuration(await self.client.get(path))

    async def get_alert_rule_config(self, rule_uid: str) -> dict:
        """Read full provisioning configuration for one Grafana-managed rule, including query
        models.
        """
        return self.configuration(
            await self.client.get(f"/api/v1/provisioning/alert-rules/{uid(rule_uid)}")
        )

    async def export_alert_rule(self, rule_uid: str) -> dict:
        """Read a rule's provisioning export for configuration comparison; never imports."""
        return self.configuration(
            await self.client.get(
                f"/api/v1/provisioning/alert-rules/{uid(rule_uid)}/export", {"format": "json"}
            )
        )

    async def get_alert_rule_group(
        self, folder_uid: str, rule_group: str, export: bool = False
    ) -> dict:
        """Read complete group configuration or its provisioning export, including evaluation
        interval.
        """
        path = (
            f"/api/v1/provisioning/folder/{uid(folder_uid)}/rule-groups/{name_segment(rule_group)}"
        )
        if export:
            path += "/export"
        return self.configuration(
            await self.client.get(path, {"format": "json"} if export else None)
        )

    async def get_alert_state_history(
        self, start: int, end: int, rule_uid: str = "", limit: Limit = 100
    ) -> dict:
        """Read recorded alert transitions from Grafana's history API. Times are Unix seconds.

        Availability depends on the configured history backend. Annotation/Loki reads remain
        available. An empty response does not establish that history collection is enabled.
        """
        time_range(start, end)
        params = {"from": start, "to": end, "limit": limit}
        if rule_uid:
            params["ruleUID"] = uid(rule_uid)
        return {"data": await self.client.get("/api/v1/rules/history", params)}

    async def get_notification_history(
        self,
        datasource_uid: str,
        selector: str,
        start: int,
        end: int,
        limit: Limit = 100,
        direction: Literal["forward", "backward"] = "backward",
    ) -> dict:
        """Read notification delivery records from the configured Loki history stream.

        Discover the actual stream labels first; selector is LogQL for that history stream,
        optionally filtered by receiver/rule/outcome. Requires notification-history ingestion,
        not just alert state history. Times are Unix seconds. Use adjacent time windows if the
        result reaches the limit.
        """
        time_range(start, end)
        value = await self.client.proxy(
            datasource_uid,
            "loki",
            "/loki/api/v1/query_range",
            {
                "query": selector,
                "start": str(start * 10**9),
                "end": str(end * 10**9),
                "limit": limit,
                "direction": direction,
            },
        )
        if value["data"].get("resultType") != "streams":
            raise ReadError("Notification history requires a log-stream query, not a metric query.")
        entries = sum(len(stream["values"]) for stream in value["data"]["result"])
        return {
            "data": value,
            "possibly_truncated": entries >= limit,
            "note": "Records exist only if notification history is ingested into this stream.",
        }

    async def get_log_context(
        self,
        datasource_uid: str,
        selector: str,
        timestamp_ns: str,
        window_seconds: Annotated[int, Field(ge=1, le=3600)] = 30,
        limit: Limit = 100,
    ) -> dict:
        """Read Loki log lines before and after an exact Unix-nanosecond timestamp.

        Use a selector narrowed to the relevant stream. Each side has its own line limit;
        possibly_truncated indicates that a narrower window or stream filter may be needed.
        """
        if not re.fullmatch(r"[0-9]{1,20}", timestamp_ns):
            raise ReadError("Use a Unix-nanosecond timestamp containing decimal digits.")
        centre = int(timestamp_ns)
        window = window_seconds * 10**9
        output = {}
        for side, start, end, direction in (
            ("before", max(0, centre - window), centre - 1, "backward"),
            ("after", centre, centre + window, "forward"),
        ):
            if end < start:
                output[side] = {"streams": [], "possibly_truncated": False}
                continue
            value = await self.client.proxy(
                datasource_uid,
                "loki",
                "/loki/api/v1/query_range",
                {
                    "query": selector,
                    "start": str(start),
                    "end": str(end),
                    "direction": direction,
                    "limit": limit,
                },
            )
            if value["data"]["resultType"] != "streams":
                raise ReadError("Log context requires a log-stream selector, not a metric query.")
            streams = value["data"]["result"]
            count = sum(len(stream["values"]) for stream in streams)
            output[side] = {
                "streams": streams,
                "possibly_truncated": count >= limit,
                "start_ns": str(start),
                "end_ns": str(end),
            }
        return output

    async def get_dashboard_versions(
        self, dashboard_uid: str, version: int | None = None, limit: Limit = 20, start: Offset = 0
    ) -> dict:
        """Read saved dashboard revisions or the full JSON of one revision; never restores."""
        path = f"/api/dashboards/uid/{uid(dashboard_uid)}/versions"
        params = {"limit": limit, "start": start}
        if version is not None:
            if version < 1:
                raise ReadError("Dashboard version must be positive.")
            path += f"/{version}"
            params = None
        return self.configuration(await self.client.get(path, params))

    async def get_resource_permissions(
        self, resource: Literal["dashboard", "folder"], resource_uid: str
    ) -> dict:
        """Read permission configuration for one dashboard or folder; never changes access."""
        prefix = "dashboards/uid" if resource == "dashboard" else "folders"
        return self.configuration(
            await self.client.get(f"/api/{prefix}/{uid(resource_uid)}/permissions")
        )

    async def get_folder(self, folder_uid: str) -> dict:
        """Read folder metadata and parent information."""
        return self.configuration(await self.client.get(f"/api/folders/{uid(folder_uid)}"))

    async def get_library_panels(
        self,
        library_uid: str = "",
        connections: bool = False,
        page_number: Annotated[int, Field(ge=1)] = 1,
        limit: Limit = 100,
        search: str = "",
    ) -> dict:
        """Read library panel models, a selected panel, or its dashboard connections."""
        path = "/api/library-elements"
        if library_uid:
            path += "/" + uid(library_uid)
            if connections:
                path += "/connections"
            params = None
        else:
            if connections:
                raise ReadError("A library UID is required for connections.")
            params = {"kind": 1, "page": page_number, "perPage": limit, "searchString": search}
        return self.configuration(await self.client.get(path, params))

    async def get_grafana_diagnostics(
        self,
        operation: Literal[
            "health",
            "frontend_settings",
            "plugins",
            "organisation",
            "permissions",
            "alerting",
            "alertmanagers",
        ] = "health",
    ) -> dict:
        """Read Grafana version/health, frontend feature settings, plugins, identity permissions or
        alerting status.

        Settings are sanitised; this does not expose administrator settings, tokens or
        credentials. Unsupported/version-dependent endpoints return an explicit error.
        """
        routes = {
            "health": "/api/health",
            "frontend_settings": "/api/frontend/settings",
            "plugins": "/api/plugins",
            "organisation": "/api/org",
            "permissions": "/api/access-control/user/permissions",
            "alerting": "/api/v1/ngalert",
            "alertmanagers": "/api/v1/ngalert/alertmanagers",
        }
        return self.configuration(await self.client.get(routes[operation]))

    async def get_datasource_health(self, datasource_uid: str) -> dict:
        """Read plugin health, including SQL connection health; requires plugin support and
        permissions. Health does not verify all backend permissions.
        """
        if not self.client.settings.allow_generic_datasources:
            await self.client.datasource(
                datasource_uid,
                QUERY_TYPES
                | SQL_TYPES
                | {"alertmanager", "grafana-pyroscope-datasource", "pyroscope"},
            )
        return self.configuration(
            await self.client.get(f"/api/datasources/uid/{uid(datasource_uid)}/health")
        )

    async def get_datasource_capabilities(self) -> dict:
        """Inventory all datasource types and available access mechanisms without
        probing or running queries.

        Discovery is not proof of upstream query permissions or backend health.
        """
        values = await self.client.get("/api/datasources")
        generic = self.client.settings.allow_generic_datasources
        return {
            "datasources": [
                {
                    "uid": item["uid"],
                    "name": item["name"],
                    "type": item["type"],
                    "query_support": (
                        "generic query/proxy/resources; plugin support unverified"
                        if generic
                        else "supported"
                        if item["type"] in QUERY_TYPES
                        else "SQL queries; database grants enforce read-only access"
                        if item["type"] in SQL_TYPES
                        else "profile tools"
                        if item["type"] in {"pyroscope", "grafana-pyroscope-datasource"}
                        else "alertmanager reads"
                        if item["type"] == "alertmanager"
                        else "unsupported"
                    ),
                }
                for item in values
            ],
            "permissions_verified": False,
        }

    async def query_datasource(
        self,
        queries: list[dict],
        start: str | int,
        end: str | int,
    ) -> dict:
        """Forward query models unchanged to Grafana's /api/ds/query for any datasource type.

        Each model supplies its datasource UID, refId and plugin-specific fields. Multiple
        datasources and server-side expressions may be submitted together. start/end are
        Grafana epoch milliseconds or relative times such as now-1h and now, unlike the
        Unix-second convenience tools. Plugin fields and RO/RW statements are not filtered.
        Prefer reads; perform writes only when instructed by the operator. Configured upstream
        permissions enforce access. Browser-only plugin JavaScript is not executed.
        """
        if not self.client.settings.allow_generic_datasources:
            raise ReadError("Generic datasource queries are disabled.")
        return {"data": await self.client.query_datasources(queries, start, end)}

    async def request_datasource(
        self,
        datasource_uid: str,
        path: str,
        method: str = "GET",
        route: Literal["proxy", "resources"] = "proxy",
        params: dict | None = None,
        body: str = "",
        content_type: str = "application/json",
        body_encoding: Literal["text", "base64"] = "text",
    ) -> dict:
        """Call any backend path/method under a selected datasource's proxy or resources route.

        path is relative to that datasource, with query parameters supplied separately.
        body is sent as text without rewriting; set content_type for JSON, forms or other
        payloads; use body_encoding=base64 for binary bodies. Grafana uses the configured
        connection credentials. There is no plugin, backend-route or RO/RW allowlist.
        Prefer reads; perform writes only when instructed by the operator. Grafana management
        routes and credential overrides are unavailable. Returns status_code, content_type,
        data and encoding (json, text or base64).
        """
        return await self.client.request_datasource(
            datasource_uid,
            path,
            method,
            route,
            params,
            body,
            content_type,
            body_encoding,
        )

    async def query_sql_datasource(
        self,
        datasource_uid: str,
        sql: str,
        start: int,
        end: int,
        max_rows: Annotated[int, Field(ge=1, le=10000)] = 1000,
        format: Literal["table", "time_series"] = "table",
    ) -> dict:
        """Query MySQL, PostgreSQL or SQL Server through its configured Grafana datasource.

        Prefer read-only operations; perform writes only when instructed by the operator.
        Access depends on the data source's configured credentials and backend permissions.
        SQL is sent unchanged, without keyword filtering. start/end are Unix seconds for
        Grafana SQL macros; they do not automatically filter rows. Include a database-side
        LIMIT (TOP for SQL Server) and time predicate where appropriate. max_rows caps returned
        frame rows across the response, not database work; maxDataPoints is only a Grafana hint.
        Truncation is explicit; use SQL ordering and pagination to fetch further rows. Returns
        frames and per-query errors. No direct database credentials or arbitrary routes are used.
        """
        data = await self.client.query_sql(datasource_uid, sql, start, end, max_rows, format)
        rows_received = rows_returned = 0
        for result in data["results"].values():
            for frame in result.get("frames", []):
                columns = frame["data"]["values"]
                count = max((len(column) for column in columns), default=0)
                keep = min(count, max_rows - rows_returned)
                frame["data"]["values"] = [column[:keep] for column in columns]
                rows_received += count
                rows_returned += keep
        return {
            "data": data,
            "rows_received": rows_received,
            "rows_returned": rows_returned,
            "truncated": rows_received > rows_returned,
        }

    async def query_observability_datasource(
        self,
        datasource_uid: str,
        model: dict,
        start: int,
        end: int,
        max_data_points: Annotated[int, Field(ge=1, le=10000)] = 1000,
        interval_ms: Annotated[int, Field(ge=1)] = 1000,
    ) -> dict:
        """Convenience query for observability (or, when enabled, any) datasource through Grafana's
        query API.

        Times are Unix seconds. The selected datasource UID is fixed by datasource_uid. When
        generic datasource access is disabled, only Prometheus, Loki and Graphite query models
        are accepted. Prefer reads; perform writes only when instructed by the operator.
        """
        return {
            "data": await self.client.query(
                datasource_uid, model, start, end, max_data_points, interval_ms
            )
        }

    async def run_panel_query(
        self,
        dashboard_uid: str,
        panel_id: int,
        start: int,
        end: int,
        variables: dict[str, str] | None = None,
        max_data_points: Annotated[int, Field(ge=1, le=10000)] = 1000,
    ) -> dict:
        """Run saved panel targets with explicit variable values.

        Returns raw frames, saved transformations and overrides; browser JavaScript and
        transformations are not executed. Supply correctly escaped query-language values for
        variables. When generic datasource access is enabled, all visible targets are submitted
        together; when disabled, only Prometheus, Loki and Graphite targets are replayed.
        """
        time_range(start, end)
        if not 1 <= max_data_points <= 10000:
            raise ReadError("Use 1–10000 data points.")
        dashboard = (await self.client.get(f"/api/dashboards/uid/{uid(dashboard_uid)}"))[
            "dashboard"
        ]
        panels = list(dashboard.get("panels", []))
        selected = None
        while panels:
            panel = panels.pop(0)
            panels.extend(panel.get("panels", []))
            if panel["id"] == panel_id:
                selected = panel
                break
        if selected is None:
            raise ReadError("Panel not found in this dashboard.")
        variables = dict(variables or {})
        interval_ms = max(1000, (end - start) * 1000 // max_data_points)
        variables.update(
            {
                "__from": str(start * 1000),
                "__to": str(end * 1000),
                "__range_s": str(end - start),
                "__range_ms": str((end - start) * 1000),
                "__range": f"{end - start}s",
                "__interval_ms": str(interval_ms),
                "__interval": f"{interval_ms}ms",
            }
        )
        if self.client.settings.allow_generic_datasources:
            # Query references in server-side expressions are not dashboard variables.
            references = {
                target["refId"]: f"${target['refId']}"
                for target in selected.get("targets", [])
                if "refId" in target
            }
            queries = []
            for target in selected.get("targets", []):
                if target.get("hide"):
                    continue
                model = substitute_variables(target, references | variables, allow_macros=True)
                datasource = model.get("datasource")
                if datasource is None:
                    datasource = substitute_variables(
                        selected.get("datasource"), variables, allow_macros=True
                    )
                if not isinstance(datasource, dict) or not isinstance(datasource.get("uid"), str):
                    raise ReadError("Panel target requires an explicit datasource UID.")
                uid(datasource["uid"])
                model["datasource"] = datasource
                model.setdefault("refId", "A" if not queries else f"Q{len(queries) + 1}")
                model.setdefault("maxDataPoints", max_data_points)
                model.setdefault("intervalMs", interval_ms)
                queries.append(model)
            if not queries:
                raise ReadError("Panel has no visible targets.")
            data = await self.client.query_datasources(queries, start * 1000, end * 1000)
            results = [
                {
                    "refId": query["refId"],
                    "datasource_uid": query["datasource"]["uid"],
                    "data": {"results": {query["refId"]: data["results"].get(query["refId"])}},
                }
                for query in queries
            ]
        else:
            results = []
            for target in selected.get("targets", []):
                if target.get("hide"):
                    continue
                datasource = target.get("datasource", selected.get("datasource"))
                if not isinstance(datasource, dict) or not isinstance(datasource.get("uid"), str):
                    raise ReadError("Panel target requires an explicit datasource UID.")
                source_uid = substitute_variables(datasource["uid"], variables, allow_macros=False)
                source = await self.client.datasource(source_uid, set(MODEL_FIELDS))
                model = {
                    key: substitute_variables(value, variables, allow_macros=False)
                    if isinstance(value, str)
                    else value
                    for key, value in target.items()
                    if key in MODEL_FIELDS[source["type"]]
                }
                result = await self.client.query(
                    source_uid, model, start, end, max_data_points, interval_ms
                )
                results.append(
                    {
                        "refId": target.get("refId", "A"),
                        "datasource_uid": source_uid,
                        "data": result,
                    }
                )
            if not results:
                raise ReadError("Panel has no visible supported targets.")
        return {
            "results": results,
            "transformations": selected.get("transformations", []),
            "fieldConfig": selected.get("fieldConfig", {}),
            "note": "Raw query frames; Grafana browser transformations have not been applied.",
        }

    async def inspect_prometheus(
        self,
        datasource_uid: str,
        operation: Literal[
            "targets",
            "target_metadata",
            "rules",
            "alerts",
            "buildinfo",
            "runtimeinfo",
            "flags",
            "tsdb",
        ],
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Read Prometheus scrape health/errors, discovered target labels, backend rules or runtime
        status.

        Datasource proxy access is verified as Prometheus. No reload/admin/TSDB mutation routes
        exist.
        """
        routes = {
            "targets": "/api/v1/targets",
            "target_metadata": "/api/v1/targets/metadata",
            "rules": "/api/v1/rules",
            "alerts": "/api/v1/alerts",
        }
        path = routes.get(operation, "/api/v1/status/" + operation)
        value = await self.client.proxy(datasource_uid, "prometheus", path)
        if operation == "targets":
            return {
                "activeTargets": page(value["data"]["activeTargets"], limit, offset),
                "droppedTargets": page(value["data"]["droppedTargets"], limit, offset),
            }
        if operation == "target_metadata":
            return page(value["data"], limit, offset)
        return self.configuration(value)

    async def get_prometheus_series(
        self,
        datasource_uid: str,
        selectors: list[str],
        start: int,
        end: int,
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Discover metric series for explicit selectors and a Unix-second time window."""
        time_range(start, end)
        if not selectors:
            raise ReadError("At least one metric selector is required.")
        params = [("match[]", item) for item in selectors] + [
            ("start", str(start)),
            ("end", str(end)),
        ]
        value = await self.client.proxy(datasource_uid, "prometheus", "/api/v1/series", params)
        return page(value["data"], limit, offset)

    async def get_metric_exemplars(
        self, datasource_uid: str, expression: str, start: int, end: int
    ) -> dict:
        """Read Prometheus exemplars linking metric spikes to trace IDs. Times are Unix seconds."""
        params = time_range(start, end) | {"query": expression}
        return {
            "data": await self.client.proxy(
                datasource_uid, "prometheus", "/api/v1/query_exemplars", params
            )
        }

    async def inspect_loki(
        self,
        datasource_uid: str,
        operation: Literal["buildinfo", "series", "detected_fields", "field_values"],
        start: int,
        end: int,
        selector: str = "",
        field: str = "",
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> dict:
        """Read Loki backend version, log series or detected structured fields; times are Unix
        seconds.
        """
        time_range(start, end)
        params = {"start": str(start * 10**9), "end": str(end * 10**9)}
        if operation == "buildinfo":
            path, params = "/loki/api/v1/status/buildinfo", None
        else:
            if not selector:
                raise ReadError("A bounded log selector is required.")
            if operation == "series":
                path = "/loki/api/v1/series"
                params["match[]"] = selector
            elif operation == "detected_fields":
                path = "/loki/api/v1/detected_fields"
                params.update({"query": selector, "limit": limit})
            else:
                if not re.fullmatch(r"[A-Za-z0-9_.:-]+", field):
                    raise ReadError("Invalid field name.")
                path = f"/loki/api/v1/detected_field/{field}/values"
                params.update({"query": selector, "limit": limit})
        value = await self.client.proxy(datasource_uid, "loki", path, params)
        if operation == "series":
            return page(value["data"], limit, offset)
        return {"data": value}

    async def query_graphite(
        self,
        datasource_uid: str,
        target: str,
        start: int,
        end: int,
        max_data_points: Annotated[int, Field(ge=1, le=10000)] = 1000,
    ) -> dict:
        """Read Graphite metric expressions over a Unix-second time window; JSON format only."""
        time_range(start, end)
        return {
            "data": await self.client.proxy(
                datasource_uid,
                "graphite",
                "/render",
                {
                    "target": target,
                    "from": start,
                    "until": end,
                    "format": "json",
                    "maxDataPoints": max_data_points,
                },
            )
        }

    async def find_graphite_metrics(
        self, datasource_uid: str, query: str, limit: Limit = 100, offset: Offset = 0
    ) -> dict:
        """Discover Graphite metric paths using its read-only find API."""
        value = await self.client.proxy(
            datasource_uid, "graphite", "/metrics/find", {"query": query, "format": "json"}
        )
        return page(value, limit, offset)

    async def search_traces(
        self, datasource_uid: str, query: str, start: int, end: int, limit: Limit = 20
    ) -> dict:
        """Search a Tempo datasource using TraceQL and a Unix-second time window."""
        params = time_range(start, end) | {"q": query, "limit": limit}
        return {"data": await self.client.proxy(datasource_uid, "tempo", "/api/search", params)}

    async def get_trace(self, datasource_uid: str, trace_id: str, start: int, end: int) -> dict:
        """Read spans, events, attributes and resource data for one Tempo trace ID."""
        if not re.fullmatch(r"[A-Fa-f0-9]{16,32}", trace_id):
            raise ReadError("Trace ID must contain 16–32 hexadecimal characters.")
        return {
            "data": await self.client.proxy(
                datasource_uid, "tempo", f"/api/traces/{trace_id}", time_range(start, end)
            )
        }

    async def get_trace_tags(
        self, datasource_uid: str, start: int, end: int, tag: str = "", limit: Limit = 100
    ) -> dict:
        """Discover Tempo trace tags or values for a selected tag. Times are Unix seconds."""
        path = "/api/search/tags"
        if tag:
            if not re.fullmatch(r"[A-Za-z0-9_.:-]+", tag):
                raise ReadError("Invalid trace tag name.")
            path = f"/api/search/tag/{tag}/values"
        return {
            "data": await self.client.proxy(
                datasource_uid, "tempo", path, time_range(start, end) | {"limit": limit}
            )
        }

    async def query_trace_metrics(
        self,
        datasource_uid: str,
        query: str,
        start: int,
        end: int,
        step: Annotated[int, Field(ge=1)] = 60,
    ) -> dict:
        """Read Tempo TraceQL metrics with Unix-second times, limited to 10000 steps."""
        params = time_range(start, end) | {
            "q": query,
            "step": max(step, (end - start + 9999) // 10000),
        }
        return {
            "data": await self.client.proxy(
                datasource_uid, "tempo", "/api/metrics/query_range", params
            )
        }

    async def explain_alert_notifications(
        self, labels: dict[str, str], alertmanager_uid: str = "grafana", limit: Limit = 100
    ) -> dict:
        """Gather current routing, timers, receivers, mute periods, silences and matching alert
        instances.

        Returns evidence with per-source errors, not a claim of delivery or a complete
        historical routing simulation. For external Alertmanagers, reads their configuration
        instead of Grafana's.
        """
        if not labels:
            raise ReadError("Supply labels from the alert instance being investigated.")
        matchers = [f"{key}={json.dumps(value)}" for key, value in labels.items()]
        reads = {
            "configuration": self.get_alertmanager_config(alertmanager_uid),
            "silences": self.list_silences(alertmanager_uid, limit=limit),
            "alerts": self.list_alertmanager_alerts(alertmanager_uid, matchers, limit=limit),
            "groups": self.list_alertmanager_groups(alertmanager_uid, matchers, limit=limit),
        }
        results = await asyncio.gather(*reads.values(), return_exceptions=True)
        evidence = {}
        for key, result in zip(reads, results, strict=True):
            evidence[key] = {"error": str(result)} if isinstance(result, ReadError) else result
            if isinstance(result, Exception) and not isinstance(result, ReadError):
                evidence[key] = {"error": "Diagnostic read failed; details withheld."}
        return {
            "labels": labels,
            "evidence": evidence,
            "note": "Current evidence only; inspect notification history for delivery attempts.",
        }


def substitute_variables(value, variables: dict[str, str], *, allow_macros: bool = True):
    if isinstance(value, dict):
        return {
            key: substitute_variables(item, variables, allow_macros=allow_macros)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [substitute_variables(item, variables, allow_macros=allow_macros) for item in value]
    if not isinstance(value, str):
        return value

    def replace(match):
        key = match[1] or match[2] or match[3]
        if key not in variables:
            if allow_macros and key.startswith("__"):
                # Grafana backend macros, including SQL time macros, are expanded upstream.
                return match[0]
            raise ReadError(f"Supply an explicit value for dashboard variable {key}.")
        return variables[key]

    return re.sub(r"\$\{([^}]+)\}|\[\[([^]]+)\]\]|\$([A-Za-z_][A-Za-z0-9_]*)", replace, value)
