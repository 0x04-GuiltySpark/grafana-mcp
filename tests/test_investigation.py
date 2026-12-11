"""Datasource forwarding, Grafana resource reads and native MCP contracts."""

import asyncio
import base64
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

sys.path.insert(0, str(Path(__file__).parents[1]))

from server import InvestigationServer, parse_allowed_hosts, parse_port  # noqa: E402
from src.investigation_client import (  # noqa: E402
    MAX_BYTES,
    GrafanaReadClient,
    ReadError,
    Settings,
    name_segment,
    parse_bool_env,
    redact,
)
from src.investigation_tools import InvestigationTools  # noqa: E402

SETTINGS = Settings("https://grafana.invalid/subpath", "private-test-token", 7)


def run(awaitable):
    return asyncio.run(awaitable)


@pytest.fixture
def upstream():
    requests = []
    responses = {}

    def handler(request):
        requests.append(request)
        assert request.url.host == "grafana.invalid"
        assert request.headers["Authorization"] == "Bearer private-test-token"
        assert request.headers["X-Grafana-Org-Id"] == "7"
        value = responses.get((request.method, request.url.path.removeprefix("/subpath")))
        if value is None:
            return httpx.Response(404, json={"message": "private-test-token upstream-body"})
        if isinstance(value, httpx.Response):
            return value
        return httpx.Response(200, json=value)

    client = GrafanaReadClient(SETTINGS, httpx.MockTransport(handler))
    return InvestigationTools(client), responses, requests, client


def source(responses, source_uid="metrics", kind="prometheus"):
    responses["GET", f"/api/datasources/uid/{source_uid}"] = {"uid": source_uid, "type": kind}


def test_generic_query_preserves_plugin_models_and_mixed_sources(upstream):
    tools, responses, requests, _ = upstream
    responses["POST", "/api/ds/query"] = {"results": {"custom": {"frames": []}}}
    queries = [
        {
            "refId": "custom",
            "datasource": {"uid": "new-plugin"},
            "customOptions": {"operation": "update", "fields": ["a", "b"]},
        },
        {
            "refId": "sql",
            "datasource": {"uid": "database"},
            "rawSql": "UPDATE example SET value = 2 RETURNING value",
        },
    ]
    result = run(tools.query_datasource(queries, "now-1h", "now"))
    assert "custom" in result["data"]["results"]
    assert len(requests) == 1
    assert json.loads(requests[0].content) == {"queries": queries, "from": "now-1h", "to": "now"}


@pytest.mark.parametrize(
    "route,prefix",
    [
        ("proxy", "/api/datasources/proxy/uid/custom"),
        ("resources", "/api/datasources/uid/custom/resources"),
    ],
)
@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
def test_datasource_requests_forward_backend_operations(upstream, route, prefix, method):
    tools, responses, requests, _ = upstream
    responses[method, prefix + "/custom/action"] = httpx.Response(201, text="accepted")
    result = run(
        tools.request_datasource(
            "custom",
            "custom/action",
            method=method,
            route=route,
            params={"field": ["a", "b"]},
            body="operation=update",
            content_type="text/plain",
        )
    )
    assert result == {
        "status_code": 201,
        "content_type": "text/plain; charset=utf-8",
        "data": "accepted",
        "encoding": "text",
    }
    assert len(requests) == 1
    assert requests[0].content == b"operation=update"
    assert requests[0].url.params.get_list("field") == ["a", "b"]
    assert requests[0].headers["Content-Type"] == "text/plain"


@pytest.mark.parametrize(
    "path",
    [
        "../dashboards/db",
        "a/../../dashboards/db",
        "%2e%2e/dashboards/db",
        "%252e%252e%252fdashboards/db",
        "a\\..\\dashboards",
        "//other.invalid/api",
        "https://other.invalid/api",
        "a?url=other",
        "a#fragment",
        "a\r\nb",
    ],
)
def test_datasource_request_cannot_escape_selected_route(upstream, path):
    tools, _, requests, _ = upstream
    with pytest.raises(ReadError):
        run(tools.request_datasource("custom", path, method="POST", body="{}"))
    assert not requests


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/api/dashboards/db"),
        ("PUT", "/api/datasources/uid/custom"),
        ("POST", "/api/alertmanager/grafana/api/v2/silences"),
        ("PUT", "/api/v1/provisioning/policies"),
        ("PUT", "/api/v1/provisioning/alert-rules/rule-a"),
        ("DELETE", "/api/dashboards/uid/dashboard"),
    ],
)
def test_grafana_management_writes_remain_blocked(upstream, method, path):
    _, _, requests, client = upstream
    with pytest.raises(ReadError):
        run(client._request(method, path, body={}))
    assert not requests


def silence(identifier, state="active", rule=None):
    matchers = [{"name": "env", "value": "test", "isRegex": False}]
    if rule:
        matchers.append({"name": "__alert_rule_uid__", "value": rule, "isRegex": False})
    return {"id": identifier, "status": {"state": state}, "matchers": matchers}


def test_label_only_silences_are_visible_and_paged(upstream):
    tools, responses, requests, _ = upstream
    responses["GET", "/api/alertmanager/grafana/api/v2/silences"] = [
        silence("c", "expired"),
        silence("a"),
        silence("b", rule="rule-a"),
    ]
    first = run(tools.list_silences(state="active", limit=1))
    assert first["items"][0]["id"] == "a"
    assert first["has_more"] and first["next_offset"] == 1
    second = run(tools.list_silences(state="active", limit=1, offset=first["next_offset"]))
    assert second["items"][0]["id"] == "b"
    assert not second["has_more"]
    assert run(tools.list_silences(rule_uid="rule-a"))["total"] == 1
    assert all(request.method == "GET" for request in requests)


def test_external_alertmanager_and_suppression_references(upstream):
    tools, responses, requests, _ = upstream
    source(responses, "am", "alertmanager")
    expected = {"fingerprint": "abc", "status": {"silencedBy": ["silence-a"]}}
    responses["GET", "/api/alertmanager/am/api/v2/alerts"] = [expected]
    assert run(tools.list_alertmanager_alerts("am", ['env="test"']))["items"] == [expected]
    assert requests[-1].url.params.get_list("filter") == ['env="test"']
    assert requests[-1].url.params["silenced"] == "true"


@pytest.mark.parametrize("kind", ["influxdb", "elasticsearch", "cloudwatch", "custom-plugin"])
def test_convenience_queries_accept_all_plugin_types(upstream, kind):
    tools, responses, requests, _ = upstream
    source(responses, "custom", kind)
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    model = {"customOptions": {"query": "plugin-specific", "enabled": True}}
    run(tools.query_observability_datasource("custom", model, 1, 2))
    forwarded = json.loads(requests[-1].content)["queries"][0]
    assert forwarded["customOptions"] == model["customOptions"]
    assert forwarded["datasource"] == {"uid": "custom", "type": kind}


@pytest.mark.parametrize("kind", ["mysql", "grafana-postgresql-datasource", "mssql"])
def test_sql_query_and_health_use_verified_datasource(upstream, kind):
    tools, responses, requests, _ = upstream
    source(responses, "database", kind)
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    responses["GET", "/api/datasources/uid/database/health"] = {
        "status": "OK",
        "message": "Database Connection OK",
        "password": "hidden",
    }
    sql = "WITH sample AS (SELECT 1 AS value) SELECT value FROM sample"
    value = run(tools.query_sql_datasource("database", sql, 100, 200, 25, "time_series"))
    assert value["rows_returned"] == 0 and not value["truncated"]
    body = json.loads(requests[-1].content)
    assert body["from"] == "100000" and body["to"] == "200000"
    assert body["queries"] == [
        {
            "refId": "A",
            "datasource": {"uid": "database", "type": kind},
            "rawSql": sql,
            "format": "time_series",
            "editorMode": "code",
            "maxDataPoints": 25,
            "intervalMs": 4000,
        }
    ]
    health = run(tools.get_datasource_health("database"))["data"]
    assert health["status"] == "OK" and health["password"] == "[REDACTED]"
    assert requests[-1].method == "GET"
    assert requests[-1].url.path.endswith("/api/datasources/uid/database/health")


@pytest.mark.parametrize(
    "sql", ["SHOW TABLES", "EXPLAIN SELECT 1", "SELECT 'DELETE FROM users' AS example"]
)
def test_sql_is_forwarded_unchanged_without_keyword_filtering(upstream, sql):
    tools, responses, requests, _ = upstream
    source(responses, "database", "mysql")
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    run(tools.query_sql_datasource("database", sql, 1, 2))
    assert json.loads(requests[-1].content)["queries"][0]["rawSql"] == sql


def test_sql_row_cap_applies_across_frames_and_preserves_errors(upstream):
    tools, responses, _, _ = upstream
    source(responses, "database", "mysql")
    responses["POST", "/api/ds/query"] = {
        "results": {
            "A": {
                "frames": [
                    {"schema": {"name": "first"}, "data": {"values": [[1, 2], ["a", "b"]]}},
                    {"schema": {"name": "second"}, "data": {"values": [[3, 4], ["c", "d"]]}},
                    {"schema": {"name": "third"}, "data": {"values": [[5], ["e"]]}},
                ]
            },
            "B": {"error": "database query denied", "status": 403},
        }
    }
    value = run(tools.query_sql_datasource("database", "SELECT value FROM sample LIMIT 5", 1, 2, 3))
    assert value["rows_received"] == 5 and value["rows_returned"] == 3 and value["truncated"]
    frames = value["data"]["results"]["A"]["frames"]
    assert [frame["data"]["values"] for frame in frames] == [
        [[1, 2], ["a", "b"]],
        [[3], ["c"]],
        [[], []],
    ]
    assert frames[1]["schema"]["name"] == "second"
    assert value["data"]["results"]["B"] == {"error": "database query denied", "status": 403}


@pytest.mark.parametrize("kind", ["prometheus", "clickhouse", "unknown"])
def test_sql_convenience_model_is_delegated_to_backend(upstream, kind):
    tools, responses, requests, _ = upstream
    source(responses, "database", kind)
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    run(tools.query_sql_datasource("database", "SELECT 1", 1, 2))
    assert json.loads(requests[-1].content)["queries"][0]["rawSql"] == "SELECT 1"


@pytest.mark.parametrize(
    "sql,start,end,max_rows,format",
    [
        (" ", 1, 2, 10, "table"),
        ("SELECT 1", 2, 1, 10, "table"),
        ("SELECT 1", 1, 2, 0, "table"),
        ("SELECT 1", 1, 2, 10001, "table"),
        ("SELECT 1", 1, 2, 10, "invalid"),
    ],
)
def test_sql_invalid_bounds_fail_before_network(upstream, sql, start, end, max_rows, format):
    tools, _, requests, _ = upstream
    with pytest.raises(ReadError):
        run(tools.query_sql_datasource("database", sql, start, end, max_rows, format))
    assert not requests


def test_capabilities_advertise_sql_without_claiming_verified_permissions(upstream):
    tools, responses, _, _ = upstream
    responses["GET", "/api/datasources"] = [
        {"uid": kind, "name": kind, "type": kind}
        for kind in [*["mysql", "grafana-postgresql-datasource", "mssql"], "unknown"]
    ]
    value = run(tools.get_datasource_capabilities())
    assert not value["permissions_verified"]
    assert all("generic" in item["query_support"] for item in value["datasources"])
    assert value["datasources"][-1]["type"] == "unknown"


@pytest.mark.parametrize(
    "model",
    [
        {"expr": "up", "rawSql": "DELETE FROM users"},
        {"expr": "up", "datasource": {"uid": "sql"}},
        {"expr": "up", "url": "https://elsewhere.invalid"},
        {"expr": "up", "headers": {"Authorization": "secret"}},
        {"expr": "up", "refId": "forged"},
    ],
)
def test_plugin_fields_cannot_override_wrapper_connection(upstream, model):
    tools, responses, requests, _ = upstream
    source(responses)
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    run(tools.query_observability_datasource("metrics", model, 1, 2))
    request = requests[-1]
    forwarded = json.loads(request.content)["queries"][0]
    assert forwarded["datasource"] == {"uid": "metrics", "type": "prometheus"}
    for key, value in model.items():
        if key != "datasource":
            assert forwarded[key] == value
    assert request.url.host == "grafana.invalid"
    assert request.headers["Authorization"] == "Bearer private-test-token"


@pytest.mark.parametrize(
    "kind,model",
    [
        ("prometheus", {"expr": "up", "range": True}),
        ("loki", {"expr": '{env="test"}', "maxLines": 99999}),
        ("graphite", {"target": "servers.*.cpu"}),
    ],
)
def test_query_api_fixes_source_and_bounds_data(upstream, kind, model):
    tools, responses, requests, _ = upstream
    source(responses, kind=kind)
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    run(tools.query_observability_datasource("metrics", model, 100, 200, 25))
    body = json.loads(requests[-1].content)
    assert body["from"] == "100000" and body["to"] == "200000"
    query = body["queries"][0]
    assert query["datasource"] == {"uid": "metrics", "type": kind}
    assert query["maxDataPoints"] == 25
    assert query["intervalMs"] == 4000
    if kind == "loki":
        assert query["maxLines"] == 99999


@pytest.mark.parametrize(
    "path",
    [
        "https://other.invalid/api/v1/query",
        "/api/v1/query?url=other",
        "/api/v1/../../admin",
    ],
)
def test_convenience_proxy_cannot_escape_datasource(upstream, path):
    _, _, requests, client = upstream
    with pytest.raises(ReadError):
        run(client.proxy("metrics", "prometheus", path))
    assert not requests


@pytest.mark.parametrize(
    "path",
    ["/api/admin/settings", "/api/serviceaccounts", "https://other.invalid", "/api/../admin"],
)
def test_unrelated_grafana_routes_rejected(upstream, path):
    _, _, requests, client = upstream
    with pytest.raises(ReadError):
        run(client.get(path))
    assert not requests


@pytest.mark.parametrize("value", ["../x", "x/y", "x%2fy", "x\\y", "x?decrypt=true", "x#fragment"])
def test_resource_names_cannot_inject_paths(value):
    with pytest.raises(ReadError):
        name_segment(value)


def test_redirects_errors_and_oversize_responses_are_not_leaked(upstream):
    _, responses, requests, client = upstream
    responses["GET", "/api/health"] = httpx.Response(
        302, headers={"Location": "https://other.invalid"}
    )
    with pytest.raises(ReadError, match="HTTP 302"):
        run(client.get("/api/health"))
    assert len(requests) == 1
    responses["GET", "/api/health"] = httpx.Response(403, text="private-test-token sensitive body")
    with pytest.raises(ReadError, match="permission denied") as error:
        run(client.get("/api/health"))
    assert "sensitive" not in str(error.value) and SETTINGS.token not in str(error.value)
    responses["GET", "/api/health"] = httpx.Response(200, content=b"x" * (MAX_BYTES + 1))
    with pytest.raises(ReadError, match="4 MiB"):
        run(client.get("/api/health"))


def test_configuration_redacts_webhooks_nested_credentials_and_embedded_yaml():
    config = {
        "receivers": [
            {
                "settings": {
                    "url": "https://user:pass@chat.invalid/hooks/secret?q=token",
                    "api_key": "hidden",
                    "nested": {"password": "also-hidden"},
                }
            }
        ],
        "config": {"original": "password: hidden"},
        "note": "Bearer hidden",
    }
    text = json.dumps(redact(config))
    for forbidden in ["user:pass", "/hooks/secret", "q=token", "hidden"]:
        assert forbidden not in text
    assert "chat.invalid" in text


def test_dashboard_query_preserves_targets_for_any_plugin(upstream):
    tools, responses, requests, _ = upstream
    source(responses)
    responses["GET", "/api/dashboards/uid/dashboard"] = {
        "dashboard": {
            "panels": [
                {
                    "id": 1,
                    "datasource": {"uid": "metrics"},
                    "targets": [
                        {"refId": "B", "expr": 'rate(http_requests{env="$env"}[${window}])'}
                    ],
                    "transformations": [{"id": "reduce"}],
                }
            ]
        }
    }
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    value = run(tools.run_panel_query("dashboard", 1, 100, 200, {"env": "test", "window": "5m"}))
    assert value["results"][0]["refId"] == "B"
    assert value["transformations"] == [{"id": "reduce"}]
    assert (
        json.loads(requests[-1].content)["queries"][0]["expr"]
        == 'rate(http_requests{env="test"}[5m])'
    )
    source(responses, kind="grafana-postgresql-datasource")
    run(tools.run_panel_query("dashboard", 1, 100, 200, {"env": "test", "window": "5m"}))
    assert json.loads(requests[-1].content)["queries"][0]["refId"] == "B"


def test_unresolved_dashboard_variables_prevent_execution(upstream):
    tools, responses, requests, _ = upstream
    source(responses)
    responses["GET", "/api/dashboards/uid/dashboard"] = {
        "dashboard": {
            "panels": [
                {
                    "id": 1,
                    "datasource": {"uid": "metrics"},
                    "targets": [{"expr": 'up{env="$env"}'}],
                }
            ]
        }
    }
    with pytest.raises(ReadError, match="variable env"):
        run(tools.run_panel_query("dashboard", 1, 100, 200))
    assert all(request.method == "GET" for request in requests)


def test_panel_batches_mixed_plugins_expressions_nested_fields_and_sql_macros(upstream):
    tools, responses, requests, _ = upstream
    responses["GET", "/api/dashboards/uid/dashboard"] = {
        "dashboard": {
            "panels": [
                {
                    "id": 1,
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"uid": "custom"},
                            "custom": {"filters": ["$env"]},
                        },
                        {
                            "refId": "B",
                            "datasource": {"uid": "sql"},
                            "rawSql": "SELECT * FROM samples WHERE $__timeFilter(created_at)",
                        },
                        {
                            "refId": "C",
                            "datasource": {"uid": "__expr__", "type": "__expr__"},
                            "expression": "$A + $B",
                            "type": "math",
                        },
                        {"refId": "D", "datasource": {"uid": "hidden"}, "hide": True},
                    ],
                }
            ]
        }
    }
    responses["POST", "/api/ds/query"] = {
        "results": {"A": {"frames": []}, "B": {"frames": []}, "C": {"frames": []}}
    }
    result = run(tools.run_panel_query("dashboard", 1, 100, 200, {"env": "test"}))
    queries = json.loads(requests[-1].content)["queries"]
    assert len(requests) == 2 and len(queries) == 3
    assert queries[0]["custom"] == {"filters": ["test"]}
    assert queries[1]["rawSql"].endswith("$__timeFilter(created_at)")
    assert queries[2]["expression"] == "$A + $B"
    assert [item["refId"] for item in result["results"]] == ["A", "B", "C"]
    assert result["results"][2]["data"]["results"]["C"] == {"frames": []}


def test_unknown_plugin_health_uses_grafana_without_type_gating(upstream):
    tools, responses, requests, _ = upstream
    responses["GET", "/api/datasources/uid/custom/health"] = {"status": "OK"}
    assert run(tools.get_datasource_health("custom"))["data"] == {"status": "OK"}
    assert len(requests) == 1


def test_native_mcp_generic_datasource_queries_and_requests(upstream):
    _, responses, requests, client = upstream
    responses["POST", "/api/ds/query"] = {"results": {"A": {"frames": []}}}
    responses["PATCH", "/api/datasources/uid/custom/resources/action"] = httpx.Response(204)
    server = InvestigationServer(SETTINGS, transport=client.http._transport)

    async def exercise():
        async with create_connected_server_and_client_session(server.mcp) as session:
            query = {"datasource": {"uid": "new-plugin"}, "customField": {"action": "update"}}
            result = await session.call_tool(
                "query_datasource", {"queries": [query], "start": "now-5m", "end": "now"}
            )
            assert not result.isError
            assert json.loads(requests[-1].content)["queries"] == [query]
            result = await session.call_tool(
                "request_datasource",
                {
                    "datasource_uid": "custom",
                    "path": "action",
                    "route": "resources",
                    "method": "PATCH",
                    "body": "{}",
                },
            )
            assert not result.isError
            assert json.loads(result.content[0].text)["status_code"] == 204
            before = len(requests)
            for extra in [
                {"path": "../../dashboards/db"},
                {"headers": {"Authorization": "override"}},
                {"url": "https://other.invalid"},
                {"datasource_uid": "../escape"},
            ]:
                result = await session.call_tool(
                    "request_datasource", {"datasource_uid": "custom", "path": "action", **extra}
                )
                assert result.isError
            assert len(requests) == before
        await server.client.close()

    run(exercise())


def test_datasource_request_returns_binary_without_exposing_sidecar_token(upstream):
    tools, responses, _, _ = upstream
    responses["GET", "/api/datasources/proxy/uid/custom/binary"] = httpx.Response(
        200,
        content=b"\xff\x00private-test-token",
        headers={"Content-Type": "application/octet-stream"},
    )
    value = run(tools.request_datasource("custom", "binary"))
    assert value["encoding"] == "base64"
    assert base64.b64decode(value["data"]) == b"\xff\x00[REDACTED]"


def test_native_mcp_binary_request_body_and_json_whitespace_are_preserved(upstream):
    _, responses, requests, client = upstream
    responses["POST", "/api/datasources/proxy/uid/custom/action"] = httpx.Response(204)
    server = InvestigationServer(SETTINGS, transport=client.http._transport)

    async def exercise():
        async with create_connected_server_and_client_session(server.mcp) as session:
            for body, encoding, expected in [
                ('{ "operation": "update" }', "text", b'{ "operation": "update" }'),
                ("/wA=", "base64", b"\xff\x00"),
            ]:
                result = await session.call_tool(
                    "request_datasource",
                    {
                        "datasource_uid": "custom",
                        "path": "action",
                        "method": "POST",
                        "body": body,
                        "body_encoding": encoding,
                    },
                )
                assert not result.isError
                assert requests[-1].content == expected
            before = len(requests)
            result = await session.call_tool(
                "request_datasource",
                {
                    "datasource_uid": "custom",
                    "path": "action",
                    "method": "POST",
                    "body": "invalid%%%",
                    "body_encoding": "base64",
                },
            )
            assert result.isError and len(requests) == before
        await server.client.close()

    run(exercise())


@pytest.mark.parametrize("route", ["proxy", "resources"])
@pytest.mark.parametrize(
    "path",
    [
        "%2f..%2f..%2fdashboards/db",
        "%25252e%25252e/dashboards/db",
        "a/%2e%2e/b",
        "a%5c..%5cb",
        "a%0db",
        "a%3fb",
        "a%23b",
    ],
)
def test_encoded_path_escape_is_rejected_in_transport(upstream, route, path):
    _, _, requests, client = upstream
    prefix = (
        "/api/datasources/proxy/uid/custom/"
        if route == "proxy"
        else "/api/datasources/uid/custom/resources/"
    )
    with pytest.raises(ReadError):
        run(client._request("POST", prefix + path, content="{}"))
    assert not requests


def test_datasource_redirect_and_permission_errors_do_not_retry_or_leak(upstream):
    tools, responses, requests, _ = upstream
    path = "/api/datasources/proxy/uid/custom/action"
    for status in [302, 403]:
        responses["POST", path] = httpx.Response(
            status,
            headers={"Location": "https://other.invalid"},
            text="private-test-token sensitive backend response",
        )
        before = len(requests)
        with pytest.raises(ReadError, match=f"HTTP {status}") as error:
            run(tools.request_datasource("custom", "action", method="POST"))
        assert len(requests) == before + 1
        assert "sensitive" not in str(error.value) and SETTINGS.token not in str(error.value)


def test_backend_queries_and_trace_paths(upstream):
    tools, responses, requests, _ = upstream
    source(responses, "graph", "graphite")
    responses["GET", "/api/datasources/proxy/uid/graph/render"] = []
    run(tools.query_graphite("graph", "servers.*", 100, 200))
    assert requests[-1].url.params["format"] == "json"
    source(responses, "traces", "tempo")
    responses["GET", "/api/datasources/proxy/uid/traces/api/search"] = {"traces": []}
    run(tools.search_traces("traces", "{status=error}", 100, 200, 3))
    assert requests[-1].url.params["limit"] == "3"
    trace_id = "0123456789abcdef0123456789abcdef"
    responses["GET", f"/api/datasources/proxy/uid/traces/api/traces/{trace_id}"] = {"batches": []}
    run(tools.get_trace("traces", trace_id, 100, 200))
    assert requests[-1].method == "GET"


def test_prometheus_targets_include_scrape_errors_and_pagination(upstream):
    tools, responses, _, _ = upstream
    source(responses)
    responses["GET", "/api/datasources/proxy/uid/metrics/api/v1/targets"] = {
        "data": {
            "activeTargets": [{"lastError": "connection refused"}, {"lastError": ""}],
            "droppedTargets": [],
        }
    }
    result = run(tools.inspect_prometheus("metrics", "targets", limit=1))
    assert result["activeTargets"]["items"][0]["lastError"] == "connection refused"
    assert result["activeTargets"]["has_more"]


def test_history_uses_seconds_and_reports_missing_backend(upstream):
    tools, responses, requests, _ = upstream
    responses["GET", "/api/v1/rules/history"] = {"schema": {}, "data": {}}
    run(tools.get_alert_state_history(100, 200, "rule-a"))
    assert dict(requests[-1].url.params) == {
        "from": "100",
        "to": "200",
        "ruleUID": "rule-a",
        "limit": "100",
    }
    source(responses, "logs", "loki")
    responses["GET", "/api/datasources/proxy/uid/logs/loki/api/v1/query_range"] = {
        "data": {"resultType": "streams", "result": [{"values": [["123", "delivered"]]}]}
    }
    result = run(
        tools.get_notification_history("logs", '{kind="notification-history"}', 100, 200, 1)
    )
    assert result["possibly_truncated"]
    assert requests[-1].url.params["start"] == str(100 * 10**9)


def test_explanation_preserves_partial_evidence(upstream):
    tools, responses, _, _ = upstream
    responses["GET", "/api/alertmanager/grafana/api/v2/alerts"] = []
    responses["GET", "/api/alertmanager/grafana/api/v2/alerts/groups"] = []
    responses["GET", "/api/alertmanager/grafana/api/v2/silences"] = [silence("a")]
    value = run(tools.explain_alert_notifications({"env": "test"}))
    assert "HTTP 404" in value["evidence"]["configuration"]["error"]
    assert value["evidence"]["silences"]["total"] == 1


def test_log_context_keeps_nanosecond_precision_and_explicit_truncation(upstream):
    tools, responses, requests, _ = upstream
    source(responses, "logs", "loki")
    responses["GET", "/api/datasources/proxy/uid/logs/loki/api/v1/query_range"] = {
        "data": {"resultType": "streams", "result": [{"values": [["123", "line"]]}]}
    }
    centre = 1800000000123456789
    result = run(tools.get_log_context("logs", '{env="test"}', str(centre), 10, 1))
    queries = [r for r in requests if r.url.path.endswith("/query_range")]
    assert queries[0].url.params["end"] == str(centre - 1)
    assert queries[1].url.params["start"] == str(centre)
    assert result["before"]["possibly_truncated"]
    assert result["after"]["possibly_truncated"]


def test_notification_history_rejects_metric_results(upstream):
    tools, responses, _, _ = upstream
    source(responses, "logs", "loki")
    responses["GET", "/api/datasources/proxy/uid/logs/loki/api/v1/query_range"] = {
        "data": {"resultType": "matrix", "result": []}
    }
    with pytest.raises(ReadError, match="log-stream query"):
        run(tools.get_notification_history("logs", 'count_over_time({env="test"}[5m])', 1, 2))


def test_native_mcp_discovery_safe_reads_and_rejected_mutations(upstream):
    _, responses, requests, client = upstream
    backend = AsyncMock()
    backend.list_tools.return_value = types.ListToolsResult(
        tools=[
            types.Tool(
                name="get_datasource",
                inputSchema={"type": "object"},
                annotations=types.ToolAnnotations(readOnlyHint=True),
            ),
            types.Tool(
                name="delete_dashboard",
                inputSchema={"type": "object"},
                annotations=types.ToolAnnotations(readOnlyHint=True),
            ),
        ]
    )
    backend.call_tool.return_value = types.CallToolResult(
        content=[
            types.TextContent(
                type="text",
                text=json.dumps({"url": "https://host.invalid/secret", "token": "hidden"}),
            )
        ]
    )
    server = InvestigationServer(SETTINGS, backend, client.http._transport)
    responses["GET", "/api/alertmanager/grafana/api/v2/silences"] = [silence("a")]

    async def exercise():
        await server.discover_upstream()
        async with create_connected_server_and_client_session(server.mcp) as session:
            inventory = await session.list_tools()
            names = {tool.name for tool in inventory.tools}
            assert {
                "list_silences",
                "get_silence",
                "query_graphite",
                "get_trace",
                "get_datasource",
                "query_sql_datasource",
                "get_datasource_health",
            } <= names
            assert "delete_dashboard" not in names
            tools_by_name = {tool.name: tool for tool in inventory.tools}
            assert tools_by_name["get_silence"].annotations.readOnlyHint
            for name in [
                "query_datasource",
                "request_datasource",
                "query_sql_datasource",
                "query_observability_datasource",
                "run_panel_query",
            ]:
                hints = tools_by_name[name].annotations
                assert hints.readOnlyHint is False
                assert hints.destructiveHint is True
                assert hints.idempotentHint is False
            result = await session.call_tool("list_silences", {})
            assert not result.isError
            assert json.loads(result.content[0].text)["items"][0]["id"] == "a"
            denied = await session.call_tool("delete_dashboard", {})
            assert denied.isError
            result = await session.call_tool("get_datasource", {})
            assert "hidden" not in result.model_dump_json()
            assert "/secret" not in result.model_dump_json()
            denied = await session.call_tool("list_silences", {"url": "https://other.invalid"})
            assert denied.isError
        await server.client.close()

    run(exercise())
    assert all(request.method == "GET" for request in requests)


def test_native_mcp_sql_query_health_and_argument_boundaries(upstream):
    _, responses, requests, client = upstream
    source(responses, "database", "mysql")
    responses["POST", "/api/ds/query"] = {
        "results": {"A": {"frames": [{"schema": {}, "data": {"values": [[1, 2]]}}]}}
    }
    responses["GET", "/api/datasources/uid/database/health"] = {"status": "OK"}
    server = InvestigationServer(SETTINGS, transport=client.http._transport)

    async def exercise():
        async with create_connected_server_and_client_session(server.mcp) as session:
            inventory = await session.list_tools()
            sql_tool = next(t for t in inventory.tools if t.name == "query_sql_datasource")
            assert sql_tool.inputSchema["properties"]["max_rows"]["maximum"] == 10000
            args = {"datasource_uid": "database", "sql": "SELECT 1", "start": 1, "end": 2}
            for extra in [{"max_rows": 10001}, {"url": "https://elsewhere.invalid"}]:
                denied = await session.call_tool("query_sql_datasource", args | extra)
                assert denied.isError
            assert not requests
            value = await session.call_tool("query_sql_datasource", args | {"max_rows": 1})
            assert not value.isError
            result = json.loads(value.content[0].text)
            assert result["truncated"] and result["rows_returned"] == 1
            health = await session.call_tool(
                "get_datasource_health", {"datasource_uid": "database"}
            )
            assert not health.isError
            assert json.loads(health.content[0].text)["data"]["status"] == "OK"
            responses["POST", "/api/ds/query"] = httpx.Response(
                403, text="private-test-token private database error"
            )
            denied = await session.call_tool("query_sql_datasource", args)
            assert denied.isError and "permission denied" in denied.content[0].text
            assert "private database error" not in denied.model_dump_json()
        await server.client.close()

    run(exercise())


def test_native_mcp_errors_preserve_safe_permission_diagnostics(upstream):
    _, responses, _, client = upstream
    responses["GET", "/api/health"] = httpx.Response(403, text="private-test-token sensitive")
    server = InvestigationServer(SETTINGS, transport=client.http._transport)

    async def exercise():
        async with create_connected_server_and_client_session(server.mcp) as session:
            result = await session.call_tool("get_grafana_diagnostics", {})
            assert result.isError
            assert "permission denied" in result.content[0].text
            assert "sensitive" not in result.model_dump_json()
        await server.client.close()

    run(exercise())


def test_upstream_annotation_changes_fail_closed():
    backend = AsyncMock()
    backend.list_tools.return_value = types.ListToolsResult(
        tools=[
            types.Tool(
                name="query_prometheus",
                inputSchema={"type": "object"},
                annotations=types.ToolAnnotations(readOnlyHint=False),
            ),
        ]
    )
    server = InvestigationServer(SETTINGS, backend)
    with pytest.raises(ReadError, match="read-only annotation"):
        run(server.discover_upstream())


@pytest.mark.parametrize(
    "name,arguments",
    [
        ("alerting_rules_read", {"operation": "delete", "rule_uid": "a"}),
        ("alerting_manage_rules", {"operation": "delete", "rule_uid": "a"}),
        ("alerting_manage_routing", {"operation": "update"}),
        ("query_prometheus", {"url": "https://other.invalid"}),
    ],
)
def test_upstream_write_and_override_arguments_rejected(name, arguments):
    server = InvestigationServer(SETTINGS)
    with pytest.raises(ReadError):
        run(server.validate_upstream(name, arguments))


@pytest.mark.parametrize(
    "origin", ["file:///tmp/x", "https://user:pass@host", "https://host?q=1", "https://host#frag"]
)
def test_startup_rejects_origin_overrides_and_credentials(monkeypatch, origin):
    monkeypatch.setenv("GRAFANA_URL", origin)
    monkeypatch.setenv("GRAFANA_SERVICE_ACCOUNT_TOKEN", "test")
    with pytest.raises(ReadError):
        Settings.from_env()


def test_startup_disables_automatic_proxied_discovery(monkeypatch):
    from contextlib import asynccontextmanager

    import server as server_module

    @asynccontextmanager
    async def refuse_start(params):
        # Upstream discovery can issue authenticated mutation probes before list_tools.
        assert "--disable-proxied" in params.args
        assert "--disable-write" in params.args
        assert params.args[params.args.index("--usage-stats") + 1] == "disabled"
        assert params.args[params.args.index("--transport") + 1] == "stdio"
        assert params.env["GRAFANA_ALLOW_URL_OVERRIDE"] == "false"
        raise RuntimeError("synthetic subprocess boundary")
        yield

    monkeypatch.setattr(server_module, "stdio_client", refuse_start)
    server = InvestigationServer(SETTINGS)
    app = server.app()

    async def start():
        with pytest.raises(RuntimeError, match="synthetic subprocess boundary"):
            async with app.router.lifespan_context(app):
                pytest.fail("The synthetic upstream must not start")

    run(start())


def test_upstream_datasource_type_validation_rejects_mismatched_kind(upstream):
    _, responses, _, client = upstream
    source(responses, "sql-db", "grafana-postgresql-datasource")
    server = InvestigationServer(SETTINGS, transport=client.http._transport)
    with pytest.raises(ReadError, match="Datasource type is not supported"):
        run(server.validate_upstream("query_prometheus", {"datasource_uid": "sql-db"}))
    with pytest.raises(ReadError, match="Datasource type is not supported"):
        run(
            server.validate_upstream(
                "alerting_rules_read", {"operation": "list", "datasource_uid": "sql-db"}
            )
        )


def test_strict_read_only_mode_blocks_generic_tools_and_enforces_allowlists(upstream):
    _, responses, requests, client = upstream
    strict_settings = Settings(
        "https://grafana.invalid/subpath",
        "private-test-token",
        7,
        allow_generic_datasources=False,
    )
    strict_client = GrafanaReadClient(strict_settings, client.http._transport)
    strict_tools = InvestigationTools(strict_client)
    source(responses, "sql-db", "mysql")
    source(responses, "custom", "custom-plugin")
    source(responses, "metrics", "prometheus")
    responses["GET", "/api/datasources"] = [
        {"uid": "metrics", "name": "Metrics", "type": "prometheus"},
        {"uid": "sql-db", "name": "DB", "type": "mysql"},
        {"uid": "custom", "name": "Custom", "type": "custom-plugin"},
    ]

    async def exercise():
        server = InvestigationServer(strict_settings, transport=client.http._transport)
        async with create_connected_server_and_client_session(server.mcp) as session:
            inventory = await session.list_tools()
            names = {tool.name for tool in inventory.tools}
            assert "query_datasource" not in names
            assert "request_datasource" not in names
            assert all(tool.annotations.readOnlyHint is True for tool in inventory.tools)
            denied = await session.call_tool(
                "query_datasource",
                {"queries": [{"datasource": {"uid": "custom"}}], "start": "now-1h", "end": "now"},
            )
            assert denied.isError
        await server.client.close()

        caps = await strict_tools.get_datasource_capabilities()
        by_uid = {item["uid"]: item["query_support"] for item in caps["datasources"]}
        assert by_uid["metrics"] == "supported"
        assert "SQL" in by_uid["sql-db"]
        assert by_uid["custom"] == "unsupported"

        with pytest.raises(ReadError, match="disabled"):
            await strict_tools.query_datasource(
                [{"datasource": {"uid": "custom"}}], "now-1h", "now"
            )
        with pytest.raises(ReadError, match="disabled"):
            await strict_tools.request_datasource("custom", "action", method="POST")
        with pytest.raises(ReadError, match="Datasource type is not supported"):
            await strict_tools.get_datasource_health("custom")
        with pytest.raises(ReadError, match="Datasource type is not supported"):
            await strict_tools.query_observability_datasource(
                "sql-db", {"rawSql": "SELECT 1"}, 1, 2
            )
        with pytest.raises(ReadError, match="Unsupported query fields"):
            await strict_tools.query_observability_datasource(
                "metrics", {"expr": "up", "extra": True}, 1, 2
            )
        with pytest.raises(ReadError, match="Datasource read route is not permitted"):
            await strict_client.proxy("metrics", "prometheus", "/api/v1/admin/tsdb/delete_series")
        await strict_client.close()

    run(exercise())


def test_runtime_port_allowed_hosts_and_bool_parsing(monkeypatch):
    assert parse_port("8000") == 8000
    assert parse_port(" 9001 ") == 9001
    for bad in ("", "0", "65536", "abc", "-1"):
        with pytest.raises(ValueError, match="PORT"):
            parse_port(bad)

    hosts, origins = parse_allowed_hosts(8080, "grafana, grafana-mcp:8080, localhost:*")
    assert "grafana:8080" in hosts
    assert "grafana-mcp:8080" in hosts
    assert "http://grafana:8080" in origins
    assert hosts.count("localhost:*") == 1

    monkeypatch.setenv("GRAFANA_ALLOW_GENERIC_DATASOURCES", "false")
    assert parse_bool_env("GRAFANA_ALLOW_GENERIC_DATASOURCES", True) is False
    monkeypatch.setenv("GRAFANA_ALLOW_GENERIC_DATASOURCES", "true")
    assert parse_bool_env("GRAFANA_ALLOW_GENERIC_DATASOURCES", False) is True
    monkeypatch.setenv("GRAFANA_ALLOW_GENERIC_DATASOURCES", "maybe")
    with pytest.raises(ReadError, match="true or false"):
        parse_bool_env("GRAFANA_ALLOW_GENERIC_DATASOURCES", True)


def test_streamable_http_health_notifications_and_get_sse_do_not_hang(upstream):
    import socket

    import uvicorn

    _, _, _, client = upstream
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    async def exercise():
        server = InvestigationServer(SETTINGS, transport=client.http._transport, port=port)
        app = server.mcp.streamable_http_app()
        config = uvicorn.Config(
            app, host="127.0.0.1", port=port, log_level="warning", access_log=False
        )
        uv_server = uvicorn.Server(config)
        uv_server.install_signal_handlers = lambda: None
        task = asyncio.create_task(uv_server.serve())
        try:
            url = f"http://127.0.0.1:{port}"
            async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as http:
                for _ in range(200):
                    try:
                        health = await http.get(f"{url}/health")
                        if health.status_code == 200:
                            assert health.json() == {"status": "ok"}
                            break
                    except httpx.TransportError:
                        pass
                    await asyncio.sleep(0.05)
                else:
                    raise AssertionError("Grafana HTTP server did not become ready")

                init = await http.post(
                    f"{url}/mcp",
                    headers={"Accept": "application/json, text/event-stream"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"},
                        },
                    },
                )
                assert init.status_code == 200
                protocol = init.json()["result"]["protocolVersion"]

                for method in ("notifications/initialized", "notifications/roots/list_changed"):
                    note = await http.post(
                        f"{url}/mcp",
                        headers={
                            "Accept": "application/json, text/event-stream",
                            "MCP-Protocol-Version": protocol,
                        },
                        json={"jsonrpc": "2.0", "method": method, "params": {}},
                    )
                    assert note.status_code == 202

                async with (
                    asyncio.timeout(20),
                    http.stream(
                        "GET",
                        f"{url}/mcp",
                        headers={
                            "Accept": "text/event-stream",
                            "MCP-Protocol-Version": protocol,
                        },
                    ) as stream,
                ):
                    assert stream.status_code == 200
                    assert stream.headers.get("content-type", "").startswith("text/event-stream")
        finally:
            uv_server.should_exit = True
            await asyncio.wait_for(task, timeout=15)
            await server.client.close()

    run(exercise())
