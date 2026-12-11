"""Protect the resource MCP's auth, write policy and lossless export transport."""

import asyncio
import base64
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))
import resource_server as resources  # noqa: E402


@pytest.fixture
def settings():
    return resources.Settings(
        "https://grafana.invalid",
        "fixture-token",
        2,
        frozenset(resources.OPERATIONS),
        frozenset({"folder-a"}),
        frozenset({"dashboard-a"}),
    )


@pytest.fixture
def upstream(monkeypatch):
    requests = []
    responses = {}
    client_type = httpx.Client

    def handle(request):
        requests.append(request)
        status, value = responses.get((request.method, request.url.path), (404, {}))
        return httpx.Response(status, json=value)

    def client(**kwargs):
        return client_type(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(resources.httpx, "Client", client)
    return requests, responses


@pytest.mark.parametrize(
    ("auth", "header"),
    [
        ("fixture-token", "Bearer fixture-token"),
        ("user:password", "Basic " + base64.b64encode(b"user:password").decode()),
        ("Bearer fixture-token", "Bearer fixture-token"),
        ("Basic dXNlcjpwYXNzd29yZA==", "Basic dXNlcjpwYXNzd29yZA=="),
    ],
)
def test_supported_auth_and_fixed_org(settings, upstream, auth, header):
    requests, responses = upstream
    responses["GET", "/api/datasources"] = (200, [])
    resources.ResourceClient(replace(settings, auth=auth)).request("GET", "/api/datasources")
    assert requests[0].headers["authorization"] == header
    assert requests[0].headers["x-grafana-org-id"] == "2"


def test_unregistered_operations_are_absent(settings):
    server = resources.create_server(replace(settings, operations=frozenset({"export_dashboard"})))
    assert [tool.name for tool in asyncio.run(server.list_tools())] == ["export_dashboard"]


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("DELETE", "/api/dashboards/uid/dashboard-a"),
        ("POST", "/api/v1/provisioning/contact-points"),
        ("GET", "https://other.invalid/api/datasources"),
        ("PUT", "/api/v1/provisioning/policies"),
        ("POST", "/api/dashboards/db"),
    ],
)
def test_disallowed_routes_never_reach_transport(settings, upstream, method, path):
    requests, _ = upstream
    with pytest.raises(ValueError, match="not permitted"):
        resources.ResourceClient(settings).request(method, path)
    assert requests == []


def test_redirect_and_private_error_body_are_not_exposed(settings, upstream):
    requests, responses = upstream
    responses["GET", "/api/datasources"] = (302, {"private": "fixture-secret"})
    with pytest.raises(RuntimeError, match="returned 302") as error:
        resources.ResourceClient(settings).request("GET", "/api/datasources")
    assert "fixture-secret" not in str(error.value)
    assert len(requests) == 1


def dashboard_response(folder="folder-a"):
    return {
        "dashboard": {"uid": "dashboard-a", "title": "Unicode café", "version": 3, "id": 17},
        "meta": {"folderUid": folder},
    }


def test_export_text_survives_mcp_without_reserialising(settings, upstream):
    _, responses = upstream
    dashboard = dashboard_response()
    responses["GET", "/api/dashboards/uid/dashboard-a"] = (200, dashboard)
    server = resources.create_server(settings)
    result = asyncio.run(server.call_tool("export_dashboard", {"uid": "dashboard-a"}))
    content, _ = result
    assert content[0].text == resources.sync.formatted_json(dashboard["dashboard"])


def test_existing_dashboard_cannot_escape_folder_scope(settings, upstream):
    _, responses = upstream
    responses["GET", "/api/dashboards/uid/dashboard-a"] = (200, dashboard_response("other"))
    with pytest.raises(ValueError, match="scope"):
        resources.ResourceTools(settings).export_dashboard("dashboard-a")


def test_preview_is_read_only_and_stale_overwrite_is_rejected(settings, upstream):
    requests, responses = upstream
    responses["GET", "/api/dashboards/uid/dashboard-a"] = (200, dashboard_response())
    tools = resources.ResourceTools(settings)
    document = json.dumps({"uid": "dashboard-a", "title": "Updated"})
    preview = tools.import_dashboard(document, "folder-a")
    assert preview["revision"]
    assert all(request.method == "GET" for request in requests)
    with pytest.raises(ValueError, match="revision differs"):
        tools.import_dashboard(document, "folder-a", False, True, "stale")
    assert all(request.method == "GET" for request in requests)
    responses["POST", "/api/dashboards/db"] = (200, {"uid": "dashboard-a", "status": "success"})
    tools.import_dashboard(document, "folder-a", False, True, preview["revision"])
    payload = json.loads(requests[-1].content)
    assert payload["dashboard"]["id"] is None
    assert payload["dashboard"]["uid"] == "dashboard-a"
    assert payload["folderUid"] == "folder-a"


def alert_document(uids=("rule-a",)):
    return {
        "apiVersion": 1,
        "groups": [
            {
                "orgId": 2,
                "folder": "Folder A",
                "name": "Group A",
                "interval": "1m",
                "rules": [{"uid": uid, "title": uid, "data": []} for uid in uids],
            }
        ],
    }


def test_alert_group_export_text_is_preserved(settings, upstream):
    _, responses = upstream
    responses["GET", "/api/v1/provisioning/alert-rules"] = (
        200,
        [{"uid": "rule-a", "folderUID": "folder-a", "ruleGroup": "Group A"}],
    )
    responses["GET", "/api/v1/provisioning/folder/folder-a/rule-groups/Group A/export"] = (
        200,
        alert_document(),
    )
    result = resources.ResourceTools(settings).export_alert_rule_group("folder-a", "Group A")
    assert result == resources.sync.formatted_json(alert_document())


def test_alert_import_uses_upstream_conversion_and_no_writes_in_preview(settings, upstream):
    requests, responses = upstream
    path = "/api/v1/provisioning/folder/folder-a/rule-groups/Group A"
    responses["GET", "/api/v1/provisioning/alert-rules"] = (200, [])
    responses["PUT", path] = (200, {"title": "Group A"})
    tools = resources.ResourceTools(settings)
    document = alert_document()
    del document["groups"][0]["orgId"]
    preview = tools.import_alert_rule_group(json.dumps(document), "folder-a")
    assert preview["dry_run"]
    assert all(request.method == "GET" for request in requests)
    tools.import_alert_rule_group(json.dumps(document), "folder-a", dry_run=False)
    payload = json.loads(requests[-1].content)
    assert payload["interval"] == 60
    assert payload["rules"][0]["orgID"] == 2
    assert requests[-1].headers["x-disable-provenance"] == "true"


def test_group_import_cannot_delete_or_move_other_rules(settings, upstream):
    requests, responses = upstream
    path = "/api/v1/provisioning/folder/folder-a/rule-groups/Group A"
    responses["GET", path] = (200, {"rules": [{"uid": "rule-a"}, {"uid": "rule-b"}]})
    tools = resources.ResourceTools(settings)
    with pytest.raises(ValueError, match="remove existing"):
        tools.import_alert_rule_group(json.dumps(alert_document()), "folder-a")
    responses["GET", path] = (404, {})
    responses["GET", "/api/v1/provisioning/alert-rules"] = (
        200,
        [{"uid": "rule-a", "folderUID": "other", "ruleGroup": "other"}],
    )
    with pytest.raises(ValueError, match="different folder"):
        tools.import_alert_rule_group(json.dumps(alert_document()), "folder-a", dry_run=False)
    assert all(request.method == "GET" for request in requests)


def test_unknown_configuration_fails_closed(monkeypatch):
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.invalid")
    monkeypatch.setenv("GRAFANA_AUTH", "fixture-token")
    monkeypatch.setenv("GRAFANA_RESOURCE_OPERATIONS", "export_dashboard,delete_everything")
    with pytest.raises(ValueError, match="unknown"):
        resources.Settings.from_env()


def silence_fixture():
    start = datetime.now(UTC)
    return {
        "id": "silence-a",
        "matchers": [
            {"name": "__alert_rule_uid__", "value": "rule-a", "isRegex": False, "isEqual": True}
        ],
        "startsAt": start.isoformat(),
        "endsAt": (start + timedelta(hours=1)).isoformat(),
        "comment": "Maintenance",
        "createdBy": "Operator",
    }


def mock_rule(responses, folder="folder-a", org=2):
    responses["GET", "/api/v1/provisioning/alert-rules"] = (
        200,
        [{"uid": "rule-a", "folderUID": folder, "orgID": org}],
    )


def contact_fixture():
    return {
        "uid": "contact-a",
        "name": "Squadcast",
        "type": "webhook",
        "settings": {
            "url": "[REDACTED]",
            "authorization_credentials": "[REDACTED]",
            "unknownVendorKey": "vendor-value",
            "message": "Original message",
        },
        "disableResolveMessage": False,
    }


def test_silence_preview_and_create_fix_rule_target(settings, upstream):
    requests, responses = upstream
    mock_rule(responses)
    current = silence_fixture()
    tools = resources.ResourceTools(settings)
    arguments = (current["startsAt"], current["endsAt"], "Maintenance")
    preview = tools.create_silence(*arguments, rule_uid="rule-a")
    assert preview["proposed"]["matchers"] == current["matchers"]
    assert all(request.method == "GET" for request in requests)
    responses["POST", resources.SILENCES_PATH] = (200, {"silenceID": "silence-a"})
    assert (
        tools.create_silence(*arguments, rule_uid="rule-a", dry_run=False)["silence_id"]
        == "silence-a"
    )
    assert requests[-1].method == "POST"
    assert requests[-1].url.path == resources.SILENCES_PATH
    assert json.loads(requests[-1].content)["matchers"] == current["matchers"]
    with pytest.raises(ValueError, match="duplicate explicit rule UID"):
        tools.create_silence(
            *arguments, rule_uid="rule-a", matchers=json.dumps(current["matchers"]), dry_run=False
        )
    assert sum(request.method == "POST" for request in requests) == 1


def test_long_silences_can_be_created_and_updated(settings, upstream):
    requests, responses = upstream
    mock_rule(responses)
    start = datetime.now(UTC)
    end = start + timedelta(days=183)
    responses["POST", resources.SILENCES_PATH] = (200, {"silenceID": "silence-a"})
    tools = resources.ResourceTools(settings)
    tools.create_silence(
        start.isoformat(), end.isoformat(), "Six months", rule_uid="rule-a", dry_run=False
    )
    assert json.loads(requests[-1].content)["endsAt"] == end.isoformat()
    current = silence_fixture()
    responses["GET", "/api/alertmanager/grafana/api/v2/silence/silence-a"] = (200, current)
    args = ("silence-a", start.isoformat(), end.isoformat(), "Six months")
    preview = tools.update_silence(*args)
    tools.update_silence(*args, dry_run=False, expected_revision=preview["revision"])
    assert json.loads(requests[-1].content)["endsAt"] == end.isoformat()


@pytest.mark.parametrize(("folder", "org"), [("other", 2), ("folder-a", 3)])
def test_silence_rule_cannot_escape_folder_or_org(settings, upstream, folder, org):
    requests, responses = upstream
    mock_rule(responses, folder, org)
    silence = silence_fixture()
    with pytest.raises(ValueError, match="scope"):
        resources.ResourceTools(settings).create_silence(
            silence["startsAt"], silence["endsAt"], "Maintenance", rule_uid="rule-a", dry_run=False
        )
    assert all(request.method == "GET" for request in requests)


@pytest.mark.parametrize("kind", ["missing_timezone", "reversed", "expired"])
def test_silence_rejects_invalid_time_without_write(settings, upstream, kind):
    requests, responses = upstream
    mock_rule(responses)
    start = datetime.now(UTC)
    end = start + timedelta(hours=1)
    if kind == "missing_timezone":
        start = start.replace(tzinfo=None)
    elif kind == "reversed":
        end = start - timedelta(minutes=1)
    else:
        start, end = start - timedelta(hours=2), start - timedelta(hours=1)
    with pytest.raises(ValueError):
        resources.ResourceTools(settings).create_silence(
            start.isoformat(), end.isoformat(), "Maintenance", rule_uid="rule-a", dry_run=False
        )
    assert all(request.method == "GET" for request in requests)


@pytest.mark.parametrize("operation", ["update", "expire"])
def test_silence_edit_requires_revision_and_uses_correct_route(settings, upstream, operation):
    requests, responses = upstream
    mock_rule(responses)
    current = silence_fixture()
    path = "/api/alertmanager/grafana/api/v2/silence/silence-a"
    responses["GET", path] = (200, current)
    responses["POST", resources.SILENCES_PATH] = (200, {"silenceID": "silence-a"})
    responses["DELETE", path] = (200, {})
    tools = resources.ResourceTools(settings)
    method = tools.update_silence if operation == "update" else tools.expire_silence
    args = ("silence-a", current["startsAt"], current["endsAt"], "New reason")
    if operation == "expire":
        args = ("silence-a",)
    preview = method(*args)
    assert all(request.method == "GET" for request in requests)
    with pytest.raises(ValueError, match="revision differs"):
        method(*args, dry_run=False, expected_revision="stale")
    assert all(request.method == "GET" for request in requests)
    method(*args, dry_run=False, expected_revision=preview["revision"])
    assert requests[-1].method == ("POST" if operation == "update" else "DELETE")
    assert requests[-1].url.path == (resources.SILENCES_PATH if operation == "update" else path)
    if operation == "update":
        assert json.loads(requests[-1].content)["id"] == "silence-a"


@pytest.mark.parametrize(
    "matchers", [[], [{"name": "__alert_rule_uid__", "value": ".*", "isRegex": True}]]
)
def test_folder_scope_still_rejects_broad_silences(settings, upstream, matchers):
    requests, responses = upstream
    current = silence_fixture()
    current["matchers"] = matchers
    responses["GET", "/api/alertmanager/grafana/api/v2/silence/silence-a"] = (200, current)
    with pytest.raises(ValueError, match="unrestricted folder scope"):
        resources.ResourceTools(settings).expire_silence("silence-a", dry_run=False)
    assert all(request.method == "GET" for request in requests)


def test_label_only_maintenance_silence_lifecycle(settings, upstream):
    requests, responses = upstream
    settings = replace(settings, folders=frozenset())
    matchers = [
        {"name": "source_hostname", "value": "potato", "isRegex": False, "isEqual": False},
        {"name": "node_name", "value": "potato", "isRegex": False, "isEqual": False},
    ]
    current = {**silence_fixture(), "matchers": matchers}
    path = "/api/alertmanager/grafana/api/v2/silence/silence-a"
    responses["POST", resources.SILENCES_PATH] = (200, {"silenceID": "silence-a"})
    responses["GET", resources.SILENCES_PATH] = (200, [current])
    responses["GET", path] = (200, current)
    responses["DELETE", path] = (200, {})
    tools = resources.ResourceTools(settings)
    args = (current["startsAt"], current["endsAt"], "Maintenance")
    preview = tools.create_silence(*args, matchers=json.dumps(matchers))
    assert requests == []
    assert preview["proposed"]["matchers"] == matchers
    tools.create_silence(*args, matchers=json.dumps(matchers), dry_run=False)
    assert json.loads(requests[-1].content)["matchers"] == matchers
    assert tools.list_silences()["silences"] == [current]
    assert tools.get_silence("silence-a")["silence"] == current
    preview = tools.update_silence("silence-a", *args)
    assert preview["proposed"]["matchers"] == matchers
    tools.update_silence("silence-a", *args, dry_run=False, expected_revision=preview["revision"])
    assert json.loads(requests[-1].content)["matchers"] == matchers
    replacement = [{"name": "testing", "value": "true", "isRegex": False}]
    preview = tools.update_silence("silence-a", *args, matchers=json.dumps(replacement))
    assert preview["proposed"]["matchers"] == replacement
    preview = tools.expire_silence("silence-a")
    tools.expire_silence("silence-a", dry_run=False, expected_revision=preview["revision"])
    assert requests[-1].method == "DELETE"


def test_empty_label_only_silence_and_folder_escape_are_rejected(settings, upstream):
    requests, _ = upstream
    current = silence_fixture()
    args = (current["startsAt"], current["endsAt"], "Maintenance")
    with pytest.raises(ValueError, match="at least one"):
        resources.ResourceTools(replace(settings, folders=frozenset())).create_silence(*args)
    matchers = '[{"name":"testing","value":"true","isRegex":false}]'
    with pytest.raises(ValueError, match="unrestricted folder scope"):
        resources.ResourceTools(settings).create_silence(*args, matchers=matchers, dry_run=False)
    assert requests == []


def test_silence_list_excludes_broad_and_other_rule_matches(settings, upstream):
    _, responses = upstream
    mock_rule(responses)
    current = silence_fixture()
    other = {**current, "id": "other", "matchers": []}
    responses["GET", resources.SILENCES_PATH] = (200, [current, other])
    assert resources.ResourceTools(settings).list_silences("rule-a")["silences"] == [current]


def test_contact_preview_hides_unknown_settings_and_preserves_secrets_on_put(settings, upstream):
    requests, responses = upstream
    current = contact_fixture()
    responses["GET", resources.CONTACTS_PATH] = (200, [current])
    responses["PUT", f"{resources.CONTACTS_PATH}/contact-a"] = (200, {"secret": "private-response"})
    tools = resources.ResourceTools(settings)
    listing = tools.list_contact_points()
    preview = tools.update_contact_point("contact-a", '{"message":"Updated"}')
    for output in (listing, preview):
        assert "private.invalid" not in json.dumps(output)
        assert "vendor-value" in json.dumps(output)
    assert all(request.method == "GET" for request in requests)
    with pytest.raises(ValueError, match="revision differs"):
        tools.update_contact_point("contact-a", dry_run=False, expected_revision="stale")
    result = tools.update_contact_point(
        "contact-a", '{"message":"Updated"}', dry_run=False, expected_revision=preview["revision"]
    )
    payload = json.loads(requests[-1].content)
    assert payload["settings"] == {**current["settings"], "message": "Updated"}
    assert requests[-1].headers["x-disable-provenance"] == "true"
    assert "private-response" not in json.dumps(result)


def test_contact_nested_edits_preserve_redacted_settings(settings, upstream):
    requests, responses = upstream
    current = contact_fixture()
    current["settings"]["tlsConfig"] = {"clientKey": resources.REDACTED, "serverName": "old"}
    responses["GET", resources.CONTACTS_PATH] = (200, [current])
    responses["PUT", f"{resources.CONTACTS_PATH}/contact-a"] = (200, {})
    tools = resources.ResourceTools(settings)
    patch = '{"tlsConfig":{"serverName":"new"},"unknownVendorKey":"updated"}'
    preview = tools.update_contact_point("contact-a", patch)
    tools.update_contact_point(
        "contact-a", patch, dry_run=False, expected_revision=preview["revision"]
    )
    payload = json.loads(requests[-1].content)
    assert payload["settings"]["tlsConfig"] == {
        "clientKey": resources.REDACTED,
        "serverName": "new",
    }
    assert payload["settings"]["unknownVendorKey"] == "updated"
    writes = sum(request.method == "PUT" for request in requests)
    for rejected in ('{"tlsConfig":null}', '{"tlsConfig":{"clientKey":"replacement"}}'):
        with pytest.raises(ValueError, match="managed in Grafana"):
            tools.update_contact_point("contact-a", rejected, dry_run=False)
    assert sum(request.method == "PUT" for request in requests) == writes


def test_contact_secret_patches_reject_without_writes(settings, upstream):
    requests, responses = upstream
    responses["GET", resources.CONTACTS_PATH] = (200, [contact_fixture()])
    tools = resources.ResourceTools(settings)
    with pytest.raises(ValueError, match="managed in Grafana"):
        tools.update_contact_point("contact-a", '{"url":"secret-url"}', dry_run=False)
    assert all(request.method == "GET" for request in requests)


def test_notification_policy_rejects_restricted_folder_scope(settings, upstream):
    requests, _ = upstream
    scoped = replace(settings, folders=frozenset({"restricted"}))
    with pytest.raises(ValueError, match="organisation-wide"):
        resources.ResourceTools(scoped).update_notification_policy('{"receiver":"Squadcast"}')
    assert requests == []


def test_policy_preview_revision_and_shared_routes(settings, upstream):
    requests, responses = upstream
    tools = resources.ResourceTools(replace(settings, folders=frozenset()))
    current = {"receiver": "Default", "routes": [{"receiver": "Existing", "continue": True}]}
    proposed = {**current, "group_wait": "1m"}
    responses["GET", resources.POLICY_PATH] = (200, current)
    responses["PUT", resources.POLICY_PATH] = (200, {})
    preview = tools.update_notification_policy(json.dumps(proposed))
    assert all(request.method == "GET" for request in requests)
    with pytest.raises(ValueError, match="revision differs"):
        tools.update_notification_policy(json.dumps(proposed), False, "stale")
    tools.update_notification_policy(json.dumps(proposed), False, preview["revision"])
    assert requests[-1].method == "PUT"
    assert json.loads(requests[-1].content)["routes"] == current["routes"]


@pytest.mark.parametrize(
    ("operation", "method", "path"),
    [
        ("list_silences", "POST", resources.SILENCES_PATH),
        ("create_silence", "DELETE", "/api/alertmanager/grafana/api/v2/silence/silence-a"),
        ("update_contact_point", "PUT", resources.POLICY_PATH),
        ("list_contact_points", "GET", resources.CONTACTS_PATH + "?decrypt=true"),
    ],
)
def test_alerting_transport_cannot_switch_operation_or_add_query(
    settings, upstream, operation, method, path
):
    requests, _ = upstream
    with pytest.raises(ValueError, match="not permitted"):
        resources.ResourceClient(settings, path, operation).request(method, path)
    assert requests == []


def test_disabled_alerting_operations_never_reach_transport(settings, upstream):
    requests, _ = upstream
    restricted = replace(settings, operations=frozenset({"export_dashboard"}))
    with pytest.raises(ValueError, match="not enabled"):
        resources.ResourceTools(restricted).list_contact_points()
    assert requests == []


def test_environment_rejects_policy_writes_with_folder_scope(monkeypatch):
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.invalid")
    monkeypatch.setenv("GRAFANA_AUTH", "fixture-token")
    monkeypatch.setenv("GRAFANA_RESOURCE_OPERATIONS", "update_notification_policy")
    monkeypatch.setenv("GRAFANA_RESOURCE_FOLDER_UIDS", "folder-a")
    with pytest.raises(ValueError, match="organisation-wide"):
        resources.Settings.from_env()


def test_silence_requires_existing_rule_and_renders_offset_as_utc(settings, upstream):
    requests, responses = upstream
    responses["GET", "/api/v1/provisioning/alert-rules"] = (200, [])
    start = datetime.now(UTC) + timedelta(hours=1)
    end = start + timedelta(hours=1)
    with pytest.raises(ValueError, match="does not exist"):
        resources.ResourceTools(settings).create_silence(
            start.isoformat(),
            end.isoformat(),
            "Maintenance",
            rule_uid="missing-rule",
            dry_run=False,
        )
    assert all(request.method == "GET" for request in requests)
    mock_rule(responses)
    offset = timezone(timedelta(hours=2))
    preview = resources.ResourceTools(settings).create_silence(
        start.astimezone(offset).isoformat(),
        end.astimezone(offset).isoformat(),
        "Maintenance",
        rule_uid="rule-a",
    )
    assert preview["proposed"]["startsAt"] == start.isoformat()
    assert preview["proposed"]["endsAt"] == end.isoformat()


def test_contact_list_and_updates_cover_all_existing_integrations(settings, upstream):
    _, responses = upstream
    contact = contact_fixture()
    responses["GET", resources.CONTACTS_PATH] = (200, [contact, {**contact, "uid": "contact-b"}])
    tools = resources.ResourceTools(settings)
    result = tools.list_contact_points()
    assert [item["contact_point"]["uid"] for item in result["contact_points"]] == [
        "contact-a",
        "contact-b",
    ]
    assert result["contact_points"][0]["contact_point"]["settings"]["url"] == resources.REDACTED
    responses["PUT", f"{resources.CONTACTS_PATH}/contact-b"] = (200, {})
    preview = tools.update_contact_point("contact-b", '{"unknownVendorKey":"Updated"}')
    tools.update_contact_point(
        "contact-b",
        '{"unknownVendorKey":"Updated"}',
        dry_run=False,
        expected_revision=preview["revision"],
    )
