"""Generic, policy-controlled MCP adapter for the pinned Grafana sync script."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import os
import re
import socket
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote, urlsplit

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import JSONResponse

import sync_grafana_resources as sync

OPERATIONS = {
    "export_dashboard",
    "export_alert_rule_group",
    "import_dashboard",
    "import_alert_rule_group",
    "list_silences",
    "get_silence",
    "create_silence",
    "update_silence",
    "expire_silence",
    "list_contact_points",
    "update_contact_point",
    "get_notification_policy",
    "update_notification_policy",
}
MAX_JSON_BYTES = 4 * 1024 * 1024
SILENCES_PATH = "/api/alertmanager/grafana/api/v2/silences"
CONTACTS_PATH = "/api/v1/provisioning/contact-points"
POLICY_PATH = "/api/v1/provisioning/policies"
REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class Settings:
    url: str
    auth: str
    org_id: int
    operations: frozenset[str]
    folders: frozenset[str]
    dashboards: frozenset[str]

    @classmethod
    def from_env(cls):
        url = os.environ["GRAFANA_URL"].rstrip("/")
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "GRAFANA_URL must be an HTTP(S) base URL without credentials or query."
            )
        auth = os.environ["GRAFANA_AUTH"]
        sync.authorization_header(auth)
        org_id = int(os.environ.get("GRAFANA_ORG_ID", "1"))
        if org_id < 1:
            raise ValueError("GRAFANA_ORG_ID must be positive.")
        operations = frozenset(
            item.strip()
            for item in os.environ.get(
                "GRAFANA_RESOURCE_OPERATIONS", "export_dashboard,export_alert_rule_group"
            ).split(",")
            if item.strip()
        )
        if not operations or operations - OPERATIONS:
            raise ValueError("GRAFANA_RESOURCE_OPERATIONS contains no operations or unknown names.")
        folders = frozenset(
            item.strip()
            for item in os.environ.get("GRAFANA_RESOURCE_FOLDER_UIDS", "").split(",")
            if item.strip()
        )
        dashboards = frozenset(
            item.strip()
            for item in os.environ.get("GRAFANA_RESOURCE_DASHBOARD_UIDS", "").split(",")
            if item.strip()
        )
        if "update_notification_policy" in operations and folders:
            raise ValueError("Policy writes require organisation-wide folder scope.")
        return cls(
            url,
            auth,
            org_id,
            operations,
            folders,
            dashboards,
        )

    def check_folder(self, uid: str):
        validate_uid(uid)
        if self.folders and uid not in self.folders:
            raise ValueError("Folder UID is outside the configured resource scope.")

    def check_dashboard(self, uid: str):
        validate_uid(uid)
        if self.dashboards and uid not in self.dashboards:
            raise ValueError("Dashboard UID is outside the configured resource scope.")


def validate_uid(uid: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", uid):
        raise ValueError("UID must contain only letters, digits, underscores or hyphens.")


def revision(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class ResourceClient(sync.GrafanaClient):
    """Use upstream auth handling with fixed routes, organisation and no redirects."""

    def __init__(
        self, settings: Settings, write_path: str | None = None, alerting_operation: str = ""
    ):
        super().__init__(settings.url, settings.auth)
        self.settings = settings
        self.write_path = write_path
        self.write_result = None
        self.alerting_operation = alerting_operation

    def request_text(self, method, path, body=None, extra_headers=None):
        parsed = urlsplit(path)
        readable = (
            parsed.path in {"/api/search", "/api/datasources", "/api/frontend/settings"}
            or parsed.path == "/api/v1/provisioning/alert-rules"
            or re.fullmatch(r"/api/dashboards/uid/[A-Za-z0-9_-]+", parsed.path)
            or re.fullmatch(
                r"/apis/dashboard.grafana.app/v1beta1/namespaces/default/dashboards/[A-Za-z0-9_-]+",
                parsed.path,
            )
            or re.fullmatch(
                r"/api/v1/provisioning/folder/[A-Za-z0-9_-]+/rule-groups/[^/]+(?:/export)?",
                parsed.path,
            )
        )
        writable = (method == "POST" and path == self.write_path == "/api/dashboards/db") or (
            method == "PUT"
            and path == self.write_path
            and re.fullmatch(r"/api/v1/provisioning/folder/[A-Za-z0-9_-]+/rule-groups/[^/]+", path)
        )
        if self.alerting_operation:
            if self.alerting_operation not in self.settings.operations:
                raise ValueError("Alerting operation is not enabled.")
            # This client is dedicated to one named alerting operation. It cannot
            # inherit the sync script's unrelated read/write routes.
            operation = self.alerting_operation
            silence_path = bool(
                re.fullmatch(
                    r"/api/alertmanager/grafana/api/v2/silence/[A-Za-z0-9_-]+", parsed.path
                )
            )
            if "silence" in operation:
                readable = parsed.path == "/api/v1/provisioning/alert-rules" or (
                    parsed.path == SILENCES_PATH if operation == "list_silences" else silence_path
                )
            elif "contact_point" in operation:
                readable = parsed.path == CONTACTS_PATH
            else:
                readable = parsed.path == POLICY_PATH
            writable = path == self.write_path and (
                (
                    operation in {"create_silence", "update_silence"}
                    and method == "POST"
                    and path == SILENCES_PATH
                )
                or (operation == "expire_silence" and method == "DELETE" and silence_path)
                or (
                    operation == "update_contact_point"
                    and method == "PUT"
                    and re.fullmatch(r"/api/v1/provisioning/contact-points/[A-Za-z0-9_-]+", path)
                )
                or (
                    operation == "update_notification_policy"
                    and method == "PUT"
                    and path == POLICY_PATH
                )
            )
            if parsed.query:
                raise ValueError("Alerting API query parameters are not permitted.")
        if parsed.scheme or parsed.netloc or not ((method == "GET" and readable) or writable):
            raise ValueError("API method or endpoint is not permitted for this operation.")
        if method == "POST" and not self.alerting_operation:
            self.settings.check_dashboard(body["dashboard"]["uid"])
            self.settings.check_folder(body.get("folderUid") or "general")
            if body["dashboard"].get("id") is not None:
                raise ValueError("Dashboard writes must target the UID, not a numeric ID.")
        elif method == "PUT" and not self.alerting_operation:
            self.settings.check_folder(body["folderUid"])
            for rule in body["rules"]:
                if rule["orgID"] != self.settings.org_id:
                    raise ValueError("Alert rule organisation is outside the configured scope.")
        headers = {
            "Authorization": self.authorization,
            "X-Grafana-Org-Id": str(self.settings.org_id),
            "Accept": "application/json",
        }
        if extra_headers:
            if extra_headers != {"X-Disable-Provenance": "true"}:
                raise ValueError("Additional API headers are not permitted.")
            headers.update(extra_headers)
        try:
            with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
                response = client.request(method, self.url + path, headers=headers, json=body)
        except httpx.HTTPError:
            raise RuntimeError(
                "Grafana connection failed; check sidecar connectivity and TLS."
            ) from None
        if not 200 <= response.status_code < 300:
            # Preserve upstream's 404 detection without returning private response bodies.
            raise RuntimeError(f"Grafana API returned {response.status_code}: request rejected.")
        if len(response.content) > MAX_JSON_BYTES:
            raise ValueError("Grafana response exceeds the 4 MiB resource limit.")
        if method == "GET" and parsed.path.startswith("/api/dashboards/uid/"):
            result = response.json()
            uid = parsed.path.rsplit("/", 1)[1]
            self.settings.check_dashboard(uid)
            if result["dashboard"]["uid"] != uid:
                raise ValueError("Grafana returned an unexpected dashboard UID.")
            self.settings.check_folder(result["meta"].get("folderUid") or "general")
        if method != "GET":
            self.write_result = response.json() if response.content else None
        return response.text

    def dashboard(self, uid: str):
        self.settings.check_dashboard(uid)
        try:
            result = self.request("GET", f"/api/dashboards/uid/{uid}")
        except RuntimeError as error:
            if "returned 404:" in str(error):
                return None
            raise
        return result["dashboard"]


class ResourceTools:
    def __init__(self, settings: Settings):
        self.settings = settings

    def export_dashboard(self, uid: str, for_sharing_externally: bool = False) -> str:
        """Export one dashboard as the sync script's formatted JSON text."""
        client = ResourceClient(self.settings)
        if client.dashboard(uid) is None:
            raise ValueError("Dashboard does not exist.")
        with TemporaryDirectory(prefix="grafana-resource-") as directory:
            path = Path(directory) / "dashboard.json"
            args = argparse.Namespace(
                uids=[uid], output_file=str(path), for_sharing_externally=for_sharing_externally
            )
            with redirect_stdout(io.StringIO()):
                sync.export_dashboards(args, client)
            return path.read_text(encoding="utf-8")

    def export_alert_rule_group(self, folder_uid: str, rule_group: str) -> str:
        """Export one alert-rule group as the sync script's formatted JSON text."""
        self.settings.check_folder(folder_uid)
        validate_group_name(rule_group)
        with TemporaryDirectory(prefix="grafana-resource-") as directory:
            args = argparse.Namespace(
                folder_uid=folder_uid, rule_group=rule_group, output_dir=directory
            )
            with redirect_stdout(io.StringIO()):
                sync.export_alert_rules(args, ResourceClient(self.settings))
            return next(Path(directory).glob("*.json")).read_text(encoding="utf-8")

    def import_dashboard(
        self,
        document: str,
        folder_uid: str,
        dry_run: bool = True,
        overwrite: bool = False,
        expected_revision: str = "",
    ) -> dict:
        """Import one JSON dashboard; dry-run returns a diff and revision for overwriting."""
        dashboard = parse_document(document)
        uid = dashboard.get("uid")
        if not isinstance(uid, str) or not dashboard.get("title"):
            raise ValueError("Dashboard must have an explicit UID and title.")
        self.settings.check_folder(folder_uid)
        client = ResourceClient(self.settings, None if dry_run else "/api/dashboards/db")
        current = client.dashboard(uid)
        check_overwrite(current, dry_run, overwrite, expected_revision)
        prepared = dashboard
        if dashboard.get("__inputs"):
            prepared = sync.prepare_dashboard_import(
                dashboard, client.request("GET", "/api/datasources")
            )
        if prepared["uid"] != uid:
            raise ValueError("Datasource input resolution must not change the dashboard UID.")
        prepared = dict(prepared, id=None)
        if dry_run:
            return {
                "dry_run": True,
                "uid": uid,
                "folder_uid": folder_uid,
                "revision": revision(current) if current else "",
                "diff": "".join(
                    difflib.unified_diff(
                        sync.formatted_json(current or {}).splitlines(keepends=True),
                        sync.formatted_json(prepared).splitlines(keepends=True),
                        fromfile="grafana",
                        tofile="proposed",
                    )
                ),
            }
        with TemporaryDirectory(prefix="grafana-resource-") as directory:
            path = Path(directory) / "dashboard.json"
            sync.write_json(path, prepared)
            args = argparse.Namespace(
                input_file=str(path),
                folder=None,
                folder_uid=None if folder_uid == "general" else folder_uid,
                dry_run=False,
                overwrite=overwrite,
            )
            with redirect_stdout(io.StringIO()):
                sync.import_dashboards(args, client)
        return {"dry_run": False, "uid": uid, "result": client.write_result}

    def import_alert_rule_group(
        self,
        document: str,
        folder_uid: str,
        dry_run: bool = True,
        overwrite: bool = False,
        expected_revision: str = "",
    ) -> dict:
        """Import one native alert-group export; omitting existing rules is rejected."""
        value = parse_document(document)
        group = sync.validate_alert_rule_group_document(value, Path("document.json"))
        self.settings.check_folder(folder_uid)
        validate_group_name(group["name"])
        if group.get("orgId", self.settings.org_id) != self.settings.org_id:
            raise ValueError(
                "Alert document organisation differs from the configured organisation."
            )
        group.setdefault("orgId", self.settings.org_id)
        path = (
            f"/api/v1/provisioning/folder/{folder_uid}/rule-groups/{quote(group['name'], safe='')}"
        )
        client = ResourceClient(self.settings, None if dry_run else path)
        try:
            current = client.request("GET", path)
        except RuntimeError as error:
            if "returned 404:" not in str(error):
                raise
            current = None
        check_overwrite(current, dry_run, overwrite, expected_revision)
        uids = [rule.get("uid") for rule in group["rules"]]
        if any(not isinstance(uid, str) for uid in uids) or len(set(uids)) != len(uids):
            raise ValueError("Every alert rule must have a distinct explicit UID.")
        for uid in uids:
            validate_uid(uid)
        if current and {rule["uid"] for rule in current["rules"]} - set(uids):
            raise ValueError("Import would remove existing rules; rule deletion is not enabled.")
        for rule in client.request("GET", "/api/v1/provisioning/alert-rules"):
            if rule["uid"] in uids and (
                rule["folderUID"] != folder_uid or rule["ruleGroup"] != group["name"]
            ):
                raise ValueError("An incoming rule UID belongs to a different folder or group.")
        output = io.StringIO()
        with TemporaryDirectory(prefix="grafana-resource-") as directory:
            file = Path(directory) / "alert-group.json"
            sync.write_json(file, value)
            args = argparse.Namespace(
                input_file=str(file),
                folder_uid=folder_uid,
                overwrite=overwrite or dry_run,
                dry_run=dry_run,
            )
            with redirect_stdout(output):
                sync.import_alert_rules(args, client)
        return {
            "dry_run": dry_run,
            "folder_uid": folder_uid,
            "rule_group": group["name"],
            "revision": revision(current) if current else "",
            "preview": output.getvalue() if dry_run else "",
            "result": client.write_result,
        }

    def alerting_client(self, operation: str, write_path: str | None = None):
        return ResourceClient(self.settings, write_path, operation)

    def check_rule(self, client: ResourceClient, rule_uid: str):
        validate_uid(rule_uid)
        rules = client.request("GET", "/api/v1/provisioning/alert-rules")
        for rule in rules:
            if rule["uid"] == rule_uid:
                self.settings.check_folder(rule["folderUID"])
                if rule["orgID"] != self.settings.org_id:
                    raise ValueError("Alert rule organisation is outside the configured scope.")
                return
        raise ValueError("Alert rule does not exist.")

    def list_silences(self, rule_uid: str = "") -> dict:
        """List organisation silences, optionally filtered by an exact rule UID."""
        client = self.alerting_client("list_silences")
        if rule_uid:
            self.check_rule(client, rule_uid)
        silences = client.request("GET", SILENCES_PATH)
        if rule_uid:
            silences = [item for item in silences if silence_rule(item) == rule_uid]
        elif self.settings.folders:
            rules = client.request("GET", "/api/v1/provisioning/alert-rules")
            allowed = {
                rule["uid"]
                for rule in rules
                if rule["folderUID"] in self.settings.folders
                and rule["orgID"] == self.settings.org_id
            }
            silences = [item for item in silences if silence_rule(item) in allowed]
        return {"silences": silences}

    def check_silence_scope(self, client: ResourceClient, value: dict):
        if self.settings.folders:
            rule_uid = silence_rule(value)
            if rule_uid is None:
                raise ValueError("Label-only silences require unrestricted folder scope.")
            self.check_rule(client, rule_uid)

    def scoped_silence(self, client: ResourceClient, silence_id: str):
        validate_uid(silence_id)
        current = client.request("GET", f"/api/alertmanager/grafana/api/v2/silence/{silence_id}")
        if current["id"] != silence_id:
            raise ValueError("Grafana returned an unexpected silence ID.")
        self.check_silence_scope(client, current)
        return current

    def get_silence(self, silence_id: str) -> dict:
        """Read one silence and its revision for editing or early expiry."""
        current = self.scoped_silence(self.alerting_client("get_silence"), silence_id)
        return {"silence": current, "revision": revision(current)}

    def create_silence(
        self,
        starts_at: str,
        ends_at: str,
        comment: str,
        matchers: str = "[]",
        rule_uid: str = "",
        created_by: str = "Grafana Resource MCP",
        dry_run: bool = True,
    ) -> dict:
        """Preview/create a label-based silence; optionally restrict it to one rule UID."""
        client = self.alerting_client("create_silence", None if dry_run else SILENCES_PATH)
        if rule_uid:
            self.check_rule(client, rule_uid)
        proposed = silence_document(rule_uid, starts_at, ends_at, comment, matchers, created_by)
        self.check_silence_scope(client, proposed)
        if dry_run:
            return {"dry_run": True, "proposed": proposed}
        result = client.request("POST", SILENCES_PATH, proposed)
        # Silence responses contain an ID, never a contact-point credential.
        return {"dry_run": False, "silence_id": result["silenceID"]}

    def update_silence(
        self,
        silence_id: str,
        starts_at: str,
        ends_at: str,
        comment: str,
        matchers: str | None = None,
        dry_run: bool = True,
        expected_revision: str = "",
    ) -> dict:
        """Preview/edit a silence; omitted matchers are retained. Apply requires its revision."""
        client = self.alerting_client("update_silence", None if dry_run else SILENCES_PATH)
        current = self.scoped_silence(client, silence_id)
        rule_uid = silence_rule(current) or ""
        if matchers is None:
            matchers = json.dumps(
                [
                    item
                    for item in current["matchers"]
                    if not rule_uid or item["name"] != "__alert_rule_uid__"
                ]
            )
        proposed = silence_document(
            rule_uid,
            starts_at,
            ends_at,
            comment,
            matchers,
            current["createdBy"],
        )
        self.check_silence_scope(client, proposed)
        proposed["id"] = silence_id
        preview = change_preview(current, proposed, dry_run, expected_revision)
        if dry_run:
            return preview
        result = client.request("POST", SILENCES_PATH, proposed)
        return {"dry_run": False, "silence_id": result["silenceID"]}

    def expire_silence(
        self, silence_id: str, dry_run: bool = True, expected_revision: str = ""
    ) -> dict:
        """Preview/expire a silence early, with revision protection."""
        path = f"/api/alertmanager/grafana/api/v2/silence/{silence_id}"
        client = self.alerting_client("expire_silence", None if dry_run else path)
        current = self.scoped_silence(client, silence_id)
        preview = change_preview(current, {"expire": silence_id}, dry_run, expected_revision)
        if dry_run:
            return preview
        client.request("DELETE", path)
        return {"dry_run": False, "silence_id": silence_id, "expired": True}

    def list_contact_points(self) -> dict:
        """List permitted contact integrations with private settings redacted and revisions."""
        client = self.alerting_client("list_contact_points")
        contacts = client.request("GET", CONTACTS_PATH)
        return {
            "contact_points": [
                {
                    "contact_point": public_contact(item),
                    "revision": revision(item),
                }
                for item in contacts
            ],
        }

    def update_contact_point(
        self,
        uid: str,
        settings_patch: str = "{}",
        disable_resolve_message: bool | None = None,
        dry_run: bool = True,
        expected_revision: str = "",
    ) -> dict:
        """Edit an existing contact integration, preserving secrets; preview before apply.

        Patch existing settings without a setting-name allowlist. Grafana-redacted
        fields are preserved; manage credentials in Grafana. Name/type remain
        unchanged. Apply requires the revision returned by the preview.
        """
        validate_uid(uid)
        path = f"{CONTACTS_PATH}/{uid}"
        client = self.alerting_client("update_contact_point", None if dry_run else path)
        contacts = client.request("GET", CONTACTS_PATH)
        current = next((item for item in contacts if item["uid"] == uid), None)
        if current is None:
            raise ValueError("Contact point does not exist.")
        patch = parse_document(settings_patch)
        proposed = {
            key: deepcopy(current[key])
            for key in ("uid", "name", "type", "settings", "disableResolveMessage")
        }
        proposed["settings"] = merge_contact_settings(current["settings"], patch)
        if disable_resolve_message is not None:
            proposed["disableResolveMessage"] = disable_resolve_message
        check_overwrite(current, dry_run, True, expected_revision)
        if dry_run:
            return {
                "dry_run": True,
                "revision": revision(current),
                "current": public_contact(current),
                "proposed": public_contact(proposed),
            }
        client.request("PUT", path, proposed, {"X-Disable-Provenance": "true"})
        return {"dry_run": False, "uid": uid, "updated": True}

    def get_notification_policy(self) -> dict:
        """Read the shared notification routing tree and its update revision."""
        if self.settings.folders:
            raise ValueError("Notification policy access requires organisation-wide scope.")
        current = self.alerting_client("get_notification_policy").request("GET", POLICY_PATH)
        return {"policy": current, "revision": revision(current)}

    def update_notification_policy(
        self, document: str, dry_run: bool = True, expected_revision: str = ""
    ) -> dict:
        """Preview/update the entire shared routing tree; preserve unrelated routes.

        This organisation-wide operation is disabled when folder scope
        restrictions are configured. Apply requires the current preview revision.
        """
        if self.settings.folders:
            raise ValueError("Notification policy writes require organisation-wide scope.")
        proposed = parse_document(document)
        validate_policy(proposed)
        client = self.alerting_client(
            "update_notification_policy", None if dry_run else POLICY_PATH
        )
        current = client.request("GET", POLICY_PATH)
        preview = change_preview(current, proposed, dry_run, expected_revision)
        if dry_run:
            return preview
        client.request("PUT", POLICY_PATH, proposed, {"X-Disable-Provenance": "true"})
        return {"dry_run": False, "updated": True}


def public_contact(value: dict) -> dict:
    return {
        "uid": value["uid"],
        "name": value["name"],
        "type": value["type"],
        "disableResolveMessage": value["disableResolveMessage"],
        "settings": deepcopy(value["settings"]),
    }


def contains_redacted(value) -> bool:
    if isinstance(value, dict):
        return any(contains_redacted(item) for item in value.values())
    if isinstance(value, list):
        return any(contains_redacted(item) for item in value)
    return value == REDACTED


def merge_contact_settings(current: dict, patch: dict) -> dict:
    proposed = deepcopy(current)
    for key, value in patch.items():
        existing = current.get(key)
        if isinstance(existing, dict) and isinstance(value, dict):
            proposed[key] = merge_contact_settings(existing, value)
        elif contains_redacted(existing) and value != existing:
            raise ValueError("Redacted contact settings must be managed in Grafana.")
        else:
            proposed[key] = deepcopy(value)
    return proposed


def silence_rule(value: dict) -> str | None:
    matches = [item for item in value["matchers"] if item["name"] == "__alert_rule_uid__"]
    if (
        len(matches) == 1
        and matches[0]["isRegex"] is False
        and matches[0].get("isEqual", True) is True
    ):
        return matches[0]["value"]
    return None


def silence_document(
    rule_uid: str,
    starts_at: str,
    ends_at: str,
    comment: str,
    matchers: str,
    created_by: str,
) -> dict:
    try:
        start = datetime.fromisoformat(starts_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(ends_at.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Silence times must be ISO 8601 with a timezone.") from None
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("Silence times must include a timezone.")
    if end <= start or end <= datetime.now(UTC):
        raise ValueError("Silence end must be after its start and in the future.")
    if (
        not comment.strip()
        or not created_by.strip()
        or len(comment) > 2000
        or len(created_by) > 200
    ):
        raise ValueError(
            "Silence requires a reason (up to 2000 characters) and an author (up to 200)."
        )
    if len(matchers.encode()) > MAX_JSON_BYTES:
        raise ValueError("Silence matchers exceed the 4 MiB resource limit.")
    extra = json.loads(matchers)
    if not isinstance(extra, list) or len(extra) > 100:
        raise ValueError("Silence matchers must be an array of at most 100 label matchers.")
    for item in extra:
        if (
            not isinstance(item, dict)
            or set(item) - {"name", "value", "isRegex", "isEqual"}
            or not isinstance(item.get("name"), str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", item["name"])
            or (rule_uid and item["name"] == "__alert_rule_uid__")
            or not isinstance(item.get("value"), str)
            or not isinstance(item.get("isRegex"), bool)
            or not isinstance(item.get("isEqual", True), bool)
        ):
            raise ValueError("Invalid label matcher or duplicate explicit rule UID matcher.")
    if rule_uid:
        extra.insert(
            0, {"name": "__alert_rule_uid__", "value": rule_uid, "isRegex": False, "isEqual": True}
        )
    if not extra:
        raise ValueError("Silence requires at least one label matcher or an explicit rule UID.")
    return {
        "matchers": extra,
        "startsAt": start.astimezone(UTC).isoformat(),
        "endsAt": end.astimezone(UTC).isoformat(),
        "comment": comment,
        "createdBy": created_by,
    }


def change_preview(current: dict, proposed: dict, dry_run: bool, expected_revision: str) -> dict:
    check_overwrite(current, dry_run, True, expected_revision)
    return {
        "dry_run": dry_run,
        "revision": revision(current),
        "current": current,
        "proposed": proposed,
    }


def validate_policy(value: dict, depth: int = 0):
    allowed = {
        "receiver",
        "group_by",
        "group_wait",
        "group_interval",
        "repeat_interval",
        "matchers",
        "object_matchers",
        "match",
        "match_re",
        "continue",
        "routes",
        "mute_time_intervals",
        "active_time_intervals",
    }
    if depth > 20 or value.keys() - allowed:
        raise ValueError("Notification policy has unknown fields or exceeds 20 route levels.")
    if depth == 0 and (not isinstance(value.get("receiver"), str) or not value["receiver"].strip()):
        raise ValueError("Notification policy requires a root receiver.")
    routes = value.get("routes", [])
    if not isinstance(routes, list):
        raise ValueError("Notification policy routes must be an array.")
    for route in routes:
        if not isinstance(route, dict):
            raise ValueError("Notification policy routes must be objects.")
        validate_policy(route, depth + 1)


def parse_document(document: str) -> dict:
    if len(document.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("JSON document exceeds the 4 MiB resource limit.")
    value = json.loads(document)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object.")
    return value


def validate_group_name(name: str):
    if (
        not isinstance(name, str)
        or not name.strip()
        or name in {".", ".."}
        or len(name) > 200
        or any(character in name for character in "/\\")
        or any(ord(character) < 32 for character in name)
    ):
        raise ValueError(
            "Rule-group name must be 1–200 characters without slashes or control codes."
        )


def check_overwrite(current, dry_run: bool, overwrite: bool, expected_revision: str):
    if current is not None and not dry_run:
        if not overwrite:
            raise ValueError("Resource already exists; an explicit overwrite is required.")
        if expected_revision != revision(current):
            raise ValueError("Resource revision differs; run a new dry-run before overwriting.")


def parse_port(raw: str | None = None) -> int:
    value = os.environ.get("PORT", "8000") if raw is None else raw
    value = value.strip()
    if not value.isdigit():
        raise ValueError("PORT must be an integer between 1 and 65535.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("PORT must be an integer between 1 and 65535.")
    return port


def parse_allowed_hosts(port: int) -> list[str]:
    hostname = socket.gethostname()
    hosts = [f"{hostname}:{port}", "localhost:*", "127.0.0.1:*"]
    extra = ",".join(
        part
        for part in (
            os.environ.get("GRAFANA_RESOURCE_MCP_HOSTS", ""),
            os.environ.get("GRAFANA_MCP_ALLOWED_HOSTS", ""),
        )
        if part.strip()
    )
    for item in extra.split(","):
        entry = item.strip()
        if not entry:
            continue
        host_port = entry if ":" in entry else f"{entry}:{port}"
        if host_port not in hosts:
            hosts.append(host_port)
    return hosts


def create_server(settings: Settings, port: int = 8000) -> FastMCP:
    server = FastMCP(
        "grafana-resources",
        host="0.0.0.0",
        port=port,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=parse_allowed_hosts(port),
            allowed_origins=[],
        ),
    )

    @server.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    tools = ResourceTools(settings)
    for name in sorted(settings.operations):
        # FastMCP's wrapper preserves signatures and reports only our safe errors.
        server.add_tool(
            safe_tool(getattr(tools, name)),
            name=name,
            annotations=ToolAnnotations(
                readOnlyHint=name.startswith(("export_", "list_", "get_")),
                destructiveHint=name.startswith(("import_", "update_", "expire_")),
                openWorldHint=False,
            ),
        )
    return server


def safe_tool(function):
    from functools import wraps

    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (ValueError, RuntimeError) as error:
            # JSON parser errors include only positions; upstream conversion errors
            # can include user input, so expose only our wrapper's controlled messages.
            if isinstance(error, json.JSONDecodeError):
                raise ToolError("Invalid JSON document.") from None
            if isinstance(error, RuntimeError) and not str(error).startswith("Grafana "):
                raise ToolError(
                    "Grafana sync operation failed; check document and resource selection."
                ) from None
            raise ToolError(str(error)) from None
        except Exception:
            raise ToolError(
                "Grafana resource operation failed; check document and upstream configuration."
            ) from None

    return call


if __name__ == "__main__":
    try:
        port = parse_port()
        settings = Settings.from_env()
    except (KeyError, ValueError):
        raise SystemExit(
            "Invalid Grafana resource configuration; check URL, auth, org and operations."
        ) from None
    create_server(settings, port=port).run(transport="streamable-http")
