"""Fixed-origin transport for Grafana resource reads and datasource queries."""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx

MAX_BYTES = 4 * 1024 * 1024
QUERY_TYPES = frozenset({"prometheus", "loki", "graphite", "tempo"})
SQL_TYPES = frozenset({"mysql", "grafana-postgresql-datasource", "mssql"})
MODEL_FIELDS = {
    "prometheus": {
        "expr",
        "instant",
        "range",
        "format",
        "interval",
        "intervalFactor",
        "legendFormat",
        "exemplar",
        "editorMode",
        "queryType",
    },
    "loki": {"expr", "queryType", "maxLines", "direction", "legendFormat", "step"},
    "graphite": {"target", "textEditor", "interval", "format"},
}
_UID = r"[A-Za-z0-9_-]{1,128}"
_NAME = r"[A-Za-z0-9_% .:+@-]{1,512}"
GRAFANA_READ_ROUTES = tuple(
    re.compile(pattern)
    for pattern in (
        r"/api/(?:health|frontend/settings|org|plugins|access-control/user/permissions)",
        r"/api/datasources",
        rf"/api/datasources/uid/{_UID}(?:/health)?",
        rf"/api/dashboards/uid/{_UID}(?:/versions(?:/[0-9]+)?|/permissions)?",
        rf"/api/folders/{_UID}(?:/permissions)?",
        rf"/api/library-elements(?:/{_UID}(?:/connections)?)?",
        rf"/api/v1/provisioning/(?:templates(?:/{_NAME})?|contact-points|policies|mute-timings)",
        rf"/api/v1/provisioning/alert-rules(?:/{_UID}(?:/export)?)?",
        rf"/api/v1/provisioning/folder/{_UID}/rule-groups/{_NAME}(?:/export)?",
        rf"/api/alertmanager/{_UID}/api/v2/(?:alerts(?:/groups)?|silences|silence/{_UID}|status)",
        rf"/api/alertmanager/{_UID}/config/api/v1/alerts",
        r"/api/alertmanager/grafana/config/(?:history|api/v1/receivers)",
        r"/api/v1/ngalert(?:/alertmanagers)?",
        r"/api/v1/rules/history",
    )
)
PROXY_READ_ROUTES = {
    "prometheus": tuple(
        re.compile(p)
        for p in (
            r"/api/v1/(?:query|query_range|query_exemplars|series|metadata|rules|alerts|targets)",
            r"/api/v1/targets/metadata",
            r"/api/v1/status/(?:buildinfo|runtimeinfo|flags|config|tsdb)",
        )
    ),
    "loki": tuple(
        re.compile(p)
        for p in (
            r"/loki/api/v1/(?:query|query_range|series|labels|index/stats|index/volume)",
            r"/loki/api/v1/(?:detected_fields|detected_field/[A-Za-z0-9_.:-]+/values)",
            r"/loki/api/v1/status/buildinfo",
        )
    ),
    "graphite": tuple(
        re.compile(p)
        for p in (
            r"/render",
            r"/metrics/find",
            r"/tags/(?:autoComplete/tags|autoComplete/values|findSeries)",
        )
    ),
    "tempo": tuple(
        re.compile(p)
        for p in (
            r"/api/(?:search|search/tags|search/tag/[A-Za-z0-9_.:-]+/values)",
            r"/api/(?:v2/)?traces/[A-Fa-f0-9]{16,32}",
            r"/api/metrics/(?:query|query_range)",
            r"/api/status/buildinfo",
        )
    ),
}


class ReadError(ValueError):
    """Safe diagnostic message suitable for MCP output."""


def parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    normalised = raw.strip().lower()
    if normalised in {"1", "true", "yes"}:
        return True
    if normalised in {"0", "false", "no"}:
        return False
    raise ReadError(f"{name} must be true or false.")


@dataclass(frozen=True)
class Settings:
    url: str
    token: str
    org_id: int
    allow_generic_datasources: bool = True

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
            raise ReadError("GRAFANA_URL must be an HTTP(S) origin without credentials or query.")
        token = os.environ["GRAFANA_SERVICE_ACCOUNT_TOKEN"]
        org_id = int(os.environ.get("GRAFANA_ORG_ID", "1"))
        if not token.strip() or org_id < 1:
            raise ReadError("A service-account token and positive organisation ID are required.")
        allow_generic = parse_bool_env("GRAFANA_ALLOW_GENERIC_DATASOURCES", True)
        return cls(url, token, org_id, allow_generic_datasources=allow_generic)


def uid(value: str) -> str:
    if not re.fullmatch(_UID, value):
        raise ReadError("Invalid resource UID or silence ID.")
    return value


def datasource_path(datasource_uid: str, route: str, path: str) -> str:
    """Keep plugin paths inside a selected datasource, including after URL decoding."""
    decoded = path
    try:
        for _ in range(8):
            value = unquote(decoded, errors="strict")
            if value == decoded:
                break
            decoded = value
        else:
            raise ReadError("Datasource path has excessive URL encoding.")
        parsed = urlsplit(decoded)
    except (ValueError, UnicodeError) as exc:
        raise ReadError("Invalid datasource-relative path.") from exc
    if (
        parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or "?" in decoded
        or "#" in decoded
        or "\\" in decoded
        or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        or any(segment in {".", ".."} for segment in decoded.split("/"))
    ):
        raise ReadError("Use a datasource-relative path without traversal, query or fragment.")
    if route == "proxy":
        prefix = f"/api/datasources/proxy/uid/{uid(datasource_uid)}"
    elif route == "resources":
        prefix = f"/api/datasources/uid/{uid(datasource_uid)}/resources"
    else:
        raise ReadError("Use the proxy or resources datasource route.")
    return f"{prefix}/{path.lstrip('/')}"


def name_segment(value: str) -> str:
    if (
        not value
        or len(value) > 200
        or any(c in value for c in "/\\%?#\r\n")
        or value in {".", ".."}
    ):
        raise ReadError("Invalid resource name.")
    return quote(value, safe="")


def time_range(start: int, end: int) -> dict:
    if start < 0 or end <= start:
        raise ReadError("Use Unix seconds with end greater than start.")
    return {"start": start, "end": end}


def page(items: list, limit: int, offset: int) -> dict:
    if not 1 <= limit <= 1000 or offset < 0:
        raise ReadError("Limit must be 1–1000 and offset must be non-negative.")
    more = offset + limit < len(items)
    return {
        "items": items[offset : offset + limit],
        "total": len(items),
        "has_more": more,
        "next_offset": offset + limit if more else None,
    }


def redact(value, token: str = ""):
    """Redact credentials in configuration, including opaque embedded YAML/JSON."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            field = re.sub(r"[^a-z]", "", key.lower())
            if any(
                word in field
                for word in ("password", "secret", "token", "authorization", "apikey", "privatekey")
            ):
                result[key] = "[REDACTED]"
            elif field in {
                "url",
                "uri",
                "webhook",
                "webhookurl",
                "endpoint",
                "apiurl",
            } and isinstance(item, str):
                parsed = urlsplit(item)
                if parsed.scheme in {"http", "https"} and parsed.hostname:
                    host = parsed.hostname
                    if ":" in host:
                        host = f"[{host}]"
                    if parsed.port:
                        host += f":{parsed.port}"
                    result[key] = urlunsplit((parsed.scheme, host, "/[REDACTED]", "", ""))
                else:
                    result[key] = "[REDACTED]"
            elif field in {"original", "configyaml", "rawconfig"} and isinstance(item, str):
                # Alertmanager serialises credentials inside YAML strings as well.
                result[key] = (
                    "[REDACTED embedded configuration; use structured configuration reads]"
                )
            else:
                result[key] = redact(item, token)
        return result
    if isinstance(value, list):
        return [redact(item, token) for item in value]
    if isinstance(value, str):
        if token:
            value = value.replace(token, "[REDACTED]")
        value = re.sub(r"(?i)(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", "[REDACTED auth]", value)
        # Configuration strings can contain webhook credentials in URL paths.
        return re.sub(r"https?://[^\s\"'<>]+", "[REDACTED URL]", value)
    return value


class GrafanaReadClient:
    def __init__(self, settings: Settings, transport=None):
        self.settings = settings
        self.http = httpx.AsyncClient(
            headers={
                "Authorization": f"Bearer {settings.token}",
                "X-Grafana-Org-Id": str(settings.org_id),
                "Accept": "application/json",
            },
            timeout=30,
            follow_redirects=False,
            transport=transport,
            trust_env=False,
        )

    async def close(self):
        await self.http.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        params=None,
        body=None,
        content: str | bytes | None = None,
        content_type: str | None = None,
        response_metadata: bool = False,
    ):
        method = method.upper()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Z-]+", method):
            raise ReadError("Invalid HTTP method.")
        if not self.settings.allow_generic_datasources and (
            method not in {"GET", "POST"} or (method == "POST" and path != "/api/ds/query")
        ):
            raise ReadError("Only fixed diagnostic reads are permitted.")
        # Datasource requests may use any backend operation when generic mode is enabled;
        # Grafana management always stays read-only.
        proxy = re.fullmatch(rf"/api/datasources/proxy/uid/({_UID})/(.*)", path)
        resource = re.fullmatch(rf"/api/datasources/uid/({_UID})/resources/(.*)", path)
        if proxy or resource:
            if resource and not self.settings.allow_generic_datasources:
                raise ReadError("Generic datasource resource routes are disabled.")
            match = proxy or resource
            datasource_path(match[1], "proxy" if proxy else "resources", match[2])
        elif not (
            (method == "GET" and any(p.fullmatch(path) for p in GRAFANA_READ_ROUTES))
            or (method == "POST" and path == "/api/ds/query")
        ):
            raise ReadError("Grafana management writes and unrelated routes are unavailable.")
        if content_type is not None and any(c in content_type for c in "\r\n"):
            raise ReadError("Invalid content type.")
        payload = content.encode() if isinstance(content, str) else content
        if (payload is not None and len(payload) > MAX_BYTES) or (
            body is not None and len(json.dumps(body).encode()) > MAX_BYTES
        ):
            raise ReadError("Request exceeds 4 MiB.")
        try:
            async with self.http.stream(
                method,
                self.settings.url + path,
                params=params,
                json=body,
                content=payload,
                headers={"Content-Type": content_type} if content_type is not None else None,
            ) as response:
                if not 200 <= response.status_code < 300:
                    code = response.status_code
                    meaning = {
                        401: "authentication failed",
                        403: "permission denied",
                        404: "unsupported endpoint or missing resource",
                    }.get(code, "upstream request failed")
                    raise ReadError(
                        f"Grafana HTTP {code}: {meaning}. Upstream response body withheld."
                    )
                chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > MAX_BYTES:
                        raise ReadError("Response exceeds 4 MiB; narrow the query or time window.")
                # Never expose the sidecar's own credential, including in encoded content.
                chunks = bytes(chunks).replace(self.settings.token.encode(), b"[REDACTED]")
                try:
                    data = json.loads(chunks) if chunks else None
                    encoding = "json"
                except (ValueError, UnicodeError) as exc:
                    if not response_metadata:
                        raise ReadError("Grafana returned a non-JSON diagnostic response.") from exc
                    try:
                        data = chunks.decode("utf-8")
                        encoding = "text"
                    except UnicodeError:
                        data = base64.b64encode(chunks).decode("ascii")
                        encoding = "base64"
                if response_metadata:
                    return {
                        "status_code": response.status_code,
                        "content_type": response.headers.get("content-type", ""),
                        "data": data,
                        "encoding": encoding,
                    }
                return data
        except httpx.HTTPError as exc:
            raise ReadError(
                "Grafana request failed or timed out; transport details withheld. "
                "A datasource operation may have executed; verify before retrying."
                if self.settings.allow_generic_datasources
                else "Grafana read failed or timed out; transport details withheld."
            ) from exc

    async def get(self, path: str, params=None):
        if not any(pattern.fullmatch(path) for pattern in GRAFANA_READ_ROUTES):
            raise ReadError("Grafana read route is not permitted.")
        return await self._request("GET", path, params)

    async def datasource(self, datasource_uid: str, types: set | frozenset | None = None):
        value = await self.get(f"/api/datasources/uid/{uid(datasource_uid)}")
        if value["uid"] != datasource_uid or (types is not None and value["type"] not in types):
            raise ReadError("Datasource type is not supported by this operation.")
        return value

    async def proxy(self, datasource_uid: str, kind: str, path: str, params=None):
        if not self.settings.allow_generic_datasources and (
            kind not in PROXY_READ_ROUTES
            or not any(p.fullmatch(path) for p in PROXY_READ_ROUTES[kind])
        ):
            raise ReadError("Datasource read route is not permitted.")
        target = datasource_path(datasource_uid, "proxy", path)
        await self.datasource(datasource_uid, {kind})
        return await self._request("GET", target, params)

    async def request_datasource(
        self,
        datasource_uid: str,
        path: str,
        method: str = "GET",
        route: str = "proxy",
        params=None,
        body: str | None = None,
        content_type: str = "application/json",
        body_encoding: str = "text",
    ):
        if not self.settings.allow_generic_datasources:
            raise ReadError("Generic datasource requests are disabled.")
        content: str | bytes | None = body
        if body_encoding == "base64":
            try:
                content = base64.b64decode(body or "", validate=True)
            except ValueError as exc:
                raise ReadError("Invalid base64 request body.") from exc
        elif body_encoding != "text":
            raise ReadError("Use text or base64 body encoding.")
        return await self._request(
            method,
            datasource_path(datasource_uid, route, path),
            params=params,
            content=content,
            content_type=content_type,
            response_metadata=True,
        )

    async def query_datasources(self, queries: list[dict], start: str | int, end: str | int):
        if not queries:
            raise ReadError("At least one datasource query is required.")
        return await self._request(
            "POST",
            "/api/ds/query",
            body={"queries": queries, "from": str(start), "to": str(end)},
        )

    async def alertmanager_path(self, alertmanager_uid: str):
        uid(alertmanager_uid)
        if alertmanager_uid != "grafana":
            await self.datasource(alertmanager_uid, {"alertmanager"})
        return f"/api/alertmanager/{alertmanager_uid}"

    async def query(
        self,
        datasource_uid: str,
        model: dict,
        start: int,
        end: int,
        max_data_points: int = 1000,
        interval_ms: int = 1000,
    ):
        time_range(start, end)
        if not 1 <= max_data_points <= 10000 or interval_ms < 1:
            raise ReadError("Use 1–10000 data points and a positive interval.")
        if self.settings.allow_generic_datasources:
            datasource = await self.datasource(datasource_uid)
            kind = datasource["type"]
            query = dict(model)
            query["datasource"] = {"uid": datasource_uid, "type": kind}
            query.setdefault("refId", "A")
            query.setdefault("maxDataPoints", max_data_points)
            query.setdefault(
                "intervalMs", max(interval_ms, (end - start) * 1000 // max_data_points, 1)
            )
            return await self.query_datasources([query], start * 1000, end * 1000)

        datasource = await self.datasource(datasource_uid, set(MODEL_FIELDS))
        kind = datasource["type"]
        if model.keys() - MODEL_FIELDS[kind]:
            raise ReadError(
                "Unsupported query fields; only the selected observability query model is accepted."
            )
        expression = model.get("target" if kind == "graphite" else "expr")
        if not isinstance(expression, str) or not expression.strip():
            raise ReadError("An observability expression is required.")
        query = dict(model)
        if kind == "loki":
            query["maxLines"] = min(max_data_points, 1000)
        query.update(
            {
                "refId": "A",
                "datasource": {"uid": datasource_uid, "type": kind},
                "maxDataPoints": max_data_points,
                "intervalMs": max(interval_ms, (end - start) * 1000 // max_data_points, 1),
            }
        )
        return await self.query_datasources([query], start * 1000, end * 1000)

    async def query_sql(
        self,
        datasource_uid: str,
        sql: str,
        start: int,
        end: int,
        max_rows: int = 1000,
        format: str = "table",
    ):
        time_range(start, end)
        if not sql.strip():
            raise ReadError("A SQL query is required.")
        if not 1 <= max_rows <= 10000 or format not in {"table", "time_series"}:
            raise ReadError("Use 1–10000 rows and table or time_series format.")
        if self.settings.allow_generic_datasources:
            return await self.query(
                datasource_uid,
                {"rawSql": sql, "format": format, "editorMode": "code"},
                start,
                end,
                max_rows,
            )
        datasource = await self.datasource(datasource_uid, SQL_TYPES)
        # Database grants enforce read-only access. SQL is neither parsed nor rewritten here.
        return await self.query_datasources(
            [
                {
                    "refId": "A",
                    "datasource": {"uid": datasource_uid, "type": datasource["type"]},
                    "rawSql": sql,
                    "format": format,
                    "editorMode": "code",
                    "maxDataPoints": max_rows,
                    "intervalMs": max(1000, (end - start) * 1000 // max_rows),
                }
            ],
            start * 1000,
            end * 1000,
        )
