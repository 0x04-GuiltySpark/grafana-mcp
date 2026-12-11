#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from typing import Any

from common import InputError, load_json, timestamp

LEVELS = {
    0: "EMERG",
    1: "ALERT",
    2: "CRIT",
    3: "ERROR",
    4: "WARN",
    5: "NOTICE",
    6: "INFO",
    7: "DEBUG",
}


def flatten(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return value
    current = value
    if isinstance(current, dict) and "data" in current:
        current = current["data"]
    if isinstance(current, dict) and "result" in current:
        current = current["result"]
    if not isinstance(current, list):
        raise InputError("expected a flattened log list or a Loki data.result stream list")
    entries: list[dict[str, Any]] = []
    for stream_index, stream in enumerate(current):
        if not isinstance(stream, dict) or not isinstance(stream.get("values"), list):
            raise InputError(f"Loki stream {stream_index} is missing a values list")
        labels = stream.get("stream", {})
        if not isinstance(labels, dict):
            raise InputError(f"Loki stream {stream_index} labels must be an object")
        for value_index, pair in enumerate(stream["values"]):
            if not isinstance(pair, list) or len(pair) != 2:
                raise InputError(
                    f"Loki stream {stream_index} value {value_index} must have two items"
                )
            entries.append({"timestamp": pair[0], "line": pair[1], "labels": labels})
    return entries


def parse_entry(
    entry: Any,
    index: int,
    *,
    host_labels: tuple[str, ...] = ("source_hostname", "host", "instance"),
    duration_field: str = "duration_in_ms",
) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise InputError(f"log record {index} must be an object")
    if "timestamp" not in entry or "line" not in entry:
        raise InputError(f"log record {index} requires timestamp and line")
    try:
        raw_timestamp = str(entry["timestamp"]).strip('"')
        number = float(raw_timestamp)
        seconds = number / 1e9 if number > 10_000_000_000 else number
        when = datetime.fromtimestamp(seconds, UTC)
    except (ValueError, OSError) as exc:
        raise InputError(f"log record {index} has an invalid timestamp") from exc
    line = str(entry["line"])
    labels = entry.get("labels", {})
    if not isinstance(labels, dict):
        raise InputError(f"log record {index} labels must be an object")
    try:
        decoded = json.loads(line)
    except json.JSONDecodeError:
        decoded = None
    if isinstance(decoded, dict):
        message = str(decoded.get("message", line))
        level_value = decoded.get("level", labels.get("level", "UNKNOWN"))
        level = (
            LEVELS.get(level_value, str(level_value).upper())
            if isinstance(level_value, int)
            else str(level_value).upper()
        )
        method, path = decoded.get("method"), decoded.get("path")
        if method and path:
            status_value = decoded.get("status", "?")
            duration = decoded.get(duration_field, "?")
            message = f"{method} {path} -> Status {status_value} ({duration}ms) | {message}"
    else:
        message = line
        level = str(labels.get("level", "UNKNOWN")).upper()
    host = next((str(labels[name]) for name in host_labels if labels.get(name)), "unknown")
    return {"when": when, "level": level, "host": host, "message": message}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Format flattened or Loki stream-shaped JSON logs. Structured JSON lines may include "
            "message, level, method, path, status and a configurable duration field."
        )
    )
    parser.add_argument("input_file")
    parser.add_argument("-l", "--limit", type=int, default=30)
    parser.add_argument(
        "--host-labels",
        default="source_hostname,host,instance",
        help="Comma-separated stream label names checked in order for the host column.",
    )
    parser.add_argument(
        "--duration-field",
        default="duration_in_ms",
        help="JSON field name used for request duration when method and path are present.",
    )
    args = parser.parse_args(argv)
    if args.limit < 1:
        parser.error("--limit must be positive")
    host_labels = tuple(item.strip() for item in args.host_labels.split(",") if item.strip())
    try:
        entries = flatten(load_json(args.input_file))
        if not entries:
            raise InputError("input contains no log records")
        parsed = [
            parse_entry(entry, index, host_labels=host_labels, duration_field=args.duration_field)
            for index, entry in enumerate(entries)
        ]
    except InputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    parsed.sort(key=lambda item: item["when"], reverse=True)
    for item in parsed[: args.limit]:
        print(f"[{timestamp(item['when'])}] [{item['level']}] [{item['host']}] {item['message']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
