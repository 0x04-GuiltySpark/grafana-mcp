from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class InputError(ValueError):
    pass


def load_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc


def series_list(value: Any) -> list[dict[str, Any]]:
    current = value
    for key in ("data", "result"):
        if isinstance(current, dict) and key in current:
            current = current[key]
    if not isinstance(current, list):
        raise InputError("expected a JSON list of Prometheus series or a data.result list")
    if not current:
        raise InputError("input contains no metric series")
    if not all(isinstance(item, dict) for item in current):
        raise InputError("every metric series must be an object")
    return current


def samples(series: dict[str, Any], index: int) -> list[tuple[datetime, float]]:
    values = series.get("values")
    if not isinstance(values, list) or not values:
        raise InputError(f"series {index} has no non-empty values list")
    parsed: list[tuple[datetime, float]] = []
    for sample_index, value in enumerate(values):
        if not isinstance(value, list) or len(value) != 2:
            raise InputError(f"series {index} sample {sample_index} must be [timestamp, value]")
        try:
            parsed.append((datetime.fromtimestamp(float(value[0]), UTC), float(value[1])))
        except (TypeError, ValueError, OSError) as exc:
            raise InputError(f"series {index} sample {sample_index} is not numeric") from exc
    return parsed


def metric_labels(series: dict[str, Any], index: int) -> dict[str, str]:
    metric = series.get("metric")
    if not isinstance(metric, dict):
        raise InputError(f"series {index} is missing a metric label object")
    return {str(key): str(value) for key, value in metric.items()}


def timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")
