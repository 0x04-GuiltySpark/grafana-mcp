from __future__ import annotations

import argparse
import sys

from common import InputError, load_json, metric_labels, samples, series_list, timestamp


def run(
    kind: str,
    unit: str,
    default_threshold: float | None = None,
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=f"Summarize Prometheus {kind} metric series.")
    parser.add_argument("input_file")
    parser.add_argument(
        "-t",
        "--threshold",
        type=float,
        default=default_threshold,
        help="Optional non-negative threshold; when set, samples exceeding it are listed.",
    )
    parser.add_argument("--node-label", default="node_name")
    parser.add_argument("--instance-label", default="instance")
    args = parser.parse_args(argv)
    if args.threshold is not None and args.threshold < 0:
        parser.error("--threshold must be non-negative")
    count = 0
    try:
        for index, series in enumerate(series_list(load_json(args.input_file))):
            labels = metric_labels(series, index)
            values = samples(series, index)
            count += 1
            numbers = [value for _, value in values]
            maximum = max(numbers)
            minimum = min(numbers)
            average = sum(numbers) / len(numbers)
            maximum_time = values[numbers.index(maximum)][0]
            node = labels.get(args.node_label, "unknown")
            instance = labels.get(args.instance_label, "unknown")
            print(f"\nNode: {node} ({instance})")
            print(
                f"  Min: {minimum:.2f}{unit} | Max: {maximum:.2f}{unit} at "
                f"{timestamp(maximum_time)} | Avg: {average:.2f}{unit}"
            )
            if args.threshold is not None:
                high = [(when, value) for when, value in values if value > args.threshold]
                if high:
                    print(f"  Samples exceeding {args.threshold}{unit}:")
                    for when, value in high:
                        print(f"    {timestamp(when)}: {value:.2f}{unit}")
    except InputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not count:
        print("Error: no non-empty metric series were available", file=sys.stderr)
        return 2
    return 0
