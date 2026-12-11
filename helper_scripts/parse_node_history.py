#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict

from common import InputError, load_json, metric_labels, samples, series_list, timestamp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Map historical node labels and active time ranges."
    )
    parser.add_argument("input_file")
    parser.add_argument("--node-filter", help="Optional substring filter for node names.")
    parser.add_argument("--node-regex", help="Optional regular expression for node names.")
    parser.add_argument("--node-label", default="node_name")
    parser.add_argument("--instance-label", default="instance")
    parser.add_argument("--node-id-label", default="node_id")
    parser.add_argument("--hostname-label", default="nodename")
    args = parser.parse_args(argv)
    try:
        expression = re.compile(args.node_regex) if args.node_regex else None
    except re.error as exc:
        parser.error(f"invalid --node-regex: {exc}")
    history: dict[str, list[tuple[str, str, str, str, str]]] = defaultdict(list)
    try:
        for index, series in enumerate(series_list(load_json(args.input_file))):
            labels = metric_labels(series, index)
            node = labels.get(args.node_label, "")
            if args.node_filter and args.node_filter not in node:
                continue
            if expression and not expression.search(node):
                continue
            values = samples(series, index)
            history[node or "unknown"].append(
                (
                    labels.get(args.instance_label, "unknown"),
                    timestamp(values[0][0]),
                    timestamp(values[-1][0]),
                    labels.get(args.node_id_label, "unknown"),
                    labels.get(args.hostname_label, "unknown"),
                )
            )
    except InputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not history:
        print("Error: no non-empty metric series matched the requested filter", file=sys.stderr)
        return 2
    for node in sorted(history):
        print(f"Host: {node}")
        for instance, first, last, node_id, hostname in sorted(history[node]):
            print(
                f"  Instance: {instance} | Active: {first} to {last} | "
                f"NodeID: {node_id} | Hostname: {hostname}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
