from __future__ import annotations

import argparse
import re
import sys

from common import InputError, load_json, metric_labels, samples, series_list, timestamp


def run(description: str, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("input_file")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--instance-prefix", help="Only include instance labels with this prefix.")
    group.add_argument("--instance-regex", help="Only include instance labels matching this regex.")
    parser.add_argument("--instance-label", default="instance")
    args = parser.parse_args(argv)
    try:
        expression = re.compile(args.instance_regex) if args.instance_regex else None
    except re.error as exc:
        parser.error(f"invalid --instance-regex: {exc}")
    matched = 0
    try:
        for index, series in enumerate(series_list(load_json(args.input_file))):
            labels = metric_labels(series, index)
            instance = labels.get(args.instance_label, "")
            if args.instance_prefix and not instance.startswith(args.instance_prefix):
                continue
            if expression and not expression.search(instance):
                continue
            values = samples(series, index)
            matched += 1
            print(f"\nInstance: {instance or 'unknown'}")
            state = int(values[0][1])
            start = values[0][0]
            for when, raw_state in values[1:]:
                next_state = int(raw_state)
                if next_state != state:
                    print(
                        f"  {timestamp(start)} to {timestamp(when)}: "
                        f"{'UP' if state == 1 else 'DOWN'}"
                    )
                    start, state = when, next_state
            print(f"  {timestamp(start)} to end: {'UP' if state == 1 else 'DOWN'}")
    except InputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not matched:
        print("Error: no non-empty metric series matched the requested filter", file=sys.stderr)
        return 2
    return 0
