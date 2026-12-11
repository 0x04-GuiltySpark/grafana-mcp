from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
HELPERS = ROOT / "helper_scripts"
FIXTURES = Path(__file__).parent / "fixtures"
SCRIPTS = [
    "format_logs.py",
    "parse_uptime.py",
    "parse_cadvisor_uptime.py",
    "parse_node_history.py",
    "parse_cpu.py",
    "parse_memory.py",
]


def execute(script: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HELPERS / script), *arguments],
        text=True,
        capture_output=True,
        check=False,
    )


def test_every_helper_exposes_help() -> None:
    for script in SCRIPTS:
        result = execute(script, "--help")
        assert result.returncode == 0, (script, result.stderr)
        assert "usage:" in result.stdout


def test_log_stream_shape_is_supported() -> None:
    result = execute("format_logs.py", str(FIXTURES / "logs.json"))
    assert result.returncode == 0
    assert "generic fixture" in result.stdout


def test_uptime_filter_is_optional_and_configurable() -> None:
    unfiltered = execute("parse_uptime.py", str(FIXTURES / "series.json"))
    assert unfiltered.returncode == 0
    assert "192.0.2.10" in unfiltered.stdout
    filtered = execute(
        "parse_cadvisor_uptime.py",
        str(FIXTURES / "series.json"),
        "--instance-regex",
        r"^198\\.",
    )
    assert filtered.returncode == 2
    assert "no non-empty metric series matched" in filtered.stderr


def test_node_and_statistical_parsers_use_generic_labels() -> None:
    node = execute(
        "parse_node_history.py", str(FIXTURES / "series.json"), "--node-filter", "worker"
    )
    assert node.returncode == 0
    assert "example-worker-a" in node.stdout
    cpu = execute("parse_cpu.py", str(FIXTURES / "series.json"), "--node-label", "node_name")
    memory = execute("parse_memory.py", str(FIXTURES / "series.json"), "--threshold", "0")
    assert cpu.returncode == memory.returncode == 0
    assert "Samples exceeding" not in cpu.stdout
    assert "Samples exceeding" in memory.stdout


def test_empty_or_malformed_series_fail_clearly(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text("[]", encoding="utf-8")
    result = execute("parse_cpu.py", str(empty))
    assert result.returncode == 2
    assert "no metric series" in result.stderr
    malformed = tmp_path / "bad.json"
    malformed.write_text('[{"metric": {}, "values": []}]', encoding="utf-8")
    result = execute("parse_memory.py", str(malformed))
    assert result.returncode == 2
    assert "non-empty values" in result.stderr
