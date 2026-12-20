"""Read and validate saved benchmark runs for the Streamlit dashboard."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

RAW_FIELDS = {
    "run_id",
    "phase",
    "approach",
    "metric",
    "tree_size",
    "repetition",
    "amortization_count",
    "value",
    "unit",
    "status",
    "error",
}
REQUIRED_ARTIFACTS = ("config.json", "environment.json", "summary.json", "raw_measurements.csv")


class BenchmarkArtifactError(ValueError):
    """Raised when saved benchmark artifacts are missing or malformed."""


def load_benchmark_run(directory: str | Path) -> dict[str, Any]:
    """Load a complete run directory without running any measurements."""
    path = Path(directory)
    missing = [name for name in REQUIRED_ARTIFACTS if not (path / name).is_file()]
    if missing:
        raise BenchmarkArtifactError(f"Missing benchmark artifact(s): {', '.join(missing)}")
    try:
        config = json.loads((path / "config.json").read_text(encoding="utf-8"))
        environment = json.loads((path / "environment.json").read_text(encoding="utf-8"))
        summary = json.loads((path / "summary.json").read_text(encoding="utf-8"))
        with (path / "raw_measurements.csv").open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames or not RAW_FIELDS.issubset(reader.fieldnames):
                raise BenchmarkArtifactError("Raw CSV is missing required measurement columns.")
            rows = list(reader)
    except (OSError, UnicodeError, json.JSONDecodeError, csv.Error) as exc:
        raise BenchmarkArtifactError(f"Could not read benchmark artifacts: {exc}") from exc
    if not isinstance(config, dict) or not isinstance(environment, dict):
        raise BenchmarkArtifactError("Config and environment artifacts must contain JSON objects.")
    if not isinstance(summary, list) or not all(isinstance(item, dict) for item in summary):
        raise BenchmarkArtifactError("Summary artifact must contain a list of metric summaries.")
    summary_fields = {
        "approach",
        "metric",
        "tree_size",
        "median",
        "p95",
        "successful_repetitions",
    }
    for item in summary:
        if not summary_fields.issubset(item):
            raise BenchmarkArtifactError("Summary rows are missing required metric fields.")
        if not isinstance(item["successful_repetitions"], int):
            raise BenchmarkArtifactError("Summary repetition counts must be integers.")
        for statistic in ("median", "p95"):
            value = item[statistic]
            if value is not None and not isinstance(value, (int, float)):
                raise BenchmarkArtifactError("Summary statistics must be numeric or null.")
    if not rows:
        raise BenchmarkArtifactError("Raw CSV contains no measurement rows.")
    if not config.get("tree_sizes") or not isinstance(config.get("repetitions"), int):
        raise BenchmarkArtifactError("Config is missing tree sizes or repetition count.")
    return {
        "path": path,
        "run_id": str(environment.get("run_id") or path.name.removeprefix("run-")),
        "config": config,
        "environment": environment,
        "summary": summary,
        "raw_rows": rows,
    }


def discover_benchmark_runs(root: str | Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Return valid runs newest first and readable errors for incomplete directories."""
    root_path = Path(root)
    if not root_path.exists():
        return [], []
    runs: list[dict[str, Any]] = []
    errors: list[str] = []
    for directory in sorted(root_path.glob("run-*")):
        if not directory.is_dir():
            continue
        try:
            runs.append(load_benchmark_run(directory))
        except BenchmarkArtifactError as exc:
            errors.append(f"{directory.name}: {exc}")
    runs.sort(
        key=lambda item: str(item["environment"].get("started_at_utc", item["run_id"])),
        reverse=True,
    )
    return runs, errors


def summary_rows(run: dict[str, Any], metric: str) -> list[dict[str, Any]]:
    """Get existing successful summary rows for one named metric."""
    return [
        row
        for row in run["summary"]
        if row.get("metric") == metric and row.get("successful_repetitions", 0) > 0
    ]
