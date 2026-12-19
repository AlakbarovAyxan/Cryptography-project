"""Command line entry point for reproducible MTC Lab evaluation runs."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from mtc_lab.benchmarks.plots import generate_graphs
from mtc_lab.benchmarks.runner import BenchmarkConfig, run_benchmarks


def _positive_int_list(value: str) -> tuple[int, ...]:
    try:
        values = tuple(int(item.strip()) for item in value.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("values must be comma-separated integers") from exc
    if not values or any(item < 1 for item in values):
        raise argparse.ArgumentTypeError("values must be positive integers")
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MTC Lab experimental benchmarks")
    parser.add_argument("--config", type=Path, help="load a saved benchmark config.json")
    parser.add_argument(
        "--graphs-from", type=Path, help="regenerate PNG graphs from a saved raw CSV"
    )
    parser.add_argument("--graph-output", type=Path, help="graph directory for --graphs-from")
    parser.add_argument("--repetitions", type=int, help="timed repetitions per operation")
    parser.add_argument("--warmups", type=int, help="warm-up attempts per operation")
    parser.add_argument("--tree-sizes", type=_positive_int_list, help="comma-separated leaf counts")
    parser.add_argument(
        "--amortization-counts",
        type=_positive_int_list,
        help="comma-separated trusted landmark reuse counts",
    )
    parser.add_argument("--output-root", type=Path, default=Path("data/benchmarks"))
    args = parser.parse_args()

    if args.graphs_from is not None:
        if args.config or args.repetitions is not None or args.tree_sizes is not None:
            parser.error("--graphs-from cannot be combined with benchmark configuration options")
        try:
            with args.graphs_from.open(newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            for row in rows:
                for field in ("tree_size", "repetition", "amortization_count"):
                    row[field] = int(row[field]) if row[field] else None
                row["value"] = float(row["value"]) if row["value"] else None
            target = args.graph_output or args.graphs_from.parent / "graphs"
            generated = generate_graphs(rows, target)
        except (OSError, ValueError, KeyError) as exc:
            parser.error(f"cannot regenerate graphs: {exc}")
        print(f"Generated {len(generated)} graphs in {target}")
        return 0

    if args.config is not None:
        try:
            source = json.loads(args.config.read_text(encoding="utf-8"))
            values = BenchmarkConfig.from_mapping(source).to_mapping()
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            parser.error(f"cannot load benchmark configuration: {exc}")
    else:
        values = BenchmarkConfig().to_mapping()
    for key in ("repetitions", "warmups", "tree_sizes", "amortization_counts"):
        supplied = getattr(args, key)
        if supplied is not None:
            values[key] = list(supplied) if isinstance(supplied, tuple) else supplied
    try:
        config = BenchmarkConfig.from_mapping(values)
        run = run_benchmarks(config, output_root=args.output_root)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    print(f"Benchmark run: {run.run_id}")
    print(f"Output directory: {run.output_directory}")
    print(f"Measurements: {len(run.raw_measurements)} raw rows")
    print(f"Summary groups: {len(run.summary)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
