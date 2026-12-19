"""Fast correctness checks for benchmark collection and output infrastructure."""

import csv
import json

import pytest

from mtc_lab.benchmarks import BenchmarkConfig, run_benchmarks
from mtc_lab.benchmarks.runner import summarize_rows


def test_benchmark_configuration_validation_and_round_trip():
    config = BenchmarkConfig(
        repetitions=2,
        warmups=1,
        tree_sizes=(8, 16),
        amortization_counts=(1, 4),
    )
    assert BenchmarkConfig.from_mapping(config.to_mapping()) == config
    with pytest.raises(ValueError):
        BenchmarkConfig(repetitions=0)
    with pytest.raises(ValueError):
        BenchmarkConfig(tree_sizes=(16, 8))


def test_summary_uses_median_and_nearest_rank_p95():
    rows = [
        {
            "phase": "measurement",
            "approach": "ecdsa_p256",
            "metric": "signing_time_ns",
            "tree_size": 8,
            "amortization_count": None,
            "unit": "ns",
            "status": "ok",
            "value": value,
        }
        for value in (1, 2, 100)
    ]
    rows.append({**rows[0], "value": None, "status": "failed"})
    [result] = summarize_rows(rows)
    assert result["median"] == 2
    assert result["p95"] == 100
    assert result["successful_repetitions"] == 3
    assert result["failed_repetitions"] == 1


def test_small_end_to_end_run_saves_measurements_metadata_and_pngs(tmp_path):
    config = BenchmarkConfig(
        repetitions=2,
        warmups=1,
        tree_sizes=(8,),
        amortization_counts=(1, 4),
    )
    run = run_benchmarks(config, output_root=tmp_path, run_id="test-small")
    assert run.output_directory == tmp_path / "run-test-small"
    for name in ("raw_measurements.csv", "summary.json", "environment.json", "config.json"):
        assert (run.output_directory / name).is_file()
    graphs = tuple((run.output_directory / "graphs").glob("*.png"))
    assert len(graphs) >= 8
    assert all(path.stat().st_size > 100 for path in graphs)

    with (run.output_directory / "raw_measurements.csv").open(encoding="utf-8") as handle:
        raw = list(csv.DictReader(handle))
    metrics = {row["metric"] for row in raw}
    assert "signing_time_ns" in metrics
    assert "verification_time_ns" in metrics
    assert "proof_generation_time_ns" in metrics
    assert "trusted_subtree_setup_time_ns" in metrics
    assert "cold_verification_time_ns" in metrics
    assert "warm_verification_time_ns" in metrics
    assert all(row["run_id"] == "test-small" for row in raw)
    assert all(row["status"] != "failed" for row in raw)

    configuration = json.loads((run.output_directory / "config.json").read_text())
    metadata = json.loads((run.output_directory / "environment.json").read_text())
    summary = json.loads((run.output_directory / "summary.json").read_text())
    assert configuration == config.to_mapping()
    assert metadata["configuration"] == config.to_mapping()
    assert metadata["python_version"]
    assert any(item["metric"] == "amortized_verification_time_ns" for item in summary)


def test_failed_operation_is_saved_instead_of_dropped(tmp_path, monkeypatch):
    from mtc_lab.benchmarks import runner

    def fail_fixture(_tree_size):
        raise RuntimeError("intentional benchmark setup failure")

    monkeypatch.setattr(runner, "_fixture", fail_fixture)
    run = runner.run_benchmarks(
        BenchmarkConfig(repetitions=1, warmups=0, tree_sizes=(4,), amortization_counts=(1,)),
        output_root=tmp_path,
        run_id="test-failure",
    )
    failures = [row for row in run.raw_measurements if row["status"] == "failed"]
    assert len(failures) == 1
    assert "intentional benchmark setup failure" in failures[0]["error"]
    assert run.summary[0]["failed_repetitions"] == 1


def test_timed_operation_failure_keeps_error_status():
    from mtc_lab.benchmarks.runner import _Recorder

    recorder = _Recorder(
        "failure-sample",
        BenchmarkConfig(repetitions=1, warmups=0, tree_sizes=(4,), amortization_counts=(1,)),
    )

    def fail():
        raise RuntimeError("operation failed")

    recorder.timed(
        approach="test",
        metric="verification_time_ns",
        tree_size=4,
        repetition=0,
        action=fail,
    )
    assert recorder.rows[0]["status"] == "failed"
    assert "operation failed" in recorder.rows[0]["error"]


def test_benchmark_run_does_not_mutate_application_state(tmp_path):
    from mtc_lab.application import create_demo_state

    state = create_demo_state()
    before = state.log.get_snapshot()
    run_benchmarks(
        BenchmarkConfig(repetitions=1, warmups=0, tree_sizes=(4,), amortization_counts=(1,)),
        output_root=tmp_path,
        run_id="isolated",
    )
    assert state.log.get_snapshot() == before
    assert state.sequence.landmarks == (state.sequence.get(0),)
    assert state.trusted_subtrees.list_active(state.ca_cosigner.ca_id, now=0) == ()
