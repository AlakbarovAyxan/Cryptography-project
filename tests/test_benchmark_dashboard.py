import json
import shutil
from pathlib import Path

import pytest

from mtc_lab.benchmarks.dashboard import (
    BenchmarkArtifactError,
    discover_benchmark_runs,
    load_benchmark_run,
)

PROJECT_ROOT = Path(__file__).parents[1]
FINAL_RUN = PROJECT_ROOT / "data" / "benchmarks" / "run-20261218T161225Z-68b22eb8"


def test_final_saved_run_loads_real_artifacts_and_config():
    run = load_benchmark_run(FINAL_RUN)
    assert run["run_id"] == "20261218T161225Z-68b22eb8"
    assert run["config"]["repetitions"] == 30
    assert run["config"]["warmups"] == 5
    assert run["config"]["tree_sizes"] == [100, 1000, 10000]
    assert run["raw_rows"]
    assert any(row["metric"] == "complete_authentication_payload_bytes" for row in run["summary"])


def test_discovery_orders_completed_runs_newest_first(tmp_path):
    shutil.copytree(FINAL_RUN, tmp_path / FINAL_RUN.name)
    older = tmp_path / "run-older"
    shutil.copytree(FINAL_RUN, older)
    environment_path = older / "environment.json"
    environment = json.loads(environment_path.read_text(encoding="utf-8"))
    environment["run_id"] = "older"
    environment["started_at_utc"] = "2020-01-01T00:00:00+00:00"
    environment_path.write_text(json.dumps(environment), encoding="utf-8")
    runs, errors = discover_benchmark_runs(tmp_path)
    assert [run["run_id"] for run in runs] == ["20261218T161225Z-68b22eb8", "older"]
    assert not errors


def test_missing_or_malformed_artifacts_fail_with_clear_error(tmp_path):
    incomplete = tmp_path / "incomplete"
    incomplete.mkdir()
    with pytest.raises(BenchmarkArtifactError, match="Missing benchmark artifact"):
        load_benchmark_run(incomplete)

    malformed = tmp_path / "malformed"
    shutil.copytree(FINAL_RUN, malformed)
    (malformed / "summary.json").write_text("not-json", encoding="utf-8")
    with pytest.raises(BenchmarkArtifactError, match="Could not read benchmark artifacts"):
        load_benchmark_run(malformed)


def test_streamlit_benchmark_page_renders_saved_run_and_charts():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(PROJECT_ROOT / "app.py", default_timeout=30).run()
    app.switch_page("pages/5_Performance_Benchmarks.py").run()
    assert not app.exception
    assert any(
        "20261218T161225Z-68b22eb8" in option
        for widget in app.selectbox
        for option in widget.options
    )
    assert any("Total authentication payload" in item.value for item in app.subheader)
