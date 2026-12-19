# Cryptography-project

## MTC Lab — Merkle Tree Certificate Authority

## Project description

MTC Lab is an educational web application for exploring Merkle Tree Certificates (MTCs), post-quantum certificate authentication, Merkle inclusion proofs, signed checkpoints, standalone evidence bundles, and landmark-relative verification. The current Streamlit interface connects to the in-memory prototype modules.

## Main research objective

Study how Merkle Tree Certificates can support scalable certificate authentication, including inclusion proofs and post-quantum signatures, and compare their performance with relevant approaches.

## Technology stack

- Python 3.11 or newer
- Streamlit
- `cryptography`, Plotly, pandas, and Pillow (PNG benchmark charts)
- pytest, pytest-cov, and Ruff for development

## Project structure

```text
.
├── app.py
├── pages/                 # Streamlit sections
├── src/mtc_lab/           # Installable application package
│   ├── crypto/
│   ├── merkle/
│   ├── ca/
│   ├── client/
│   ├── benchmarks/
│   └── storage/
├── tests/
├── data/
└── docs/
```

## Environment setup

Create a virtual environment using Python 3.11 or newer (Python 3.11 is preferred).

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

### macOS / Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If you use a newer Python version, replace `3.11` in the environment creation command with that version. Dependencies are declared in `pyproject.toml`.

## Run the application

```bash
streamlit run app.py
```

## Run tests

```bash
pytest
```

Run Ruff checks with:

```bash
ruff check .
ruff format --check .
```

## Milestone 10 research deliverables

- [Research report](docs/research-report.md) and [security evaluation](docs/security-evaluation.md)
- [Final benchmark configuration, results, figures, and reproduction commands](docs/final-benchmark-results.md)
- [Benchmark methodology and metric definitions](docs/benchmarking.md)
- [Presentation script](docs/presentation-script.md) and [examiner Q&A](docs/examiner-questions.md)
- Final saved benchmark data: `data/benchmarks/run-20261218T161225Z-68b22eb8/`

Reproduce the final benchmark workload without overwriting existing runs:

```powershell
python -m mtc_lab.benchmarks.cli --repetitions 30 --warmups 5 --tree-sizes 100,1000,10000 --amortization-counts 1,10,100 --output-root data/benchmarks
```

The saved result uses Python 3.15.0 on Windows 11 because that was the available environment; the project package itself supports Python 3.11 and newer. Benchmark run IDs and results will differ on replay. The first two-repetition run remains preserved as a pipeline-validation run.

## Run experimental benchmarks

Run the default evaluation (7 timed repetitions, 2 warm-ups, and tree sizes 100, 1,000, and 10,000):

```powershell
python -m mtc_lab.benchmarks.cli
```

Configure the repetition count, warm-ups, tree sizes, landmark reuse counts, and output root:

```powershell
python -m mtc_lab.benchmarks.cli --repetitions 7 --warmups 2 --tree-sizes 100,1000,10000 --amortization-counts 1,10,100 --output-root data/benchmarks
```

Each run gets a unique `data/benchmarks/run-<run-id>/` directory containing raw CSV measurements, median/p95 summary JSON, environment metadata, the machine-readable configuration, and generated PNG graphs. To repeat a saved run's configuration without overwriting its original results:

```powershell
python -m mtc_lab.benchmarks.cli --config data/benchmarks/run-<run-id>/config.json --output-root data/benchmarks
```

Regenerate graphs from a run's raw CSV:

```powershell
python -m mtc_lab.benchmarks.cli --graphs-from data/benchmarks/run-<run-id>/raw_measurements.csv
```

Interpret timings as prototype measurements from the recorded environment, not universal rankings. Direct signature payloads include the public key, fixed challenge, algorithm label, and signature, but not a certificate chain. Standalone MTC totals include the complete prototype JSON bundle plus separately provisioned CA/witness public keys. Landmark-relative totals include the proof JSON, trusted-subtree/checkpoint setup representation, and trust-anchor keys; warm verification assumes that setup is already available. These prototype encodings are not IETF wire-format sizes. See [docs/benchmarking.md](docs/benchmarking.md) for methodology and caveats, and [docs/streamlit-application.md](docs/streamlit-application.md) for the application workflow.
