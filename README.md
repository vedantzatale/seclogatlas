# SecLog Atlas

**An explainable security-analytics framework for timeline reconstruction, ranked investigation cases and evidence traceability.**

Sponsor: Fujitsu · Institution: Vishwakarma Institute of Technology, Pune · Guide: Prof. Ranjana Jadhav
Team: Vedant Zatale, Yash Agrawal, Yash Lulla, Harshada Gadade

SecLog Atlas ingests security logs from LANL Cyber1 and controlled scenarios. It detects suspicious behaviour with rules and anomaly models, ranks related activity as investigation cases, and traces timeline evidence to raw records. It flags telemetry quality issues and supports human investigation.

> **Status:** under active development. See [docs/ROADMAP.md](docs/ROADMAP.md) for progress against FR-01–FR-32 and [docs/BUILD_LOG.md](docs/BUILD_LOG.md) for a record of every milestone. No performance claims are made until the locked evaluation exists.

## Setup

Use Python 3.13 on Windows. The pinned demo dependencies were verified with Python 3.13.5.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

## Usage

For the clean-checkout Windows demo, use the launcher and rehearsal steps in the [demo guide](docs/DEMO.md). The launcher generates the seed-7 synthetic dataset and builds the SQLite store and ranked cases automatically.

For a new batch of logs without ground truth, use the [unlabeled investigation guide](docs/INVESTIGATE.md). It covers the supported file layouts, the CLI, and opening the resulting cases in the dashboard and API.

Ingest the controlled fixture (reports rows read/rejected, writes the event store and quality report):

```powershell
python scripts/ingest.py --manifest data/fixtures/scn001/dataset_manifest.json --out outputs/scn001 --labels
```

Cut a subset from the LANL Cyber1 release (see "Data" below), then ingest it:

```powershell
python scripts/prepare_lanl_subset.py --lanl-dir <folder with auth.txt.gz ...> --start 150000 --end 236400 --out data/lanl/day2
python scripts/ingest.py --manifest data/lanl/day2/dataset_manifest.json --out outputs/day2 --labels
```

Detection and baseline workflow on the synthetic demo dataset (protocol and results: [docs/evaluation.md](docs/evaluation.md)):

```powershell
python scripts/generate_demo_data.py --out data/demo --seed 7
python scripts/train_detector.py --manifest data/demo/dataset_manifest.json --out outputs/models
python scripts/run_detection.py --manifest data/demo/dataset_manifest.json --model outputs/models --correlate --out outputs/detection
python scripts/run_baselines.py --manifest data/demo/dataset_manifest.json --out outputs/baselines
```

## Data

| Dataset | Where | In git? |
|---|---|---|
| Controlled scenario SCN-001 | `data/fixtures/scn001/` | yes (synthetic) |
| LANL Cyber1 subsets | `data/lanl/` | **no** (licence; NFR-12) |

LANL red-team labels are partial: unlabelled events are treated as **unknown, not benign**.

## Layout

```
seclog_atlas/
  contracts/          frozen cross-module schemas (v1.5.0)
  ingestion/          LANL parsers, timestamps, pipeline, quality report
  storage/            SQLite event store; separate evaluation-only label store
  detection/          rules R001-R012, behavioural features, Isolation Forest, correlation and risk ranking
configs/              detection.yaml (all thresholds; hash recorded on every detection)
  evaluation/         evaluation-only: labels, campaign-aware splits, metrics, baselines B0-B2
  synthetic/          seeded demo dataset generator (LANL format, labels in protected/)
  next_best_evidence/ separate research selector prototype
scripts/              command-line tools
data/fixtures/        committed controlled scenarios
docs/                 audit, contracts, data dictionary, roadmap, build log, reference documents
tests/                cross-module and CLI tests
```

## Documentation

[AUDIT](docs/AUDIT.md) · [Contracts](docs/contracts.md) · [Data dictionary](docs/data-dictionary.md) · [Detection](docs/detection.md) · [Evaluation](docs/evaluation.md) · [Roadmap](docs/ROADMAP.md) · [Build log](docs/BUILD_LOG.md)
