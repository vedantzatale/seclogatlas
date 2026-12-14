# SecLog Atlas

**An explainable security-analytics framework for timeline reconstruction, ranked investigation cases and evidence traceability.**

Sponsor: Fujitsu · Institution: Vishwakarma Institute of Technology, Pune · Guide: Prof. Ranjana Jadhav
Team: Vedant Zatale, Yash Agrawal, Yash Lulla, Harshada Gadade

SecLog Atlas normalizes authentication, process, network flow, and DNS logs. It combines explainable rules with source-specific Isolation Forest models, correlates detections into ranked cases, and reconstructs case and entity timelines with raw-line evidence verification.

**Phase 4.1** adds persistent behavioural baselines. Train and calibrate on historical data once, then select a saved version to investigate a later batch. Every valid normalized event goes through the rules, and the application reports which events were eligible for and scored by ML. Ground-truth labels are optional for research evaluation and outside the operational upload workflow.

## Architecture

```text
Historical logs → normalization → chronological training and calibration → baseline registry
New logs → normalization and provenance → SQLite → rules and saved-model scoring
         → correlation and risk ranking → cases, coverage and timelines → Streamlit / FastAPI
                                              └→ optional PostgreSQL event and provenance store
```

The [Streamlit dashboard](dashboard/app.py) handles uploads, baseline management and investigation views. [FastAPI](seclog_atlas/api/app.py) serves a configured run's cases, timelines and event provenance and reports baseline and coverage metadata. SQLite is the default event store. The optional PostgreSQL API reads migrated events and provenance while sharing the run's JSONL case files.

## Setup

Use Python 3.13 on Windows. The pinned demo dependencies were verified with Python 3.13.5.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

## Start on Windows

The launcher generates a seed-7 synthetic dataset, builds the SQLite store, and loads a completed run. Open the [dashboard](http://127.0.0.1:8501). Start the optional [API](http://127.0.0.1:8000/docs) in a second terminal.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Mode Api
```

## Start with Docker Compose

Run the SQLite-backed deployment from the repository root:

```powershell
docker compose up -d --build --wait
```

For PostgreSQL, copy `.env.example` to `.env` on first setup, then edit the local file to choose a role, database name, and unique password before starting the profile. Keep the file private. The PostgreSQL API listens on [port 8001](http://127.0.0.1:8001/docs).

```powershell
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
# Edit .env locally before running the next command.
docker compose --profile postgres up -d --build --wait
```

The named volumes hold generated outputs, saved baselines, investigations, and PostgreSQL data. Services bind to localhost. Use `docker compose --profile postgres stop` when finished. For existing volumes, follow the [deployment and credential rotation guide](docs/DEMO.md#existing-postgresql-volumes).

## Train a baseline and investigate

1. In **Baseline Management**, upload historical authentication, process, network flow, or DNS logs as headerless LANL-style text or gzip files. Set the timestamp format and, for relative seconds, the UTC anchor.
2. Train a version. The default is a chronological 70/30 split, with each source model requiring at least 20 eligible rows per split. Activate that version, or select a compatible previous version.
3. In **New Investigation**, select the version and upload the later logs. The process keeps the baseline unchanged, runs the rules across the whole input, and shows ML coverage and per-source exclusions.
4. Open the resulting cases and timelines. Select **Verify every line against the raw logs** to check evidence digests. Completed investigations can be reopened later. [File layouts, CLI commands and worked example](docs/INVESTIGATE.md)

## Datasets and limitations

- **Synthetic:** The small [SCN-001 fixture](data/fixtures/scn001/) is tracked. The [seed-7 generator](scripts/generate_demo_data.py) produces the larger local demo. Generated outputs and databases are ignored.
- **Real telemetry:** The LANL Cyber1 release supplied the project's four-source historical evaluation. Its red-team annotations are partial. Original archives and derived LANL subsets stay outside Git. CIC-IDS2017 is used by a separate classifier experiment. [Dataset provenance and file layouts](docs/data-dictionary.md) · [Evaluation protocol](docs/evaluation.md)
- **Operational limits:** This is a local batch workflow. Uploads are capped at 16 MiB per file, and normalization is capped at 250,000 events per input. Investigation timestamps must follow the baseline history. Missing or incompatible source models affect ML coverage. Risk scores rank cases for review, and coverage measures how many records were processed.

## Layout

```
seclog_atlas/
  contracts/          frozen cross-module schemas (v1.5.0)
  ingestion/          LANL parsers, timestamps, pipeline, quality report
  storage/            SQLite and PostgreSQL event and provenance stores
  detection/          rules, behavioural features, Isolation Forest, correlation and risk ranking
  baselines.py        persistent operational baseline versions
  investigation.py    shared file-to-case workflow
  evaluation/         research-only labels, campaign-aware splits, metrics and B0–B3
  synthetic/          seeded demo dataset generator (LANL format, labels in protected/)
  next_best_evidence/ separate research selector prototype
dashboard/            Streamlit entry point
configs/              versioned detector settings
scripts/              command-line tools
data/fixtures/        committed controlled scenarios
docs/                 audit, contracts, data dictionary, roadmap, build log, reference documents
tests/                cross-module and CLI tests
```

## Documentation

[AUDIT](docs/AUDIT.md) · [Contracts](docs/contracts.md) · [Data dictionary](docs/data-dictionary.md) · [Detection](docs/detection.md) · [Evaluation](docs/evaluation.md) · [Roadmap](docs/ROADMAP.md) · [Build log](docs/BUILD_LOG.md)
