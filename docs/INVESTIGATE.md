# Investigate unlabeled security logs

Use this workflow for a local batch of security logs in the existing LANL Cyber1 layouts. It produces a ranked case queue, a cross-source timeline, and raw evidence links without attack labels.

## Prepare the input

Put the raw files under one directory with a JSON dataset manifest. Declare at least one source. The manifest's `format` must be `lanl_cyber1`. Files can be plain text or gzip. Each file has comma-separated, headerless rows in the order below. Use one file per source and use paths relative to the manifest, with forward slashes. Omit unavailable sources and keep evaluation annotations outside the declared raw files.

- **Authentication** (`auth`) uses 9 fields in this order. `time,src_user,dst_user,src_computer,dst_computer,auth_type,logon_type,auth_orientation,success`. The LANL outcome values are `Success` and `Fail`.
- **Process** (`process`) uses 5 fields. `time,user,computer,process_name,start_end`.
- **Network flow** (`netflow`) uses 9 fields. `time,duration,src_computer,src_port,dst_computer,dst_port,protocol,packet_count,byte_count`.
- **DNS** (`dns`) uses 3 fields. `time,src_computer,computer_resolved`.

Set `time_basis` to `relative_seconds`, `epoch_seconds`, or `iso8601`. Relative seconds require `time_anchor_utc`. See the [example manifest](../data/fixtures/scn001/dataset_manifest.json) for the field order and the [data dictionary](data-dictionary.md) for parser behavior. The example source paths point to a controlled fixture. Copy the manifest structure and adapt its ID, paths and time basis for your data.

## Run on Windows

From the repository root, follow the [Windows environment setup](DEMO.md#start-on-windows) once. Replace the manifest path with your input and choose a new output directory.

```powershell
.\.venv\Scripts\python.exe .\scripts\investigate_logs.py --manifest .\incoming\dataset_manifest.json --out .\outputs\new-investigation
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation .\outputs\new-investigation -Port 8503
```

In a second PowerShell terminal, start FastAPI against the same investigation.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation .\outputs\new-investigation -Mode Api -Port 8003
```

Open [Streamlit](http://127.0.0.1:8503) and [API docs](http://127.0.0.1:8003/docs). In **Alert queue**, toggle **Alerting cases only** to include cases below the risk threshold. Open a case, inspect **Why this risk score** and the timeline, and select **Verify every line against the raw logs**. **Entity timeline** can also browse an entity when no case was generated. The API returns counts from `/summary`, ranked cases from `/cases`, and timelines from `/cases/{case_id}/timeline` and `/entities/{entity_key}/timeline`.

To choose when investigation begins, add `--investigate-from 2026-01-14T09:00:00Z` to the CLI command and use a fresh output directory. Earlier rows provide training and calibration history. Without this option, the CLI uses roughly 50% for training, 20% for calibration, and 30% for investigation, with equal timestamps kept together.

## What the workflow does

1. The CLI validates the manifest and copies only its declared raw files into `data/raw/`. Protected and out-of-root paths are rejected. The generated manifest contains the ingestion fields and no evaluation annotations. Existing directories are refused, and input files are left intact.
2. The shared parsers normalize events into `store/events.sqlite`. The store keeps raw file and line references, digests, and duplicate multiplicity. Review `store/quality_report.json` and `store/parse_errors.jsonl` for the ingestion results.
3. Earlier events fit the existing user and device profiles and peer groups. Chronological features include destination sequence statistics and source-specific behavior. The existing Isolation Forest models fit on training events. A later window sets unlabeled quantile thresholds unless a fixed threshold was configured. Model fitting is skipped for sources with fewer than 20 training or 20 calibration rows, while the rules still run.
4. The existing rules score the investigation window and Isolation Forest scores eligible investigation rows. Signals from the investigation window enter the existing B3 correlation and ranker. Streamlit and FastAPI read `run/signals.jsonl`, `run/groups_B3.jsonl`, and `run/summary.json`, and reconstruct timelines against the SQLite store. The completed summary contains operational counts. The existing `scripts/run_baselines.py` remains the separate labeled evaluation command.

## Reproduced result

The four-source seed-7 synthetic run was prepared from raw logs and an operational manifest with the label files and annotations omitted. Python 3.13.5 with the repository's pinned dependencies read **26,193** rows, rejected **3**, collapsed **288** duplicates, and stored **25,902** events. Training used **12,950** events, calibration **5,181**, and investigation **7,771**.

The run emitted **95 signals** from rules and Isolation Forest, resulting in **12 cases** and **3 alerts**. All four source models fitted, and the top case used six anomaly types. Its 1,059 timeline entries had **1,077 of 1,077** raw references verified in the browser and against the live API timeline. A repeat produced identical summaries, signals, cases and rule baselines. These are synthetic run counts and a provenance check.

The pinned regression run completed with **311 passed and 2 skipped** in 75.41 seconds. It includes the 304 Phase 1 checks and seven new cases covering unlabeled inference, API and provenance, empty and normal inputs, malformed and duplicate rows, missing optional values, training and calibration isolation, and input and output path safety. The existing PostgreSQL parity checks were skipped because no test DSN was configured.

## Limits

- The workflow is a local CLI batch followed by a read-only investigation interface. Dashboard uploads and live monitoring are outside this phase.
- The model feature pass holds up to 250,000 normalized events in memory. Select a smaller time range before processing larger inputs. Keep failed outputs for diagnosis and use a fresh directory for retries.
- The selected training and calibration period should represent typical behavior. It can contain undetected suspicious events. Quantile thresholds and case risk ranks are heuristics. Alert count alone cannot establish detection quality.
- Rules use the fitted historical profiles and start rule windows at the investigation boundary. A short sequence crossing that boundary can be missed. Active history within the investigation window can affect later features, and the existing correlation can merge related or overlapping activity.
