# Investigate unlabeled security logs

Use this workflow for a local batch of security logs in the existing LANL Cyber1 layouts. It produces a ranked case queue, a cross-source timeline, and raw evidence links without attack labels.

## Prepare the input

Put the raw files under one directory with a JSON dataset manifest. Declare at least one source. The manifest's `format` must be `lanl_cyber1`. Files can be plain text or gzip. Each file has comma-separated, headerless rows in the order below. Use one file per source and use paths relative to the manifest, with forward slashes. Omit unavailable sources and keep evaluation annotations outside the declared raw files.

- **Authentication** (`auth`) uses 9 fields in this order. `time,src_user,dst_user,src_computer,dst_computer,auth_type,logon_type,auth_orientation,success`. The LANL outcome values are `Success` and `Fail`.
- **Process** (`process`) uses 5 fields. `time,user,computer,process_name,start_end`.
- **Network flow** (`netflow`) uses 9 fields. `time,duration,src_computer,src_port,dst_computer,dst_port,protocol,packet_count,byte_count`.
- **DNS** (`dns`) uses 3 fields. `time,src_computer,computer_resolved`.

Set `time_basis` to `relative_seconds`, `epoch_seconds`, or `iso8601`. Relative seconds require `time_anchor_utc`. See the [example manifest](../data/fixtures/scn001/dataset_manifest.json) for the field order and the [data dictionary](data-dictionary.md) for parser behavior. The example source paths point to a controlled fixture. Copy the manifest structure and adapt its ID, paths and time basis for your data.

## Upload in the dashboard

Start the local dashboard from the repository root.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1
```

1. Open [Streamlit](http://127.0.0.1:8501) and go to **New Investigation** in the sidebar.
2. Upload one file in each source slot you want to include. The slot sets the parser. Use a headerless UTF-8 file with the corresponding field order. Accepted extensions are `.txt`, `.csv`, `.txt.gz` and `.csv.gz`.
3. Choose the timestamp format. For relative seconds, enter a timezone-aware anchor, such as `2026-01-05T00:00:00Z` for the seed-7 demo.
4. Select **Start investigation**. The page reports validation, ingestion, feature extraction, model scoring and case generation. Review the counts and ranked cases. Select **Open latest investigation** to use the existing investigation pages.
5. Use **Completed investigations** to reopen a saved run. To serve that run from FastAPI, copy the result path displayed on the page.

```powershell
$result = 'C:\path\to\investigation-id\result'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation $result -Mode Api -Port 8003
```

Upload storage defaults to `outputs/dashboard-investigations/<id>/`. Set `SECLOG_UPLOAD_ROOT` before startup to use a different directory. The original uploaded bytes are retained under `input/raw`, and the result carries its own evidence snapshot under `result/data/raw`. Filenames supplied by the browser are recorded as metadata. The application generates the paths and never overwrites a submitted investigation. A repeated identical submission in the same session reuses the existing result. Keep this dashboard local because its completed run selector is shared by operators on that instance.

The limits are 16 MiB uploaded per file, 64 MiB decoded per file, 128 MiB decoded across all selected files, and 250,000 normalized events per investigation. A capped or failed run is excluded from the completed list. A well-formed file with no alerts can still be opened and investigated.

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

## Phase 3 checks and benchmarks

On the pinned Windows Python 3.13.5 environment, two fresh CLI processes ran synthetic seed-7 workloads with OpenMP and OpenBLAS limited to two threads. Times are wall-clock stage measurements from `run/performance.json`. Model time includes training, calibration and inference. Total time covers the workflow through case export and excludes interpreter startup and browser transfer. Peak RSS is the process high-water mark, and throughput is normalized events divided by total time.

- **10 days, 60 users.** 26,193 input rows and 25,902 normalized events. Ingestion 1.117 s, baseline and rules 0.290 s, features 0.304 s, models 0.960 s, correlation and cases 0.003 s, total 3.269 s. Throughput 7,924 events/s and peak RSS 308.1 MiB.
- **25 days, 110 users.** 105,159 input rows and 103,981 normalized events. Ingestion 4.351 s, baseline and rules 0.849 s, features 1.164 s, models 1.328 s, correlation and cases 0.009 s, total 9.858 s. Throughput 10,548 events/s and peak RSS 719.4 MiB.
- **Browser upload of the 10-day logs.** 26,193 rows, 25,902 normalized events, 93 signals, 13 cases and three alerts. The top case verified 1,078 raw references. The dashboard reused the same completed result when the form was submitted again unchanged and reopened the result from the saved list. The new dataset ID affects ordering among events with identical timestamps, which can change scores and cases compared with the CLI benchmark.

The Phase 3 regression run finished with **323 passed and 2 PostgreSQL skips** in 93.39 seconds. It preserves the 311 Phase 2 checks and adds 12 upload checks. The labeled dashboard and a previously saved Phase 2 run were also reopened successfully.

## Real data

Phase 4 ran a label-free pilot on de-identified LANL Cyber1 telemetry. It read at most 2 MiB of compressed data from each of the four archives, retained complete records from common offsets **1–120 seconds**, and checked that each source advanced beyond 120. The run used a display-only UTC anchor because the release supplies relative times. The source manifest records row counts and hashes for the extracted raw files. The red-team archive and labels were excluded. [Official release](https://csr.lanl.gov/data/cyber1/) · [Public archive mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets)

The Windows CLI normalized **24,176 records**, with **12,016 authentication**, **8,804 process**, **3,310 network flow** and **46 DNS** records. There were zero rejects and zero collapsed duplicates. The investigation window contained **7,281 events** and produced **507 signals, 18 cases and one alert**. The top timeline verified **1,756 of 1,756 raw references**. The process took **4.49 seconds** through case export, with **317.8 MiB** peak process RSS. Migrating this run copied **24,176 events and 24,176 raw references** into PostgreSQL 17.12. The PostgreSQL-backed API matched SQLite for cases, case and entity timelines, and raw event references.

This prefix is a narrow observation window. The DNS model was skipped because the training or calibration portion was too small. The interval checks real-log compatibility and provenance. Assessing detection quality requires a representative later period and appropriate ground truth.

The Docker dashboard also processed these same four log files through its browser upload workflow. With a generated investigation ID, the Docker run produced **513 signals, 14 cases and one alert**. The top case verified **1,767** raw references in both the dashboard and PostgreSQL-backed API. The Windows CLI and dashboard runs are separate because their dataset IDs can change the ordering of events with identical timestamps. [Docker deployment and upload API commands](DEMO.md#serve-an-uploaded-investigation-from-postgresql)

For a follow-up from an existing approved archive copy, try a shared two-minute interval across auth, process, flow and DNS, such as offsets 864000 through 864119. Supply only the four raw source archives to the subset utility.

```powershell
.\.venv\Scripts\python.exe .\scripts\prepare_lanl_subset.py --lanl-dir C:\path\to\lanl-raw-only --start 864000 --end 864119 --out .\outputs\lanl-pilot-input
.\.venv\Scripts\python.exe .\scripts\investigate_logs.py --manifest .\outputs\lanl-pilot-input\dataset_manifest.json --out .\outputs\lanl-pilot
```

Check the actual row counts before expanding the interval. Aim for roughly 25,000–100,000 events and reduce the window if necessary. A short contiguous sample checks formats, cross-source joins and provenance. It provides limited behavioral history and may omit activity seen elsewhere in the enterprise. The [official CIC-IDS2017 release](https://www.unb.ca/cic/datasets/ids-2017.html) feeds the separate classifier through its processed flow CSVs.

## Limits

- The dashboard performs local batch investigations and retains their evidence. Live monitoring and shared multi-user operation are outside this deployment.
- The model feature pass holds up to 250,000 normalized events in memory. Select a smaller time range before processing larger inputs. Keep failed outputs for diagnosis and use a fresh directory for retries.
- The selected training and calibration period should represent typical behavior. It can contain undetected suspicious events. Quantile thresholds and case risk ranks are heuristics. Alert count alone cannot establish detection quality.
- Rules use the fitted historical profiles and start rule windows at the investigation boundary. A short sequence crossing that boundary can be missed. Active history within the investigation window can affect later features, and the existing correlation can merge related or overlapping activity.
