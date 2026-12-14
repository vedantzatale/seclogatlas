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

1. Open [Streamlit](http://127.0.0.1:8501) and go to **Baseline Management**. Upload representative historical logs and set the timestamp format and anchor. The initial chronological split is 70% training and 30% calibration.
2. Select **Train new version**, then select the saved version and click **Activate selected version**. You can train a new version with a different split or fresher history and reactivate any compatible previous version.
3. Open **New Investigation** and choose a **Saved baseline**. Upload the later investigation logs in their source slots. Use headerless UTF-8 files with extensions `.txt`, `.csv`, `.txt.gz` or `.csv.gz`. Every normalized investigation timestamp must be strictly later than the selected version's last historical timestamp.
4. For the Phase 4.1 demo ZIP, set both uploads to `relative_seconds` with anchor `2026-01-05T00:00:00Z`. Use the four files under `historical/raw` for training and the four under `investigation/raw` for scoring.
5. Select **Start investigation**. Review total normalized events, rule and ML coverage, processing time, and ranked cases. Select **Open latest investigation** to use the existing investigation pages.
6. Use **Completed investigations** to reopen a saved run, including runs created before Phase 4.1. To serve that run from FastAPI, copy the result path displayed on the page.

```powershell
$result = 'C:\path\to\investigation-id\result'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation $result -Mode Api -Port 8003
```

Upload storage defaults to `outputs/dashboard-investigations/<id>/`. Set `SECLOG_UPLOAD_ROOT` before startup to use a different directory. The original uploaded bytes are retained under `input/raw`, and the result carries its own evidence snapshot under `result/data/raw`. Filenames supplied by the browser are recorded as metadata. The application generates the paths and never overwrites a submitted investigation. A repeated submission with the same baseline and files in the same session reuses the existing result. Keep this dashboard local because its saved versions and completed runs are shared by operators on that instance.

The limits are 16 MiB uploaded per file, 64 MiB decoded per file, 128 MiB decoded across all selected files, and 250,000 normalized events per investigation. A capped or failed run is excluded from the completed list. A well-formed file with no alerts can still be opened and investigated.

## Run on Windows

From the repository root, follow the [Windows environment setup](DEMO.md#start-on-windows) once. Extract the demo ZIP under `outputs/phase4-1-demo`, or substitute your own manifest paths. Use a fresh result directory for each CLI run.

```powershell
$demo = '.\outputs\phase4-1-demo'
$registry = "$demo\registry"
$result = "$demo\cli-result"
.\.venv\Scripts\python.exe .\scripts\train_baseline.py --manifest "$demo\historical\dataset_manifest.json" --baseline-root $registry --training-fraction 0.7 --activate
.\.venv\Scripts\python.exe .\scripts\investigate_logs.py --manifest "$demo\investigation\dataset_manifest.json" --out $result --baseline-root $registry --baseline active
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation $result -Port 8503
```

In a second PowerShell terminal, start FastAPI against the same investigation.

```powershell
$env:SECLOG_BASELINE_ROOT = '.\outputs\phase4-1-demo\registry'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Investigation .\outputs\phase4-1-demo\cli-result -Mode Api -Port 8004
```

Open [Streamlit](http://127.0.0.1:8503) and [API docs](http://127.0.0.1:8004/docs). If that API port is in use, choose another. In **Alert queue**, toggle **Alerting cases only** to include cases below the risk threshold. Open a case, inspect **Why this risk score** and the timeline, and select **Verify every line against the raw logs**. The API returns the baseline used and coverage in `/summary`, the registry and its current active version in `/baselines`, and timelines in `/cases/{case_id}/timeline` and `/entities/{entity_key}/timeline`.

The CLI also accepts a saved version ID in place of `active`. For compatibility, omitting `--baseline` still invokes the earlier single-file split workflow, with optional `--investigate-from`. That workflow investigates only the designated final phase. The dashboard requires a saved baseline for new runs.

## What the workflow does

1. The CLI validates the manifest and copies only its declared raw files into `data/raw/`. Protected and out-of-root paths are rejected. The generated manifest contains the ingestion fields and no evaluation annotations. Existing directories are refused, and input files are left intact.
2. The shared parsers normalize events into `store/events.sqlite`. The store keeps raw file and line references, digests, and duplicate multiplicity. Review `store/quality_report.json` and `store/parse_errors.jsonl` for the ingestion results.
3. Explicit baseline training fits the existing user and device profiles, peer groups and Isolation Forest models on historical training events. A later historical window sets unlabeled thresholds. Equal timestamps stay on the same side of the split. Each source model needs at least 20 eligible rows in each split. If no source meets the minimum, training reports the shortage without publishing a new version.
4. The baseline registry saves the feature configuration, thresholds, versions, model artifacts, and normalized historical feature context. The application validates artifact hashes, model runtime and feature schema on load. On Windows the default is `outputs/baselines`; in Compose it is `/work/baselines` in the existing work volume. `SECLOG_BASELINE_ROOT` selects a different trusted registry. Historical feature context can include original identifiers. Keep the registry local and writable only by trusted operators. Model artifacts are app-generated joblib files.
5. Full investigation runs the existing rules across all valid normalized events. A fresh feature extractor warms up on saved historical context and processes new events chronologically. In-run feature and rule state stays in memory. Models and thresholds are frozen, and investigation leaves the baseline unchanged.
6. The B3 correlation and risk engine emits the existing case, timeline and evidence artifacts. `run/summary.json` and `run/performance.json` report coverage and time. `run/ml_unscored.jsonl` gives the ID and reason for each event excluded from ML. Logoffs, process-end rows and rows missing essential source fields can be ineligible. Eligible rows without a fitted source model are reported separately. The labeled evaluation remains available through `scripts/run_baselines.py`.

## Phase 4.1 verification

The four-source synthetic rehearsal fitted all four models on 672 training events and calibrated on 288 later events. Windows and the Docker browser investigated **501 of 501** normalized events with rules and scored **381 of 381 feature-eligible events** with ML (**76.05%** of all events). The 120 ineligible rows were 30 logoffs and 90 process-end events.

The run produced **78 detections, seven cases and seven alerts**. The top three cases covered the deliberately planted early, middle and late failed-login episodes. The other four alerting cases contained no planted episode. These are observations from a small synthetic fixture. The coverage rates measure how many events were processed.

The browser verified all seven raw references in rank 1. The Windows run verified 267 of 267 references across all seven timelines, including any context repeated across cases. PostgreSQL received 501 events and 501 raw references and served the saved run's summary, cases, timeline and event provenance. After a dashboard container restart the baseline loaded all four models and reproduced the coverage; all nine registry files held the same hashes after replay. The Windows regression suite passed **328 tests**, with both PostgreSQL parity checks enabled and zero skips.

## Earlier single-file split verification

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
