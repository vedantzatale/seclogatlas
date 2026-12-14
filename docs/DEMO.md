# SecLog Atlas demonstration

The Windows launcher builds a deterministic, four-source **synthetic** dataset with seed 7. It writes raw fixture files, a SQLite event store, and dashboard-ready cases under the repository's ignored outputs directory.

## Start on Windows

Open PowerShell in the repository root. Use Python 3.13, and install the dependencies once before the rehearsal.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
```

Start the dashboard. Open http://127.0.0.1:8501 after Streamlit reports that it is listening.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1
```

Start the API in a second PowerShell terminal from the same checkout. It reuses the completed run. Verify health and open http://127.0.0.1:8000/docs.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Mode Api
```

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/cases
```

Use Ctrl+C to stop each server. The launcher reports the selected store and run paths. The first launch prepares the run automatically. To prepare ahead of time, rebuild safely, or use a different port:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Mode Prepare
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Mode Prepare -Rebuild
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Port 8503
```

The default work directory is **outputs/seclog-atlas-demo**. Each rebuild creates a new synthetic run and retains earlier outputs. An interrupted run lacks the completion marker and is ignored on restart. Use the same **-Work** argument in both terminals if overriding the default. Use **-Python** with the path to a compatible, already configured interpreter if the virtual environment is elsewhere.

## Rehearsal

In the pinned Windows environment (Python 3.13.5), seed 7 produced **25,902 normalized events** from 26,193 raw rows. Ingestion rejected 3 malformed rows and collapsed 288 duplicates. The run produced **116 signals, 12 cases and 2 alerting cases**. The two alerts covered all three labeled synthetic test incidents. B0–B3 event F1 was **0.620 / 0.741 / 0.793 / 0.800**. The two alerts scored **280.13** and **162.08**. Rank 2 contained 598 timeline entries, and the browser verified **605 of 605** raw references.

1. **Overview.** Show the four sources (authentication, process, network flow and DNS), the event-to-case funnel, and the common-population B0–B3 evaluation. Treat the figures as a synthetic implementation check.
2. **Alert queue.** Show the descending risk order. Toggle **Alerting cases only** to see the other cases. Explain how evidence severity and model score, source and anomaly-type diversity, and asset context affect the risk rank.
3. **Case investigation.** Select rank 2. Show the risk factors, graph, indicative stages, and evidence-only toggle. Click **Verify every line against the raw logs** and wait for the SHA-256 result. The timeline connects observations to source records, and the stage labels guide interpretation.
4. **Entity timeline.** Inspect **host:C500** on **2026-01-14 from 09:00 to 11:00 UTC**. Compare highlighted evidence with the surrounding events.
5. **API.** If running, show the OpenAPI docs, **GET /health**, **GET /cases**, and a case timeline from the same completed run.

## Phase 4.1 full-dataset rehearsal

Use the Phase 4.1 demo ZIP and its `START-HERE.txt`. In **Baseline Management**, train and activate the historical upload. In **New Investigation**, select that baseline and upload the later logs. The same four parsers and investigation pages are available in the Windows SQLite fallback. [Upload walkthrough and Windows commands](INVESTIGATE.md#upload-in-the-dashboard)

The verified browser run scanned 501 of 501 normalized events with rules and scored 381 with ML. The three deliberately simulated failed-login episodes were in the top three cases. Four additional alerts contained no planted episode. These counts are from the synthetic rehearsal. [Coverage and verification details](INVESTIGATE.md#phase-41-verification)

To update the application containers in the existing Phase 4 Compose project while reusing the prepared work volume and running PostgreSQL service, run:

```powershell
$project = 'seclog-phase4-verify'
docker compose -p $project --profile postgres build
docker compose -p $project --profile postgres up -d --no-deps --no-build dashboard api api-pg
Invoke-RestMethod http://127.0.0.1:8001/baselines
```

Baseline versions and the active pointer persist under `/work/baselines`. Restarting the dashboard preserves the selection and saved investigations. An investigation API continues to serve its configured run directory and reports the version that run used in `/summary`. The existing migration procedure below serves a completed upload against PostgreSQL.

## Optional deployment and LANL

The Windows demonstration uses SQLite for ingestion, detection and timeline queries, with JSONL cases and signals shared by Streamlit and FastAPI. For an unlabeled application demo, use **New Investigation** and the [upload instructions](INVESTIGATE.md#upload-in-the-dashboard). Keep the labeled seed-7 workflow ready as a fallback.

The Docker image generates seed-7 data during the build. Compose keeps generated artifacts and dashboard uploads in the `demo-work` named volume, and PostgreSQL data in `pgdata`. The PostgreSQL profile copies normalized events and raw references from a finished SQLite store and serves them on API port 8001. Case and signal files remain on disk. The dashboard and ingestion pipeline continue to use SQLite.

For the PostgreSQL profile, copy `.env.example` to `.env` once and set a local role, database name, and unique password. Docker Compose reads this file automatically. The default SQLite-only profile works without it. Keep `.env` local and avoid sharing resolved Compose configuration or container environment output.

### Existing PostgreSQL volumes

Use the existing database name and role in `.env` when reusing a database volume. PostgreSQL uses `POSTGRES_PASSWORD` to initialize a new database. Changing the file alone leaves an existing role's password as it was.

To rotate a password, connect through the running database container with an authorized PostgreSQL role. For a standard Compose database using its original role and database in the container environment:

```powershell
docker compose -p $project --profile postgres exec db sh -ec 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Enter `\password` at the psql prompt and use its hidden password prompts. Exit with `\q`, update the local `.env` to match, then recreate the database container and the PostgreSQL API with the same volumes. Update and recreate any separately launched PostgreSQL API with the new environment as well.

```powershell
docker compose -p $project --profile postgres up -d --wait --force-recreate --no-deps db
docker compose -p $project --profile postgres up -d --force-recreate --no-deps api-pg
Invoke-RestMethod http://127.0.0.1:8001/health
```

### Verify the Compose deployment

Use a separate Compose project name for validation so its containers, network and volumes are isolated. Phase 4 used Docker Desktop's `desktop-linux` context with Engine 29.10.1 and Compose v5.8.1. If an existing PowerShell window cannot find the Docker command, reopen it or add the installation's `resources\bin` directory to the process PATH.

```powershell
$project = 'seclog-phase4-verify'
docker compose -p $project --profile postgres config --quiet
docker compose -p $project --profile postgres build prepare
docker compose -p $project --profile postgres pull db
docker compose -p $project --profile postgres up -d --no-build --pull never --wait --wait-timeout 120
```

Open [Streamlit](http://127.0.0.1:8501), the [SQLite API](http://127.0.0.1:8000/docs), and the [PostgreSQL API](http://127.0.0.1:8001/docs). Run the parity tests against a separate test database in that instance. Create it once per fresh PostgreSQL volume.

```powershell
docker compose -p $project --profile postgres ps -a
Invoke-RestMethod http://127.0.0.1:8001/health
docker compose -p $project --profile postgres exec -T db sh -ec 'createdb -U "$POSTGRES_USER" seclog_parity'
$env:PGUSER = Read-Host 'PostgreSQL role from your local .env'
$env:SECLOG_TEST_PG_DSN = 'host=127.0.0.1 port=5432 dbname=seclog_parity'
$env:PGPASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host 'PostgreSQL password' -AsSecureString)).Password
try {
    .\.venv\Scripts\python.exe -m pytest -q
} finally {
    Remove-Item Env:PGPASSWORD,Env:PGUSER,Env:SECLOG_TEST_PG_DSN -ErrorAction SilentlyContinue
}
```

Phase 4 used PostgreSQL 17.12. Compose prepared seed 7 and migrated **25,902 events and 26,193 raw references**. Both APIs returned the same **12 cases, 2 alerts and 116 signals**, with matching case and entity timelines and event details. The browser verified all **1,086** raw references in the top synthetic case. The two plain/gzip PostgreSQL parity tests passed, and the full Windows suite passed **325 tests with zero skips** against the separate test database.

### Serve an uploaded investigation from PostgreSQL

Use **New Investigation** in the containerized dashboard and copy the completed investigation ID. The following commands migrate its SQLite event store and start a separate API for its case files. The original demo API remains on port 8001.

```powershell
$id = '<completed-investigation-id>'
$result = "/work/investigations/$id/result"
docker compose -p $project --profile postgres exec -T api-pg python scripts/load_postgres.py --store "$result/store"
docker compose -p $project --profile postgres run -d --no-deps --name seclog-phase4-lanl-api -p 127.0.0.1:8003:8000 -e "SECLOG_RUN=$result/run" api-pg
Invoke-RestMethod http://127.0.0.1:8003/health
```

Open the [uploaded investigation API](http://127.0.0.1:8003/docs). Phase 4 uploaded the four-source unlabeled [LANL pilot](INVESTIGATE.md#real-data) through Streamlit. Its Docker run produced **513 signals, 14 cases and one alert**. The alert timeline verified **1,767 of 1,767 raw references** in the browser and from the PostgreSQL API.

### Restart and stop

Restart PostgreSQL first and check it is healthy with `docker compose -p $project --profile postgres ps`. Then restart the app services. The one-off LANL API can be restarted by its container name if it was created.

```powershell
docker compose -p $project --profile postgres restart db
docker compose -p $project --profile postgres ps
docker compose -p $project --profile postgres restart api api-pg dashboard
docker restart seclog-phase4-lanl-api
```

In Phase 4, restarting these services preserved all three complete PostgreSQL datasets, the saved upload files and investigation artifacts, and the API case and timeline results. The loader's exit timestamp stayed the same. The uploaded LANL investigation reopened from **New Investigation → Completed investigations** after the restart.

Stop the Compose services and retain their containers and named volumes.

```powershell
docker stop seclog-phase4-lanl-api
docker compose -p $project --profile postgres stop
```

For the Windows SQLite fallback while Compose is running, use `run_demo.ps1 -Port 8504` for Streamlit and `run_demo.ps1 -Mode Api -Port 8004` in another terminal. The native launcher retains its own SQLite store, cases and evidence files.

For an existing LANL run, supply the store and exported bundle explicitly. Supply the matching raw dataset directory to enable raw-line verification.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Lanl -LanlStore C:\path\to\store -LanlBundle C:\path\to\bundle -LanlDataRoot C:\path\to\raw-data
```

LANL dashboard defaults to port 8502. The [LANL and CIC-IDS2017 evaluation](evaluation.md) records prior benchmark runs and their limitations. The default LANL exporter drops cases above 2,000 signals, including the largest case with the reported labeled hits, so use the bounded Phase 4 pilot for a traceable LANL walkthrough.

