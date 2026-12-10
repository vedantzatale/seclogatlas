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

## Optional deployment and LANL

The Docker image generates seed-7 data during the build. Compose stores generated artifacts in its own named volume. The PostgreSQL profile loads the SQLite event store and adds an API on port 8001. Phase 1 checked the configuration statically. Run these commands on a machine with Docker to verify the containers.

```powershell
docker compose up --build
docker compose --profile postgres up --build
```

For an existing LANL run, supply the store and exported bundle explicitly. Supply the matching raw dataset directory to enable raw-line verification.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Lanl -LanlStore C:\path\to\store -LanlBundle C:\path\to\bundle -LanlDataRoot C:\path\to\raw-data
```

LANL dashboard defaults to port 8502. The [LANL and CIC-IDS2017 evaluation](evaluation.md) records prior runs and their limitations. Phase 1 uses generated data and did not rerun either benchmark. The default LANL exporter drops cases above 2,000 signals, including the largest case with the reported labeled hits, so avoid using the exported queue to claim that the case is visible.

