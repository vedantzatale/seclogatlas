# SecLog Atlas: demonstration script (about 10 minutes)

## Before the demo

1. Plug the laptop in and close other heavy programs.
2. In a terminal at the project folder, run:
   ```
   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1
   ```
   On the first run this ingests the demo logs and runs detection and evaluation, which takes about 15 s. Then the dashboard opens at http://localhost:8501.
3. Optional, for the API part: in a second terminal, run:
   ```
   $env:SECLOG_RUN='E:\seclog\work\demo\run'; $env:SECLOG_STORE='E:\seclog\work\demo\store'
   .venv\Scripts\python -m uvicorn seclog_atlas.api.app:app --port 8000
   ```
4. Have `docs/evaluation.md` open for the LANL and CIC-IDS2017 numbers.

## 1. The problem (1 min)

- An organisation produces millions of log lines a day: logins, processes, network flows and DNS.
- Analysts drown in alerts. Most single alerts are noise, and real attacks are spread across several sources.
- SecLog Atlas ingests the logs, learns normal behaviour, and detects anomalies with rules and ML. It then **correlates detections across sources into cases, ranks them by an explained risk score**, and rebuilds each attack's timeline, which can be checked back to the raw log lines.

## 2. Overview page (1 min)

- Show the metric tiles: **2 alerting cases in 2.4 days**, out of 116 detections and 12 cases.
- **Funnel chart:** "thousands of events â†’ 116 detections â†’ 12 cases â†’ 2 alerts". This is the core message.
- **Risk chart:** every dot is a case. The two attack cases sit far right of the dashed alert line; everything benign sits on the left.
- Show the table B0 â†’ B3. Each layer improves on the previous one:
  - B0, rules only: F1 0.62
  - B1, + Isolation Forest: 0.74
  - B2, + time-window correlation: 0.79
  - B3, the full system: **0.80**
- Say: "B3 needs only 2 alerts to cover all 3 attack incidents. B1 raises 121."

## 3. Alert queue (1 min)

- Cases are sorted by risk. Point at the columns: sources, anomaly types, detectors.
- Toggle "Alerting cases only" off. The benign cases score at most 3.8, while the attack cases score 280 and 162.

## 4. Case investigation: the core of the demo (4 min)

1. Select case #2 (INC-006).
2. **Why this risk score:** evidence Ã— diversity Ã— context. It has 5 anomaly types across 4 sources and touches critical servers plus a device never seen in training. Every number has a written explanation.
3. **Attack graph:** boxes are computers, arrows are what the evidence shows between them, colour = attack stage. Follow the arrows from the attacker's machine to the servers it reached.
4. **Attack phases:** discovery (DNS reconnaissance) at 09:45, credential access (password spray, R008) at 10:00, then execution (rare process) and exfiltration (large transfer to a new host) at 10:10.
4. **Timeline:** red rows are evidence and white rows are surrounding context. Toggle "Evidence only".
5. Click **"Verify every line against the raw logs"**. Every row is re-read from the original log file and its SHA-256 checked. Say: "every claim on screen is traceable to a raw log line."
6. Optionally show case #1. It merged two incidents 3.5 h apart on the same server. This is a known limitation, explained in `evaluation.md`.

## 5. Entity timeline (1 min)

- Enter a host from the case, e.g. `host:C500`, for a 2-hour window. This shows everything that host did, with flagged events highlighted.

## 6. Scale, real data and architecture (2 min)

- **Real data (LANL, Los Alamos):** 99.4 M events from 4 sources (88 GB store), ingested on this laptop at about 7,000 rows/s with under 1 GB of memory.
  - Switch to the second browser tab (http://localhost:8502, started with `scripts\run_demo.ps1 -Lanl` in a second terminal). It shows the same dashboard on the real LANL alert queue.
  - Open one real case and show its attack graph. Say: "this is real enterprise data, not ours."
  - Give the results from `evaluation.md` (LANL section).
- **Supervised classification (CIC-IDS2017):** 2.5 M flows, 9 attack families, macro-F1 0.885. Class weighting raises rare-class recall from 0 to 0.43â€“1.0. Attack detection recall is 99.96% at a 0.18% false-positive rate.
- **Architecture:** parser â†’ store (SQLite here, PostgreSQL to share) â†’ features â†’ models â†’ risk engine â†’ API and dashboard.
  - Show http://localhost:8000/docs if the API is running.
  - `docker compose up` runs the same stack in containers.
- **Quality:** more than 300 automated tests. Ground-truth labels are never visible to the detectors, which is enforced by a test. Settings are tuned on validation data only, never on test data.

## If something goes wrong

- **The dashboard doesn't open:** browse to http://localhost:8501 manually.
- **Port already in use:** close the other Streamlit window, or add `--server.port 8502` to the command in `scripts/run_demo.ps1`.
- **Rebuild from scratch:** `scripts\run_demo.ps1 -Rebuild`.

