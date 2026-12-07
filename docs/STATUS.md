# SecLog Atlas: project status (8 December 2026)

## What the project is, in plain words

Every company's computers keep logs: who logged in where, which programs ran, which computers talked to each other, which websites were looked up. These are millions of lines a day. Hackers leave small traces in them, but the traces are hidden among normal activity.

SecLog Atlas is a program that:
1. **Reads** the logs from four kinds of source (logins, processes, network traffic, DNS) and puts them into one common format.
2. **Learns what is normal** for each user and each computer.
3. **Flags unusual things** with 12 hand-written rules (for example, "many failed passwords") and with machine learning (Isolation Forest).
4. **Groups related flags into "cases"** and scores each case for risk, so an analyst looks at a few cases instead of thousands of alerts.
5. **Rebuilds the story of an attack** as a timeline, where every line can be checked against the original log file.
6. Shows everything in a **dashboard** (website) and an **API**.

There is also a separate **classifier** that recognises 9 kinds of network attack on the CIC-IDS2017 dataset.

## What is done

| Part | Status | Result |
|---|---|---|
| Reading logs (4 sources) | ✅ | 99.4 million real events (LANL) on this laptop, under 1 GB of memory |
| Normal-behaviour profiles | ✅ | Per user and per computer, with peer groups and sequence statistics |
| Detection | ✅ | 12 rules plus one Isolation Forest per source |
| Cases and risk scoring | ✅ | Synthetic data: **2 alerts in 2.4 days cover all 3 attacks** (versus 121 alerts without it) |
| Timelines | ✅ | Every line verified against the raw logs (1,086 of 1,086) |
| Dashboard (Streamlit) | ✅ | 4 pages: overview, alert queue, case investigation, entity timeline |
| API (FastAPI) and Docker | ✅ written | Docker and PostgreSQL not tested on this laptop (not installed) |
| Attack classifier (CIC-IDS2017) | ✅ | Macro-F1 0.885; 99.96 % of attacks caught at a 0.18 % false-alarm rate |
| Automated tests | ✅ | 299 pass |
| Full LANL run | ✅ ran (5.2 h) | See below |
| Final report draft | ✅ | `docs/FINAL_REPORT.md` |

### Full LANL result (7 December 2026, test period 0.75 days, 21.4 M events, 75 red-team events)

| | Red-team events caught | False-positive rate | Alerts |
|---|---|---|---|
| B0, rules | 18 of 75 | 0.9 % | 199 k events |
| B1, + Isolation Forest | 33 of 75 | 2.3 % | 487 k events |
| B2, + correlation | 33 of 75 | 2.3 % | 979 groups |
| B3, SecLog Atlas | 33 of 75 | 1.8 % | 25 cases (33 per day) |

**Known problem:** the top case is one giant merged case of 317,779 detections.
- Case linking was calibrated on rule detections only. The Isolation Forest adds about 334,000 detections a day, and they merged everything together.
- The other 24 alerting cases are compact, but contain no labelled attack events.
- Run time 5.2 h, peak memory 11.8 GB, 6,590 events/s. Output is in `E:\seclog\work\lanl-d11-13\run`.

## What is left

1. **Optional, recommended:** fix the giant case.
   - Save validation detections including the Isolation Forest ones.
   - Recalibrate case linking on validation only.
   - Re-run overnight (about 5 h).
2. Fill in the LANL numbers and team names in `docs/FINAL_REPORT.md`.
3. Rehearse the demo (`docs/DEMO.md`).
4. Final test run and merge the branch into `main`.
5. Optional: try `docker compose up` on a machine that has Docker.

## How to give the live demo

1. Plug in the laptop and close heavy programs.
2. Open PowerShell in `E:\seclog\SecLog\SecLogs` and run:
   ```
   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1
   ```
3. The browser opens http://localhost:8501. If it doesn't, open that address yourself.
4. Follow `docs/DEMO.md`. The short version:
   - **Overview page:** "116 detections became 12 cases, and only 2 alert. Both are real attacks."
   - **Alert queue:** attack cases score 280 and 162; normal activity scores at most 3.8.
   - **Case investigation, case #2:**
     - read the risk explanation;
     - show the attack phases (scan → password spray → tool run → data theft);
     - click **"Verify every line against the raw logs"**.
   - **Entity timeline:** type `host:C500` to see everything one computer did.
   - **Finish:** the real-data numbers (LANL, CIC-IDS2017) from this file, and "299 automated tests; settings were tuned on validation data only, never on test data."
