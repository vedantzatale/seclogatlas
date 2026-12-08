# Roadmap and Requirements Traceability

**Primary source of requirements:** the sponsor brief, [reference/Project-Description.docx](reference/Project-Description.docx) ("Project 6 — SecLog Atlas: Cybersecurity Log Intelligence & Behavioural Anomaly Platform"). The team SRS (`reference/SecLog_Atlas_Project_Deliverables.pdf`, FR-01–FR-32) adds detail where it agrees with the brief. The research extension in `reference/SecLog_Atlas_Project_Handoff_for_Claude.docx` (missing-evidence analysis, next-best-evidence selection) is **not core**.

**Order (decided 2026-12-06):** build everything in the brief first and make it accurate on real data. Then discuss and plan the enhancements and research features. The PDF's status columns and results are drafts, not achievements ([reference/STATUS_NOTE.md](reference/STATUS_NOTE.md)); only this roadmap and the build log record real progress.

## The brief, item by item

| Brief item | Where | Status |
|---|---|---|
| Log ingestion | M2, M5 | ✅ streaming, LANL scale |
| Common event schema | M1 | ✅ `NormalizedEvent` 1.3.0 |
| Three log sources (MVP) | M5, M6 | ✅ auth, process, flows, DNS ingested and detected; LANL append of the 3 other sources running |
| User/device baselines | M6 | ✅ user profiles + peer groups; per-host process/destination/DNS baselines (persisted) |
| Failed-login anomaly detection | M3 | ✅ R001, R002, R008 |
| Unusual access detection | M3, M6 | ✅ R003, R005, R010, Isolation Forest |
| Five anomaly types (MVP) | M6 | ✅ failed-login, unusual access, volume (R004, R011), unusual process (R009), DNS reconnaissance (R012); plus an anomaly model per source |
| Event correlation | M4, M7 | ✅ auth time-window correlation; ✅ cross-source cases (M7 step 1) |
| Alert prioritisation (risk engine) | M7 | ✅ explained risk score + ranked queue (synthetic); LANL validation pending |
| Timeline reconstruction | M8 | ✅ case and entity timelines, stages, raw-line verification (demo + LANL timing) |
| Investigation dashboard / alert dashboard (MVP) | M10 | ❌ |
| AI: Isolation Forest, anomaly scoring | M3, M6 | ✅ one model per source |
| AI: clustering, sequence statistics | M6 | ✅ peer-group k-means; per-user destination Markov surprisal |
| AI: classification | M9 | ✅ CIC-IDS2017, 9 families, macro-F1 0.885 (balanced weights vs 0.728 unweighted) |
| Architecture: parser → (queue) → OpenSearch/PostgreSQL → features → models → risk engine → dashboard | M9 | ✅ FastAPI + PostgreSQL backend + Docker Compose (PostgreSQL/Docker untested here: not installed) |
| Stack: Python, PostgreSQL/OpenSearch, Pandas, scikit-learn, FastAPI, React/Streamlit, Docker | M9, M10 | ⚠️ |
| Data: public defensive datasets (CIC-style intrusion data, synthetic auth logs, system logs) | M5, M9 | ⚠️ LANL + synthetic; CIC-style pending |
| Challenges: class imbalance, high volume, false positives, entity correlation, time-window design | all | addressed and measured per milestone |

**Marking scheme (from the brief):** log engineering 20 %, anomaly detection 20 %, correlation 15 %, architecture 10 %, application 10 %, detection quality 10 %, testing 5 %, innovation 5 %, documentation 5 %.

## Milestones

| # | Milestone | Brief items | Status |
|---|---|---|---|
| 0 | Audit | — | ✅ |
| 1 | Frozen contracts + fixture SCN-001 | schema | ✅ |
| 2 | Ingestion, storage, quality report, labels, LANL subset tool | ingestion, schema | ✅ |
| 3 | Detection: config, rules R001–R008, leakage-safe features, Isolation Forest, threshold, model card | failed-login, unusual access, IF | ✅ |
| 4 | Correlation (B2) + evaluation harness (demo generator, campaign-aware split, B0/B1/B2, metrics, CLIs) | correlation, evaluation | ✅ |
| 5 | **Real data at laptop scale**: streaming ingestion/detection/evaluation (done); three LANL sources in one window; first LANL results; false-positive calibration on validation only | 3 sources, high volume, false positives | in progress |
| 6 | **Behavioural baselines and the five anomaly types**: persisted user *and* device profiles; anomaly types across sources (failed-login, unusual access, unusual process on a host, unusual network/DNS behaviour, volume bursts); sequence statistics; peer-group clustering | baselines, 5 anomaly types, clustering, sequence statistics | synthetic done; LANL run pending |
| 7 | **Cross-source correlation + risk engine**: entity correlation across sources; risk score per alert and entity (severity, anomaly strength, asset/user context, correlation); ranked alert queue | correlation, alert prioritisation | |
| 8 | **Timeline reconstruction**: per-alert and per-entity chronological timeline across sources with provenance back to raw lines | timeline | |
| 9 | **Architecture and classification**: storage interface with PostgreSQL backend (SQLite for the laptop), FastAPI service, Docker Compose; supervised classifier with class-imbalance handling on a fully labelled CIC-style dataset | architecture, stack, classification, data | ✅ (PostgreSQL/Docker written, not run here) |
| 10 | **Investigation and alert dashboard** (React or Streamlit): alert queue, entity pages, timelines, evidence drill-down to raw lines | dashboard, application | ✅ Streamlit (`scripts/run_demo.ps1`) |
| 11 | **Final accuracy run and hand-in**: frozen configuration, full LANL evaluation, ablations, performance (events/s, memory), demo script, report | detection quality, testing, documentation | |

From Milestone 5 on, every milestone runs on both the synthetic demo and the LANL window.

**Scale design.** One code path; only a resource profile changes (batch size, duplicate window, Isolation Forest training sample, scoring chunk). The `laptop` profile (2 cores, 16 GB RAM) is what the demonstration uses. A larger machine runs longer LANL windows with the same commands.

## After the core (to be discussed with the team)

- Brief enhancements: attack-sequence graph, threat-intelligence enrichment, LLM investigation summaries with source evidence.
- Research extension (handoff): temporal evidence graph, competing hypotheses, missing-evidence analysis, calibrated incident confidence, next-best-evidence selection (replaces the legacy `next_best_evidence` package).
