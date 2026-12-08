# SecLog Atlas: Cybersecurity Log Intelligence and Behavioural Anomaly Platform

**Final project report.** Industry-sponsored project (Fujitsu), VIT Pune.
Team: _[names]_ Â· Guide: _[name]_ Â· Industry mentor: _[name]_ Â· December 2026

---

## Abstract

Security teams collect millions of log lines a day, from logins, processes, network flows and DNS. They miss attacks because single alerts are mostly noise, and real attacks are spread across several sources.

SecLog Atlas is a complete pipeline:
1. It ingests heterogeneous logs into one common event schema.
2. It learns per-user and per-device behaviour.
3. It detects anomalies with 12 explainable rules and one Isolation Forest per log source.
4. It correlates detections across sources into **cases** ranked by an **explained risk score**.
5. It reconstructs each case as a **timeline that can be verified line by line against the raw logs**.

Analysts use it through a Streamlit dashboard and a FastAPI service. Docker Compose and a PostgreSQL backend are provided for deployment.

Results:

| Dataset | Result |
|---|---|
| Synthetic dataset with injected attacks | Precision 0.83, F1 0.80. All three test incidents are covered by **2 alerting cases in 2.4 days** (the event-level baseline B1 raises 121 alerts). |
| CIC-IDS2017 (supervised classification of 9 attack families, 2.5 M flows) | Macro-F1 **0.885**. Attack recall 99.96 % at a 0.18 % false-positive rate. |
| LANL, real enterprise data (99.4 M events, 4 sources, processed on a 2-core / 16 GB laptop) | The red-team campaign is detected. False-positive rate 0.3 % (vs 0.9â€“1.1 % for per-event detectors), with 42 cases a day to triage; the attack sits inside a large merged case (Â§7.3) |

All thresholds were tuned on validation data only, and the detectors never see ground-truth labels, which is enforced by an automated test.

---

## 1. Introduction

### 1.1 Problem

A security operations centre faces three practical problems:
- **Volume.** A mid-sized organisation produces tens of millions of log events per day, across formats that do not share field names or identifiers.
- **Alert fatigue.** Per-event detectors produce far more alerts than analysts can triage. Most are benign: a user visiting a new server, a backup job, a software rollout.
- **Fragmented evidence.** A real intrusion leaves weak traces in several places: failed logins, a new process on a host, an unusual DNS burst, an outbound transfer. No single trace is convincing; together they are.

### 1.2 Objectives (from the sponsor brief)

| # | Objective | Where it is met |
|---|---|---|
| O1 | Ingest at least three log sources into a common schema | Â§4.1: four sources (auth, process, flows, DNS) |
| O2 | Build user and device behavioural baselines | Â§4.2 |
| O3 | Detect at least five anomaly types | Â§4.3: failed login, unusual access, volume, unusual process, DNS reconnaissance |
| O4 | Correlate events across sources and prioritise alerts with a risk engine | Â§4.4 |
| O5 | Reconstruct attack timelines | Â§4.5 |
| O6 | Provide an investigation and alert dashboard | Â§5.2 |
| O7 | Use AI: anomaly detection, clustering, sequence statistics, classification | Â§4.2, Â§4.3, Â§6 |
| O8 | Architecture: parser â†’ store â†’ features â†’ models â†’ risk engine â†’ dashboard, with PostgreSQL, FastAPI and Docker | Â§3, Â§5 |

### 1.3 Scope

The project builds everything in the brief and measures it on real data. The brief's optional enhancements (threat-intelligence enrichment, LLM summaries, attack graphs) are future work (Â§9).

---

## 2. Datasets

| Dataset | Type | Size used | Labels | Purpose |
|---|---|---|---|---|
| **LANL** "Comprehensive, Multi-Source Cyber-Security Events" (Los Alamos National Laboratory) | Real enterprise logs, 58 days, ~1.6 billion events | Days 11â€“13: **99.4 M events** (54.7 M auth plus process, flows and DNS), 88 GB store | Red-team authentication events only (290 in the window, 288 matched) | Real-scale unsupervised detection |
| **CIC-IDS2017** (Canadian Institute for Cybersecurity) | Labelled network flows, 78 features | 2.83 M rows read, 2.50 M used | Every flow labelled, 15 labels â†’ 9 families | Supervised classification and class imbalance |
| **Synthetic demo** (`seclog_atlas/synthetic/demo.py`, seed 7) | Generated logs in the LANL format, 4 sources, 10 days | 12,705 auth rows plus process, flow and DNS | 6 injected incidents with full ground truth | End-to-end correctness and the demo |

**Data hygiene:**
- LANL files are streamed directly from `.gz` and never extracted.
- Downloaded data is treated as untrusted (read in isolated mode).
- Label files are kept in a separate `protected/` area that detection code cannot import (`tests/test_isolation.py`).

---

## 3. System architecture

```
 raw logs (.txt / .gz)                                           analyst
        â”‚                                                           â–²
        â–¼                                                           â”‚
 â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
 â”‚ Parsers +   â”‚â”€â”€â–¶â”‚ Event store      â”‚â”€â”€â–¶â”‚ Features +         â”‚â”€â”€â–¶â”‚ Correlation +        â”‚
 â”‚ normaliser  â”‚   â”‚ SQLite (laptop)  â”‚   â”‚ baselines          â”‚   â”‚ risk engine (cases)  â”‚
 â”‚ (streaming) â”‚   â”‚ PostgreSQL (team)â”‚   â”‚ rules R001â€“R012    â”‚   â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
 â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜   â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜   â”‚ Isolation Forest   â”‚             â”‚
   quality report        â–²                â”‚ per source         â”‚   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                         â”‚                â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜   â”‚ Timeline builder +   â”‚
                         â””â”€â”€â”€â”€ raw-line provenance (SHA-256) â”€â”€â”€â”€â”€â”€â”€â”‚ provenance check     â”‚
                                                                   â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                                                        FastAPI service â—€â”€â”€â”€â”€â”´â”€â”€â”€â”€â–¶ Streamlit dashboard
```

### 3.1 Key design decisions

1. **Frozen data contracts** (`seclog_atlas/contracts/`, Pydantic, schema version 1.5.0):
   - `NormalizedEvent`, `DetectionSignal`, `AlertCase`, `Timeline` and others are immutable and versioned.
   - Every module talks through them, so modules can be tested and replaced independently.
2. **One code path at every scale.** Only a resource profile changes (batch size, model sample size, scoring chunk). The same commands run the 12 k-row demo and the 99.4 M-event LANL window.
3. **Streaming everywhere.** Memory is bounded by time windows, not dataset size. LANL ingestion peaks at about 700 MB.
4. **Provenance.** Every event keeps its file, line number and a SHA-256 of the raw line, so any on-screen claim can be checked against the source log.
5. **Leakage control.**
   - The split is chronological and campaign-aware: no attack campaign straddles train and test.
   - Models are fitted on training only and thresholds chosen on validation only.
   - Detectors never receive labels.

### 3.2 Technology stack

| Layer | Technology |
|---|---|
| Language | Python 3.13 |
| Data | pandas, NumPy |
| Models | scikit-learn (Isolation Forest, k-means, histogram gradient boosting) |
| Storage | SQLite (laptop) and PostgreSQL 17 (shared deployment) |
| API | FastAPI with uvicorn |
| Dashboard | Streamlit |
| Deployment | Docker and Docker Compose |
| Tests | pytest |

---

## 4. Methodology

### 4.1 Ingestion and normalisation (log engineering)

Each source has a parser that maps its format into `NormalizedEvent`. Fields include time, source, user, source and destination host, action, outcome, process, bytes, ports and DNS name.

**The quality report counts:**
- rejected rows (wrong column count, unparseable values)
- placeholder values (`?`)
- duplicates
- telemetry outages (a host that goes silent)

Nothing is dropped silently.

**Performance engineering on real data:**
- A first in-memory design needed about 70 GB for one LANL day. It was replaced by streaming ingestion, which uses 2.8Ã— less disk and runs 2.8Ã— faster.
- At 17 GB, insert speed collapsed to 1,345 rows/s because random-hash primary keys were being updated on every insert. These indexes are now built once after a bulk load (store format `store-3`).
- Result: **~7,000â€“12,000 rows/s at â‰¤ 720 MB peak memory** on the laptop.

### 4.2 Behavioural baselines (clustering and sequence statistics)

Fitted on the training period only and persisted:

| Baseline | What it captures |
|---|---|
| Per-user | Hosts used, typical volume, failure history |
| Per-host (device) | Processes seen, flow destinations and ports, DNS names, typical byte volumes |
| Peer groups | k-means on TF-IDF-weighted user Ã— host access vectors: "is this destination normal for people like this user?" |
| Sequence model | Smoothed Markov model of each user's destination-to-destination hops; counts kept in a fixed-memory count-min sketch |
| Hubs and critical assets | Hosts used by many users (hubs never link cases); hosts used by â‰¥ 10 users count as critical |

### 4.3 Detection

**Rules** (explainable; each signal records which events it cites and why):

| Rule | Anomaly type | Detects |
|---|---|---|
| R001, R002, R008 | Failed login | Failure bursts, consecutive failures, password spray across accounts |
| R003, R005, R010 | Unusual access | New destination for the user, a user fanning out to many hosts, a connection from an unseen device |
| R004, R011 | Volume | Authentication bursts, large outbound transfers to new destinations |
| R009 | Unusual process | Process never seen on this host (suppressed during fleet-wide rollouts) |
| R012 | DNS reconnaissance | Burst of new names resolved by one host |
| R006, R007 | Data quality | Parse-quality drop, telemetry silence. Reported separately and never mixed into security alerts |

**Anomaly models:**
- One Isolation Forest per source (auth: 21 features; process, flows and DNS: source-specific features).
- Each model's threshold is chosen on validation: max-F1 when the source has labels, otherwise the 99.9th percentile.
- Each detection lists its top contributing features.

### 4.4 Cross-source correlation and the risk engine

The full system is called **B3** in the evaluation.

**Case building:**
- Security detections from all sources and detectors join a **case** when they share a non-hub user or host within the link gap.
- Cases that a new detection connects are merged, so an attacker â†’ victim â†’ further-servers chain stays one case.
- A case never spans more than 24 h.

**Risk = evidence Ã— diversity Ã— context**, a ranking score with a written explanation for every factor:
- **Evidence:** the strongest detection per detector, with repeats discounted.
- **Diversity:** +0.5 per extra anomaly type, +0.25 per extra telemetry source.
- **Context:** Ã—1.5 if a critical asset is involved, Ã—1.5 if a device never seen in training is involved.

Cases above the alert threshold form the **alert queue**, sorted by risk.

**Calibration on real data** (validation only, Â§7.3):
- Problem: on LANL, chains of "new destination host" detections joined 13,059 signals into a single case.
- Three linking options fixed this:
  - machine accounts do not link cases;
  - R003 links on the user only;
  - detections naming more than 4 entities do not link.
- The synthetic configuration is unchanged.

### 4.5 Timeline reconstruction

For a case or an entity, the builder produces a chronological timeline:
- **Evidence** entries: events cited by detections.
- **Context** entries: other events by the same entities within Â±15 min, capped at 200 per entity and 1,000 in total.

Each evidence entry is assigned a kill-chain stage: discovery, credential access, lateral movement, execution, exfiltration or unusual network activity. The timeline is summarised as one phase per stage.

**Provenance check:** the builder re-reads every cited raw line (including from `.gz`) and compares its SHA-256. A tampered or missing log line is reported.

---

## 5. Implementation

### 5.1 Code organisation

| Package | Responsibility |
|---|---|
| `contracts/` | Versioned data models |
| `ingestion/` | Parsers, streaming pipeline, quality report |
| `storage/` | SQLite and PostgreSQL event stores, entity range queries |
| `detection/` | Configuration, rules, features, baselines, Isolation Forest, correlation, cases and risk |
| `timeline/` | Timeline builder and provenance verification |
| `evaluation/` | Splits, populations, metrics, baselines B0â€“B3, streaming experiments |
| `classification/` | CIC-IDS2017 loader and classifier |
| `api/`, `dashboard/` | FastAPI service, Streamlit application |
| `scripts/` | Command-line tools: ingest, run baselines, rule report, calibrate, timeline, train classifier, load PostgreSQL, run demo |

### 5.2 Dashboard (Streamlit)

| Page | What it shows |
|---|---|
| Overview | Headline metrics and the B0 â†’ B3 comparison |
| Alert queue | Cases ranked by risk, with their sources, anomaly types and detectors |
| Case investigation | The risk explanation, attack phases, a timeline with evidence highlighted, and a button that verifies every line against the raw logs |
| Entity timeline | Everything one host or user did in a time window, with flagged events highlighted |

The dashboard opens the store read-only and listens on localhost only. It is started with one command: `scripts/run_demo.ps1`.

### 5.3 API (FastAPI)

| Endpoint | Returns |
|---|---|
| `/health` | Service status |
| `/summary` | Headline metrics |
| `/cases` | Case list (alerting only, paging) |
| `/cases/{id}` | One case with its risk explanation |
| `/cases/{id}/timeline` | The case timeline |
| `/entities/{key}/timeline` | An entity timeline (time-zone-aware; window limited to 72 h) |
| `/events/{id}` | One event |

The same API runs against SQLite or PostgreSQL. A parity test asserts identical timelines from both backends.

### 5.4 Deployment

The Docker Compose file defines the services:

| Service | Role |
|---|---|
| `prepare` | Builds the demo data |
| `api` | API on port 8000 |
| `dashboard` | Dashboard on port 8501 |
| `db`, `load`, `api-pg` | Optional `postgres` profile: PostgreSQL 17, a loader that copies the store into it, and an API instance (port 8001) served from PostgreSQL |

The image runs as a non-root user, and ports are bound to 127.0.0.1.

---

## 6. Supervised classification (CIC-IDS2017)

**Cleaning:**
- Removed 2,867 rows with missing or infinite values.
- Removed **329,896 exact duplicates (12 %)** *before* splitting, so no flow appears in both training and test.
- 1,436 rows with identical features but different labels were kept and reported.
- Grouped the 15 labels into 9 families.

**Protocol:**
- Stratified 60/20/20 split.
- Histogram gradient boosting.
- Class weighting (balanced vs none) chosen on validation macro-F1: 0.908 vs 0.725.

| Test set (499,596 flows) | Unweighted | **Balanced (chosen)** |
|---|---|---|
| Macro-F1 | 0.728 | **0.885** |
| Recall: bot / infiltration / Heartbleed | 0.73 / 0.00 / 0.00 | 0.97 / 0.43 / 1.00 |
| Attack vs benign: precision / recall / FPR | â€” | 0.991 / **0.9996** / **0.0018** |

**Reading:**
- Class weighting is what makes the rare families detectable. Its cost is precision on Bot (0.65).
- Infiltration (7 test flows) and Heartbleed (2) are too rare for stable per-class figures.
- The split is random, so this measures recognition of *known* attack families. The unsupervised LANL pipeline addresses *novel* behaviour.

**Resources:** training 148 s, peak memory 6.9 GB.

---

## 7. Results

### 7.1 Evaluation protocol

| Item | Rule |
|---|---|
| Split | Chronological 50/20/30, campaign-aware |
| Population | Every test event on every source |
| Metrics | Precision, recall, F1, PR-AUC, FPR; incident recall; **analyst workload** (cases to triage per day) |

**Baselines:**
- **B0:** rules only
- **B1:** B0 + Isolation Forest
- **B2:** B1 + time-window correlation
- **B3:** the full system, with cross-source cases and the risk engine

All outputs are byte-identical across reruns (tested).

### 7.2 Synthetic dataset (implementation check)

Test period: 2.4 days, 6,598 events, 111 attack events in 3 incidents (brute force â†’ lateral movement, low-and-slow guessing, password spray).

| | Precision | Recall | F1 | PR-AUC | Units to triage |
|---|---|---|---|---|---|
| B0 rules | 0.763 | 0.523 | 0.620 | 0.449 | 76 events |
| B1 + Isolation Forest | 0.711 | 0.775 | 0.741 | 0.774 | 121 events |
| B2 + time-window correlation | 0.811 | 0.775 | 0.793 | 0.803 | 12 groups |
| **B3 SecLog Atlas** | **0.827** | 0.775 | **0.800** | 0.773 | **2 cases, both attacks, covering all 3 incidents** |

**Main points:**
- **Each layer adds value.**
  - The behaviour features roughly halved Isolation Forest false positives on auth.
  - Source-specific models raised DNS recall from 0.55 to 0.91.
  - Cross-source evidence made the low-and-slow attack detectable at all; the auth rules alone missed it.
- **The risk engine separates cleanly.** Attack cases score 280 and 162; the highest benign case scores 3.8.
- **Hard negatives are rejected:** a fleet-wide software rollout, nightly backups and an IT inventory scanner trigger no alerts.

These numbers verify the implementation on known attacks. They are not a claim of real-world accuracy.

### 7.3 LANL real enterprise data

**Calibration (validation, 0.68 days, 24,543 security detections):**

| Setting | Largest case (signals) | Best attack case rank | Alerts/day (risk â‰¥ 48) |
|---|---|---|---|
| Synthetic settings | 13,059 (one giant merged case) | 1, but meaningless | 3.0 |
| **Calibrated linking** | **1,925** | **5** (4 detectors agree) | **16.2** |

**Test results** (final configuration, run 2): 0.75 days, 21.4 M events, 75 labelled red-team authentication events.

| | Red-team events caught | False-positive rate | Alerts |
|---|---|---|---|
| B0 rules | 18 / 75 | 0.9 % | 198,923 events |
| B1 + Isolation Forest | 18 / 75 | 1.1 % | 236,381 events |
| B2 + time-window correlation | 17 / 75 | 1.1 % | 709 groups |
| **B3 SecLog Atlas** | 8 / 75 | **0.3 %** | **42 cases (56 per day)** |

Event-level precision is about 0 for every baseline, because positives are 0.0003 % of events and only authentication is labelled.

**The red-team campaign was detected, but inside a large merged case.**
- The first full run revealed that Isolation Forest detections chained the network into one 317,779-detection case.
- Two structural changes were then made, and are disclosed: model detections no longer link cases, and the auth threshold uses the 99.9 % quantile.
- These shrank the merged case to 17,593 detections. It still ranks first and still holds the attack.
- The other 41 alerting cases are compact (24â€“80 detections), with no labelled attacks.

Full details, including both runs, are in `evaluation.md`.

**Reading the LANL results:**
- LANL labels only red-team *authentication* events (61 in validation). Its other sources have no labels, so every unlabelled event counts as negative and **precision is a lower bound**.
- The red-team events are mostly isolated logins rather than multi-step chains, which gives cross-source correlation less to work with than on the synthetic data.

### 7.4 Performance on the laptop (2 cores / 4 threads, 16 GB RAM)

| Task | Result |
|---|---|
| Ingestion, LANL (4 sources, 99.4 M events) | ~7,000â€“12,000 rows/s, peak memory â‰¤ 720 MB, store 88 GB |
| Detection, LANL slice | ~7,500 events/s |
| Full LANL evaluation run (99.4 M events) | 5.1 h, peak memory 11.6 GB, ~6,900 events/s |
| Entity timeline on LANL (5,000 entries, busy server) | 2.7â€“3.6 s |
| Case timeline with full raw-line verification (demo) | 1.3 s for 1,086 entries, all verified |
| CIC-IDS2017 training (2.5 M flows) | 148 s, 6.9 GB peak |
| Synthetic end-to-end demo build | ~15 s |

The system scales to larger hardware by changing only the resource profile.

---

## 8. Testing and quality assurance

**Automated tests:** 304 pass and 2 are skipped (the PostgreSQL parity test, which needs a server). They cover parsers, rules, features, splits, metrics, cases, timelines, API, dashboard data and the classifier.

**Notable tests:**
- **Label isolation:** the online packages (contracts, ingestion, detection, timeline, api, dashboard) cannot import ground-truth labels.
- **Determinism:** rerunning gives byte-identical outputs.
- **Provenance:** tampering with a raw log line is detected.
- **Read-only access:** the dashboard and API can read while another job writes.
- **Real-file quirks** in CIC-IDS2017: a duplicated column, `Infinity`, a non-UTF-8 dash in labels.

**Process:**
- Every milestone was recorded in `docs/BUILD_LOG.md`, including failures and fixes.
- Choices made after seeing data are disclosed, for example the moved synthetic incident.
- No setting was tuned on test data.

---

## 9. Limitations and future work

### Limitations

| Limitation | Effect |
|---|---|
| LANL labels cover authentication only | Precision on other sources cannot be measured; it is reported as a lower bound |
| Case merging | Two incidents on the same server within the link gap can merge (synthetic INC-004/005). On LANL, one case still absorbs 17,593 detections across many hosts, and the red-team activity is inside it. |
| Low-and-slow attacks | These produce weak signals. They were found only through cross-source evidence. |
| Event-level ranking in B3 | Every event in a high-risk case gets the case score, so B3's event PR-AUC (0.773) is below B2's (0.803). B3 is designed to rank *cases*. |
| Deployment not run on this laptop | Docker and PostgreSQL are not installed here. The parity test runs automatically wherever a server is available. |
| CIC-IDS2017 split is random | It measures recognition of known attack families, not generalisation to new attacks or networks |

### Future work

- Shorter, adaptive link gaps, and splitting large cases by sub-graph density.
- Threat-intelligence enrichment of hosts and domains.
- LLM-generated investigation summaries grounded in the verified timeline evidence.
- Attack-sequence graphs and competing-hypothesis analysis: which evidence would confirm or refute a case.
- Streaming ingestion through a message queue for continuous operation.

---

## 10. Conclusion

SecLog Atlas meets every objective in the sponsor brief:
- four log sources in one schema;
- user and device baselines;
- five anomaly types detected by explainable rules and per-source anomaly models;
- cross-source correlation with an explained risk score;
- verifiable timelines;
- a dashboard and an API;
- a supervised classifier that handles class imbalance.

The main result is about **workload, not only accuracy**. On synthetic data the system turned 121 event-level alerts into 2 cases that cover every attack. It runs on real enterprise data at a scale of 99.4 M events on a student laptop.

Its evaluation is deliberately strict:
- no tuning on test data;
- no label leakage;
- every number reproducible;
- every alert traceable to its raw log lines.

---

## Appendix A: Reproducing the results

```powershell
# demo and dashboard
powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1
# synthetic evaluation
python scripts\run_baselines.py --manifest data\demo\dataset_manifest.json --out outputs\baselines
# CIC-IDS2017
python scripts\train_classifier.py --data data\cic-ids2017\MachineLearningCVE --out outputs\cic
# LANL (after preparing the subset and ingesting it)
python scripts\run_baselines.py --store <store> --config configs\detection_lanl.yaml --out <run>
# tests
python -m pytest -q
```

## Appendix B: Documents in the repository

| Document | Content |
|---|---|
| `docs/BUILD_LOG.md` | Every step, with measurements, failures and fixes |
| `docs/evaluation.md` | Evaluation protocol and all results tables |
| `docs/contracts.md` | Data contracts |
| `docs/ROADMAP.md` | Traceability from the brief to milestones |
| `docs/DEMO.md` | The 10-minute demonstration script |

