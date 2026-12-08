# SecLog Atlas — Build Log

The running record of what was built, why, and how it was verified. Newest entries at the bottom. Every milestone records: changed files, design decisions, the exact test command and its real result, and what comes next.

---

## Milestone 0 — Audit (2026-10-30)

**Did:** inspected the repo, the handoff spec and the environment. Full report: [AUDIT.md](AUDIT.md).

**Key findings**
- Only the Person 4 selector module exists; its math is sound. There is no ingestion, detection, graph or provenance.
- 10 defects against the spec are logged as D1–D10 (most important: D1 unavailable source treated as "absent", D4 queries can't tell threat hypotheses apart, D6 there is no revealable withheld pool).
- The old `.venv` was broken (made on another machine). A new venv was created at `SecLogs/.venv`.

**Verified:** `python -m pytest seclog_atlas -q` → **33 passed**. `python run_minimal_pipeline.py` runs to completion.

---

## Milestone 1 — Frozen contracts + deterministic fixture (2026-10-30)

**Goal (handoff Phase 1):** freeze the interfaces all four people code against, and give everyone the same small, known-answer dataset.

**Added**
| File | Purpose |
|---|---|
| `seclog_atlas/contracts/common.py` | Base model (`extra=forbid`), UTC type, `TimeWindow`, `SourceStatus`, deterministic ID helpers |
| `seclog_atlas/contracts/events.py` | `NormalizedEvent`, quality flags, raw-record reference, parse errors, the separate `EvaluationLabel` |
| `seclog_atlas/contracts/telemetry.py` | Source coverage records and `coverage_status()` (host outage > global; no record = UNKNOWN) |
| `seclog_atlas/contracts/detection.py` | `DetectionSignal` |
| `seclog_atlas/contracts/graph.py` | Typed nodes/edges with the observed vs. inferred split |
| `seclog_atlas/contracts/incidents.py` | Hypotheses, evidence items, gaps, confidence assessment |
| `seclog_atlas/contracts/queries.py` | Query catalog spec, request, execution |
| `data/fixtures/scn001/` | Controlled scenario in LANL format, with visible vs. protected split |
| `seclog_atlas/contracts/tests/test_contracts.py` | 21 tests, one per contract rule |
| `tests/test_fixture_scn001.py` | 12 tests guarding fixture integrity |
| `docs/AUDIT.md`, `docs/contracts.md`, `docs/BUILD_LOG.md` | Documentation |
| `pytest.ini`, `.gitignore`, pinned `requirements.txt` | Engineering hygiene |

**Design decisions** (detail in [contracts.md](contracts.md))
- Contracts **enforce** the spec's rules in validators, not just in docs. Examples: a heuristic score can't carry a probability; a "missing event" gap can't be declared on an unavailable source; an event ID must match its provenance.
- Labels are physically separated from events (stricter than the spec).
- The fixture uses the real LANL format, so there is no throwaway fixture parser.
- The existing `next_best_evidence` package is **unchanged**. It will be connected through an adapter in Milestone 2 rather than rewritten.

**Verified:** `python -m pytest -q` → **66 passed** (33 existing + 33 new).

**Not done / open**
- LANL formats in the fixture follow public documentation and still need to be checked against real downloaded files.
- No git repo yet.

**Next:** see Milestone 2.

---

## Project decisions (2026-10-30, after reading the sponsor deliverables PDF)

- **The whole project is built here, all four work areas, to equal depth**, in dependency order (plan: [ROADMAP.md](ROADMAP.md)). This replaces the earlier "thin vertical slice first" plan: contracts are frozen, so the layers can be built properly one at a time without integration risk.
- **Requirements baseline = the sponsor SRS** (FR-01–FR-32, NFR-01–NFR-15, TC-01–TC-20). The handoff's missing-evidence / next-best-evidence research becomes part of FR-28/FR-30.
- **The deliverables PDF's "implemented / tested / results" claims are not real.** The team confirmed on 2026-10-31 that no part of the project exists anywhere else. The Member 2 detection engine, its "107 passing tests", the B0/B1/B2 F1 scores (0.374 / 0.621 / 0.744), the model card numbers and the defect log are all draft placeholders for work still to be done. They must not be cited. The PDF is used **only as a requirements specification** (FR/NFR/TC IDs, rule thresholds, model settings). See [reference/STATUS_NOTE.md](reference/STATUS_NOTE.md).
- **Git:** repo initialised on `main`. Commit 1 = prototype exactly as received; each milestone after that is built on its own branch and merged with `--no-ff`. Line endings normalised to LF (`.gitattributes`) so fixture checksums match on every OS.
- **Legacy `next_best_evidence`:** kept until Milestone 8 replaces it (its `uncertainty.py` math will be reused). Its README claims were unsupported and are gone from the project README.
- Deleted the broken old venv at `E:\seclog\SecLog\.venv`.

---

## Milestone 2 — Ingestion, storage, quality, labels (2026-10-30)

**Requirements:** FR-01–FR-08, NFR-01, NFR-09, NFR-12. **Branch:** `milestone-2-ingestion`.

**Added**
| File | Purpose |
|---|---|
| `seclog_atlas/ingestion/timestamps.py` | UTC conversion for relative / epoch / ISO times; invalid → rejected (FR-03) |
| `seclog_atlas/ingestion/manifest.py` | Dataset manifest model (refuses data files under protected paths or outside the root); coverage loader |
| `seclog_atlas/ingestion/lanl.py` | Parsers for all 4 LANL sources; `?` → `None` + flag, never guessed (FR-04, FR-05) |
| `seclog_atlas/ingestion/pipeline.py` | Streaming (plain/gzip) ingestion with raw references, parse errors, duplicate collapse, ordering stats |
| `seclog_atlas/ingestion/quality.py` | Quality report: per-field completeness, rejections, duplicates, out-of-order rows, coverage (FR-07) |
| `seclog_atlas/storage/event_store.py` | SQLite store: exact JSON round trip, indexed **exact-match** host/user/time/source filters, idempotent re-ingest |
| `seclog_atlas/storage/label_store.py` | Labels in a **separate SQLite file** |
| `seclog_atlas/evaluation/labels.py` | LANL red-team matching and scenario labels (FR-08) |
| `scripts/ingest.py` | FR-01 CLI: prints rows read/rejected; writes stores, JSONL, quality report |
| `scripts/prepare_lanl_subset.py` | Streams LANL `.gz` once, cuts a time window, stops early, writes a checksummed manifest; red-team rows go to `protected/` |
| `docs/data-dictionary.md`, `docs/ROADMAP.md`, `README.md` | Documentation |

**Contract change 1.0.0 → 1.1.0:** added `NormalizedEvent.multiplicity`, `RawRecordStatus.DUPLICATE_COLLAPSED`, `RawEventReference.event_id`, `QualityCode.TIMEZONE_ASSUMED`; `PLACEHOLDER_ENTITY` now counts as an explained missing core field.

**Design decisions**
- **Duplicates are collapsed with a count, not deleted.** FR-06 requires removing duplicates, but LANL contains genuinely repeated identical events, and the brute-force rules count them. `multiplicity` keeps both requirements satisfied.
- **Exact entity matching in SQL.** This fixes legacy defect D2 (where `C1` matched `C1024`), and a test pins it.
- **Labels are physically separate.** A test asserts the event DB has no label table, and another uses a spy to show ingestion never opens `protected/`.
- **Coverage defaults to unknown.** LANL publishes no sensor-availability data, so subsets get no coverage records instead of an assumed "available".

**Fixture result** (`python scripts/ingest.py --manifest data/fixtures/scn001/dataset_manifest.json --out outputs/scn001 --labels`): 23 rows read, 1 rejected (`auth:13`, wrong column count), 22 events, 2 placeholder flags on `auth:12`, C1024 process outage reported, 17 labels all matched (the red-team row → `auth:7`).

**Verified:** `python -m pytest -q` → **117 passed** (51 new: timestamps 9, parsers 8, pipeline 19, stores 9, labels 3, CLI 3).

**Open**
- LANL column orders are still unverified against real files (they need the download).
- `process_id`/`parent_process_id`/IPs are not in LANL, so the parent-child process rule from the handoff cannot be implemented on LANL.

---

## Incident — laptop freeze while extracting LANL auth (2026-10-31)

**Cause:** `auth.txt.gz` was dragged out of WinRAR. WinRAR first extracts a dragged file into `%TEMP%` on **C:** (`Rar$DR00.906`). That temp copy reached 14 GB and left C: with 1.4 GB free, so Windows stalled. Uncompressed, LANL auth is several times larger than the download.

**Action:** stopped WinRAR and deleted its temp copy (C: back to 15.4 GB free). The partial `E:\seclog\datasets\lanl\auth.txt` (23.5 GB) is truncated and unusable.

**Rule from now on:** **never extract LANL files.** `scripts/prepare_lanl_subset.py` streams the `.gz` files directly and writes only the selected time window.

---

**Next — Milestone 3 (detection engine):** YAML config with config hash; rules R001–R007 at the PDF's thresholds plus R008 password spray (CR-01); 16 leakage-safe event features with a history state; Isolation Forest (200 trees, seed 42, median imputer); validation-only threshold; save/load with schema check; model card.

---

## Milestone 3 — Detection engine (2026-11-17)

**Requirements:** FR-09–FR-17, FR-20, NFR-02–NFR-05, NFR-08. **Branch:** `milestone-3-detection`. Design: [detection.md](detection.md).

**Added**
| File | Purpose |
|---|---|
| `configs/detection.yaml` | Every threshold and model setting; it equals the code defaults (tested) |
| `seclog_atlas/detection/config.py` | Defaults ← YAML ← overrides deep merge; strict validation (unknown keys are errors); `config_hash` |
| `seclog_atlas/detection/auth.py` | Auth-decision selection (LogOff excluded), parse quality, FR-09 label-like key stripping with warning |
| `seclog_atlas/detection/windows.py` | Incremental sliding windows and alert episodes |
| `seclog_atlas/detection/signals.py` | Builds signals with event IDs, entities, window, config hash |
| `seclog_atlas/detection/rules.py` | `RuleBaseline` (training-only, JSON round trip, version-checked) and R001–R008 |
| `seclog_atlas/detection/features.py` | 16 event features + 12 entity-window features, leakage-safe |
| `seclog_atlas/detection/anomaly_detector.py` | Isolation Forest pipeline, scoring, threshold policies, robust-z explanations, signals, joblib persistence with schema check, model card |
| `tests/test_isolation.py` | Static check: online packages never import evaluation code or the label store |
| `docs/detection.md`, `requirements-dev.txt` | Docs; dev-only linter |

**Contract change 1.1.0 → 1.2.0:** `DetectionSignal` gained `category`, `title`, `config_hash`, `window`, `threshold`, `matched_features`.

**Design decisions**
- **R008 password spray added now** (the PDF's CR-01), so the spray scenario is not missed by design.
- **One alert per burst** (episode suppression), matching "one detection per qualifying window".
- **`created_at` = event time** at which a detection became true, not wall-clock time. Output is identical across reruns.
- **The detector never sees labels.** Excluding known positives from training is done by passing row IDs from the evaluation harness.
- **The max-F1 threshold never cuts between tied scores**, so the reported validation F1 is one the threshold can actually achieve.

**Fixture result:** exactly one signal: R002 (high) citing `auth:2`–`auth:6` (U101's 4 failures then success). R001 correctly stays silent (4 < 5), and U55's single typo triggers nothing.

**Verified:** `python -m pyflakes …` clean. `python -m pytest -q` → **169 passed** in 44.7 s (52 new: config 3, rules 25, features 10, anomaly 13, isolation 3). An earlier run took > 10 min while a VS Code installer was using the CPU. It was re-run on an idle machine, so that was not a code problem.

**Dependencies added (pinned):** scikit-learn 1.9.1, scipy 1.18.1, joblib 1.6.0, threadpoolctl 3.7.0, PyYAML 6.0.3.

**Not done here (by plan):** train/validation/test split, B0/B1/B2, metrics, CLI scripts, synthetic demo dataset → Milestone 4. No detection quality numbers exist yet.

---

## LANL dataset verification (2026-11-17)

**Method:** a streaming check that decompresses every file in 8 MB chunks, counts rows, records the first and last rows, and flags a gzip stream that ends before its end marker. It handles multi-member gzip. Before use, it was tested on a synthetic complete file, a truncated file (flagged correctly) and a multi-member file. It ran at below-normal CPU priority and wrote nothing to disk.

**Result:** redteam (749), dns (40,821,591), flows (129,977,412) and proc (426,045,096) are complete; all four row counts match LANL's published counts. **auth is truncated**: 567,958,125 of 1,051,430,459 rows, ending mid-row at t = 2,912,142. All 749 red-team events precede t = 2,557,047, so real-data work can proceed on subsets before t ≈ 2.9 M while auth is re-downloaded. The column layout of every file was checked against real rows, which closes the Milestone 2 open item. Inventory: [data-dictionary.md](data-dictionary.md#lanl-release-inventory-stream-verified-2026-11-17).

---

**Next — Milestone 4 (correlation + evaluation harness):** seeded synthetic demo generator (several incidents + hard negatives, labels in a separate file); chronological, campaign-aware 50/20/30 split; shared-entity time-window correlation (B2); baselines B0 rules / B1 rules + IF / B2 correlation on identical test events; precision / recall / F1 / PR-AUC / FPR with explicit undefined handling; label-flip leakage test; run manifest; `train_detector.py`, `run_detection.py`, `run_baselines.py`.

---

## Milestone 4 — Correlation and evaluation harness (2026-12-02)

**Requirements:** FR-18, FR-19, NFR-01, NFR-02; TC-09, TC-11, TC-12, TC-14, TC-15. **Branch:** `milestone-4-evaluation`. Protocol and results: [evaluation.md](evaluation.md).

**Added**
| File | Purpose |
|---|---|
| `seclog_atlas/detection/correlation.py` | Shared-entity time-window grouping (B2). Most recent eligible group wins; groups never merge; data-quality signals excluded; alert at ≥ 2 detections or any high severity |
| `seclog_atlas/synthetic/demo.py` | Seeded LANL-format demo dataset: 6 incidents, hard negatives, quality cases; labels in `protected/` |
| `seclog_atlas/evaluation/splits.py` | Chronological campaign-aware split; red-team campaigns by time gap; every boundary move recorded |
| `seclog_atlas/evaluation/metrics.py` | Binary, group and per-incident metrics with explicit `undefined` reasons |
| `seclog_atlas/evaluation/experiments.py` | `train_models`, label-free `BaselineContext`, B0/B1/B2 registry (`register_baseline` for FR-32), export, run manifest with git commit |
| `seclog_atlas/evaluation/labels.py` | + generator `labels.csv` loader; `attack_events` unifies all label sources |
| `scripts/generate_demo_data.py`, `train_detector.py`, `run_detection.py`, `run_baselines.py` | UC-02 to UC-04 CLIs; `run_detection` uses no labels and refuses a stale model |
| `configs/detection.yaml` | + `correlation` section |
| `docs/evaluation.md` | Protocol, dataset design, results |

**Contract change 1.2.0 → 1.3.0:** `CorrelationGroup`, `CorrelationLink`.

**Design decisions**
- **Baselines get no labels.** The label-flip test (TC-09) shows that flipping every test label leaves the threshold and all predictions identical, while the metrics change.
- **Same population for every baseline:** test-split authentication decisions.
- **Labels decide campaigns, not the split ratio.** Boundaries move only to keep campaigns whole, and each move is recorded in `split.boundaries`.
- **Pilot adjustment, disclosed:** INC-002 was moved from day 3 to day 7 after the first pilot, because validation then held only the hard low-and-slow incident and produced a degenerate threshold. Test incidents were unchanged.

**Results (synthetic, seed 7; not real-world performance):** F1 B0 0.533, B1 0.605, B2 0.725; PR-AUC 0.473 / 0.622 / 0.682. Low-and-slow guessing (INC-005) is essentially undetected by all three (1/10, 1/10, 0/10). Full tables are in [evaluation.md](evaluation.md).

**Verified:** pyflakes clean. `python -m pytest -q` → **203 passed** in 59.5 s (34 new: correlation 10, generator 4, splits 5, metrics 4, experiments 9, CLI 2). One new test was initially wrong (it assumed a campaign over events 40–80 would collapse the split; the algorithm correctly kept all three splits non-empty). It was corrected to cover both cut points, and the original case is now asserted to succeed.

**Open**
- Experiments ingest in memory. That suits the demo (12.7k rows) but not multi-million-row LANL subsets, which need the SQLite store path (Milestone 12).
- `auth.txt.gz` is still truncated; re-download pending.

**Next — Milestone 5 (temporal entity-evidence graph):** NetworkX graph from events and signals with typed nodes and edges (OBSERVED_ON, PERFORMED_BY, COMMUNICATED_WITH, TEMPORALLY_PRECEDES, DERIVED_FROM), observed vs. inferred edges with reasons, provenance on every node, bounded time-respecting expansion from detection seeds, path reconstruction checked against the scenario order (TC-16), incident grouping with detection and event IDs (FR-25), versioned graph snapshots.

---

## Re-plan — real data brought forward (2026-12-04)

The user asked why nothing ran on real data yet. Honest answer: I had sequenced the LANL run last (old Milestone 12). That was the wrong order, since the sponsor MVP (D-10) is a LANL evaluation and scale was the largest unknown. Measured on the old code:

| Measurement | Value |
|---|---|
| LANL auth volume | ~16–17 M rows/day (median 597,625 rows/hour) |
| Memory per event, in-memory pipeline | ~4.1 KB, so one day needs ~70 GB against 16 GB RAM |
| Real 30-min slice (346,180 rows), old code | ingest 82 s (4,200 rows/s), baselines 75 s, **FPR ~8 % (4,569 alerts in 9 min of test data)** |

Decision (user: "it should run smoothly in the demonstration … the stats are important … works best for this laptop but we can easily scale"): real data becomes Milestone 5, the graph moves to 6, and every later milestone runs on both the demo and LANL. One code path, with a resource profile (`laptop` / `scale`) as the only difference.

## Milestone 5 — Real data at laptop scale (in progress)

**Branch:** `milestone-5-real-data`. **Machine:** 2 cores / 4 threads, 16 GB RAM, LANL and outputs on E:.

**Step 1 — streaming ingestion (commit d154fe8)**
| File | Change |
|---|---|
| `ingestion/pipeline.py` | `stream_rows` is the single row processor for both paths. `ingest_to_store` loads in batches; memory = batch + duplicate window. Duplicates are collapsed within a sliding window (exact for time-sorted files); rows repeating further apart are kept, never dropped |
| `storage/event_store.py` | Compact layout: queried fields as columns, the rest as compact JSON; raw references as columns with 32-byte digests. Load status `loading` → `complete`, so a crashed load is detectable. Secondary indexes rebuilt after the load |
| `ingestion/quality.py` | Constant-memory `QualityAccumulator` |
| `evaluation/labels.py` | Red-team file read first, then one streaming pass over events (no full index) |
| `scripts/ingest.py` | Streaming path; `--no-jsonl`; `ingest_stats.json` with rows/s and peak memory |

Same 346,180-row slice: 11,939 rows/s (2.8×), store 310 MB (was 642 MB + 298 MB JSONL).

**Step 2 — streamed detection and evaluation (commit d13a399)**
- Rules, rule baseline and features are now one-event-at-a-time engines (`AuthRuleEngine`, `QualityRule`, `GapRule`, `RuleBaselineFitter`, `EventFeatureExtractor`). The list APIs drive the same engines.
- **Bug fixed:** R002 kept pending failures forever for accounts that never succeed (unbounded on LANL). They are now pruned to the rule window, with identical results.
- The split works on a `Timeline`; for the store, cut times are computed in SQL.
- `evaluation/streaming.py`: pass 1 fits the rule baseline on the training window. Pass 2 runs rules and features, fits the Isolation Forest at the train|validation cut (seeded reservoir sample above `train_sample_max`), picks the threshold at the validation|test cut and scores test rows in chunks. Population IDs go to disk; results are numpy arrays.
- `run_baselines.py --store DIR --profile laptop|scale`; `resources.json`.
- **Equivalence verified:** on the full demo, the streamed run reproduces the in-memory harness byte for byte (`summary.json`, `predictions.csv`, metrics, groups), including through the CLIs.
- Real slice: 7,531 events/s detection, peak 1.8 GB (the 30-min slice fits entirely inside the 30-min rule windows).

**Step 3 — full LANL day 8 (19,374,688 auth rows, 273 red-team rows)**
- Memory bounded: **717 MB peak** for the whole day.
- **Found:** throughput fell to 1,345 rows/s (4 h, mostly waiting on disk). Cause: the random-hash `event_id` primary key, and the raw-reference key (lexicographically scattered), were maintained on every insert once the 17.5 GB database exceeded the cache. Fix (commit 52d1714, store layout `store-3`): both are unique indexes, dropped during a streamed load and rebuilt once at the end. Older stores are refused with a clear message.
- Labels: 261 of 273 red-team rows matched an auth event; the 12 unmatched rows are reported, not dropped.

Tests: 219 passing.

**Step 4 — LANL days 11–13 auth (seconds 950,400–1,209,599)**
- Result: 54,690,768 auth rows, 0 rejected, **288 of 290 red-team rows matched**, peak memory 714 MB, store 50 GB.
- The logged 316 rows/s is wall-clock time including periods when the laptop slept. While awake, ingestion ran at ~12k rows/s.
- **Found:** Windows idle sleep paused the job for ~2 h at a time. Fix: `utils/resources.keep_awake()` is now used by every long-running script.
- 0 duplicates were collapsed. I checked this directly: the first 3 M raw rows contain no exact same-second duplicate lines, which means LANL is already de-duplicated per second. The collapse logic stays for other sources.

**Step 5 — append ingest (commit 6d2b92a)**
- The process, flow and DNS files for the same window were cut separately (21.6 M / 22.9 M / 0.2 M rows).
- `ingest_to_store(append=True)` / `scripts/ingest.py --append` adds them to the existing complete dataset:
  - sources already present are refused
  - the manifests' files are merged
  - coverage is added without duplicates
- Tested: auth plus appended sources gives exactly the same store as a single load.

## Milestone 6 — Behaviour baselines and the five anomaly types (in progress)

Brief items covered here: **user/device baselines, failed-login anomaly detection, unusual access detection, three log sources, five anomaly types**.

**Step 1 — device-behaviour rules on process / flow / DNS (`detection/host_rules.py`)**

| Anomaly type (brief) | Rules |
|---|---|
| 1. Failed-login | R001 repeated failures, R002 success after failures, R008 password spray |
| 2. Unusual access | R003 new user→host, R005 many hosts, **R010** admin-port connection to a never-contacted host (or from a device never seen in training) |
| 3. Volume | R004 authentication burst, **R011** bytes to newly contacted destinations ≥ max(10 MB, 2 × host's training maximum) |
| 4. Unusual process | **R009** process new to a host, run by ≤ 3 hosts in training; held 30 min and dropped if ≥ 5 hosts run it by then (software rollout) |
| 5. DNS reconnaissance | **R012** ≥ max(10, 2 × training maximum) never-resolved names in 1 h |

- **Device baseline:** the `HostBaseline` inside `RuleBaseline` learns, per host, from the training split:
  - processes run, and the fleet prevalence of each process
  - destinations contacted and flow history
  - bytes sent to newly contacted destinations
  - names resolved
- It is persisted and versioned (`m6-rules-1.2.0`).
- Fitting and detection share one online state class, so "new" and "window" mean the same thing in training and in test.
- **Evaluation population widened to all sources** (`evaluation/population.py`): auth decisions, process starts, flows and DNS lookups, with per-source metrics. Both harnesses changed together. The streamed run still equals the in-memory run byte for byte.
- R009 alerts are released after the hold, but are stamped with their event time. The streamed harness keeps held events addressable past the normal window.
- Design fixes found on the demo:
  - R010 never fired, because attacker hosts have no history. A device never seen in training is now "unknown device".
  - R011 was silenced because the very first backup counted as "new destination" bytes. Counting now needs 5 flows of history.
- Demo: a labelled reconnaissance step per incident, plus an IT inventory host as the R012 hard negative.
- `rule_report.py` now covers R009–R012 and reports signals per validation day.

Synthetic result (details in `docs/evaluation.md`):
- All-source B0 F1 0.620.
- **Incident recall 3/3** (the low-and-slow incident is now caught through its process, flow and DNS evidence).
- No hard negative fires.
- Auth Isolation Forest got worse (B1 auth F1 0.356) because the validation-chosen threshold is fragile. Addressed next with per-user profiles and sequence features.

Tests: 237 passing (11 new rule tests with hard negatives).

**Step 2 — behavioural-baseline features: profiles, sequence statistics, peer-group clustering**

Brief items covered: **sequence statistics, clustering, user baselines, anomaly scoring**.

| File | Change |
|---|---|
| `detection/peers.py` | Users clustered on training host access: TF-IDF + L2 + seeded MiniBatchKMeans (k = `features.peer_groups`, default 12). Deterministic: sorted users and hosts, fixed seed |
| `detection/rules.py` | `RuleBaseline.peer_groups` is fitted at the end of the training pass and persisted |
| `detection/features.py` | Five new features: `user_dst_rarity`, `user_seq_surprisal`, `user_consecutive_failures`, `peer_dst_share`, `dst_popularity` (`m6-features-2.0.0`). Transition counts go in a 2 × 4 M count-min sketch (32 MB, CRC32 hashes so they are stable across processes; it can only overcount, so errors make hops look *less* surprising) |
| harnesses, `run_detection.py` | The feature extractor receives the fitted baseline, so peer groups come from training only |

- Memory: the per-pair counters have the same cardinality as the old user-host set. The only fixed new cost is the 32 MB sketch.
- Synthetic result:
  - auth B1 F1 0.356 → 0.578 (Isolation Forest false positives roughly halved)
  - auth B2 F1 0.433 → 0.693
  - validation F1 for threshold selection 0.31 → 0.56
- Remaining gap: the conventional correlator does not join INC-005's cross-source evidence (B2 catches 4 of 30). That is Milestone 7.

Tests: 242 passing (5 new feature tests, including peer groups, surprisal arithmetic and the sketch's no-undercount guarantee).

**Step 3 — anomaly scoring on every source**

| File | Change |
|---|---|
| `detection/source_features.py` | Online, leakage-safe features for process starts (5), flows (10) and DNS lookups (4) (`m6-source-features-1.0.0`). Pair counters are keyed by joined strings to keep per-pair memory small on LANL |
| `detection/anomaly_detector.py` | `rank_scores` maps each model's scores so its threshold sits at 0.5 (ranking only; decisions compare raw score with raw threshold, avoiding float ties at the boundary). Per-model titles and IDs (`iforest`, `iforest_process`, ...). `source_threshold_policy`: 99.9 % quantile when a source's validation has no labels |
| `evaluation/experiments.py` | `fit_source_detector` per configured source; B1 = rule-cited or any model alert; summary lists per-source thresholds |
| `evaluation/streaming.py` | `_ModelTrack` carries one model through the stream (reservoir, validation scores, chunked test scoring); the auth model is just one track. The streamed run still equals the in-memory run byte for byte |

Synthetic result:
- All-source B1 F1 0.634 → **0.741** (PR-AUC 0.516 → 0.774).
- B2 F1 0.610 → **0.793** (PR-AUC 0.803).
- Low-and-slow incident: 20 of its 30 events caught in B2.

Tests: 242 passing.

**Step 4 — LANL append finished**
- Result: 44,705,713 rows appended (process 21.6 M, flows 22.9 M, DNS 0.2 M), 0 rejected.
- Throughput: 7,186 rows/s including the index rebuild on the combined table. Peak memory 695 MB.
- **The LANL store now holds 99.4 M events from 4 sources (88 GB).**

## Milestone 7 — Cross-source correlation and risk engine (in progress)

Brief items covered: **event correlation, alert prioritisation**.

**Step 1 — cases and the risk engine (B3)**

| File | Change |
|---|---|
| `contracts/detection.py` | New `AlertCase` and `RiskFactor`; schema **1.4.0** (additive) |
| `detection/cases.py` | Merging correlation over shared users and hosts (4 h link gap, 24 h span cap, hubs excluded), then risk = evidence × diversity × context with every factor explained, then a ranked queue |
| `detection/rules.py` | The baseline also records every host named in training (`known_hosts`; `m7-rules-1.3.0`) |
| `evaluation/metrics.py` | `queue_metrics`: precision@k, first attack rank, alerts per day, case precision, incident recall |
| harnesses, `run_baselines.py` | B3 registered in both harnesses (still byte-identical) |

- **Bug caught by a new test:** hosts that only *initiate* logons were not known to the baseline. On LANL every workstation would have counted as an "unknown device" and inflated risk. Fixed with the `known_hosts` record.
- Synthetic result:
  - B3 F1 **0.800** (best).
  - **2 alerting cases in 2.4 test days, both attacks, all 3 incidents covered, attack ranked first.** B2 gave 12 groups and B1 121 events.
- Limitation recorded: two incidents on one server 3.5 h apart merged into one case. The gap is not tuned on test.
- Also: Windows PowerShell's `Set-Content -Encoding utf8` writes a BOM, which broke the import-isolation test. I now edit files only through tools that preserve encoding.

Tests: 253 passing (11 new case tests).

## Milestone 8 — Timeline reconstruction (2026-12-07)

Brief item covered: **timeline reconstruction**.

| File | Change |
|---|---|
| `contracts/timeline.py` | `Timeline`, `TimelineEntry`, `TimelinePhase`; schema **1.5.0** (additive) |
| `timeline/builder.py` | Case timeline: all evidence, plus the case entities' activity within ±15 min of each piece of evidence. Entity timeline: one user or host over a window. Each event gets a one-line summary, the detectors that cited it and an indicative ATT&CK stage. Phases: one span per stage. |
| `timeline/provenance.py` | Re-reads each referenced raw line (plain or gzip, one streaming pass per file, no extraction) and checks its SHA-256 |
| `storage/event_store.py` | `get_events`; `entity_events`, which uses one indexed range scan per column (an OR across columns would full-scan the 99 M-row table); **read-only mode** |
| harnesses | Both export `signals.jsonl`, so cases can be explained after the run |
| `scripts/timeline.py` | CLI: `--rank 1`, `--case`, or `--entity` with `--start`/`--end`; `--verify-root`; `--out` writes JSON |

Design decisions:
- **Context limits** (200 per entity, 1,000 in total, the entries closest to evidence kept) live in a separate `TimelineConfig`. They are presentation settings, so the detection `config_hash` and signal IDs are unchanged.
- **Stage rule:** rules outrank anomaly models, and the earliest stage wins. My first version took the *most advanced* stage, which labelled failed logons cited by R001/R002 and R005 as lateral movement. The demo exposed this.
- **Phases** are per-stage spans. My first version used consecutive runs, which gave 18 alternating phases on the top demo case and was unreadable.
- **Read-only store:** opening the store normally issues small writes. On LANL this failed with "database is locked" while the rule report was reading, and a dashboard reading during a job would hit the same failure.

Results:
- Demo, top case: 67 evidence and 1,000 context entries, built in 1.3 s. **All 1,086 raw references were verified** against the raw files.
- Demo, case 2 (INC-006) reads as a kill chain: discovery 09:45, credential access (spray) 10:00, execution and exfiltration 10:10.
- LANL (99.4 M events, read while another job was running): a 1-hour entity timeline with 5,000 entries for a busy server, a user or ANONYMOUS LOGON takes **2.7–3.6 s**.

Tests: 274 passing (20 new timeline tests, run on plain and gzip sources, including tamper detection and reading while a writer holds the lock). The isolation test now also covers `timeline`.

## Milestone 10 — Investigation dashboard (2026-12-07; done before M9 for the demonstration)

Brief items covered: **dashboard, application**. I kept it deliberately lean: Streamlit, one file, read-only on the store.

| File | Content |
|---|---|
| `dashboard/app.py` | Four pages: **Overview** (evaluation metrics B0–B3, alerts per day, test events by source), **Alert queue** (cases ranked by risk), **Case investigation** (risk factors explained, attack phases, highlighted cross-source timeline, adjustable context, *verify every line against the raw logs* button), **Entity timeline** (one user or host over a window) |
| `seclog_atlas/dashboard/data.py` | Loads run outputs and builds tables (no UI code, so it is tested) |
| `scripts/run_demo.ps1` | One command: ingest the demo, run detection and evaluation, open the dashboard |

- Checked headless with Streamlit `AppTest` on the demo run: all four pages render with no exceptions.
  - The top case timeline (67 evidence and 1,000 context entries) takes 1.5 s.
  - The verify button confirms all 1,086 raw lines.
- The store is opened read-only, so the dashboard can browse LANL while a long job is running.
- Dependency added: `streamlit==1.68.0`.

## Milestone 9 (part 1) — API, PostgreSQL backend, Docker (2026-12-07)

Brief items covered: **architecture, stack**.

The pipeline is: parser → store (SQLite on the laptop, PostgreSQL to share) → features → models → risk engine → API and dashboard.

| File | Content |
|---|---|
| `seclog_atlas/api/app.py` | FastAPI, read-only: `/health`, `/summary`, `/cases` (the queue), `/cases/{id}`, `/cases/{id}/timeline`, `/entities/{key}/timeline` (window capped at 72 h), `/events/{id}` with its raw references. OpenAPI docs at `/docs`. Configured by `SECLOG_RUN` plus `SECLOG_STORE` or `SECLOG_PG_DSN`. |
| `seclog_atlas/storage/postgres_store.py` | Same read interface and same tables, columns and indexes as the SQLite store. `copy_from_sqlite` bulk-loads a finished dataset with COPY. |
| `scripts/load_postgres.py` | CLI for the copy |
| `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `requirements-service.txt` | One image for the scripts, API and dashboard. Compose runs: `prepare` (builds the demo store and run if missing), `api` on :8000, `dashboard` on :8501. Profile `postgres` adds `db`, `load` and `api-pg` on :8001. All ports bind to localhost. |

Verified:
- 16 API tests on a real ingested mini-dataset (plain and gzip), covering correct answers and explicit 404 and 422 errors.
- Live `uvicorn` on the demo run: `/health`, the queue, the top case timeline (67 evidence, 1,000 context entries) in **1.4 s**, and `/docs`.
- The Compose file parses, and its services, profiles and ports are as intended.
- The label-isolation test now covers `api` and `dashboard`.

**Not verified on this laptop:**
- Docker and PostgreSQL are not installed, and `pgserver` has no build for Python 3.13 on Windows. So the image build and the PostgreSQL path have not been run.
- A parity test (`SECLOG_TEST_PG_DSN=...`) copies the dataset into PostgreSQL and asserts the case timeline is *identical* to the SQLite one. It runs automatically wherever a server is available and is skipped otherwise.

## Milestone 9 (part 2) — Supervised classification on CIC-IDS2017 (2026-12-07)

Brief items covered: **classification, class imbalance, fully labelled dataset**.

| File | Content |
|---|---|
| `seclog_atlas/classification/cic.py` | Load and clean, counting every dropped row (strip names, drop the duplicated column, drop missing/infinite rows, de-duplicate *before* the split). Group the 15 labels into 9 families. Stratified 60/20/20 split. Two imbalance variants, the choice made on validation, plus an ablation on test. |
| `scripts/train_classifier.py` | Writes `metrics.json`, `report.md` and `model.joblib` (in `outputs/cic/`, not in Git) |

- Data: the user downloaded `MachineLearningCSV.zip` from UNB into `data/cic-ids2017/` (git-ignored).
- **Result:** macro-F1 **0.885** with balanced class weights vs 0.728 without. Attack vs benign: recall 0.9996, FPR 0.0018, PR-AUC 0.999. Details are in `evaluation.md`.
- **Bug:** the first full run trained both models, then crashed writing `metrics.json` (numpy int64 is not JSON). Fixes:
  - the counts are converted to Python ints;
  - the JSON writer accepts numpy scalars;
  - the model is saved first;
  - a new end-to-end CLI test on a small CSV.

Tests: 5 classifier tests on a small CSV with the real file's quirks: a leading-space header, the duplicated column, `Infinity`, an empty value, duplicates, a label conflict, and the non-UTF-8 dash in web-attack labels.

## Milestone 7 (step 2): LANL case-linking calibration, on validation only (2026-12-07)

Method:
- `rule_report.py --signals-out` saved the 24,543 security detections from LANL validation (0.68 days) with the training-derived hubs and critical hosts.
- `calibrate_cases.py` re-scores them offline. The test days were not used.

**Problem.** With the synthetic settings, chains of R003 (new destination host, 26,000 per day) and wide R004/R005 detections joined 13,059 signals and most hosts into **one case**. It ranked first and contained the attack, which is meaningless. A shorter link gap (1 h or 15 min) or linking on hosts only did not break it up.

**Fix:** three new `CasesConfig` options. Their defaults leave the synthetic runs unchanged.
- `link_computer_accounts: false`: accounts named `NAME$@DOMAIN` do not link cases.
- `user_only_link_detectors: [R003]`: a new destination host links on the user, not on shared servers.
- `max_link_keys: 4`: a detection naming more than 4 linkable entities links none.

| Setting (validation) | Largest case (signals) | Rank of best attack case | Alerts/day at risk ≥ 48 |
|---|---|---|---|
| synthetic settings | 13,059 | 1 (the blob) | 3.0 |
| + computer accounts off | 12,304 | 1 (the blob) | 3.0 |
| + R003 links on user | 5,411 | 1 (the blob) | 5.9 |
| **+ cap 4 keys, link gap 1 h (chosen)** | **1,925** | **5** (risk 60: R003+R005+R009+R010) | **16.2** |

`configs/detection_lanl.yaml` now sets the link gap to 1 h and `alert_min_risk` to 48. With these settings the queue holds about 16 alerts per day and includes the main attack case. Attack activity is spread over 13 cases, and the rest rank lower: LANL's red-team events are isolated authentications, not chains.

**Remaining limitation:** the biggest case still has 1,925 signals.

Then the full LANL run started overnight with this frozen configuration (`run_baselines.py`, log `E:\seclog\work\lanl-d11-13\run.log`).

Tests: `test_lanl_linking_options`; the full suite has 299 passed and 2 skipped.

## Milestone 11: full LANL run with the frozen configuration (2026-12-07)

- The run took 5.2 h (18,899 s): 99,396,481 events, 6,590 events/s detection, peak memory 11.8 GB.
- Test period: 21.4 M events, 75 red-team events.
- Red-team events caught: B0 18, B1/B2/B3 33.
- False-positive rate: B0 0.9 %, B1 2.3 %, B3 1.8 %.
- B3: 25 alerting cases (33.45 per day).

**Found:** the rank-1 B3 case is one merged case of 317,779 detections, and it is the only alerting case containing red-team events. Case linking had been calibrated on validation *rule* detections only. The Isolation Forest adds about 334,000 test detections, which link the network together. The run saved only test-period signals, so recalibrating requires validation signals that include the Isolation Forest ones, and a re-run. This is not tuned on test. See `docs/STATUS.md`.

## Milestone 11 (run 2): LANL re-run after structural fixes (2026-12-08)

**Changes after run 1** (commit 97073ab):
- `cases.anomaly_links: false`: model detections join an open case but never link or merge cases.
- LANL auth threshold: 99.9 % quantile, because validation max-F1 was 0.0002.

**Result:**
- The run took 5.1 h, with peak memory 11.6 GB.
- Red-team events caught: B0 18/75, B1 18/75, B3 8/75.
- False-positive rate: B1 1.1 %, B3 0.3 %.
- B3 raised 42 alerting cases (56 per day).
- The merged case shrank from 317,779 to 17,593 detections. It still ranks first and still contains the red-team events.
- The dashboard's LANL view (`run_demo.ps1 -Lanl`) now uses run 2's bundle (`scripts/export_cases.py`). Cases with more than 2,000 detections are left out.

**Stopped here:** a further fix (case splitting by graph density) is listed as future work. A third test run would mean tuning on test data.
