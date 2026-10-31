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
