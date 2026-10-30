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

**Next — Milestone 2 (vertical slice):** LANL parser → normalized JSONL + SQLite store → one rule (brute-force-then-success) → minimal NetworkX graph → one hypothesis pair plus one gap → one catalog query that reveals the withheld `auth:7` through an isolated executor → updated assessment. One integration test drives it end to end on SCN-001.
