# Phase 0 — Repository & Environment Audit

Date: 2026-10-30. Scope: everything under `E:\seclog`.

## Environment

| Item | Finding |
|---|---|
| OS | Windows 11 Home, 15.8 GB RAM, ~232 GB free on E: |
| Python | 3.13.5 (also 3.10 via `py`) |
| Node | v24.4.1 (available for the React frontend later) |
| Docker | **Not installed**. The plan therefore avoids Docker until it is installed. |
| Git | Installed, but **the project is not a git repository** |
| Old `.venv` (`SecLog\.venv`) | **Broken**: created on another machine (`C:\Users\nehal\...`). Replaced by `SecLogs\.venv`. The old one can be deleted. |

## What exists

Only the Person 4 workstream, `seclog_atlas/next_best_evidence/` (~100 KB, 12 modules), plus `run_minimal_pipeline.py`.

- Entry point: `python run_minimal_pipeline.py` runs end to end.
- Tests: **33 passed** (the README says 19, so it is out of date).
- Dependencies: pydantic, pandas, numpy, pytest (previously unpinned; now pinned).

**Missing entirely:** ingestion/parsers, a normalized event store, detection (rules / Isolation Forest), the temporal graph, hypothesis construction from data, the confidence layer, the API, the frontend, and real-data evaluation.

## Worth reusing (as is)

| Module | Why it's sound |
|---|---|
| `uncertainty.py` | Correct entropy/EIG/posterior math with strong input validation and good tests |
| `selector.py` | Clean feasibility filtering plus `EIG/cost` ranking with an audit trail |
| `baselines.py` | Random and fixed-priority comparators (spec Q-Random / Q-Fixed) |
| `reassessment.py` | Bayesian update with a likelihood floor that avoids false exoneration |
| Test style | Includes anti-leakage tests, matching the spec's intent |

## Defects against the handoff spec (to fix in later phases, not rewritten now)

| # | Where | Problem | Spec rule violated |
|---|---|---|---|
| D1 | `retrieval.py:73-83` | An unavailable source returns `outcome="events_absent"`. It is only neutralized downstream if the caller passes the telemetry status. | Rule 7: zero results ≠ unavailable source |
| D2 | `retrieval.py:106` | Entity match is a substring match (`"C1" in "C1024"`), and records without an entity field pass the filter | Bounded, correct queries |
| D3 | `retrieval.py:118-126` | Matching relies on hard-coded keywords in the query string | Finite, typed query catalog |
| D4 | `candidate_queries.py:61-68` | Likelihoods depend only on `is_threat`, so **no query can distinguish two threat hypotheses** (APT vs. ransomware get identical likelihoods) | Core research objective: discriminate between competing hypotheses |
| D5 | `selector` vs `reassessment` | EIG uses nominal likelihoods while the update uses sensor-degraded ones, so the predicted gain ≠ the model actually applied | Internal consistency of the objective |
| D6 | `simulator.py` | Events are only deleted. There is no withheld pool that a valid query can reveal, so "evidence recovery" can't be measured. | §4.6 ground-truth isolation design |
| D7 | `evidence_gaps.py:56-97` | A fixed list of 5 archetype gaps is emitted for every entity, not derived from hypothesis paths | §10: do not hallucinate expected events |
| D8 | whole module | Hypotheses are hand-written; nothing references event IDs, so there is no provenance | Rule 6: provenance through every layer |
| D9 | `README.md` | Claims "ours is best" from 1 scenario and 1 seed, with invented likelihood constants | Rule 10: no performance claims without evidence |
| D10 | README links | Absolute paths to `C:/Users/nehal/...` | Docs portability |

## Risks

1. **The LANL Cyber1 data is not in the repo.** Downloading it requires accepting terms at csr.lanl.gov, and the full release is very large (tens of GB compressed). Phase 3 is blocked until a subset is downloaded. Fixture work does not depend on it.
2. The **LANL file formats used by the fixture come from LANL's public documentation** and still need to be checked against the actual downloaded files (Phase 3).
3. No Docker, so OpenSearch/PostgreSQL from the original description are deferred. The handoff itself recommends SQLite + Parquet + NetworkX first.
4. No version control. A four-person team with no git is the biggest process risk.

## Decision: folder structure (adapted, not imposed)

The existing package name `seclog_atlas` and its import paths are kept. New workstreams become sibling subpackages:

```
SecLogs/                          ← project root
  seclog_atlas/
    contracts/        ✅ Phase 1  frozen cross-module schemas
    ingestion/        Phase 2/3  LANL readers, normalization, quality, missingness
    storage/          Phase 2    SQLite + JSONL/Parquet repositories
    detection/        Phase 2/4  rules, features, Isolation Forest, time-window correlation
    graph/            Phase 2/5  entity resolution, temporal graph (NetworkX)
    incidents/        Phase 2/5  hypotheses, paths, evidence gaps
    confidence/       Phase 6    scoring, calibration, abstention
    next_best_evidence/  existing → becomes the selector; adapted in Phase 2/7
    evaluation/       Phase 9    splits, metrics, experiments
    api/              Phase 8    FastAPI
  frontend/           Phase 8    React
  data/fixtures/      ✅ Phase 1
  docs/               ✅ Phase 0/1
  tests/              cross-module + integration tests
```
