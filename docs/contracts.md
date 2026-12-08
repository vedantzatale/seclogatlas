# Frozen Contracts (schema v1.5.0)

**1.5.0:** added `Timeline`, `TimelineEntry`, `TimelinePhase` and `TimelineRole` (Milestone 8). This change is additive.
- A `Timeline` is the time-ordered, cross-source story of a case (`case:CASE-…`) or of one entity (`host:C1`, `user:U1@D`).
- Each entry is a stored event with a one-line summary.
  - Role `evidence`: the event is cited by at least one detection, and the entry lists those signal IDs and detectors plus an *indicative* attack stage.
  - Role `context`: same entities, nearby in time, not flagged. Not flagged does not mean benign.
  - The validator enforces this: evidence must cite signals, context must not.
- Every entry carries its `RawEventReference`s (file, line, SHA-256 of the line).
- `phases` gives one span per stage, ordered by first appearance.
- `truncated` is set when context was capped. Evidence is never dropped.
- IDs are `TL-` + a hash of subject, window and builder config.

**1.4.0:** added `AlertCase` and `RiskFactor` (Milestone 7). An `AlertCase` holds:
- the cross-source detections linked through shared users and hosts (possibly via several hops)
- its sources and anomaly types
- a risk score with every factor explained
- the alert decision and the case's `priority_rank` in the alert queue

The risk score is a ranking, not a probability. Case IDs are `CASE-` + a hash of the sorted signal IDs. This change is additive, so no existing model changed.

**1.3.0:** added `CorrelationGroup` and `CorrelationLink` (B2 output). Each link records which shared entity joined a signal to its group and the time gap; every group carries the "co-occurrence is not causation" note.

**Changes:** 1.1.0 added event `multiplicity`, duplicate-collapsed raw references and `TIMEZONE_ASSUMED`. 1.2.0 added to `DetectionSignal`: `category` (security / data_quality), `title`, `config_hash`, `window`, `threshold` and `matched_features`. `created_at` = the event time at which the detection became true, so reruns are identical.

Code: `seclog_atlas/contracts/`. Tests: `seclog_atlas/contracts/tests/test_contracts.py`.
Every model forbids unknown fields. Changing a contract means: bump `SCHEMA_VERSION`, update this file, and add an entry to `BUILD_LOG.md`.

## Conventions

| Thing | Convention |
|---|---|
| Time | Timezone-aware datetimes only; stored in UTC. Naive datetimes are rejected. The source timestamp is preserved verbatim in `event_time_raw`. |
| Event ID | `EVT-` + 16 hex chars of sha256(dataset_id, source_type, source_event_id). Deterministic, so re-ingestion is idempotent. The validator rejects a mismatched ID. |
| Source event ID | `<file stem>:<1-based line>` for LANL-format files, e.g. `auth:7` |
| Entity ID | `<type>:<value>`, e.g. `host:C305`, `user:U101@DOM1` |
| Other IDs | `SIG-<hash>` (derived), `HYP-…`, `INC-…`, `GAP-…`, `QRY-…` |
| Missing values | Empty string → `None`. A **core** field that is `None` must carry a `MISSING_FIELD` quality flag. |

## Owner → contract

| Workstream | Contract | Key guarantees |
|---|---|---|
| P1 Data | `NormalizedEvent`, `RawEventReference`, `ParseErrorRecord`, `SourceCoverageRecord` | Provenance-bound IDs; immutable events; malformed rows become `ParseErrorRecord`, never dropped |
| P2 Detection | `DetectionSignal` | Cites ≥1 valid event ID; rules carry no score; anomaly scores are labelled *uncalibrated*; every signal records config hash, time window and matched features |
| P2 Detection | `CorrelationGroup`, `AlertCase` | Groups (B2) and cases (risk engine) list every signal they contain and carry the co-occurrence-is-not-causation note; every case risk factor has a plain-language detail |
| P3 Graph/Hypotheses | `GraphNode`, `GraphEdge`, `IncidentHypothesis`, `EvidenceGap` | Event nodes link to their source record; observed edges need provenance; inferred edges need a reason and producer; hypotheses can only cite their own events |
| P2 Confidence | `ConfidenceAssessment` | A heuristic score **cannot** carry a probability; a calibrated score needs a calibration version; an abstention needs a reason |
| P4 Selector | `QuerySpec`, `QueryRequest`, `QueryExecution` | Requests are validated against a finite catalog; predicted impact declares `expected_information_gain` vs `heuristic_proxy`; `ZERO_RESULTS` ≠ `SOURCE_UNAVAILABLE` |

## Deliberate deviations from the handoff spec

1. **No `label` field on `NormalizedEvent`.** The spec lists `label` as "evaluation only". Here labels live in a separate `EvaluationLabel` model and store, so the online pipeline cannot read them even by accident. This is a stronger form of the same rule.
2. **`QueryExecution` has no withheld/revealed marker.** If the selector could see which returned events had been withheld, that would leak information about the protected pool. The executor records reveals in an evaluation-only audit log instead.
3. **Ports are strings.** LANL anonymizes ports as tokens (`N2001`).
4. **`incident_id` added to hypotheses.** Competing hypotheses need a shared group key.
5. **`gap_rule_id` is required on gaps.** Every gap must name the explicit rule that produced it (spec §10).
6. **Coverage defaults to `UNKNOWN`, never `AVAILABLE`.** The existing selector assumes "unregistered = available"; the new contract does not.

## Core fields per source (must be filled or flagged)

| Source | Core fields |
|---|---|
| auth | user_id, src_host_id, dst_host_id, host_id |
| process | user_id, host_id, process_name |
| dns | src_host_id, host_id, dns_query |
| netflow | src_host_id, dst_host_id, host_id, dst_port, protocol |

`host_id` = the host where the event was recorded. The per-source mapping is defined in the Phase 2 parser and documented in `data-dictionary.md`.
