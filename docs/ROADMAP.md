# Roadmap and Requirements Traceability

Source of requirements: `docs/reference/SecLog_Atlas_Project_Deliverables.pdf` (sponsor SRS: FR-01–FR-32, NFR-01–NFR-15) plus the research extension in `docs/reference/SecLog_Atlas_Project_Handoff_for_Claude.docx` (missing-evidence analysis and next-best-evidence selection).

All four work areas are built here, in dependency order, each to the same standard. The PDF's status columns and results are drafts, not achievements ([reference/STATUS_NOTE.md](reference/STATUS_NOTE.md)); only this roadmap and the build log record real progress.

| # | Milestone | Requirements | Status |
|---|---|---|---|
| 0 | Audit | — | ✅ done |
| 1 | Frozen contracts + fixture SCN-001 | NFR-10, FR-08 (partial) | ✅ done |
| 2 | Ingestion, storage, quality report, labels, LANL subset tool | FR-01–FR-08, NFR-09, NFR-12 | ✅ done |
| 3 | Detection: YAML config, rules R001–R008, leakage-safe features, Isolation Forest, validation-only threshold, model persistence + model card | FR-09–FR-17, FR-20, NFR-02–NFR-05, NFR-08 | ✅ done |
| 4 | Correlation baseline B2 + evaluation harness (synthetic demo generator, chronological campaign-aware split, B0/B1/B2, metrics, run manifest, CLI: train_detector / run_detection / run_baselines) | FR-18, FR-19, NFR-01, NFR-02 | ✅ done |
| 5 | **Real data at laptop scale**: streaming ingestion into a compact store, streaming detection and evaluation, processing profiles (laptop / scale), LANL day-8 and multi-day runs with measured throughput and memory, thresholds recalibrated on LANL | FR-21, D-10, NFR-06, NFR-07 | in progress |
| 6 | Temporal entity-evidence graph + time-respecting path reconstruction + incident grouping | FR-22–FR-25 | |
| 7 | Competing hypotheses, contradictions, evidence gaps with telemetry availability | FR-28, handoff §8, §10 | |
| 8 | Incident confidence, Platt/isotonic calibration, Brier/ECE/reliability, abstention | FR-26, FR-27, NFR-14 | |
| 9 | Evidence selection: query catalog, isolated executor with withheld pool, EIG selector, random/fixed baselines (replaces old `next_best_evidence` internals) | FR-30, handoff §11 | |
| 10 | Missingness experiments + full-system evaluation vs baselines + ablations | FR-32, handoff §15 | |
| 11 | FastAPI backend | FR-29, handoff §13 | |
| 12 | React investigation interface | FR-31, NFR-13 | |
| 13 | Final LANL evaluation (full auth file), demo script, final docs/report | NFR-11, NFR-15 | |

From Milestone 5 on, every milestone is run on both the synthetic demo and the LANL slice.

**Scale design.** The code is the same at every scale; only a processing profile changes (batch size, duplicate window, slice length, Isolation Forest training sample, worker count). The laptop profile (2 cores, 16 GB RAM) is what the demonstration uses. A bigger machine runs longer LANL windows with the same commands.

Test-case mapping (sponsor test plan): TC-01/02 → M2 · TC-03–TC-10, TC-13, TC-15 → M3 · TC-11, TC-12, TC-14 → M4 · TC-16 → M6 · TC-17 → M8 · TC-18 → M11/M12 · TC-19 → M5/M13 · TC-20 → M10.
