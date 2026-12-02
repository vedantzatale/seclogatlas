# Roadmap and Requirements Traceability

Source of requirements: `docs/reference/SecLog_Atlas_Project_Deliverables.pdf` (sponsor SRS: FR-01–FR-32, NFR-01–NFR-15) plus the research extension in `docs/reference/SecLog_Atlas_Project_Handoff_for_Claude.docx` (missing-evidence analysis and next-best-evidence selection).

All four work areas are built here, in dependency order, each to the same standard. The PDF's status columns and results are drafts, not achievements ([reference/STATUS_NOTE.md](reference/STATUS_NOTE.md)); only this roadmap and the build log record real progress.

| # | Milestone | Requirements | Status |
|---|---|---|---|
| 0 | Audit | — | ✅ done |
| 1 | Frozen contracts + fixture SCN-001 | NFR-10, FR-08 (partial) | ✅ done |
| 2 | Ingestion, storage, quality report, labels, LANL subset tool | FR-01–FR-08, NFR-09, NFR-12 | ✅ done |
| 3 | Detection: YAML config, rules R001–R008, leakage-safe features, Isolation Forest, validation-only threshold, model persistence + model card | FR-09–FR-17, FR-20, NFR-02–NFR-05, NFR-08 | ✅ done (FR-21 real-LANL run → M12) |
| 4 | Correlation baseline B2 + evaluation harness (synthetic demo generator, chronological campaign-aware split, B0/B1/B2, metrics, run manifest, CLI: train_detector / run_detection / run_baselines) | FR-18, FR-19, NFR-01, NFR-02 | ✅ done |
| 5 | Temporal entity-evidence graph + time-respecting path reconstruction + incident grouping | FR-22–FR-25 | next |
| 6 | Competing hypotheses, contradictions, evidence gaps with telemetry availability | FR-28, handoff §8, §10 | |
| 7 | Incident confidence, Platt/isotonic calibration, Brier/ECE/reliability, abstention | FR-26, FR-27, NFR-14 | |
| 8 | Evidence selection: query catalog, isolated executor with withheld pool, EIG selector, random/fixed baselines (replaces old `next_best_evidence` internals) | FR-30, handoff §11 | |
| 9 | Missingness experiments + full-system evaluation vs baselines + ablations | FR-32, handoff §15 | |
| 10 | FastAPI backend | FR-29, handoff §13 | |
| 11 | React investigation interface | FR-31, NFR-13 | |
| 12 | Real LANL subset run, performance measurement, final docs/report/demo | D-10, NFR-06, NFR-07, NFR-11, NFR-15 | needs dataset |

Test-case mapping (sponsor test plan): TC-01/02 → M2 · TC-03–TC-10, TC-13, TC-15 → M3 · TC-11, TC-12, TC-14 → M4 · TC-16 → M5 · TC-17 → M7 · TC-18 → M10/M11 · TC-19 → M12 · TC-20 → M9.
