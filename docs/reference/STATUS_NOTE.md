# How to read the reference documents

| Document | Use it for | Do NOT use it for |
|---|---|---|
| `SecLog_Atlas_Project_Deliverables.pdf` (v0.1 draft) | Requirements: FR-01–FR-32, NFR-01–NFR-15, test cases TC-01–TC-20; design targets such as rule thresholds R001–R007, feature list, Isolation Forest settings, split ratios | **Any status or result.** Its "Implemented", "Pass", "107 tests", B0/B1/B2 metrics, model-card numbers, defect log and timings describe work that had **not** been done when it was written (confirmed by the team, 2026-10-31). |
| `SecLog_Atlas_Project_Handoff_for_Claude.docx` | Research extension: missing-evidence analysis, competing hypotheses, next-best-evidence selection, evaluation protocol | — |
| `Project-Description.docx` | Original brief and evaluation weights | — |

The only source of truth for what exists is the code, the test suite (`python -m pytest -q`) and [../BUILD_LOG.md](../BUILD_LOG.md). Every result in the final report must come from a run recorded there.
