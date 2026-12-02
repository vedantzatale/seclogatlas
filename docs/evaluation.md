# Evaluation Protocol and Baseline Results (Milestone 4)

Code: `seclog_atlas/evaluation/` (splits, metrics, experiments), `seclog_atlas/detection/correlation.py`, `seclog_atlas/synthetic/demo.py`. Requirements: FR-18, FR-19, NFR-01, NFR-02; test cases TC-09, TC-11, TC-12, TC-14, TC-15.

## Protocol

| Step | Rule |
|---|---|
| Split | Chronological 50 / 20 / 30 by event count. A boundary inside an attack campaign moves to the campaign's nearer edge, so **no campaign spans two splits**; same-timestamp events stay together. LANL red-team events (no incident ID) are grouped into campaigns by gaps of more than 1 h. |
| Rule baseline | Fitted on **train** events only; history then grows online. |
| Isolation Forest | Fitted on **train** rows with known (labelled) positives removed. |
| Threshold | `max_f1` on **validation** labels (`quantile` if validation has no positives). |
| Population | **Test-split authentication decisions** (LogOff excluded). Every baseline predicts for exactly this list. |
| Labels | Used only for the split, dropping known training positives, the validation threshold and metrics. Baselines receive a context object with **no labels**. |
| Metrics | Precision, recall, F1, PR-AUC (average precision), FPR, plus confusion counts. A metric that cannot be computed is `null`, with the reason under `undefined`. B2 also reports group precision and incident recall. |
| Partial labels (LANL) | Summary adds a caveat: unlabelled events count as negatives, so precision is a lower bound. |
| Reproducibility | Fixed seeds, single-threaded model, deterministic `created_at`. `summary.json`, `predictions.csv`, `metrics_*.json` and `groups_*.jsonl` are byte-identical across reruns (tested). `run_manifest.json` adds versions, config, git commit and timings. |

## Baselines

| ID | Predicted positive when | Ranking score (PR-AUC) |
|---|---|---|
| B0 | cited by any security rule signal | highest citing rule severity / 3 |
| B1 | B0, or Isolation Forest score ≥ validation threshold | IF score + 1 if rule-cited |
| B2 | cited by a signal in an **alerting** correlation group (≥ 2 detections sharing a user/host within 1 h, span ≤ 6 h, or any high-severity detection) | 1 if alerted + B1 score / 2.01 |

New strategies join the same comparison via `register_baseline(name, description, fn)` (FR-32).

## Synthetic demo dataset (`seed 7`)

12,705 auth rows over 10 days (60 users, 20 servers): 3 malformed rows, duplicate rows, a `?`-placeholder hour, one telemetry outage, a nightly backup burst (hard negative for R004/R005), hourly monitoring, typos, and legitimate new-server visits (hard negative for R003). 78 labelled attack rows in 6 incidents:

| Incident | Kind | Split |
|---|---|---|
| INC-001 | brute force → success → lateral movement to 4 new servers | train |
| INC-002 | password spray (15 accounts) | validation |
| INC-003 | low-and-slow guessing (9 failures ~30 min apart) | validation |
| INC-004 | brute force → lateral | test |
| INC-005 | low-and-slow | test |
| INC-006 | password spray | test |

**Pilot adjustment (disclosed):** in the first pilot run, INC-002 was on day 3 (train), so the validation split held only the low-and-slow incident. The max-F1 threshold chosen on that one hard incident was very low (validation F1 0.078) and produced 223 false positives in test. INC-002 was moved to day 7 so that validation contains two attack types. The test incidents were not changed.

## Results — synthetic data only, not real-world performance

`python scripts/run_baselines.py --manifest data/demo/dataset_manifest.json --out outputs/baselines` (2026-12-02). Test population 3,547 events, 39 attack events (prevalence 1.10 %). Threshold 0.6709 (max-F1 on validation: validation F1 0.526).

| Baseline | Precision | Recall | F1 | PR-AUC | FPR | Alerts | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B0 rules | 0.556 | 0.513 | 0.533 | 0.473 | 0.0046 | 36 | 20 | 16 | 19 |
| B1 rules + IF | 0.553 | 0.667 | 0.605 | 0.622 | 0.0060 | 47 | 26 | 21 | 13 |
| B2 correlation | 0.833 | 0.641 | 0.725 | 0.682 | 0.0014 | 30 | 25 | 5 | 14 |

| Incident (test) | B0 | B1 | B2 |
|---|---|---|---|
| INC-004 brute force → lateral | 13/13 | 13/13 | 13/13 |
| INC-005 low-and-slow | 1/10 | 1/10 | 0/10 |
| INC-006 password spray | 6/16 | 12/16 | 12/16 |

B2 groups: 4 alerting, 2 containing attack events (group precision 0.5); incident recall 2/3.

**Reading:**
- Rules catch the noisy brute force completely.
- Rules catch the spray only partly: R008 cites the first five accounts, then one alert covers the rest of the burst.
- Isolation Forest adds most of the remaining spray events.
- Correlation removes most isolated false positives (16 → 5 compared with B0).
- **Low-and-slow guessing is essentially missed by every baseline.** It produces no burst and no shared-entity cluster.
- Most benign false alarms come from R003 (legitimate first visits to a server).

These are the conventional baselines that the graph, hypothesis and confidence components must be compared against. With three hand-designed test incidents, the numbers mainly verify the implementation; they are not evidence of real-world detection quality.
