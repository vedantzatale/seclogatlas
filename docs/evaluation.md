# Evaluation Protocol and Baseline Results (Milestone 4)

Code: `seclog_atlas/evaluation/` (splits, metrics, experiments), `seclog_atlas/detection/correlation.py`, `seclog_atlas/synthetic/demo.py`. Requirements: FR-18, FR-19, NFR-01, NFR-02; test cases TC-09, TC-11, TC-12, TC-14, TC-15.

## Protocol

| Step | Rule |
|---|---|
| Split | Chronological 50 / 20 / 30 by event count. A boundary inside an attack campaign moves to the campaign's nearer edge, so **no campaign spans two splits**; same-timestamp events stay together. LANL red-team events (no incident ID) are grouped into campaigns by gaps of more than 1 h. |
| Rule baseline | Fitted on **train** events only; history then grows online. |
| Isolation Forest | Fitted on **train** rows with known (labelled) positives removed. |
| Threshold | `max_f1` on **validation** labels (`quantile` if validation has no positives). |
| Population | Every baseline predicts for exactly the same list. M4–M5: **test-split authentication decisions** (LogOff excluded). Since M6: **test events on all sources**: auth decisions, process starts, flows and DNS lookups. Metrics are reported overall and per source. |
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

## Milestone 6 step 1 — four sources, device-behaviour rules R009–R012 (synthetic)

**What changed:**
- The demo now has process, flow and DNS files next to auth, generated from a separate RNG, so `auth.txt` is byte-identical.
- Each incident adds cross-source evidence:
  - reconnaissance (12–16 new DNS names in 15 min)
  - DNS lookups of the hosts it reaches
  - a rare tool process on each compromised host
  - SMB flows
  - an outbound transfer of 50–150 MB to the attacker host
- New hard negatives:
  - a software rollout of P900 on every workstation on day 6
  - nightly backup flows of 200–800 MB from every server
  - an IT inventory host that resolves 15 workstation names every morning
- **The population is now every test event on every source** (`seclog_atlas/evaluation/population.py`):
  - auth decisions (LogOff excluded)
  - process starts
  - flows
  - DNS lookups
- Metrics are reported overall and per source (`metrics_by_source` in `summary.json`).
- The Isolation Forest still scores auth decisions only. Events from other sources have an anomaly score of 0 and are predicted positive only when a rule cites them. Per-source anomaly models are the next step.

**Run:** `python scripts/run_baselines.py --manifest data/demo/dataset_manifest.json --out outputs/baselines` (2026-12-07).
- Test population: 6,598 events, 111 of them attack events (prevalence 1.68 %).
- Population by source: auth 3,517 / 39 positives; process 789 / 7; flows 1,705 / 10; DNS 587 / 55.
- Threshold: 0.6457 (max-F1 on validation; validation F1 0.310).

| Baseline (all sources) | Precision | Recall | F1 | PR-AUC | FPR | Alerts | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B0 rules | 0.763 | 0.523 | 0.620 | 0.449 | 0.0028 | 76 | 58 | 18 | 53 |
| B1 rules + IF | 0.435 | 0.577 | 0.496 | 0.503 | 0.0128 | 147 | 64 | 83 | 47 |
| B2 correlation | 0.529 | 0.577 | 0.552 | 0.535 | 0.0088 | 121 | 64 | 57 | 47 |

| Source | B0 P / R / F1 | B1 F1 | B2 F1 |
|---|---|---|---|
| auth | 0.556 / 0.513 / 0.533 | 0.356 | 0.433 |
| process | 1.000 / 0.286 / 0.444 | 0.444 | 0.444 |
| flows | 0.750 / 0.600 / 0.667 | 0.667 | 0.667 |
| DNS | 1.000 / 0.545 / 0.706 | 0.706 | 0.706 |

| Incident (test) | B0 | B1 | B2 |
|---|---|---|---|
| INC-004 brute force → lateral | 25/45 | 25/45 | 25/45 |
| INC-005 low-and-slow | 14/30 | 14/30 | 14/30 |
| INC-006 password spray | 19/36 | 25/36 | 25/36 |

B2 groups: 15 alerting, 3 containing attack events (group precision 0.2); incident recall **3/3** (was 2/3).

**Reading:**
- **Low-and-slow guessing (INC-005) is now detected.** The auth rules alone missed it. The attacker's reconnaissance (R012), the tool process (R009), its SMB connection from an unknown device (R010) and the exfiltration transfer (R011) all fire.
- The new rules are precise on their own sources: DNS 30/30, process 2/2, flows 6/8.
- Their event-level recall is limited by design:
  - R009 flags a process the first time it appears on a host, not its repeats.
  - R012 cites the first 10 new names of a burst, not the rest.
- None of the hard negatives fires: the rollout, the backups and the inventory host.
- **The Isolation Forest on auth got worse (B1 auth F1 0.605 → 0.356).**
  - The new events moved the split cuts, so validation now contains different auth rows.
  - The max-F1 threshold chosen there (0.646, validation F1 only 0.31) lets in 83 false positives.
  - This exposes how fragile a threshold picked on a small validation set is. The auth anomaly features (per-user profiles, sequence statistics, peer groups) are the next step and are aimed at exactly this.

## Milestone 6 step 2 — behavioural-baseline features for the Isolation Forest (synthetic)

There are five new event features (`m6-features-2.0.0`, 21 in total):

| Feature | What it captures |
|---|---|
| `user_dst_rarity` | How rare this destination is in the user's own history |
| `user_seq_surprisal` | Surprisal of the user's hop from their previous destination to this one (smoothed Markov model; counts in a fixed-memory count-min sketch) |
| `user_consecutive_failures` | Failures since the user's last success; low-and-slow guessing spans many windows |
| `peer_dst_share` | Share of the user's peer group that used this destination before |
| `dst_popularity` | How many distinct users used this destination before |

Peer groups come from k-means on TF-IDF-weighted user × host access vectors, fitted on training only. They are stored in the rule baseline.

Same command and split as step 1. Threshold 0.6645 (validation F1 **0.558**, was 0.310).

| Baseline | All sources P / R / F1 / PR-AUC | Auth only P / R / F1 / PR-AUC |
|---|---|---|
| B0 rules | 0.763 / 0.523 / 0.620 / 0.449 | 0.556 / 0.513 / 0.533 / 0.473 |
| B1 rules + IF | 0.703 / 0.577 / **0.634** / 0.516 | 0.510 / 0.667 / **0.578** / 0.632 |
| B2 correlation | 0.818 / 0.486 / 0.610 / 0.542 | 0.722 / 0.667 / **0.693** / 0.669 |

| Incident (test) | B0 | B1 | B2 |
|---|---|---|---|
| INC-004 brute force → lateral | 25/45 | 25/45 | 25/45 |
| INC-005 low-and-slow | 14/30 | 14/30 | 4/30 |
| INC-006 password spray | 19/36 | 25/36 | 25/36 |

B2 groups: 8 alerting, 3 containing attack events (group precision 0.375, was 0.2). Incident recall 3/3.

**Reading:**
- On auth, the behavioural features roughly halve the Isolation Forest's false positives: B1 auth alerts fall from 107 to 51, and F1 rises from 0.356 to 0.578.
- The validation threshold is now chosen from a much better-separated validation set.
- B2 still catches INC-005, but only 4 of its 30 events. Its evidence is spread over hosts and sources in a way the conventional time-window correlator does not join. That is the job of the cross-source correlation and risk engine (Milestone 7).

## Milestone 6 step 3 — anomaly scoring on every source (synthetic)

There is now one Isolation Forest per source: auth, process starts, flows and DNS. Features are in `detection/source_features.py` (leakage-safe and online):

| Source | Features |
|---|---|
| Process | How rare the process is on this host and for this user, fleet prevalence, new processes and starts on the host in the window |
| Flows | Pair and port rarity for the source host, destination popularity, log bytes / packets / duration / bytes-per-packet, new destinations and bytes in the window, admin port |
| DNS | Name rarity for this host, name popularity, new names and lookups in the window |

How decisions and thresholds work:
- Each model's threshold is picked on its own validation rows:
  - max-F1 when that source has labelled positives
  - otherwise the 99.9 % quantile (`anomaly.unlabelled_source_quantile`). This matters for LANL, where only auth is labelled.
- Alert decisions compare each raw score with its own model's threshold.
- For ranking (PR-AUC), scores are mapped monotonically so that every model's threshold sits at 0.5. Rankings within one source are unchanged.

Same command and split. Per-source thresholds:

| Model | Threshold | Validation F1 | Validation positives |
|---|---|---|---|
| auth | 0.664 | 0.558 | 26 |
| process | 0.662 | 0.667 | 2 |
| flows | 0.687 | 0.400 | 4 |
| DNS | 0.691 | 0.776 | 29 |

| Baseline | All sources P / R / F1 / PR-AUC | FPR | Alerts |
|---|---|---|---|
| B0 rules | 0.763 / 0.523 / 0.620 / 0.449 | 0.0028 | 76 |
| B1 rules + IF (4 models) | 0.711 / 0.775 / **0.741** / **0.774** | 0.0050 | 121 |
| B2 correlation | 0.811 / 0.775 / **0.793** / **0.803** | 0.0031 | 106 |

| Source | B1 P / R / F1 | B2 F1 |
|---|---|---|
| auth | 0.510 / 0.667 / 0.578 | 0.684 |
| process | 1.000 / 0.571 / 0.727 | 0.727 |
| flows | 0.545 / 0.600 / 0.571 | 0.600 |
| DNS | 0.909 / 0.909 / 0.909 | 0.909 |

| Incident (test) | B0 | B1 | B2 |
|---|---|---|---|
| INC-004 brute force → lateral | 25/45 | 35/45 | 35/45 |
| INC-005 low-and-slow | 14/30 | 20/30 | 20/30 |
| INC-006 password spray | 19/36 | 31/36 | 31/36 |

B2 groups: 12 alerting, 4 containing attack events (group precision 0.333); incident recall 3/3.

**Reading:**
- Anomaly scoring on process and DNS finds what the first-occurrence rules skip by design: tool runs on further hosts, and the rest of a reconnaissance burst. DNS recall goes from 0.545 to 0.909.
- The flow model adds 3 false positives and no true positives on top of R010/R011. Flows are the hardest source here: there are only 4 validation positives to pick its threshold.
- Highest overall so far: **B2 F1 0.793, PR-AUC 0.803**, on synthetic data. These numbers verify the implementation; they are not real-world performance.

## Milestone 7 step 1 — B3: cross-source cases + risk engine (synthetic)

**B3 is the SecLog Atlas system itself** (`detection/cases.py`).

How cases are built:
- Security detections from all sources and all models join a **case** when they share a user or host within 4 h.
- Cases that a new detection links are **merged**, so a chain such as attacker → target → further servers stays one case.
- A case spans at most 24 h.
- Hub hosts and users never link cases. These come from the training baseline: hosts used by ≥ max(50, 5 %) of users, and users active on ≥ max(50, 5 %) of hosts.

How a case is scored: **risk = evidence × diversity × context**.
- *Evidence:* the strongest detection per detector, with repeats discounted.
- *Diversity:* +0.5 per extra anomaly type, +0.25 per extra source.
- *Context:* ×1.5 if a critical asset is involved, ×1.5 if a device never seen in training is involved.
- A case alerts at risk ≥ 6.0. All cases are ranked into the alert queue.
- Event-level score: the case's risk mapped so 6.0 sits at 0.5, plus B1/100 as a tie-break.

| Baseline | Precision | Recall | F1 | PR-AUC | FPR | Alerts (events) |
|---|---|---|---|---|---|---|
| B0 | 0.763 | 0.523 | 0.620 | 0.449 | 0.0028 | 76 |
| B1 | 0.711 | 0.775 | 0.741 | 0.774 | 0.0050 | 121 |
| B2 | 0.811 | 0.775 | 0.793 | **0.803** | 0.0031 | 106 |
| **B3** | **0.827** | 0.775 | **0.800** | 0.773 | 0.0028 | 104 |

**Analyst workload (what the risk engine is for):**

| | Units to triage in the test period (2.4 days) |
|---|---|
| B1 | 121 alerted events |
| B2 | 12 alerting groups (4 with attack events) |
| **B3** | **2 alerting cases (0.83 per day), both attacks, covering all 3 incidents; the top-ranked case is an attack** |

- The queue separates cleanly. The attack cases have risk 280 and 162. The highest benign case has 3.8 (one anomaly type, one source).
- **Limitation found:** INC-004 and INC-005 are separate incidents on the same day against the same server, 3.5 h apart. B3 merged them into one case because they fall within the 4 h link gap.
  - The gap was set before this run. I am not changing it after seeing test data.
  - Whether to shorten it will be decided on validation (LANL).
- B3's PR-AUC (0.773) is below B2's. Every event in a high-risk case gets the same high score, including the few benign events merged into it. Ranking *cases* is the job B3 does well (first attack at rank 1). Ranking single events is not.

## Milestone 9 — Supervised classification on CIC-IDS2017 (real, fully labelled)

**Dataset:** CIC-IDS2017 "MachineLearningCVE" (Canadian Institute for Cybersecurity, UNB). It has 8 capture sessions and 78 flow features per row.

**Cleaning:**

| Step | Rows |
|---|---|
| Rows read | 2,830,743 |
| Dropped: missing or infinite values | 2,867 |
| Dropped: **exact duplicates (12 %)**, removed *before* splitting so no flow appears in both train and test | 329,896 |
| **Used** | **2,497,980** |
| Identical features but different labels (kept, so no label is chosen by guessing) | 1,436 |

- Features: 69 used (9 were constant in training).
- Labels: the 15 raw labels are grouped into 9 families.

**Protocol:**
- Stratified 60/20/20 split (seed 42).
- Model: histogram gradient boosting.
- Imbalance handling: balanced class weights vs none, chosen on **validation** macro-F1. Validation scores: 0.908 vs 0.725.

| Test (499,596 flows) | Unweighted (ablation) | **Balanced weights (chosen)** |
|---|---|---|
| Macro-F1 | 0.728 | **0.885** |
| Recall: bot / infiltration / Heartbleed | 0.73 / 0.00 / 0.00 | **0.97 / 0.43 / 1.00** |

**Attack vs benign (chosen model):**

| Precision | Recall | FPR | PR-AUC | False alarms | Missed attacks |
|---|---|---|---|---|---|
| 0.991 | **0.9996** | **0.0018** | **0.999** | 732 | 35 |

**Per family (test):**

| Family | Precision | Recall | F1 | Test flows |
|---|---|---|---|---|
| DoS | 0.992 | 1.000 | 0.996 | 38,746 |
| DDoS | 1.000 | 1.000 | 1.000 | 25,603 |
| Port scan | 0.989 | 1.000 | 0.994 | 18,139 |
| Brute force | 0.998 | 1.000 | 0.999 | 1,830 |
| Web attack | 0.979 | 0.984 | 0.981 | 428 |
| Bot | 0.652 | 0.969 | 0.779 | 390 |
| Infiltration | 0.75 | 0.43 | 0.55 | 7 |
| Heartbleed | 0.5 | 1.0 | 0.67 | 2 |

How to read these numbers:
- **Class weighting is what makes the rare families detectable.** Without it, infiltration and Heartbleed are never predicted.
- **The cost of weighting is precision on Bot (0.65).** 202 benign flows are labelled Bot. Balanced weights trade false alarms for recall on rare classes.
- **Infiltration (36 flows in the whole dataset) and Heartbleed (11) are too rare** for reliable per-class figures. With 7 and 2 test flows, a single flow moves recall by 14–50 points.
- **The split is stratified and random,** so every attack family appears in training. This measures *recognition of known attack families*. The unsupervised detectors on LANL answer the other question: *novel* behaviour without labels.
- **Resources:** load 63 s; training 48 s (unweighted) and 148 s (weighted); peak memory 6.9 GB for 2.5 M rows.

## Milestone 11: LANL days 11–13, full runs (real data, partial labels)

**Data:**
- Window: 99,396,481 events; split by event count into train 47.5 M, validation 22.1 M and test 29.8 M.
- Test population: 21,429,492 events (auth 9.5 M, process 5.7 M, flows 6.1 M, DNS 63 k).
- Labelled positives in test: **75 red-team authentication events** in 2 campaigns (prevalence 0.0003 %).
- Labels cover auth only. Unlabelled events count as negatives, so **precision is a lower bound**.

**Two runs.**
- **Run 1:** the configuration calibrated on validation rule detections.
- **Run 2:** after run 1 revealed a giant merged case, two structural changes:
  - model detections no longer link cases;
  - the auth Isolation Forest threshold uses the 99.9 % quantile, because validation max-F1 was 0.0002 and the labels cannot set it.

  These changes were made after seeing run 1's test output, which is disclosed here. No value was fitted to test metrics.

| | Run 1: red-team caught | Run 1: FPR | Run 2: red-team caught | Run 2: FPR | Run 2: alerts |
|---|---|---|---|---|---|
| B0 rules | 18/75 | 0.9 % | 18/75 | 0.9 % | 199 k events |
| B1 + Isolation Forest | 33/75 | 2.3 % | 18/75 | 1.1 % | 236 k events |
| B2 + time-window correlation | 33/75 | 2.3 % | 17/75 | 1.1 % | 709 groups |
| B3 SecLog Atlas | 33/75 | 1.8 % | 8/75 | **0.3 %** | **42 cases (56/day)** |

| Alert queue (B3) | Run 1 | Run 2 |
|---|---|---|
| Alerting cases | 25 (33/day) | 42 (56/day) |
| Largest case (detections) | 317,779 | 17,593 |
| Alerting cases with red-team events | 1, the merged case | 1, the merged case |
| Resources | 5.2 h, 11.8 GB peak, 6,590 events/s | 5.1 h, 11.6 GB peak, 6,901 events/s |

**Reading:**
- **The red-team campaign is detected** (incident recall 1.0 in both runs), but only inside one large merged case ranked first. The rule-based case linking still chains activity across shared hosts on a busy real network. Run 2 shrank that case 18× but did not remove it.
- **B3 cuts the false-positive rate** to 0.3 %, versus 0.9–1.1 % for the per-event baselines. That is 69,533 alerted events reduced to 42 cases a day.
- The other 41 alerting cases are compact (24–80 detections, 2–3 sources, 4–7 detectors) and contain no *labelled* attacks. With auth-only labels, whether any are real cannot be measured.
- Lower event recall in run 2 (B1 33 → 18) is the cost of the stricter auth threshold: 487 k alerted events fell to 236 k.
- **What would fix the merging:** splitting large cases by graph density, or limiting how many distinct hosts a case may absorb per hour. This is future work and was not tried on test data.
