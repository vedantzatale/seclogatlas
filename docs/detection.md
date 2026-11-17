# Detection Engine (Milestone 3)

Code: `seclog_atlas/detection/`. Config: `configs/detection.yaml`. Tests: `seclog_atlas/detection/tests/`.
Requirements: FR-09–FR-17, FR-20, NFR-01–NFR-05, NFR-08.

## Flow

```
NormalizedEvent ──sanitize_events (FR-09)──► auth decisions (LogOff excluded)
        │                                         │
        │            training split only          ▼
        ├──► fit_rule_baseline ──► RuleBaseline ──► detect_rule_matches ──► rule DetectionSignals
        │                                                                  (R001–R005, R008 security;
        │                                                                   R006–R007 data quality)
        └──► extract_event_features / extract_entity_window_features ──► FeatureTable
                     │ training rows                    │ validation rows        │ test rows
                     ▼                                  ▼                        ▼
                fit_detector ──► score ──► select_threshold ──► set_threshold ──► anomaly_signals
```

## Rules

| Rule | Fires when (defaults) | Severity | Category | Cites |
|---|---|---|---|---|
| R001 | ≥ 5 failures, same user + destination, within 600 s | medium | security | the failures in the window |
| R002 | success after ≥ 3 consecutive failures (same user + destination) within 1800 s | high | security | the failures + the success |
| R003 | success to a host the user never used, once the user has ≥ 20 events of history | low | security | the success |
| R004 | user's events in 600 s ≥ max(30, ⌈2.0 × training max⌉) | low | security | events in the window |
| R005 | distinct hosts in 1800 s ≥ max(4, ⌈1.5 × training max⌉) | medium | security | first event per host |
| R006 | ≥ 30 % of ≥ 10 events in a source-hour have parse quality < 0.7 or missing core fields | info | data quality | the bad events (≤ 100) |
| R007 | a source is silent for > 3600 s | info | data quality | the events on both sides of the gap |
| R008 | one source host fails against ≥ 5 distinct accounts within 1800 s (password spray, CR-01) | medium | security | first failure per account |

- **One alert per burst.** After a rule fires for a key (user, user+host, or source host), it stays quiet while matching activity keeps arriving within the rule's window.
- **Counts use `multiplicity`**, so collapsed duplicate rows still count.
- **Baselines (R003–R005) are fitted on training data only.** History then grows online with events already seen, never with future ones.
- **R006/R007 are data-quality evidence.** They are excluded from security predictions and feed the evidence-gap layer later.
- **Hard negatives are tested:** 4 failures; failures spread beyond the window; a single typo; failures to different hosts; a high-volume backup account; a wide-baseline service account; 4 spray accounts; a mostly-good hour; LogOff events.

## Features

**Event level (16; 15 with `use_hour_of_day: false`)**, computed from history **before** the event is added:

| # | Feature | Notes |
|---|---|---|
| 1–4 | user events / failures / successes / failure ratio in window | weighted by multiplicity; ratio NaN with no history |
| 5–6 | user distinct destination hosts / actions in window | |
| 7–8 | destination's distinct users / failures in window | spray and guessing signal |
| 9 | log1p seconds since the user's previous event | NaN for a first event |
| 10–12 | user new; user–host pair new; source–destination pair new | novelty |
| 13 | share of the user's past events in this UTC hour | disable for LANL (relative clock) |
| 14–16 | is failure; parse quality; missing core fields | |

**Entity-window level (12):** per user per tumbling window: events, failures, successes, failure ratio, distinct source hosts / destination hosts / target users / auth types / logon types, max events per minute, mean inter-arrival, destination hosts new relative to *earlier* windows.

**Leakage guarantees (tested):** a prefix of the event stream yields exactly the first rows of the full stream, and shuffling the input yields identical features.

## Isolation Forest

| Item | Setting |
|---|---|
| Pipeline | `SimpleImputer(median)` → `IsolationForest(n_estimators=200, max_samples="auto", random_state=42, n_jobs=1)` |
| Fit | training rows only; callers may exclude known positives by row ID, so the detector never needs labels |
| Score | `raw_score = -score_samples(x) = 2^(-E[h(x)]/c(n))` ∈ (0, 1]; higher = more unusual. **Not a probability.** |
| Threshold | chosen on **validation** scores: `max_f1` (never splits tied scores) · `quantile` · `fixed` · `auto` = max_f1 if validation has positives, else quantile |
| Explanation | top-3 features by robust z = (x − training median) / (1.4826 · MAD, falling back to IQR/1.349, std, then 1). Descriptive, not causal. |
| Persistence | `iforest_model.joblib`; loading checks model version, feature names, feature version and unit, and raises `SchemaMismatchError` on any difference |
| Model card | `build_model_card` / `render_model_card` record data, training rows, threshold policy and limitations |

## Honest-score rules (NFR-05)

- A rule signal carries **no** numeric score.
- An anomaly signal is typed `uncalibrated_anomaly_score`, and its reason text says "Not a probability".
- Calibrated incident probabilities exist only in the confidence layer (Milestone 7), and only where labels permit.

## Known limits

- Authentication-based only, except R006/R007. LANL has no parent process IDs, so the handoff's parent-child process rule is not implemented.
- Thresholds are the sponsor design defaults. They have not been tuned on real data, and must not be tuned on test data.
- At equal timestamps, events are processed in `event_id` order. An event may see a same-second event that sorts earlier.
