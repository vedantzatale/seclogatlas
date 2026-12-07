"""
Streamed B0/B1/B2 experiment over an EventStore (NFR-06, NFR-07, FR-21).

Same protocol and same numbers as `experiments.run_experiment`, but memory is
bounded by rule/feature windows and per-entity summaries instead of dataset
length, so it runs LANL-size data on a laptop:

1. Split: cut times are computed with SQL over the store (same campaign-aware
   rule as the in-memory split).
2. Pass 1 reads the training window once to fit the rule baseline.
3. Pass 2 reads everything once in canonical (time, event_id) order. Rules and
   features run as streaming engines. When the stream crosses the
   train|validation cut, the Isolation Forest is fitted on the training rows
   (a seeded reservoir sample when there are more than
   `profile.train_sample_max`). Validation rows are scored on arrival, the
   threshold is chosen at the validation|test cut, and test rows are scored in
   chunks.
4. Test-population results are numpy arrays; event IDs go to a file on disk.

Labels are used exactly as in the in-memory harness: campaigns for the split,
exclusion of known positives from training, validation threshold, metrics.
The detectors never see them.
"""

from __future__ import annotations

import random
import time
from collections import deque
from functools import partial
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Deque, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import numpy as np

from seclog_atlas.contracts import (
    CorrelationGroup,
    DetectionSignal,
    EvaluationLabel,
    NormalizedEvent,
    SourceType,
)
from seclog_atlas.detection import DetectionConfig, anomaly_signals, correlate_detections, select_threshold, set_threshold
from seclog_atlas.detection.anomaly_detector import (
    AnomalyDetector,
    fit_detector,
    rank_scores,
    source_threshold_policy,
)
from seclog_atlas.detection.signals import sort_signals
from seclog_atlas.detection.source_features import SourceFeatureExtractor
from seclog_atlas.detection.auth import sanitize_event
from seclog_atlas.detection.correlation import SEVERITY_RANK
from seclog_atlas.detection.features import EventFeatureExtractor
from seclog_atlas.detection.host_rules import HostRuleEngine
from seclog_atlas.detection.rules import AuthRuleEngine, GapRule, QualityRule, RuleBaseline, RuleBaselineFitter
from seclog_atlas.evaluation.labels import attack_events
from seclog_atlas.detection.cases import EntityContext, build_cases
from seclog_atlas.evaluation.metrics import binary_metrics, group_metrics, per_incident_detection, queue_metrics
from seclog_atlas.evaluation.population import SOURCE_CODE, in_population, metrics_by_source
from seclog_atlas.evaluation.splits import TimeCuts, campaign_time_cuts, campaigns_from_attacks
from seclog_atlas.utils.resources import peak_memory_mb

STREAM_BASELINES = {"B0": "Rules only", "B1": "Rules + Isolation Forest",
                    "B2": "Rules + Isolation Forest + time-window correlation",
                    "B3": "SecLog Atlas: cross-source cases + risk engine"}
MAX_WARNINGS_KEPT = 1000


@dataclass(frozen=True)
class StreamProfile:
    """Resource knobs. Results are identical across profiles unless train_sample_max is reached."""
    name: str = "laptop"
    train_sample_max: int = 1_000_000      # Isolation Forest training rows kept (reservoir sample beyond this)
    score_chunk: int = 50_000              # rows scored per Isolation Forest call
    progress_every: int = 1_000_000        # events between progress callbacks


PROFILES = {
    "laptop": StreamProfile("laptop"),
    "scale": StreamProfile("scale", train_sample_max=5_000_000, score_chunk=200_000, progress_every=5_000_000),
}


class StoreTimeline:
    """Timeline protocol (splits.Timeline) backed by SQL on the event store."""

    def __init__(self, store, dataset_id: str):
        self.store, self.dataset_id = store, dataset_id
        self._n = store.count_events(dataset_id)

    def __len__(self) -> int:
        return self._n

    def time_at(self, k: int) -> datetime:
        return self.store.event_time_at(self.dataset_id, k)

    def count_range(self, start: datetime, end: datetime, end_inclusive: bool) -> int:
        return self.store.count_time_range(self.dataset_id, start, end, end_inclusive)


def chronological_stream(events: Iterable[NormalizedEvent]) -> Iterator[NormalizedEvent]:
    """
    Turn a time-ordered stream into the canonical (event_time, event_id) order that
    the in-memory detectors use. Buffers only the events sharing one timestamp.
    """
    buffer: List[NormalizedEvent] = []
    current: Optional[datetime] = None
    for event in events:
        if event.event_time != current:
            if current is not None and event.event_time < current:
                raise ValueError("event stream is not time-ordered")
            if buffer:
                buffer.sort(key=lambda e: e.event_id)
                yield from buffer
            buffer, current = [event], event.event_time
        else:
            buffer.append(event)
    buffer.sort(key=lambda e: e.event_id)
    yield from buffer


class _Reservoir:
    """Seeded reservoir sample that keeps arrival order (identical to 'keep all' below capacity)."""

    def __init__(self, capacity: int, seed: int):
        self.capacity, self.rng = capacity, random.Random(seed)
        self.items: List[Tuple[int, str, List[float]]] = []
        self.seen = 0

    def add(self, row_id: str, row: List[float]) -> None:
        if len(self.items) < self.capacity:
            self.items.append((self.seen, row_id, row))
        else:
            j = self.rng.randrange(self.seen + 1)
            if j < self.capacity:
                self.items[j] = (self.seen, row_id, row)
        self.seen += 1

    def ordered(self) -> List[Tuple[int, str, List[float]]]:
        return sorted(self.items)


class _ModelTrack:
    """
    One Isolation Forest through the stream: reservoir-sampled training rows, validation
    scores for the threshold, chunked test scoring. Mirrors experiments.train_models /
    fit_source_detector exactly (an optional source model with no training or validation
    rows is skipped, as in memory).
    """

    def __init__(self, name: str, make_table: Callable, policy, profile: StreamProfile, seed: int,
                 required: bool = False):
        self.name, self.make_table, self.policy, self.required = name, make_table, policy, required
        self.chunk = profile.score_chunk
        self.sampler = _Reservoir(profile.train_sample_max, seed)
        self.train_positives = 0
        self.detector: Optional[AnomalyDetector] = None
        self.val_rows: List[List[float]] = []
        self.val_scores: List[np.ndarray] = []
        self.val_y: List[int] = []
        self.validation_rows = 0
        self.test_chunk: List[Tuple[int, NormalizedEvent, List[float]]] = []
        self.results: List[Tuple[np.ndarray, np.ndarray, np.ndarray]] = []   # (indices, rank, alert)

    def add(self, phase: str, idx: int, event: NormalizedEvent, row: List[float], is_attack: bool,
            config: DetectionConfig) -> Tuple[List[DetectionSignal], Dict[str, int]]:
        if phase == "train":
            if is_attack:
                self.train_positives += 1
            else:
                self.sampler.add(event.event_id, row)
        elif phase == "validation":
            if self.detector is not None:
                self.val_rows.append(row)
                self.val_y.append(int(is_attack))
                if len(self.val_rows) >= self.chunk:
                    self._flush_validation()
        elif self.detector is not None and idx >= 0:
            self.test_chunk.append((idx, event, row))
            if len(self.test_chunk) >= self.chunk:
                return self.flush_test(config)
        return [], {}

    def fit(self, config: DetectionConfig) -> None:
        kept = self.sampler.ordered()
        if not kept:
            if self.required:
                raise ValueError("No training rows left to fit the anomaly detector")
            return
        self.detector = fit_detector(self.make_table([k[1] for k in kept], [k[2] for k in kept]), config)
        self.detector.excluded_rows = self.train_positives

    def _flush_validation(self) -> None:
        if self.val_rows:
            self.val_scores.append(-self.detector.pipeline.score_samples(np.array(self.val_rows, dtype=float)))
            self.val_rows.clear()

    def choose_threshold(self) -> None:
        if self.detector is None:
            return
        self._flush_validation()
        self.validation_rows = len(self.val_y)
        if not self.val_y and not self.required:
            self.detector = None                     # in memory: no validation rows -> no model
            return
        all_val = np.concatenate(self.val_scores) if self.val_scores else np.empty(0)
        threshold, meta = select_threshold(all_val, self.val_y, self.policy)
        set_threshold(self.detector, threshold, meta)
        self.val_scores, self.val_y = [], []

    def flush_test(self, config: DetectionConfig) -> Tuple[List[DetectionSignal], Dict[str, int]]:
        if not self.test_chunk:
            return [], {}
        chunk, self.test_chunk = self.test_chunk, []
        table = self.make_table([e.event_id for _, e, _ in chunk], [row for _, _, row in chunk])
        raw = -self.detector.pipeline.score_samples(table.X)
        idxs = np.array([i for i, _, _ in chunk], dtype=np.int64)
        self.results.append((idxs, rank_scores(raw, self.detector.threshold), raw >= self.detector.threshold))
        by_id = {e.event_id: e for _, e, _ in chunk}
        return (anomaly_signals(self.detector, table, raw, by_id, config),
                {e.event_id: i for i, e, _ in chunk})


@dataclass
class StreamTrained:
    split: TimeCuts
    rule_baseline: RuleBaseline
    detector: AnomalyDetector
    validation_rows: int
    train_rows_seen: int
    train_rows_used: int
    sanitize_warnings: List[str]
    source_detectors: Dict[str, AnomalyDetector] = field(default_factory=dict)


@dataclass
class StreamExperimentResult:
    dataset_id: str
    label_completeness: str
    config: DetectionConfig
    trained: StreamTrained
    population_path: Path
    y: np.ndarray
    attacks_in_test: Dict[str, str]
    predictions: Dict[str, np.ndarray]
    scores: Dict[str, np.ndarray]
    metrics: Dict[str, Dict]
    groups: Dict[str, List[CorrelationGroup]]
    group_metrics: Dict[str, Dict]
    per_incident: Dict[str, Dict[str, int]]
    data_quality_signals: List[DetectionSignal]
    timings: Dict[str, float] = field(default_factory=dict)
    resources: Dict[str, object] = field(default_factory=dict)
    sources: np.ndarray = field(default_factory=lambda: np.empty(0, dtype=np.int8))
    metrics_by_source: Dict[str, Dict[str, Dict]] = field(default_factory=dict)
    signals: List[DetectionSignal] = field(default_factory=list)   # security detections fed to B2/B3

    def population_ids(self) -> Iterator[str]:
        with self.population_path.open(encoding="utf-8") as handle:
            for line in handle:
                yield line.rstrip("\n")


def run_streaming_experiment(
    store, dataset_id: str, labels: Sequence[EvaluationLabel], config: DetectionConfig, *,
    work_dir: Path | str, label_completeness: str = "unknown",
    fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3), profile: StreamProfile = PROFILES["laptop"],
    progress: Optional[Callable[[str, int], None]] = None,
) -> StreamExperimentResult:
    if store.dataset_status(dataset_id) != "complete":
        raise ValueError(f"Dataset {dataset_id} is not completely ingested (status "
                         f"{store.dataset_status(dataset_id)!r}); re-run ingestion")
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    timings: Dict[str, float] = {}
    t_start = time.perf_counter()

    attacks = attack_events(labels)
    campaigns = campaigns_from_attacks(attacks, store.event_times(attacks))
    cuts = campaign_time_cuts(StoreTimeline(store, dataset_id), campaigns, fractions)
    cut0, cut1 = cuts.cuts
    timings["split_s"] = round(time.perf_counter() - t_start, 3)
    excluded_actions = set(config.auth.exclude_actions)

    def is_decision(e: NormalizedEvent) -> bool:
        return e.source_type == SourceType.AUTH and e.event_action not in excluded_actions

    # ---- pass 1: rule baseline from the training window ------------------------------
    t = time.perf_counter()
    fitter = RuleBaselineFitter(config)
    n = 0
    for event in chronological_stream(store.iter_events(dataset_id, before=cut0)):
        event, _ = sanitize_event(event)
        fitter.add(event)                       # all sources: arrival gaps; auth decisions: user behaviour
        n += 1
        if progress and n % profile.progress_every == 0:
            progress("baseline", n)
    baseline = fitter.result()
    timings["baseline_pass_s"] = round(time.perf_counter() - t, 3)

    # ---- pass 2: detection, features, Isolation Forest ---------------------------------
    t = time.perf_counter()
    r = config.rules
    # oldest event a rule signal can cite, relative to the event that completes it
    horizon = max(r.R001.window_seconds, r.R002.window_seconds, r.R004.window_seconds,
                  r.R005.window_seconds, r.R008.window_seconds, r.R011.window_seconds,
                  r.R012.window_seconds) + 1
    engine = AuthRuleEngine(baseline, config)
    host_engine = HostRuleEngine(baseline.hosts, config)
    quality = QualityRule(config) if r.R006.enabled else None
    gaps = GapRule(config, baseline) if r.R007.enabled else None
    extractor = EventFeatureExtractor(config, baseline)
    source_extractor = SourceFeatureExtractor(config)
    seed = config.anomaly.random_state
    # one model track per Isolation Forest: authentication (required) + configured sources (optional)
    auth_track = _ModelTrack("auth", extractor.table, config.threshold, profile, seed, required=True)
    tracks: Dict[str, _ModelTrack] = {"auth": auth_track}
    for source in config.anomaly.sources:
        tracks[source] = _ModelTrack(source, partial(SourceFeatureExtractor.table, source),
                                     source_threshold_policy(config), profile, seed)

    pop_path = work / "population.txt"
    pop_file = pop_path.open("w", encoding="utf-8", newline="\n")
    pop_y: List[int] = []
    pop_src: List[int] = []
    attack_index: Dict[str, int] = {}
    recent: Dict[str, int] = {}
    recent_q: Deque[Tuple[float, str]] = deque()
    signal_index: Dict[str, Tuple[int, ...]] = {}
    rule_signals: List[DetectionSignal] = []
    anomaly_sigs: List[DetectionSignal] = []
    dq_signals: List[DetectionSignal] = []
    warnings: List[str] = []
    warning_count = 0
    phase = "train"
    events_seen = 0
    population = 0
    first_test_time: Optional[datetime] = None
    last_test_time: Optional[datetime] = None

    def keep_dq(signals: Iterable[DetectionSignal]) -> None:
        dq_signals.extend(s for s in signals if s.created_at >= cut1)

    def keep_rules(signals: Iterable[DetectionSignal]) -> None:
        for signal in signals:
            if signal.created_at >= cut1:
                rule_signals.append(signal)
                signal_index[signal.signal_id] = tuple(recent[e] for e in signal.event_ids if e in recent)

    def keep_anomalies(signals: Iterable[DetectionSignal], index_of: Dict[str, int]) -> None:
        for signal in signals:
            anomaly_sigs.append(signal)
            signal_index[signal.signal_id] = tuple(index_of[e] for e in signal.event_ids)

    for event in chronological_stream(store.iter_events(dataset_id)):
        event, warning = sanitize_event(event)
        if warning:
            warning_count += 1
            if len(warnings) < MAX_WARNINGS_KEPT:
                warnings.append(warning)
        events_seen += 1
        if progress and events_seen % profile.progress_every == 0:
            progress("detect", events_seen)
        when = event.event_time
        if phase == "train" and when >= cut0:
            for track in tracks.values():
                track.fit(config)
            phase = "validation"
        if phase == "validation" and when >= cut1:
            for track in tracks.values():
                track.choose_threshold()
            phase = "test"

        if quality is not None:
            keep_dq(quality.process(event))
        if gaps is not None:
            keep_dq(gaps.process(event))

        eid = event.event_id
        now = when.timestamp()
        idx = -1
        if phase == "test" and in_population(event, excluded_actions):
            # registered before any rule sees the event, so signals completed by it can cite it
            idx = population
            population += 1
            if first_test_time is None:
                first_test_time = when
            last_test_time = when
            pop_file.write(eid + "\n")
            pop_y.append(1 if eid in attacks else 0)
            pop_src.append(SOURCE_CODE[event.source_type])
            if eid in attacks:
                attack_index[eid] = idx
            recent[eid] = idx
            recent_q.append((now, eid))
            # held R009 candidates may be older than the horizon when they are released
            cutoff = min(now - horizon, host_engine.oldest_held_time)
            while recent_q and recent_q[0][0] < cutoff:
                recent.pop(recent_q.popleft()[1], None)

        keep_rules(host_engine.process(event))
        modelled = source_extractor.row(event)
        if modelled is not None and modelled[0] in tracks:
            keep_anomalies(*tracks[modelled[0]].add(phase, idx, event, modelled[1], eid in attacks, config))
        if not is_decision(event):
            continue

        row = extractor.row(event)
        keep_anomalies(*auth_track.add(phase, idx, event, row, eid in attacks, config))
        keep_rules(engine.process(event))

    if phase != "test":
        raise ValueError("The stream ended before the test split; nothing to evaluate")
    keep_rules(host_engine.finish())
    for track in tracks.values():
        keep_anomalies(*track.flush_test(config))
    pop_file.close()
    if quality is not None:
        keep_dq(quality.finish())
    timings["detect_pass_s"] = round(time.perf_counter() - t, 3)

    # ---- baselines (vectorised; same definitions as experiments.py) -------------------
    t = time.perf_counter()
    y = np.array(pop_y, dtype=np.int8)
    src = np.array(pop_src, dtype=np.int8)
    del pop_y, pop_src
    rank = np.zeros(population, dtype=float)              # 0 for rows no model scores
    model_alert = np.zeros(population, dtype=bool)
    for track in tracks.values():
        for idxs, chunk_rank, chunk_alert in track.results:
            rank[idxs] = chunk_rank
            model_alert[idxs] = chunk_alert
        track.results = []
    sev = np.zeros(population, dtype=np.int8)
    for signal in rule_signals:
        level = SEVERITY_RANK[signal.severity]
        for idx in signal_index[signal.signal_id]:
            if level > sev[idx]:
                sev[idx] = level
    cited = sev > 0
    predictions: Dict[str, np.ndarray] = {"B0": cited.astype(np.int8)}
    scores: Dict[str, np.ndarray] = {"B0": sev / 3}
    predictions["B1"] = (cited | model_alert).astype(np.int8)
    scores["B1"] = rank + cited.astype(float)
    groups = correlate_detections(rule_signals + sort_signals(anomaly_sigs), config)
    alerted = np.zeros(population, dtype=bool)
    for group in groups:
        if group.alert:
            for sid in group.signal_ids:
                alerted[list(signal_index[sid])] = True
    predictions["B2"] = alerted.astype(np.int8)
    scores["B2"] = alerted.astype(float) + scores["B1"] / 2.01

    cases = build_cases(rule_signals + sort_signals(anomaly_sigs), config,
                        EntityContext.from_baseline(baseline, config))
    case_risk = np.zeros(population, dtype=float)
    case_alerted = np.zeros(population, dtype=bool)
    for case in cases:
        idxs = sorted({i for sid in case.signal_ids for i in signal_index[sid]})
        if idxs:
            case_risk[idxs] = np.maximum(case_risk[idxs], case.risk_score)
            if case.alert:
                case_alerted[idxs] = True
    risk_threshold = config.cases.alert_min_risk
    with np.errstate(invalid="ignore", divide="ignore"):
        risk_rank = np.where(case_risk > 0, case_risk / (case_risk + risk_threshold), 0.0)
    predictions["B3"] = case_alerted.astype(np.int8)
    scores["B3"] = risk_rank + scores["B1"] / 100
    days = ((last_test_time - first_test_time).total_seconds() / 86_400
            if first_test_time is not None and last_test_time > first_test_time else None)

    attacks_in_test = {e: attacks[e] for e in attack_index}
    metrics = {name: binary_metrics(y, predictions[name], scores[name]) for name in STREAM_BASELINES}
    by_source = metrics_by_source(y, src, predictions, scores)
    per_incident = per_incident_detection(
        attacks_in_test, {name: {e: int(predictions[name][i]) for e, i in attack_index.items()}
                          for name in STREAM_BASELINES})
    timings["baselines_s"] = round(time.perf_counter() - t, 3)
    timings["total_s"] = round(time.perf_counter() - t_start, 3)

    sampler = auth_track.sampler
    trained = StreamTrained(split=cuts, rule_baseline=baseline, detector=auth_track.detector,
                            validation_rows=auth_track.validation_rows, train_rows_seen=sampler.seen,
                            train_rows_used=len(sampler.items), sanitize_warnings=warnings,
                            source_detectors={s: t.detector for s, t in tracks.items()
                                              if s != "auth" and t.detector is not None})
    resources = {"profile": profile.name, "events_streamed": events_seen,
                 "events_per_second_detect": round(events_seen / timings["detect_pass_s"])
                 if timings["detect_pass_s"] else None,
                 "peak_memory_mb": peak_memory_mb(), "sanitize_warnings_total": warning_count,
                 "train_rows_seen": sampler.seen, "train_rows_used": len(sampler.items),
                 "train_sampled": sampler.seen > len(sampler.items),
                 "models": {s: {"train_rows_seen": t.sampler.seen, "train_rows_used": len(t.sampler.items),
                                "fitted": t.detector is not None} for s, t in tracks.items()}}
    return StreamExperimentResult(
        dataset_id=dataset_id, label_completeness=label_completeness, config=config, trained=trained,
        population_path=pop_path, y=y, attacks_in_test=attacks_in_test, predictions=predictions, scores=scores,
        metrics=metrics, groups={"B2": groups, "B3": cases},
        group_metrics={"B2": group_metrics(groups, attacks_in_test),
                       "B3": queue_metrics(cases, attacks_in_test, days)},
        per_incident=per_incident, data_quality_signals=dq_signals, timings=timings, resources=resources,
        sources=src, metrics_by_source=by_source, signals=sort_signals(rule_signals + anomaly_sigs),
    )


__all__ = ["PROFILES", "StreamExperimentResult", "StreamProfile", "chronological_stream",
           "run_streaming_experiment"]
