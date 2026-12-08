"""
Baseline experiments B0/B1/B2 on one leakage-safe split (FR-19, NFR-01, NFR-02).

| Baseline | Event predicted positive when                         | Ranking score (for PR-AUC)                 |
|----------|--------------------------------------------------------|--------------------------------------------|
| B0       | cited by any security rule signal                      | highest citing rule severity (0-3) / 3     |
| B1       | B0, or Isolation Forest score >= validation threshold  | IF score + 1 if rule-cited                  |
| B2       | cited by a signal in an alerting correlation group     | 1 if in an alerting group + B1 score / 2.01 |

Labels are used only to (a) define campaigns for the split, (b) drop known
positives from Isolation Forest training rows, (c) pick the threshold on the
validation split, and (d) compute metrics. Baselines receive a context with no
labels at all, so test labels cannot influence predictions (label-flip test).
"""

from __future__ import annotations

import csv
import json
import platform
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import numpy as np
import sklearn

from seclog_atlas.contracts import (
    SCHEMA_VERSION,
    AlertCase,
    CorrelationGroup,
    DetectionSignal,
    EvaluationLabel,
    NormalizedEvent,
    SignalCategory,
)
from seclog_atlas.detection import (
    AnomalyDetector,
    DetectionConfig,
    FeatureTable,
    RuleBaseline,
    anomaly_signals,
    correlate_detections,
    detect_rule_matches,
    extract_event_features,
    fit_detector,
    fit_rule_baseline,
    sanitize_events,
    score,
    select_threshold,
    set_threshold,
)
from seclog_atlas.detection.anomaly_detector import MODEL_VERSION, rank_scores, source_threshold_policy
from seclog_atlas.detection.cases import CASES_VERSION, EntityContext, build_cases, risk_rank_score
from seclog_atlas.detection.signals import sort_signals
from seclog_atlas.detection.source_features import SOURCE_FEATURE_VERSION, extract_source_features
from seclog_atlas.detection.correlation import CORRELATOR_VERSION, SEVERITY_RANK
from seclog_atlas.detection.features import FEATURE_VERSION
from seclog_atlas.detection.rules import RULES_VERSION
from seclog_atlas.evaluation.labels import attack_events, load_dataset_labels
from seclog_atlas.detection.auth import chronological
from seclog_atlas.evaluation.metrics import binary_metrics, group_metrics, per_incident_detection, queue_metrics
from seclog_atlas.evaluation.population import (
    POPULATION_DESCRIPTION,
    SOURCE_CODE,
    in_population,
    metrics_by_source,
    population_counts,
)
from seclog_atlas.evaluation.splits import Split, chronological_campaign_split
from seclog_atlas.ingestion import DatasetManifest, IngestionResult, ingest_dataset

HARNESS_VERSION = "m4-baselines-1.0.0"


# ---- dataset loading ------------------------------------------------------------

def load_dataset(manifest_path: Path | str) -> Tuple[DatasetManifest, IngestionResult, List[EvaluationLabel]]:
    """Ingest in memory with a deterministic ingest_time (the manifest anchor) and load protected labels."""
    manifest = DatasetManifest.load(manifest_path)
    ingest_time = manifest.time_anchor_utc or datetime(1970, 1, 1, tzinfo=timezone.utc)
    result = ingest_dataset(manifest, ingest_time)
    labels = load_dataset_labels(manifest, result.events, result.raw_references)
    return manifest, result, labels


# ---- training (shared by the train CLI and the experiment) ------------------------

@dataclass
class TrainedModels:
    split: Split
    rule_baseline: RuleBaseline
    detector: AnomalyDetector                     # authentication model
    features: FeatureTable
    validation_rows: int
    sanitize_warnings: List[str]
    source_detectors: Dict[str, AnomalyDetector] = field(default_factory=dict)   # process / netflow / dns
    source_features: Dict[str, FeatureTable] = field(default_factory=dict)


def fit_source_detector(train: FeatureTable, validation: FeatureTable, attacks: Mapping[str, str],
                        config: DetectionConfig) -> Optional[AnomalyDetector]:
    """Fit one per-source model on training rows and pick its threshold on validation; None if either is empty."""
    positives = {r for r in train.row_ids if r in attacks}
    if len(train) - len(positives) == 0 or len(validation) == 0:
        return None
    detector = fit_detector(train, config, exclude_row_ids=positives)
    y_val = [1 if r in attacks else 0 for r in validation.row_ids]
    threshold, meta = select_threshold(score(detector, validation), y_val, source_threshold_policy(config))
    return set_threshold(detector, threshold, meta)


def train_models(
    events: Sequence[NormalizedEvent], attacks: Mapping[str, str], config: DetectionConfig,
    fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3),
) -> TrainedModels:
    clean, warnings = sanitize_events(events)
    split = chronological_campaign_split(clean, attacks, fractions)
    train_ids, val_ids = split.ids("train"), split.ids("validation")
    baseline = fit_rule_baseline([e for e in clean if e.event_id in train_ids], config)
    table = extract_event_features(clean, config, baseline)
    train_table, val_table = table.subset(train_ids), table.subset(val_ids)
    known_positives = {r for r in train_table.row_ids if r in attacks}
    detector = fit_detector(train_table, config, exclude_row_ids=known_positives)
    val_scores = score(detector, val_table)
    y_val = [1 if r in attacks else 0 for r in val_table.row_ids]
    threshold, meta = select_threshold(val_scores, y_val, config.threshold)
    set_threshold(detector, threshold, meta)
    source_tables = extract_source_features(clean, config)
    source_detectors: Dict[str, AnomalyDetector] = {}
    for source in config.anomaly.sources:
        if source in source_tables:
            t = source_tables[source]
            fitted = fit_source_detector(t.subset(train_ids), t.subset(val_ids), attacks, config)
            if fitted is not None:
                source_detectors[source] = fitted
    return TrainedModels(split, baseline, detector, table, len(val_table), warnings,
                         source_detectors=source_detectors, source_features=source_tables)


# ---- baselines ----------------------------------------------------------------------

@dataclass
class BaselineContext:
    """Everything a baseline may use. Deliberately contains no labels."""
    config: DetectionConfig
    population: List[str]                         # test event IDs (population.in_population), canonical order
    events_by_id: Dict[str, NormalizedEvent]
    rule_signals: List[DetectionSignal]           # security rule signals citing >= 1 test event
    anomaly_rank: Dict[str, float]                # per-model score mapped so its threshold is 0.5 (ranking only)
    anomaly_alert: Set[str]                       # rows whose raw score >= their own model's threshold
    anomaly_signals: List[DetectionSignal]        # IF signals for those rows (all models)
    entity_context: EntityContext = field(default_factory=EntityContext)   # hubs/assets from training


BaselineOutput = Tuple[Dict[str, int], Dict[str, float], Optional[List[CorrelationGroup]]]
BaselineFn = Callable[[BaselineContext], BaselineOutput]
_REGISTRY: Dict[str, Tuple[str, BaselineFn]] = {}


def register_baseline(name: str, description: str, fn: BaselineFn) -> None:
    """Add a strategy to the comparison (FR-32: the full system registers itself here)."""
    _REGISTRY[name] = (description, fn)


def registered_baselines() -> Dict[str, str]:
    return {name: description for name, (description, _) in _REGISTRY.items()}


def _rule_severity(ctx: BaselineContext) -> Dict[str, int]:
    best: Dict[str, int] = {}
    for signal in ctx.rule_signals:
        for e in signal.event_ids:
            best[e] = max(best.get(e, 0), SEVERITY_RANK[signal.severity])
    return best


def _b0(ctx: BaselineContext) -> BaselineOutput:
    sev = _rule_severity(ctx)
    return ({e: int(e in sev) for e in ctx.population}, {e: sev.get(e, 0) / 3 for e in ctx.population}, None)


def _b1(ctx: BaselineContext) -> BaselineOutput:
    # Events no model scores rank 0 and are predicted positive only when a rule cites them.
    sev = _rule_severity(ctx)
    pred = {e: int(e in sev or e in ctx.anomaly_alert) for e in ctx.population}
    scores = {e: ctx.anomaly_rank.get(e, 0.0) + (1.0 if e in sev else 0.0) for e in ctx.population}
    return pred, scores, None


def _b2(ctx: BaselineContext) -> BaselineOutput:
    groups = correlate_detections(ctx.rule_signals + ctx.anomaly_signals, ctx.config)
    alerted = {e for g in groups if g.alert for e in g.event_ids}
    _, b1_scores, _ = _b1(ctx)
    pred = {e: int(e in alerted) for e in ctx.population}
    scores = {e: (1.0 if e in alerted else 0.0) + b1_scores[e] / 2.01 for e in ctx.population}
    return pred, scores, groups


def _b3(ctx: BaselineContext) -> BaselineOutput:
    """The full system: cross-source cases + risk engine; events ranked by their case's risk."""
    cases = build_cases(ctx.rule_signals + ctx.anomaly_signals, ctx.config, ctx.entity_context)
    threshold = ctx.config.cases.alert_min_risk
    risk: Dict[str, float] = {}
    alerted = set()
    for case in cases:
        for e in case.event_ids:
            risk[e] = max(risk.get(e, 0.0), case.risk_score)
        if case.alert:
            alerted.update(case.event_ids)
    _, b1_scores, _ = _b1(ctx)
    pred = {e: int(e in alerted) for e in ctx.population}
    scores = {e: risk_rank_score(risk.get(e, 0.0), threshold) + b1_scores[e] / 100 for e in ctx.population}
    return pred, scores, cases


register_baseline("B0", "Rules only", _b0)
register_baseline("B1", "Rules + Isolation Forest", _b1)
register_baseline("B2", "Rules + Isolation Forest + time-window correlation", _b2)
register_baseline("B3", "SecLog Atlas: cross-source cases + risk engine", _b3)


# ---- experiment -------------------------------------------------------------------

@dataclass
class ExperimentResult:
    dataset_id: str
    label_completeness: str
    config: DetectionConfig
    trained: TrainedModels
    population: List[str]
    y: List[int]
    attacks_in_test: Dict[str, str]
    predictions: Dict[str, Dict[str, int]]
    scores: Dict[str, Dict[str, float]]
    metrics: Dict[str, Dict]
    groups: Dict[str, List[CorrelationGroup]]
    group_metrics: Dict[str, Dict]
    per_incident: Dict[str, Dict[str, int]]
    data_quality_signals: List[DetectionSignal]
    timings: Dict[str, float] = field(default_factory=dict)
    sources: List[int] = field(default_factory=list)            # SOURCE_CODE per population row
    metrics_by_source: Dict[str, Dict[str, Dict]] = field(default_factory=dict)
    signals: List[DetectionSignal] = field(default_factory=list)   # security detections fed to B2/B3


def population_days(population: Sequence[str], by_id: Mapping[str, NormalizedEvent]) -> Optional[float]:
    """Length of the test population in days (first to last event), for alerts per day."""
    if not population:
        return None
    seconds = (by_id[population[-1]].event_time - by_id[population[0]].event_time).total_seconds()
    return seconds / 86_400 if seconds > 0 else None


def run_experiment(
    events: Sequence[NormalizedEvent], labels: Sequence[EvaluationLabel], config: DetectionConfig, *,
    dataset_id: str, label_completeness: str = "unknown",
    fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3), baselines: Optional[Sequence[str]] = None,
) -> ExperimentResult:
    timings: Dict[str, float] = {}
    t0 = time.perf_counter()
    attacks = attack_events(labels)
    trained = train_models(events, attacks, config, fractions)
    timings["train_s"] = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    clean, _ = sanitize_events(events)
    by_id = {e.event_id: e for e in clean}
    test_ids = trained.split.ids("test")
    test_table = trained.features.subset(test_ids)
    excluded = set(config.auth.exclude_actions)
    ordered = chronological(clean)
    population = [e.event_id for e in ordered if e.event_id in test_ids and in_population(e, excluded)]
    sources = [SOURCE_CODE[by_id[e].source_type] for e in population]
    rank: Dict[str, float] = {}
    alert: Set[str] = set()
    model_signals: List[DetectionSignal] = []
    models = [(trained.detector, test_table)] + [
        (det, trained.source_features[s].subset(test_ids)) for s, det in trained.source_detectors.items()]
    for detector, table in models:
        raw = score(detector, table)
        rank.update(zip(table.row_ids, (float(r) for r in rank_scores(raw, detector.threshold))))
        alert.update(r for r, s in zip(table.row_ids, raw) if s >= detector.threshold)
        model_signals += anomaly_signals(detector, table, raw, by_id, config)
    all_rules = detect_rule_matches(clean, trained.rule_baseline, config)
    rule_signals = [s for s in all_rules
                    if s.category == SignalCategory.SECURITY and any(e in test_ids for e in s.event_ids)]
    data_quality = [s for s in all_rules
                    if s.category == SignalCategory.DATA_QUALITY and any(e in test_ids for e in s.event_ids)]
    ctx = BaselineContext(
        config=config, population=population, events_by_id=by_id, rule_signals=rule_signals,
        anomaly_rank=rank, anomaly_alert=alert, anomaly_signals=sort_signals(model_signals),
        entity_context=EntityContext.from_baseline(trained.rule_baseline, config),
    )
    timings["detect_s"] = round(time.perf_counter() - t1, 3)

    y = [1 if e in attacks else 0 for e in population]
    names = list(baselines) if baselines else list(_REGISTRY)
    predictions, scores, metrics, groups, gmetrics = {}, {}, {}, {}, {}
    in_test = set(population)
    attacks_in_test = {e: i for e, i in attacks.items() if e in in_test}
    for name in names:
        t = time.perf_counter()
        pred, sc, grp = _REGISTRY[name][1](ctx)
        predictions[name], scores[name] = pred, sc
        metrics[name] = binary_metrics(y, [pred[e] for e in population], [sc[e] for e in population])
        if grp is not None:
            groups[name] = grp
            gmetrics[name] = (queue_metrics(grp, attacks_in_test, population_days(population, by_id))
                              if grp and isinstance(grp[0], AlertCase) else group_metrics(grp, attacks_in_test))
        timings[f"{name}_s"] = round(time.perf_counter() - t, 3)

    by_source = metrics_by_source(y, sources, {n: [predictions[n][e] for e in population] for n in names},
                                  {n: [scores[n][e] for e in population] for n in names})
    return ExperimentResult(
        dataset_id=dataset_id, label_completeness=label_completeness, config=config, trained=trained,
        population=population, y=y, attacks_in_test=attacks_in_test, predictions=predictions, scores=scores,
        metrics=metrics, groups=groups, group_metrics=gmetrics,
        per_incident=per_incident_detection(attacks_in_test, predictions),
        data_quality_signals=data_quality, timings=timings, sources=sources, metrics_by_source=by_source,
        signals=sort_signals(ctx.rule_signals + ctx.anomaly_signals),
    )


# ---- export -----------------------------------------------------------------------

def summary(result: ExperimentResult) -> Dict:
    """Deterministic summary (no timings, no wall-clock), suitable for byte comparison across reruns."""
    trained = result.trained
    caveat = None
    if result.label_completeness != "complete":
        caveat = ("Labels are partial: unlabelled events are counted as negatives, so precision is a lower bound "
                  "and false positives may include unlabelled attacks.")
    return {
        "dataset_id": result.dataset_id,
        "harness_version": HARNESS_VERSION,
        "label_completeness": result.label_completeness,
        "label_caveat": caveat,
        "population": POPULATION_DESCRIPTION,
        "population_rows": len(result.y),
        "population_positives": int(np.sum(result.y)),
        "population_by_source": population_counts(result.y, result.sources),
        "prevalence": round(int(np.sum(result.y)) / len(result.y), 6) if len(result.y) else None,
        "split": trained.split.to_dict(),
        "threshold": {"value": trained.detector.threshold, **trained.detector.threshold_meta},
        "source_models": {s: {"threshold": d.threshold, **d.threshold_meta, "train_rows": d.train_rows}
                          for s, d in sorted(trained.source_detectors.items())},
        "baselines": {name: desc for name, desc in registered_baselines().items() if name in result.metrics},
        "metrics": result.metrics,
        "metrics_by_source": result.metrics_by_source,
        "group_metrics": result.group_metrics,
        "per_incident": result.per_incident,
        "data_quality_detections_in_test": len(result.data_quality_signals),
        "note": "Anomaly scores are uncalibrated rankings, not probabilities. Synthetic results verify the "
                "implementation and are not real-world performance." if result.label_completeness == "complete"
                else "Anomaly scores are uncalibrated rankings, not probabilities.",
    }


def _prediction_rows(result) -> Iterator[list]:
    """(event, label, incident, pred/score per baseline) for in-memory or streamed results."""
    names = list(result.predictions)
    if hasattr(result, "population_ids"):          # streamed: arrays indexed by population position
        for i, e in enumerate(result.population_ids()):
            yield [e, int(result.y[i]), result.attacks_in_test.get(e, "")] + \
                  [v for n in names for v in (int(result.predictions[n][i]), f"{result.scores[n][i]:.6f}")]
    else:
        for e, label in zip(result.population, result.y):
            yield [e, label, result.attacks_in_test.get(e, "")] + \
                  [v for n in names for v in (result.predictions[n][e], f"{result.scores[n][e]:.6f}")]


def export_results(result: ExperimentResult, out_dir: Path | str) -> Dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: Dict[str, Path] = {}
    names = list(result.predictions)

    pred_path = out / "predictions.csv"
    with pred_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["event_id", "label", "incident"] + [f"{n}_{k}" for n in names for k in ("pred", "score")])
        writer.writerows(_prediction_rows(result))
    paths["predictions"] = pred_path

    for name in names:
        path = out / f"metrics_{name}.json"
        path.write_text(json.dumps({"baseline": name, **result.metrics[name],
                                    **({"groups": result.group_metrics[name]} if name in result.group_metrics else {})},
                                   indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths[f"metrics_{name}"] = path
    for name, groups in result.groups.items():
        path = out / f"groups_{name}.jsonl"
        path.write_text("".join(g.model_dump_json() + "\n" for g in groups), encoding="utf-8")
        paths[f"groups_{name}"] = path
    # the detections the cases cite, so timelines and the dashboard can attribute evidence
    signals_path = out / "signals.jsonl"
    signals_path.write_text("".join(s.model_dump_json() + "\n" for s in sort_signals(result.signals)),
                            encoding="utf-8")
    paths["signals"] = signals_path

    summary_path = out / "summary.json"
    summary_path.write_text(json.dumps(summary(result), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["summary"] = summary_path

    manifest_path = out / "run_manifest.json"
    manifest_path.write_text(json.dumps(run_manifest(result), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["run_manifest"] = manifest_path
    return paths


def run_manifest(result: ExperimentResult) -> Dict:
    cfg = result.config
    return {
        "dataset_id": result.dataset_id,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "git_commit": _git_commit(),
        "versions": {"schema": SCHEMA_VERSION, "harness": HARNESS_VERSION, "rules": RULES_VERSION,
                     "features": FEATURE_VERSION, "source_features": SOURCE_FEATURE_VERSION,
                     "model": MODEL_VERSION, "correlation": CORRELATOR_VERSION, "cases": CASES_VERSION,
                     "config": cfg.version, "python": platform.python_version(),
                     "scikit_learn": sklearn.__version__, "numpy": np.__version__},
        "config_hash": cfg.config_hash,
        "config": cfg.model_dump(mode="json"),
        "random_state": cfg.anomaly.random_state,
        "split": result.trained.split.to_dict(),
        "sanitize_warnings": result.trained.sanitize_warnings,
        "timings_s": result.timings,
        "resources": getattr(result, "resources", {}),
    }


def _git_commit() -> Optional[str]:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5,
                             cwd=Path(__file__).resolve().parent)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None
