"""Operational detection on chronological log windows, without evaluation inputs."""

from __future__ import annotations

import math
from bisect import bisect_left
from collections import Counter
from datetime import datetime
from pathlib import Path
from time import perf_counter
from typing import Callable, Sequence

from seclog_atlas.contracts import NormalizedEvent
from seclog_atlas.detection.anomaly_detector import (
    anomaly_signals, fit_detector, score, select_threshold, set_threshold, source_threshold_policy,
)
from seclog_atlas.detection.auth import chronological, sanitize_events
from seclog_atlas.detection.cases import EntityContext, build_cases
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.features import FeatureTable, extract_event_features
from seclog_atlas.detection.rules import RuleBaseline, detect_rule_matches, fit_rule_baseline
from seclog_atlas.detection.signals import sort_signals
from seclog_atlas.detection.source_features import extract_source_features
from seclog_atlas.storage.jsonl import write_jsonl

MIN_MODEL_ROWS = 20


def feature_tables(events, config, baseline, *, history=()) -> dict[str, FeatureTable]:
    return {"auth": extract_event_features(events, config, baseline, history=history),
            **extract_source_features(events, config, history=history)}


def fit_calibrated_detector(source, train, validate, config):
    detector = fit_detector(train, config)
    policy = config.threshold if source == "auth" else source_threshold_policy(config)
    threshold, meta = select_threshold(score(detector, validate), None, policy)
    if meta["policy"] == "quantile":
        # A repeated score at the cutoff is not evidence of a new deviation.
        threshold = math.nextafter(threshold, math.inf)
    return set_threshold(detector, threshold, meta)


def _windows(events: Sequence[NormalizedEvent], investigate_from: datetime | None) -> tuple[int, int]:
    """Return start indices for calibration and investigation, keeping equal timestamps together."""
    times = [event.event_time for event in events]
    if investigate_from is not None and investigate_from.utcoffset() is None:
        raise ValueError("The investigation start must include a timezone")
    if not times:
        return 0, 0
    investigation = bisect_left(times, investigate_from or times[len(times) * 7 // 10])
    if investigation == len(times):
        raise ValueError("No events occur at or after the requested investigation start")
    calibration = bisect_left(times, times[investigation * 5 // 7])
    return calibration, investigation


def investigate(
    events: Sequence[NormalizedEvent], config: DetectionConfig, run_dir: Path,
    investigate_from: datetime | None = None, *, progress: Callable[[str], None],
    timings: dict[str, float],
) -> dict:
    """Write operational signals and ranked cases and return counts for the run summary."""
    if config.threshold.policy == "max_f1":
        raise ValueError("Investigation needs an unlabeled threshold policy: auto, quantile, or fixed")

    progress("Constructing behavioral baselines and applying detection rules")
    started = perf_counter()
    clean, warnings = sanitize_events(events)
    ordered = chronological(clean)
    cut_train, cut_investigate = _windows(ordered, investigate_from)
    training, calibration, target = ordered[:cut_train], ordered[cut_train:cut_investigate], ordered[cut_investigate:]
    baseline = fit_rule_baseline(training, config)
    signals = detect_rule_matches(target, baseline, config)
    by_id = {event.event_id: event for event in target}
    target_ids = set(by_id)
    training_ids = {event.event_id for event in training}
    calibration_ids = {event.event_id for event in calibration}
    timings["baseline_and_rules_seconds"] = perf_counter() - started

    # The extractors read earlier rows before updating their history. Training fits on
    # training rows only. Calibration scores and investigation scores use that frozen model.
    progress("Extracting chronological features")
    started = perf_counter()
    tables = feature_tables(ordered, config, baseline)
    timings["feature_extraction_seconds"] = perf_counter() - started
    progress("Training and scoring source models")
    started = perf_counter()
    models = {}
    for source in ("auth", *config.anomaly.sources):
        table = tables.get(source)
        if table is None:
            models[source] = {"status": "no modelled events"}
            continue
        train = table.subset(training_ids)
        validate = table.subset(calibration_ids)
        model_status = {"training_rows": len(train), "calibration_rows": len(validate)}
        models[source] = model_status
        if min(len(train), len(validate)) < MIN_MODEL_ROWS:
            model_status["status"] = "insufficient training or calibration rows"
            continue

        detector = fit_calibrated_detector(source, train, validate, config)
        scored = table.subset(target_ids)
        signals.extend(anomaly_signals(detector, scored, score(detector, scored), by_id, config))
        model_status.update(status="fitted", threshold=detector.threshold,
                            policy=detector.threshold_meta["policy"], scored_rows=len(scored))

    timings["model_training_and_inference_seconds"] = perf_counter() - started
    return export_investigation(target, signals, baseline, config, run_dir, models, len(warnings),
                                len(training), len(calibration), progress=progress, timings=timings)


def export_investigation(
    target: Sequence[NormalizedEvent], signals, baseline: RuleBaseline, config: DetectionConfig,
    run_dir: Path, models: dict, warning_count: int, training_events: int, calibration_events: int,
    *, progress: Callable[[str], None], timings: dict[str, float],
) -> dict:
    progress("Correlating signals and ranking cases")
    started = perf_counter()
    signals = sort_signals(signals)
    cases = build_cases(signals, config, EntityContext.from_baseline(baseline, config))
    timings["correlation_and_cases_seconds"] = perf_counter() - started
    write_jsonl(run_dir / "signals.jsonl", signals)
    write_jsonl(run_dir / "groups_B3.jsonl", cases)
    (run_dir / "rule_baseline.json").write_text(baseline.to_json() + "\n", encoding="utf-8")

    return {
        "training_events": training_events,
        "calibration_events": calibration_events,
        "investigated_events": len(target),
        "investigated_from": target[0].event_time.isoformat() if target else None,
        "investigated_through": target[-1].event_time.isoformat() if target else None,
        "investigated_by_source": dict(sorted(Counter(event.source_type.value for event in target).items())),
        "signals": len(signals),
        "by_detector": dict(sorted(Counter(signal.detector_id for signal in signals).items())),
        "cases": len(cases),
        "alerting_cases": sum(case.alert for case in cases),
        "alert_min_risk": config.cases.alert_min_risk,
        "config_hash": config.config_hash,
        "models": models,
        "sanitize_warning_count": warning_count,
    }
