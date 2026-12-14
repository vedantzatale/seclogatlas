"""Local, immutable baseline versions used by operational investigations."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Callable, Sequence
from uuid import uuid4

import sklearn
from pydantic import BaseModel

from seclog_atlas.contracts import NormalizedEvent
from seclog_atlas.detection.anomaly_detector import (
    MODEL_FILE, MODEL_VERSION, AnomalyDetector, check_schema, load_detector, save_detector, score, anomaly_signals,
)
from seclog_atlas.detection.auth import chronological, sanitize_events
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.features import EventFeatureExtractor
from seclog_atlas.detection.investigation import (
    MIN_MODEL_ROWS, export_investigation, feature_tables, fit_calibrated_detector,
)
from seclog_atlas.detection.rules import RuleBaseline, detect_rule_matches, fit_rule_baseline
from seclog_atlas.detection.source_features import MODELLED_SOURCES, SourceFeatureExtractor
from seclog_atlas.storage.jsonl import read_events_jsonl, write_jsonl

FORMAT_VERSION = 1
SOURCES = ("auth", *MODELLED_SOURCES)
VERSION_ID = re.compile(r"[0-9a-f]{32}")


def baseline_root() -> Path:
    return Path(os.environ.get("SECLOG_BASELINE_ROOT", Path(__file__).resolve().parents[1] / "outputs/baselines"))


class BaselineInfo(BaseModel):
    format_version: int = FORMAT_VERSION
    version: str
    created_at: datetime
    dataset_id: str
    training_fraction: float
    training_events: int
    calibration_events: int
    history_from: datetime
    training_through: datetime
    calibration_from: datetime
    history_through: datetime
    config_hash: str
    sklearn_version: str
    model_version: str
    sources: dict[str, int]
    models: dict[str, dict]
    artifacts: dict[str, str]
    ingestion: dict


@dataclass
class SavedBaseline:
    info: BaselineInfo
    config: DetectionConfig
    rules: RuleBaseline
    history: list[NormalizedEvent]
    models: dict[str, AnomalyDetector]


def _digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _version_dir(root: Path, version: str) -> Path:
    if not VERSION_ID.fullmatch(version):
        raise ValueError("Invalid baseline version")
    path = root / version
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"Baseline {version} is unavailable")
    return path


def baseline_info(root: Path, version: str) -> BaselineInfo:
    info = BaselineInfo.model_validate_json((_version_dir(root, version) / "baseline.json").read_text(encoding="utf-8"))
    if info.version != version or info.format_version != FORMAT_VERSION:
        raise ValueError("Baseline ID or format is incompatible. Retrain from historical logs.")
    return info


def baseline_versions(root: Path) -> list[BaselineInfo]:
    versions = []
    if root.is_dir():
        for path in root.iterdir():
            if VERSION_ID.fullmatch(path.name):
                try:
                    versions.append(baseline_info(root, path.name))
                except (OSError, ValueError):
                    continue
    return sorted(versions, key=lambda item: (item.created_at, item.version), reverse=True)


def active_version(root: Path) -> str | None:
    try:
        return (root / "active.txt").read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None


def activate_baseline(root: Path, version: str) -> None:
    load_baseline(root, version)
    with TemporaryDirectory(prefix=".activate-", dir=root) as temp:
        marker = Path(temp) / "active.txt"
        marker.write_text(version + "\n", encoding="utf-8")
        marker.replace(root / "active.txt")


def train_baseline(
    root: Path, events: Sequence[NormalizedEvent], config: DetectionConfig, dataset_id: str, ingestion: dict,
    training_fraction: float = 0.7, *, progress: Callable[[str], None] = print,
) -> BaselineInfo:
    if not 0 < training_fraction < 1:
        raise ValueError("Training fraction must be between 0 and 1")
    if config.threshold.policy == "max_f1":
        raise ValueError("Historical calibration needs an unlabeled threshold policy")
    clean, _ = sanitize_events(events)
    ordered = chronological(clean)
    if len(ordered) < 2 * MIN_MODEL_ROWS:
        raise ValueError(f"Insufficient history. At least {MIN_MODEL_ROWS} eligible rows per split are needed "
                         "for one source model.")
    times = [event.event_time for event in ordered]
    cut = bisect_left(times, times[int(len(ordered) * training_fraction)])
    training, calibration = ordered[:cut], ordered[cut:]
    if min(len(training), len(calibration)) < MIN_MODEL_ROWS:
        raise ValueError("Insufficient chronological training or calibration history. "
                         f"Provide at least {MIN_MODEL_ROWS} rows on each side of the split, "
                         "with distinct times across the boundary.")

    progress(f"Fitting profiles on {len(training):,} events and calibrating on {len(calibration):,} later events")
    rules = fit_rule_baseline(training, config)
    tables = feature_tables(ordered, config, rules)
    training_ids = {event.event_id for event in training}
    calibration_ids = {event.event_id for event in calibration}
    models = {}
    status = {}
    for source in SOURCES:
        table = tables.get(source)
        train = table.subset(training_ids) if table is not None else None
        validate = table.subset(calibration_ids) if table is not None else None
        n_train = len(train) if train is not None else 0
        n_validate = len(validate) if validate is not None else 0
        status[source] = {"training_rows": n_train, "calibration_rows": n_validate,
                          "status": "insufficient training or calibration rows"}
        if source != "auth" and source not in config.anomaly.sources:
            status[source]["status"] = "disabled in configuration"
        elif min(n_train, n_validate) >= MIN_MODEL_ROWS:
            progress(f"Calibrating {source} Isolation Forest")
            detector = models[source] = fit_calibrated_detector(source, train, validate, config)
            status[source].update(status="fitted", threshold=detector.threshold,
                                  threshold_meta=detector.threshold_meta, unit=detector.unit,
                                  feature_version=detector.feature_version, feature_names=list(detector.feature_names))
    if not models:
        detail = ", ".join(f"{source} {s['training_rows']}/{s['calibration_rows']}" for source, s in status.items())
        raise ValueError(f"Insufficient history to fit any model. Training/calibration rows: {detail}. "
                         f"Need at least {MIN_MODEL_ROWS} eligible rows in each split for a source.")

    version = uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".train-", dir=root) as temp:
        stage = Path(temp) / version
        stage.mkdir()
        (stage / "config.json").write_text(config.model_dump_json(indent=2) + "\n", encoding="utf-8")
        (stage / "profiles.json").write_text(rules.to_json() + "\n", encoding="utf-8")
        write_jsonl(stage / "feature_history.jsonl", ordered)
        for source, model in models.items():
            save_detector(model, stage / source)
        artifacts = {p.relative_to(stage).as_posix(): _digest(p) for p in stage.rglob("*") if p.is_file()}
        info = BaselineInfo(
            version=version, created_at=datetime.now(timezone.utc), dataset_id=dataset_id,
            training_fraction=training_fraction, training_events=len(training), calibration_events=len(calibration),
            history_from=times[0], training_through=times[cut - 1], calibration_from=times[cut],
            history_through=times[-1], config_hash=config.config_hash, sklearn_version=sklearn.__version__,
            model_version=MODEL_VERSION, models=status, artifacts=artifacts, ingestion=ingestion,
            sources=dict(Counter(event.source_type.value for event in ordered)),
        )
        (stage / "baseline.json").write_text(info.model_dump_json(indent=2) + "\n", encoding="utf-8")
        stage.rename(root / version)
    return info


def load_baseline(root: Path, version: str) -> SavedBaseline:
    """Only load artifacts produced locally by this application in its trusted registry."""
    path = _version_dir(root, version)
    info = baseline_info(root, version)
    if (info.sklearn_version, info.model_version) != (sklearn.__version__, MODEL_VERSION):
        raise ValueError("Baseline model runtime is incompatible. Retrain from historical logs.")
    fitted = [s for s in SOURCES if info.models.get(s, {}).get("status") == "fitted"]
    expected = {"config.json", "profiles.json", "feature_history.jsonl", *(f"{s}/{MODEL_FILE}" for s in fitted)}
    if not fitted or info.artifacts.keys() != expected:
        raise ValueError("Baseline artifact list is incomplete or incompatible. Retrain from historical logs.")
    for name, checksum in info.artifacts.items():
        artifact = path / name
        if not artifact.resolve().is_relative_to(path.resolve()) or not artifact.is_file() or _digest(artifact) != checksum:
            raise ValueError(f"Baseline artifact {name} is missing or changed. Retrain from historical logs.")
    config = DetectionConfig.model_validate_json((path / "config.json").read_text(encoding="utf-8"))
    rules = RuleBaseline.from_json((path / "profiles.json").read_text(encoding="utf-8"))
    if rules.config_hash != config.config_hash or info.config_hash != config.config_hash:
        raise ValueError("Baseline configuration does not match its saved profiles")
    history = read_events_jsonl(path / "feature_history.jsonl")
    if (len(history) != info.training_events + info.calibration_events
            or max(event.event_time for event in history) != info.history_through):
        raise ValueError("Baseline feature history does not match its metadata")
    models = {}
    for source in fitted:
        model = load_detector(path / source / MODEL_FILE)
        expected_features = (EventFeatureExtractor(config).table([], []) if source == "auth"
                             else SourceFeatureExtractor.table(source, [], []))
        check_schema(model, expected_features)
        if (model.config_hash != config.config_hash or model.sklearn_version != sklearn.__version__
                or model.threshold is None or not math.isfinite(model.threshold)
                or model.threshold != info.models[source].get("threshold")):
            raise ValueError(f"Saved {source} model configuration or threshold is incompatible")
        models[source] = model
    return SavedBaseline(info, config, rules, history, models)


def investigate_with_baseline(
    events: Sequence[NormalizedEvent], saved: SavedBaseline, run: Path, *,
    progress: Callable[[str], None], timings: dict[str, float],
) -> dict:
    target, warnings = sanitize_events(events)
    target = chronological(target)
    if not target:
        raise ValueError("No valid normalized events to investigate. Check the uploaded log formats.")
    if target[0].event_time <= saved.info.history_through:
        raise ValueError(f"Investigation starts {target[0].event_time.isoformat()} but baseline history runs through "
                         f"{saved.info.history_through.isoformat()}. All investigation events must be later.")
    config, profiles = saved.config, saved.rules
    progress(f"Scanning all {len(target):,} normalized events with baseline {saved.info.version}")
    started = perf_counter()
    signals = detect_rule_matches(target, profiles, config)
    timings["rules_seconds"] = perf_counter() - started
    progress("Extracting features using saved history and earlier events in this investigation")
    started = perf_counter()
    tables = feature_tables(target, config, profiles, history=saved.history)
    timings["feature_extraction_seconds"] = perf_counter() - started
    progress("Scoring eligible events with saved models and thresholds")
    started = perf_counter()
    by_id = {event.event_id: event for event in target}
    totals = Counter(event.source_type.value for event in target)
    eligible_ids = set()
    scored_ids = set()
    coverage_by_source = {}
    for source in SOURCES:
        table = tables.get(source)
        eligible = len(table) if table is not None else 0
        detector = saved.models.get(source)
        scored = eligible if detector is not None else 0
        if eligible:
            eligible_ids.update(table.row_ids)
        if scored:
            signals.extend(anomaly_signals(detector, table, score(detector, table), by_id, config))
            scored_ids.update(table.row_ids)
        coverage_by_source[source] = {
            "normalized": totals[source], "rule_scanned": totals[source], "ml_eligible": eligible,
            "ml_scored": scored, "ml_ineligible": totals[source] - eligible,
            "ml_no_saved_model": eligible - scored,
            "model_status": saved.info.models[source]["status"],
        }
    timings["model_inference_seconds"] = perf_counter() - started
    summary = export_investigation(target, signals, profiles, config, run, coverage_by_source, len(warnings),
                                   0, 0, progress=progress, timings=timings)
    with (run / "ml_unscored.jsonl").open("w", encoding="utf-8") as handle:
        for event in target:
            if event.event_id not in scored_ids:
                reason = "no_saved_model" if event.event_id in eligible_ids else "ineligible_event"
                handle.write(json.dumps({"event_id": event.event_id, "source": event.source_type.value,
                                         "reason": reason}) + "\n")
    eligible = sum(row["ml_eligible"] for row in coverage_by_source.values())
    scored = sum(row["ml_scored"] for row in coverage_by_source.values())
    summary.update(
        baseline_version=saved.info.version,
        baseline_history_through=saved.info.history_through.isoformat(),
        coverage={"normalized_events": len(target), "rule_scanned_events": len(target),
                  "ml_eligible_events": eligible, "ml_scored_events": scored,
                  "ml_unscored_events": len(target) - scored, "rule_coverage_percent": 100.0,
                  "ml_coverage_percent": round(100 * scored / len(target), 2),
                  "ml_eligible_coverage_percent": round(100 * scored / eligible, 2) if eligible else None,
                  "by_source": coverage_by_source},
    )
    return summary
