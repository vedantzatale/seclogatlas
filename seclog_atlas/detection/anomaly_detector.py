"""
Isolation Forest anomaly detector (FR-15, FR-16, FR-17, FR-20).

raw_score = -score_samples(x) = 2^(-E[h(x)] / c(n)), in (0, 1]; larger means
more unusual. It is a ranking, NOT a probability of compromise (NFR-05).

- fit only on training rows (callers may exclude known positives by row ID, so
  this module never needs labels);
- threshold chosen on validation scores only (max_f1 / quantile / fixed);
- explanations: robust z-scores of the top-k features against training medians;
- persistence with a schema check: a model trained on other feature code is refused.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from seclog_atlas.contracts import DetectionSignal, DetectorType, NormalizedEvent
from seclog_atlas.detection.config import DetectionConfig, ThresholdConfig
from seclog_atlas.detection.features import FeatureTable
from seclog_atlas.detection.signals import build_signal, sort_signals

log = logging.getLogger(__name__)

MODEL_VERSION = "m3-iforest-1.0.0"
MODEL_FILE = "iforest_model.joblib"
NOT_A_PROBABILITY = "Uncalibrated anomaly ranking in (0, 1]; higher = more unusual. Not a probability."


class SchemaMismatchError(ValueError):
    """The stored model was trained on a different feature schema; retrain it."""


@dataclass
class AnomalyDetector:
    pipeline: Pipeline
    unit: str
    feature_names: Tuple[str, ...]
    feature_version: str
    config_hash: str
    train_rows: int
    excluded_rows: int
    train_median: np.ndarray
    train_scale: np.ndarray
    sklearn_version: str = sklearn.__version__
    model_version: str = MODEL_VERSION
    threshold: Optional[float] = None
    threshold_meta: Dict[str, Any] = field(default_factory=dict)


def fit_detector(
    train: FeatureTable, config: DetectionConfig, exclude_row_ids: Iterable[str] = (),
) -> AnomalyDetector:
    excluded = set(exclude_row_ids)
    keep = [i for i, r in enumerate(train.row_ids) if r not in excluded]
    if not keep:
        raise ValueError("No training rows left to fit the anomaly detector")
    X = train.X[keep]
    a = config.anomaly
    pipeline = Pipeline([
        ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("iforest", IsolationForest(n_estimators=a.n_estimators, max_samples=a.max_samples,
                                    random_state=a.random_state, n_jobs=1)),
    ])
    pipeline.fit(X)
    imputed = pipeline.named_steps["impute"].transform(X)
    median = np.median(imputed, axis=0)
    return AnomalyDetector(
        pipeline=pipeline, unit=train.unit, feature_names=train.feature_names,
        feature_version=train.feature_version, config_hash=config.config_hash,
        train_rows=len(keep), excluded_rows=len(train.row_ids) - len(keep),
        train_median=median, train_scale=_robust_scale(imputed, median),
    )


def _robust_scale(X: np.ndarray, median: np.ndarray) -> np.ndarray:
    """1.4826*MAD, falling back to IQR/1.349, then std, then 1, per column."""
    scale = 1.4826 * np.median(np.abs(X - median), axis=0)
    q75, q25 = np.percentile(X, [75, 25], axis=0)
    std = X.std(axis=0)
    for fallback in ((q75 - q25) / 1.349, std, np.ones_like(std)):
        scale = np.where(scale > 0, scale, fallback)
    return scale


def check_schema(detector: AnomalyDetector, table: FeatureTable) -> None:
    if (detector.feature_names, detector.feature_version, detector.unit) != \
            (table.feature_names, table.feature_version, table.unit):
        raise SchemaMismatchError(
            f"Model expects {detector.unit} features {detector.feature_version} {list(detector.feature_names)}; "
            f"got {table.unit} {table.feature_version} {list(table.feature_names)}. Retrain the detector."
        )


def score(detector: AnomalyDetector, table: FeatureTable) -> np.ndarray:
    check_schema(detector, table)
    if len(table) == 0:
        return np.empty(0)
    return -detector.pipeline.score_samples(table.X)


def select_threshold(
    scores: Sequence[float], labels: Optional[Sequence[int]], policy: ThresholdConfig,
) -> Tuple[float, Dict[str, Any]]:
    """
    Choose the alert threshold from VALIDATION scores (and labels, if any).
    Predicted positive means score >= threshold.
    """
    s = np.asarray(scores, dtype=float)
    if s.size == 0:
        raise ValueError("Cannot select a threshold from zero validation scores")
    y = None if labels is None else np.asarray(labels, dtype=int)
    if y is not None and y.shape != s.shape:
        raise ValueError("scores and labels differ in length")
    name = policy.policy
    if name == "auto":
        name = "max_f1" if y is not None and y.sum() > 0 else "quantile"
    if name == "fixed":
        if policy.fixed is None:
            raise ValueError("threshold.policy=fixed needs threshold.fixed")
        return float(policy.fixed), {"policy": "fixed", "validation_rows": int(s.size)}
    if name == "quantile":
        t = float(np.quantile(s, policy.quantile))
        return t, {"policy": "quantile", "quantile": policy.quantile, "validation_rows": int(s.size)}
    if y is None or y.sum() == 0:
        raise ValueError("max_f1 needs validation labels with at least one positive")
    order = np.argsort(-s, kind="stable")
    s_sorted, y_sorted = s[order], y[order]
    tp = np.cumsum(y_sorted)
    predicted = np.arange(1, s.size + 1)
    # Only cut between distinct scores: everything tied with a score is on the same side.
    last_of_tie = np.r_[s_sorted[1:] != s_sorted[:-1], True]
    precision = tp / predicted
    recall = tp / y.sum()
    with np.errstate(invalid="ignore", divide="ignore"):
        f1 = np.where(precision + recall > 0, 2 * precision * recall / (precision + recall), 0.0)
    f1 = np.where(last_of_tie, f1, -1.0)
    best = int(np.argmax(f1))  # first maximum = highest threshold among ties in F1
    return float(s_sorted[best]), {
        "policy": "max_f1", "validation_rows": int(s.size), "validation_positives": int(y.sum()),
        "validation_f1": round(float(f1[best]), 6), "validation_precision": round(float(precision[best]), 6),
        "validation_recall": round(float(recall[best]), 6),
    }


def set_threshold(detector: AnomalyDetector, threshold: float, meta: Dict[str, Any]) -> AnomalyDetector:
    detector.threshold = float(threshold)
    detector.threshold_meta = dict(meta)
    return detector


def source_threshold_policy(config: DetectionConfig) -> ThresholdConfig:
    """Threshold policy for the process/flow/DNS models: a stricter quantile when validation has no labels."""
    return config.threshold.model_copy(update={"quantile": config.anomaly.unlabelled_source_quantile})


def rank_scores(scores: np.ndarray, threshold: float) -> np.ndarray:
    """
    Map raw scores in (0, 1] monotonically into (0, 1] with the model's threshold at 0.5,
    so rankings from different per-source models can be merged for PR-AUC. Only for
    ranking: alert decisions always compare the raw score with the raw threshold.
    """
    s = np.clip(np.asarray(scores, dtype=float), 1e-12, 1.0)
    t = min(max(float(threshold), 1e-12), 1.0 - 1e-12)
    return s ** (math.log(0.5) / math.log(t))


_TITLES = {"event": "Unusual authentication behaviour", "process_event": "Unusual process start",
           "netflow_event": "Unusual network flow", "dns_event": "Unusual DNS lookup"}


def detector_id_for(unit: str) -> str:
    """'iforest' for the authentication model (unchanged IDs), 'iforest_<source>' for the others."""
    return "iforest" if unit in ("event", "entity_window") else f"iforest_{unit.removesuffix('_event')}"


def explain(detector: AnomalyDetector, x: np.ndarray, top_k: int) -> List[Tuple[str, float, float]]:
    """Top-k (feature, value, robust z) by |z|. Descriptive, not causal."""
    imputed = detector.pipeline.named_steps["impute"].transform(x.reshape(1, -1))[0]
    z = (imputed - detector.train_median) / detector.train_scale
    order = sorted(range(len(z)), key=lambda i: (-abs(z[i]), detector.feature_names[i]))[:top_k]
    return [(detector.feature_names[i], float(x[i]), float(z[i])) for i in order]


def anomaly_signals(
    detector: AnomalyDetector, table: FeatureTable, scores: np.ndarray,
    events_by_id: Mapping[str, NormalizedEvent], config: DetectionConfig,
) -> List[DetectionSignal]:
    if detector.threshold is None:
        raise ValueError("Set a threshold (select_threshold on validation data) before producing detections")
    check_schema(detector, table)
    out: List[DetectionSignal] = []
    for i in np.flatnonzero(scores >= detector.threshold):
        top = explain(detector, table.X[i], config.anomaly.explanation_top_k)
        described = "; ".join(f"{name}={_fmt(value)} (robust z {z:+.1f})" for name, value, z in top)
        features: Dict[str, Any] = {}
        for name, value, z in top:
            features[name] = None if np.isnan(value) else round(value, 6)
            features[f"{name}__robust_z"] = round(z, 3)
        out.append(build_signal(
            detector_type=DetectorType.ANOMALY_MODEL, detector_id=detector_id_for(detector.unit),
            detector_version=detector.model_version, config_hash=config.config_hash,
            title=_TITLES.get(detector.unit, "Unusual behaviour"),
            events=[events_by_id[e] for e in table.row_event_ids[i]], severity=config.anomaly.severity,
            score=round(float(scores[i]), 6), threshold=detector.threshold,
            reason=(f"Isolation Forest score {scores[i]:.3f} >= threshold {detector.threshold:.3f} "
                    f"({detector.unit} unit). Most unusual features: {described}. {NOT_A_PROBABILITY}"),
            matched_features=features,
        ))
    return sort_signals(out)


def _fmt(value: float) -> str:
    if np.isnan(value):
        return "missing"
    return f"{value:.0f}" if float(value).is_integer() else f"{value:.3f}"


# ---- persistence (FR-20) ----------------------------------------------------

def save_detector(detector: AnomalyDetector, directory: Path | str) -> Path:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / MODEL_FILE
    joblib.dump({"format": "seclog-atlas-iforest", "detector": detector}, path)
    return path


def load_detector(path: Path | str, expected: Optional[FeatureTable] = None) -> AnomalyDetector:
    payload = joblib.load(Path(path))
    if not isinstance(payload, dict) or payload.get("format") != "seclog-atlas-iforest":
        raise SchemaMismatchError(f"{path} is not a SecLog Atlas detector file")
    detector: AnomalyDetector = payload["detector"]
    if detector.model_version != MODEL_VERSION:
        raise SchemaMismatchError(f"Model version {detector.model_version} != {MODEL_VERSION}; retrain")
    if detector.sklearn_version != sklearn.__version__:
        log.warning("Model trained with scikit-learn %s, running %s", detector.sklearn_version, sklearn.__version__)
    if expected is not None:
        check_schema(detector, expected)
    return detector


def build_model_card(
    detector: AnomalyDetector, config: DetectionConfig, *, dataset: str, trained_at: datetime,
    evaluation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "model": "Isolation Forest anomaly detector",
        "version": detector.model_version,
        "purpose": "Rank authentication activity by how unusual it is compared with training behaviour, "
                   "as one input to triage, graph reconstruction and incident confidence.",
        "intended_use": "Decision support for analysts. Not an attack classifier and not a probability of compromise.",
        "score": NOT_A_PROBABILITY,
        "dataset": dataset,
        "trained_at": trained_at.isoformat(),
        "unit": detector.unit,
        "features": {"version": detector.feature_version, "names": list(detector.feature_names)},
        "preprocessing": "Median imputation fitted on training rows only; features computed from past events only.",
        "training": {
            "algorithm": f"IsolationForest(n_estimators={config.anomaly.n_estimators}, "
                         f"max_samples={config.anomaly.max_samples!r}, random_state={config.anomaly.random_state}, "
                         f"n_jobs=1)",
            "rows_used": detector.train_rows,
            "rows_excluded": detector.excluded_rows,
            "scikit_learn": detector.sklearn_version,
            "config_hash": detector.config_hash,
        },
        "threshold": {"value": detector.threshold, **detector.threshold_meta},
        "evaluation": evaluation or {"status": "not yet evaluated"},
        "limitations": [
            "Scores depend on the training sample; unlabelled attacks in training may be learned as normal.",
            "Explanations (robust z of the top features) are descriptive, not causal.",
            "No drift handling; retrain after data or feature-code changes (enforced by schema check).",
            "Authentication events only.",
        ],
    }


def render_model_card(card: Dict[str, Any]) -> str:
    t, thr = card["training"], card["threshold"]
    lines = [
        f"# Model card: {card['model']} ({card['version']})", "",
        f"**Purpose.** {card['purpose']}", "",
        f"**Intended use.** {card['intended_use']}", "",
        f"**Score.** {card['score']}", "",
        "| Item | Value |", "|---|---|",
        f"| Dataset | {card['dataset']} |",
        f"| Trained at | {card['trained_at']} |",
        f"| Unit | {card['unit']} |",
        f"| Features | {card['features']['version']}: {', '.join(card['features']['names'])} |",
        f"| Algorithm | {t['algorithm']} |",
        f"| Training rows | {t['rows_used']} used, {t['rows_excluded']} excluded |",
        f"| scikit-learn | {t['scikit_learn']} |",
        f"| Config hash | {t['config_hash']} |",
        f"| Threshold | {thr.get('value')} ({thr.get('policy', 'unset')}) |",
        f"| Preprocessing | {card['preprocessing']} |",
        "", "## Evaluation", "", "```", str(card["evaluation"]), "```",
        "", "## Limitations", "",
    ]
    lines += [f"- {item}" for item in card["limitations"]]
    return "\n".join(lines) + "\n"
