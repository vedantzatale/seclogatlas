"""
Detection layer (FR-09 to FR-17, FR-20): rules R001-R008, leakage-safe features,
Isolation Forest with validation-only thresholds. Online code: must not import
seclog_atlas.evaluation.
"""

from seclog_atlas.detection.anomaly_detector import (
    AnomalyDetector,
    SchemaMismatchError,
    anomaly_signals,
    build_model_card,
    explain,
    fit_detector,
    load_detector,
    render_model_card,
    save_detector,
    score,
    select_threshold,
    set_threshold,
)
from seclog_atlas.detection.auth import sanitize_events
from seclog_atlas.detection.config import DetectionConfig, load_config
from seclog_atlas.detection.correlation import correlate_detections
from seclog_atlas.detection.features import (
    FeatureTable,
    extract_entity_window_features,
    extract_event_features,
)
from seclog_atlas.detection.rules import RuleBaseline, detect_rule_matches, fit_rule_baseline

__all__ = [
    "AnomalyDetector", "DetectionConfig", "FeatureTable", "RuleBaseline", "SchemaMismatchError",
    "anomaly_signals", "build_model_card", "correlate_detections", "detect_rule_matches", "explain", "extract_entity_window_features",
    "extract_event_features", "fit_detector", "fit_rule_baseline", "load_config", "load_detector",
    "render_model_card", "sanitize_events", "save_detector", "score", "select_threshold", "set_threshold",
]
