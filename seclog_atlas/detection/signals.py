"""Build DetectionSignal records with complete provenance (FR-17, NFR-03, NFR-04)."""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from seclog_atlas.contracts import (
    DetectionSignal,
    DetectorType,
    NormalizedEvent,
    Severity,
    SignalCategory,
    SignalScoreType,
    TimeWindow,
    make_signal_id,
)
from seclog_atlas.contracts.detection import FeatureValue


def build_signal(
    *,
    detector_type: DetectorType,
    detector_id: str,
    detector_version: str,
    config_hash: str,
    title: str,
    events: Sequence[NormalizedEvent],
    severity: Severity,
    reason: str,
    matched_features: Dict[str, FeatureValue],
    category: SignalCategory = SignalCategory.SECURITY,
    score: Optional[float] = None,
    threshold: Optional[float] = None,
) -> DetectionSignal:
    """
    created_at is the event time at which the detection became true (the latest
    cited event), not wall-clock time, so reruns produce identical output (NFR-01).
    """
    if not events:
        raise ValueError(f"{detector_id}: a detection must cite at least one event")
    ordered = sorted(events, key=lambda e: (e.event_time, e.event_id))
    event_ids = tuple(dict.fromkeys(e.event_id for e in ordered))
    entities: List[str] = []
    for event in ordered:
        for ref in event.entity_refs():
            if ref not in entities:
                entities.append(ref)
    window = TimeWindow(start=ordered[0].event_time, end=ordered[-1].event_time)
    return DetectionSignal(
        signal_id=make_signal_id(detector_id, detector_version, event_ids),
        detector_type=detector_type,
        category=category,
        detector_id=detector_id,
        detector_version=detector_version,
        config_hash=config_hash,
        title=title,
        event_ids=event_ids,
        entity_ids=tuple(entities),
        window=window,
        severity=severity,
        score_type=SignalScoreType.ANOMALY_SCORE if score is not None else SignalScoreType.RULE_MATCH,
        score=score,
        threshold=threshold,
        reason=reason,
        matched_features=matched_features,
        created_at=window.end,
    )


def sort_signals(signals: List[DetectionSignal]) -> List[DetectionSignal]:
    return sorted(signals, key=lambda s: (s.window.end, s.detector_id, s.signal_id))
