"""
Conventional shared-entity time-window correlation (FR-18, baseline B2).

Security detections are processed in time order. Each joins the most recent
open group that shares a user or host key with it, if the gap since that
group's last detection is <= max_gap_seconds and the group's span would stay
<= max_span_seconds; otherwise it opens a new group. Groups are never merged.
A group alerts with >= min_detections_for_alert detections or any detection at
alert_on_severity or above. Data-quality signals never join groups.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Set

from seclog_atlas.contracts import (
    CorrelationGroup,
    CorrelationLink,
    DetectionSignal,
    Severity,
    SignalCategory,
    TimeWindow,
    make_group_id,
)
from seclog_atlas.detection.config import DetectionConfig

CORRELATOR_VERSION = "m4-correlation-1.0.0"
SEVERITY_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3}


@dataclass
class _OpenGroup:
    signals: List[DetectionSignal] = field(default_factory=list)
    links: List[CorrelationLink] = field(default_factory=list)
    keys: Set[str] = field(default_factory=set)

    @property
    def start(self):
        return self.signals[0].window.start

    @property
    def last(self):
        return self.signals[-1].window.end


def entity_keys(signal: DetectionSignal, config: DetectionConfig) -> Set[str]:
    c = config.correlation
    excluded = set(c.exclude_entity_values)
    return {e for e in signal.entity_ids if e.split(":", 1)[0] in c.entity_types and e not in excluded}


def correlate_detections(signals: Sequence[DetectionSignal], config: DetectionConfig) -> List[CorrelationGroup]:
    c = config.correlation
    security = sorted((s for s in signals if s.category == SignalCategory.SECURITY),
                      key=lambda s: (s.window.end, s.window.start, s.signal_id))
    groups: List[_OpenGroup] = []
    for signal in security:
        keys = entity_keys(signal, config)
        chosen: Optional[_OpenGroup] = None
        shared: Optional[str] = None
        # Most recent eligible group wins: scan newest first.
        for group in sorted(groups, key=lambda g: g.last, reverse=True):
            common = keys & group.keys
            if not common:
                continue
            gap = (signal.window.end - group.last).total_seconds()
            span = (max(signal.window.end, group.last) - min(signal.window.start, group.start)).total_seconds()
            if gap <= c.max_gap_seconds and span <= c.max_span_seconds:
                chosen, shared = group, sorted(common)[0]
                break
        if chosen is None:
            chosen = _OpenGroup()
            groups.append(chosen)
            chosen.links.append(CorrelationLink(signal_id=signal.signal_id))
        else:
            gap = max(0.0, (signal.window.end - chosen.last).total_seconds())
            chosen.links.append(CorrelationLink(signal_id=signal.signal_id, joined_on=shared, gap_seconds=gap))
        chosen.signals.append(signal)
        chosen.keys |= keys
    return [_freeze(g, config) for g in sorted(groups, key=lambda g: (g.start, g.signals[0].signal_id))]


def _freeze(group: _OpenGroup, config: DetectionConfig) -> CorrelationGroup:
    c = config.correlation
    signal_ids = tuple(s.signal_id for s in group.signals)
    event_ids = tuple(dict.fromkeys(e for s in group.signals for e in s.event_ids))
    top = max(group.signals, key=lambda s: SEVERITY_RANK[s.severity]).severity
    n = len(group.signals)
    if n >= c.min_detections_for_alert:
        alert, reason = True, f"{n} correlated detections (threshold {c.min_detections_for_alert})"
    elif SEVERITY_RANK[top] >= SEVERITY_RANK[c.alert_on_severity]:
        alert, reason = True, f"contains a {top.value}-severity detection"
    else:
        alert, reason = False, f"single {top.value}-severity detection"
    return CorrelationGroup(
        group_id=make_group_id(signal_ids), signal_ids=signal_ids, event_ids=event_ids,
        entity_keys=tuple(sorted(group.keys)),
        window=TimeWindow(start=min(s.window.start for s in group.signals),
                          end=max(s.window.end for s in group.signals)),
        links=tuple(group.links), max_severity=top, alert=alert, alert_reason=reason,
        correlator_version=CORRELATOR_VERSION, config_hash=config.config_hash,
    )
