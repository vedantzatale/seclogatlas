"""
Authentication interpretation and input hygiene shared by rules and features.

- Which events are authentication decisions (LogOff excluded by config).
- Parse quality of an event (fraction of core fields present).
- FR-09: strip label-like keys from raw_attributes before detection, with a warning.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import Iterable, List, Optional, Sequence, Tuple

from seclog_atlas.contracts import CORE_FIELDS, EventOutcome, NormalizedEvent, QualityCode, SourceType
from seclog_atlas.detection.config import DetectionConfig

log = logging.getLogger(__name__)

LABEL_LIKE_KEY = re.compile(
    r"^(label|labels|class|is_?attack|is_?malicious|malicious|red_?team|ground_?truth|gt_label|attack_label|"
    r"incident_id|scenario_step)$",
    re.IGNORECASE,
)
_MISSING_CODES = {QualityCode.MISSING_FIELD, QualityCode.PLACEHOLDER_ENTITY, QualityCode.UNPARSEABLE_FIELD}


def sanitize_events(events: Iterable[NormalizedEvent]) -> Tuple[List[NormalizedEvent], List[str]]:
    """Drop label-like raw attributes so no detector can see ground truth smuggled in by a source."""
    clean: List[NormalizedEvent] = []
    warnings: List[str] = []
    for event in events:
        event, warning = sanitize_event(event)
        if warning:
            warnings.append(warning)
        clean.append(event)
    return clean, warnings


def sanitize_event(event: NormalizedEvent) -> Tuple[NormalizedEvent, Optional[str]]:
    """One-event form of sanitize_events, for streamed detection."""
    leaked = _label_like_keys(tuple(event.raw_attributes))
    if not leaked:
        return event, None
    message = f"{event.event_id}: dropped label-like raw attributes {sorted(leaked)}"
    log.warning(message)
    attrs = {k: v for k, v in event.raw_attributes.items() if k not in leaked}
    return event.model_copy(update={"raw_attributes": attrs}), message


@lru_cache(maxsize=1024)
def _label_like_keys(keys: Tuple[str, ...]) -> Tuple[str, ...]:
    """Sources repeat the same attribute names on every row, so the regex runs once per key set."""
    return tuple(k for k in keys if LABEL_LIKE_KEY.match(k))


def auth_decisions(events: Iterable[NormalizedEvent], config: DetectionConfig) -> List[NormalizedEvent]:
    excluded = set(config.auth.exclude_actions)
    return [e for e in events if e.source_type == SourceType.AUTH and e.event_action not in excluded]


def is_failure(event: NormalizedEvent) -> bool:
    return event.outcome == EventOutcome.FAILURE


def is_success(event: NormalizedEvent) -> bool:
    return event.outcome == EventOutcome.SUCCESS


def missing_core_fields(event: NormalizedEvent) -> int:
    flagged = {f.field for f in event.quality_flags if f.code in _MISSING_CODES}
    return sum(1 for name in CORE_FIELDS[event.source_type] if getattr(event, name) is None or name in flagged)


def parse_quality(event: NormalizedEvent) -> float:
    core = CORE_FIELDS[event.source_type]
    return 1.0 - missing_core_fields(event) / len(core)


def chronological(events: Sequence[NormalizedEvent]) -> List[NormalizedEvent]:
    """Canonical processing order; makes every detector independent of input order."""
    return sorted(events, key=lambda e: (e.event_time, e.event_id))
