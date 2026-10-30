"""
Shared primitives for SecLog Atlas cross-module contracts.

Every contract model forbids unknown fields so that schema drift between the
four workstreams (data, detection, graph, selector) fails loudly at the
boundary instead of silently propagating.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Optional

from pydantic import AfterValidator, BaseModel, ConfigDict, model_validator

SCHEMA_VERSION = "1.0.0"


class ContractModel(BaseModel):
    """Base class for all frozen-interface models."""
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


def _ensure_utc(value: datetime) -> datetime:
    """Reject naive datetimes; convert aware datetimes to UTC."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("datetime must be timezone-aware (UTC is used internally)")
    return value.astimezone(timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_ensure_utc)]


class SourceStatus(str, Enum):
    """
    Telemetry availability for a source/host/interval.

    AVAILABLE means the source was collecting; an empty result from an
    AVAILABLE source is a real (weak) observation. UNAVAILABLE means absence
    of events carries no information. UNKNOWN means coverage was not recorded.
    """
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


class TimeWindow(ContractModel):
    """Closed interval [start, end] in UTC."""
    start: UtcDatetime
    end: UtcDatetime

    @model_validator(mode="after")
    def _ordered(self) -> "TimeWindow":
        if self.end < self.start:
            raise ValueError(f"TimeWindow end {self.end} precedes start {self.start}")
        return self

    def contains(self, moment: datetime) -> bool:
        return self.start <= _ensure_utc(moment) <= self.end

    def overlaps(self, other: "TimeWindow") -> bool:
        return self.start <= other.end and other.start <= self.end

    @property
    def duration_seconds(self) -> float:
        return (self.end - self.start).total_seconds()


def stable_hash(*parts: str, length: int = 16) -> str:
    """Deterministic short hex digest of the given parts (order-sensitive)."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return digest[:length]


def make_event_id(dataset_id: str, source_type: str, source_event_id: str) -> str:
    """Normalized event ID derived from provenance, so re-ingestion is idempotent."""
    return f"EVT-{stable_hash(dataset_id, source_type, source_event_id)}"


def make_entity_id(entity_type: str, value: str) -> str:
    """Canonical entity reference, e.g. 'host:C305' or 'user:U101@DOM1'."""
    return f"{entity_type}:{value}"


EVENT_ID_PATTERN = r"^EVT-[0-9a-f]{16}$"


def optional_str(value: Optional[str]) -> Optional[str]:
    """Collapse empty strings to None so 'missing' has a single representation."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None
