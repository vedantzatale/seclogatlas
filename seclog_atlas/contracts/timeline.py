"""
Timeline contract (Milestone 8; brief: timeline reconstruction).

A timeline is the chronological, cross-source story of an alert case or of one
entity (user or host). Every entry is a stored event and carries its pointers back
to the raw source lines, so an analyst can check the evidence line by line.

- EVIDENCE entries are events cited by a detection.
- CONTEXT entries are surrounding activity of the same entities. A context entry
  was not flagged by anything, which does not make it benign.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional, Tuple

from pydantic import ConfigDict, Field, model_validator

from seclog_atlas.contracts.common import EVENT_ID_PATTERN, ContractModel, TimeWindow, UtcDatetime, stable_hash
from seclog_atlas.contracts.events import EventOutcome, RawEventReference, SourceType


class TimelineRole(str, Enum):
    EVIDENCE = "evidence"      # cited by at least one detection
    CONTEXT = "context"        # same entities, near the evidence in time, not flagged


class TimelineEntry(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(..., pattern=EVENT_ID_PATTERN)
    event_time: UtcDatetime
    source_type: SourceType
    event_action: str
    outcome: EventOutcome
    user_id: Optional[str] = None
    target_user_id: Optional[str] = None
    host_id: Optional[str] = None
    src_host_id: Optional[str] = None
    dst_host_id: Optional[str] = None
    multiplicity: int = Field(default=1, ge=1)
    summary: str = Field(..., min_length=1, description="One human-readable line, e.g. 'U1@D logon C1 -> C2 (failure)'")
    role: TimelineRole
    signal_ids: Tuple[str, ...] = ()
    detectors: Tuple[str, ...] = ()
    stage: Optional[str] = Field(default=None, description="Indicative attack stage of the detections; None for context")
    raw_references: Tuple[RawEventReference, ...] = ()

    @model_validator(mode="after")
    def _evidence_is_cited(self) -> "TimelineEntry":
        if (self.role == TimelineRole.EVIDENCE) != bool(self.signal_ids):
            raise ValueError("Evidence entries must cite signals; context entries must not")
        return self


class TimelinePhase(ContractModel):
    """One indicative stage of the story: its first and last evidence, ordered by first appearance."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    stage: str
    window: TimeWindow
    detectors: Tuple[str, ...] = Field(..., min_length=1)
    entities: Tuple[str, ...] = ()
    evidence_count: int = Field(..., ge=1)


class Timeline(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    timeline_id: str = Field(..., pattern=r"^TL-[0-9a-f]{16}$")
    subject: str = Field(..., description="'case:CASE-...', 'user:U1@D' or 'host:C1'")
    dataset_id: Optional[str] = None
    window: TimeWindow
    entries: Tuple[TimelineEntry, ...] = ()
    phases: Tuple[TimelinePhase, ...] = ()
    evidence_count: int = Field(..., ge=0)
    context_count: int = Field(..., ge=0)
    truncated: bool = Field(..., description="True if context was capped; evidence is never dropped")
    notes: Tuple[str, ...] = ()
    builder_version: str
    config_hash: str
    built_at: Optional[UtcDatetime] = None

    @model_validator(mode="after")
    def _consistent(self) -> "Timeline":
        times = [e.event_time for e in self.entries]
        if times != sorted(times):
            raise ValueError("Timeline entries must be in time order")
        evidence = sum(e.role == TimelineRole.EVIDENCE for e in self.entries)
        if (evidence, len(self.entries) - evidence) != (self.evidence_count, self.context_count):
            raise ValueError("evidence_count/context_count do not match the entries")
        return self


def make_timeline_id(subject: str, window: TimeWindow, config_hash: str) -> str:
    return f"TL-{stable_hash(subject, window.start.isoformat(), window.end.isoformat(), config_hash)}"
