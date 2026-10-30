"""
Canonical normalized event schema (contract owner: Data workstream).

Design decisions (see docs/contracts.md):
- Evaluation labels are deliberately NOT a field of NormalizedEvent. Labels live
  in a separate evaluation-only store so the online pipeline cannot read them.
- event_id is derived from (dataset_id, source_type, source_event_id); the
  validator rejects any event whose ID does not match its provenance.
- A core field that is None must be explained by a MISSING_FIELD quality flag,
  so "the source did not provide it" is never confused with "not applicable".
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from pydantic import ConfigDict, Field, model_validator

from seclog_atlas.contracts.common import (
    EVENT_ID_PATTERN,
    SCHEMA_VERSION,
    ContractModel,
    UtcDatetime,
    make_entity_id,
    make_event_id,
)


class SourceType(str, Enum):
    AUTH = "auth"
    PROCESS = "process"
    DNS = "dns"
    NETFLOW = "netflow"


class EventOutcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class QualityCode(str, Enum):
    MISSING_FIELD = "missing_field"
    UNPARSEABLE_FIELD = "unparseable_field"
    PLACEHOLDER_ENTITY = "placeholder_entity"      # e.g. LANL '?' or ANONYMOUS LOGON
    RELATIVE_TIMESTAMP = "relative_timestamp"      # source time is an offset, anchored via manifest
    TIMEZONE_ASSUMED = "timezone_assumed"          # naive source timestamp interpreted as UTC by documented rule
    TIMESTAMP_SKEW_SUSPECTED = "timestamp_skew_suspected"
    DELAYED_ARRIVAL = "delayed_arrival"
    DUPLICATE_SUSPECTED = "duplicate_suspected"


MISSING_EXPLANATIONS = frozenset({
    QualityCode.MISSING_FIELD, QualityCode.UNPARSEABLE_FIELD, QualityCode.PLACEHOLDER_ENTITY,
})


class QualityFlag(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: QualityCode
    field: Optional[str] = None
    detail: Optional[str] = None


# Fields every parser must populate for a source type, or flag as missing.
CORE_FIELDS: Dict[SourceType, FrozenSet[str]] = {
    SourceType.AUTH: frozenset({"user_id", "src_host_id", "dst_host_id", "host_id"}),
    SourceType.PROCESS: frozenset({"user_id", "host_id", "process_name"}),
    SourceType.DNS: frozenset({"src_host_id", "host_id", "dns_query"}),
    SourceType.NETFLOW: frozenset({"src_host_id", "dst_host_id", "host_id", "dst_port", "protocol"}),
}

# Entity-bearing fields and the entity type they resolve to.
ENTITY_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("host_id", "host"),
    ("src_host_id", "host"),
    ("dst_host_id", "host"),
    ("user_id", "user"),
    ("target_user_id", "user"),
    ("process_name", "process"),
    ("src_ip", "ip"),
    ("dst_ip", "ip"),
    ("dns_query", "domain"),
)


class NormalizedEvent(ContractModel):
    """One normalized security event with full provenance to its source record."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = SCHEMA_VERSION
    event_id: str = Field(..., pattern=EVENT_ID_PATTERN)
    dataset_id: str = Field(..., min_length=1)
    source_type: SourceType
    source_event_id: str = Field(..., min_length=1, description="Pointer to the original record, e.g. 'auth:12'")

    event_time: UtcDatetime
    event_time_raw: str = Field(..., description="Timestamp exactly as it appeared in the source")
    ingest_time: UtcDatetime

    # host_id = the host on which the event was recorded/primarily occurred.
    host_id: Optional[str] = None
    src_host_id: Optional[str] = None
    dst_host_id: Optional[str] = None
    user_id: Optional[str] = None
    target_user_id: Optional[str] = None
    process_name: Optional[str] = None
    process_id: Optional[str] = None
    parent_process_id: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    # Ports are strings: anonymized datasets (LANL) use tokens such as 'N2001'.
    src_port: Optional[str] = None
    dst_port: Optional[str] = None
    protocol: Optional[str] = None
    dns_query: Optional[str] = None

    event_action: str = Field(..., min_length=1, description="Normalized verb, e.g. 'logon', 'process_start'")
    outcome: EventOutcome = EventOutcome.UNKNOWN
    multiplicity: int = Field(
        default=1, ge=1,
        description="Identical source rows collapsed into this event (FR-06); counts must use this, not 1",
    )

    raw_attributes: Dict[str, Any] = Field(default_factory=dict)
    quality_flags: Tuple[QualityFlag, ...] = ()

    @model_validator(mode="after")
    def _check_provenance_and_missingness(self) -> "NormalizedEvent":
        expected = make_event_id(self.dataset_id, self.source_type.value, self.source_event_id)
        if self.event_id != expected:
            raise ValueError(
                f"event_id {self.event_id} does not match provenance-derived ID {expected}"
            )
        flagged_missing = {f.field for f in self.quality_flags if f.code in MISSING_EXPLANATIONS}
        unexplained = sorted(
            name for name in CORE_FIELDS[self.source_type]
            if getattr(self, name) is None and name not in flagged_missing
        )
        if unexplained:
            raise ValueError(
                f"Core fields {unexplained} are None without a missing/unparseable/placeholder quality flag"
            )
        return self

    def entity_refs(self) -> List[str]:
        """Canonical entity IDs referenced by this event, de-duplicated, in field order."""
        refs: List[str] = []
        for field_name, entity_type in ENTITY_FIELDS:
            value = getattr(self, field_name)
            if value is not None:
                ref = make_entity_id(entity_type, value)
                if ref not in refs:
                    refs.append(ref)
        return refs


class RawRecordStatus(str, Enum):
    PARSED = "parsed"
    PARSE_ERROR = "parse_error"
    DUPLICATE_COLLAPSED = "duplicate_collapsed"  # identical to an earlier row; counted in its multiplicity


class RawEventReference(ContractModel):
    """Immutable pointer from a normalized event (or parse error) back to the raw bytes."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_id: str
    source_type: SourceType
    source_event_id: str
    file_path: str = Field(..., description="Path relative to the dataset root")
    line_number: int = Field(..., ge=1)
    raw_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    status: RawRecordStatus
    event_id: Optional[str] = Field(
        default=None, pattern=EVENT_ID_PATTERN,
        description="Normalized event this row produced or was collapsed into; None for parse errors",
    )


class ParseErrorRecord(ContractModel):
    """A malformed source row. Never silently dropped; surfaced in the quality report."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_id: str
    source_type: SourceType
    source_event_id: str
    file_path: str
    line_number: int = Field(..., ge=1)
    raw_line: str
    error: str = Field(..., min_length=1)
    detected_at: UtcDatetime


class EvaluationLabel(ContractModel):
    """
    Ground-truth annotation. EVALUATION-ONLY: must never be passed to detection,
    graph, hypothesis, confidence, or selector code. Absence of a label means
    'unknown', never 'benign'.
    """
    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_id: str
    label_source: str = Field(..., description="e.g. 'lanl_redteam', 'scenario_manifest'")
    label: str = Field(..., description="e.g. 'redteam', 'scenario_step'")
    event_id: Optional[str] = Field(default=None, pattern=EVENT_ID_PATTERN)
    match_key: Dict[str, str] = Field(
        default_factory=dict,
        description="Fields used to match the label when it does not name an event (LANL red-team rows)",
    )
