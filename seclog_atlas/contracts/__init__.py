"""
Frozen cross-module contracts for SecLog Atlas (schema version in common.SCHEMA_VERSION).

Changing any model here is a contract change: bump SCHEMA_VERSION, update
docs/contracts.md, and record it in docs/BUILD_LOG.md.
"""

from seclog_atlas.contracts.common import (
    SCHEMA_VERSION,
    SourceStatus,
    TimeWindow,
    make_entity_id,
    make_event_id,
    stable_hash,
)
from seclog_atlas.contracts.detection import (
    CO_OCCURRENCE_NOTE,
    AlertCase,
    RiskFactor,
    make_case_id,
    CorrelationGroup,
    CorrelationLink,
    DetectionSignal,
    DetectorType,
    Severity,
    SignalCategory,
    SignalScoreType,
    make_group_id,
    make_signal_id,
)
from seclog_atlas.contracts.events import (
    CORE_FIELDS,
    EvaluationLabel,
    EventOutcome,
    NormalizedEvent,
    ParseErrorRecord,
    QualityCode,
    QualityFlag,
    RawEventReference,
    RawRecordStatus,
    SourceType,
)
from seclog_atlas.contracts.graph import EdgeBasis, EdgeType, GraphEdge, GraphNode, GraphSnapshotMeta, NodeType
from seclog_atlas.contracts.incidents import (
    ConfidenceAssessment,
    ConfidenceBand,
    EvidenceGap,
    EvidenceItem,
    EvidenceRole,
    ExplanationClass,
    GapType,
    HypothesisStatus,
    IncidentHypothesis,
    InferredRelationship,
    ScoreType,
    Uncertainty,
    UncertaintyMethod,
)
from seclog_atlas.contracts.queries import QueryExecution, QueryRequest, QuerySpec, QueryStatus, QueryType
from seclog_atlas.contracts.telemetry import SourceCoverageRecord, coverage_status
from seclog_atlas.contracts.timeline import Timeline, TimelineEntry, TimelinePhase, TimelineRole, make_timeline_id

__all__ = [name for name in dir() if not name.startswith("_")]
