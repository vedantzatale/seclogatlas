"""
Incident hypothesis, evidence-gap and confidence contracts.

Hypotheses are candidate explanations, never verdicts. Several hypotheses for
the same incident_id compete; the confidence layer scores them, and the gap and
selector layers look for evidence that separates them.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, List, Optional

from pydantic import Field, model_validator

from seclog_atlas.contracts.common import ContractModel, SourceStatus, TimeWindow, UtcDatetime
from seclog_atlas.contracts.events import SourceType
from seclog_atlas.contracts.graph import EdgeType


class EvidenceRole(str, Enum):
    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"
    INFERRED = "inferred"
    UNAVAILABLE = "unavailable"


class EvidenceItem(ContractModel):
    role: EvidenceRole
    reason: str = Field(..., min_length=1)
    event_id: Optional[str] = None
    gap_id: Optional[str] = None

    @model_validator(mode="after")
    def _reference(self) -> "EvidenceItem":
        if self.role == EvidenceRole.UNAVAILABLE:
            if self.gap_id is None or self.event_id is not None:
                raise ValueError("UNAVAILABLE evidence references a gap_id and no event_id")
        elif self.event_id is None:
            raise ValueError(f"{self.role.value} evidence must reference an event_id")
        return self


class InferredRelationship(ContractModel):
    from_id: str
    to_id: str
    relation_type: EdgeType
    basis: str = Field(..., min_length=1)


class ExplanationClass(str, Enum):
    SUSPICIOUS = "suspicious"
    BENIGN_ALTERNATIVE = "benign_alternative"
    UNDETERMINED = "undetermined"


class HypothesisStatus(str, Enum):
    CANDIDATE = "candidate"
    MERGED = "merged"
    CLOSED = "closed"


class IncidentHypothesis(ContractModel):
    hypothesis_id: str = Field(..., pattern=r"^HYP-[A-Za-z0-9_-]+$")
    incident_id: str = Field(..., pattern=r"^INC-[A-Za-z0-9_-]+$", description="Groups competing hypotheses")
    title: str
    explanation_class: ExplanationClass
    seed_event_ids: List[str] = Field(..., min_length=1)
    event_ids: List[str] = Field(..., min_length=1)
    entity_ids: List[str] = Field(default_factory=list)
    candidate_narrative: str = Field(..., description="Neutral, evidence-grounded; 'consistent with', not 'confirmed'")
    supporting_evidence: List[EvidenceItem] = Field(default_factory=list)
    contradicting_evidence: List[EvidenceItem] = Field(default_factory=list)
    inferred_relationships: List[InferredRelationship] = Field(default_factory=list)
    evidence_gap_ids: List[str] = Field(default_factory=list)
    graph_version: str
    status: HypothesisStatus = HypothesisStatus.CANDIDATE

    @model_validator(mode="after")
    def _references_closed(self) -> "IncidentHypothesis":
        known = set(self.event_ids)
        missing_seeds = set(self.seed_event_ids) - known
        if missing_seeds:
            raise ValueError(f"Seed events not in event_ids: {sorted(missing_seeds)}")
        cited = {
            e.event_id for e in self.supporting_evidence + self.contradicting_evidence
            if e.event_id is not None
        }
        if cited - known:
            raise ValueError(f"Evidence cites events not in event_ids: {sorted(cited - known)}")
        if any(e.role not in (EvidenceRole.SUPPORTING, EvidenceRole.INFERRED) for e in self.supporting_evidence):
            raise ValueError("supporting_evidence may only contain SUPPORTING or INFERRED items")
        if any(e.role != EvidenceRole.CONTRADICTING for e in self.contradicting_evidence):
            raise ValueError("contradicting_evidence may only contain CONTRADICTING items")
        return self


class GapType(str, Enum):
    MISSING_EVENT = "missing_event"            # expected evidence absent while source believed available
    SOURCE_UNAVAILABLE = "source_unavailable"  # source not collecting for host/interval
    MISSING_FIELD = "missing_field"
    UNRESOLVED_ENTITY = "unresolved_entity"
    TIME_UNCERTAINTY = "time_uncertainty"


class EvidenceGap(ContractModel):
    gap_id: str = Field(..., pattern=r"^GAP-[A-Za-z0-9_-]+$")
    hypothesis_id: str
    gap_type: GapType
    gap_rule_id: str = Field(..., min_length=1, description="Explicit rule/template that produced this gap")
    expected_evidence: str
    source_type: Optional[SourceType] = None
    relevant_entities: List[str] = Field(default_factory=list)
    time_window: TimeWindow
    reason: str = Field(..., min_length=1)
    source_status: SourceStatus
    discriminates_between: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _status_consistent(self) -> "EvidenceGap":
        if self.gap_type == GapType.SOURCE_UNAVAILABLE and self.source_status != SourceStatus.UNAVAILABLE:
            raise ValueError("SOURCE_UNAVAILABLE gaps must have source_status=unavailable")
        if self.gap_type == GapType.MISSING_EVENT and self.source_status == SourceStatus.UNAVAILABLE:
            raise ValueError("A MISSING_EVENT gap cannot be declared while the source is unavailable")
        return self


class ScoreType(str, Enum):
    CALIBRATED_PROBABILITY = "calibrated_probability"
    HEURISTIC_RANK_SCORE = "heuristic_rank_score"


class UncertaintyMethod(str, Enum):
    ENTROPY = "entropy"
    ENSEMBLE_SPREAD = "ensemble_spread"
    HEURISTIC = "heuristic"


class ConfidenceBand(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    ABSTAIN = "abstain"


class Uncertainty(ContractModel):
    method: UncertaintyMethod
    value: float = Field(..., ge=0.0)


class ConfidenceAssessment(ContractModel):
    hypothesis_id: str
    score_type: ScoreType
    probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    rank_score: float
    uncertainty: Uncertainty
    confidence_band: ConfidenceBand
    supporting_event_count: int = Field(..., ge=0)
    contradicting_event_count: int = Field(..., ge=0)
    missingness_summary: Dict[str, int] = Field(default_factory=dict)
    calibration_version: Optional[str] = None
    abstain_reason: Optional[str] = None
    assessed_at: UtcDatetime

    @model_validator(mode="after")
    def _score_type_honest(self) -> "ConfidenceAssessment":
        if self.score_type == ScoreType.CALIBRATED_PROBABILITY:
            if self.probability is None or not self.calibration_version:
                raise ValueError("Calibrated probabilities require probability and calibration_version")
        elif self.probability is not None:
            raise ValueError("Heuristic rank scores must not expose a probability")
        if self.confidence_band == ConfidenceBand.ABSTAIN and not self.abstain_reason:
            raise ValueError("Abstentions must state abstain_reason")
        return self
