"""
Data schemas and models for SecLog Atlas Next-Best-Evidence Selection Engine.

Implements Pydantic v2 data models for incident hypotheses, telemetry health status,
evidence gaps, candidate investigative queries, selection decisions, and scientific
evaluation metrics.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator, model_validator


class TelemetryState(str, Enum):
    """Operational health state of a telemetry sensor or log pipeline."""
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
    RESTRICTED = "RESTRICTED"
    LATENCY_DELAYED = "LATENCY_DELAYED"


class TelemetryStatus(BaseModel):
    """
    Status of an enterprise telemetry source (e.g., EDR, DNS, Windows Event Logs).
    
    Attributes:
        source_id: Unique identifier of the telemetry source (e.g. 'edr_endpoint').
        status: Operational state of the telemetry pipeline.
        reliability: Sensor capture probability given event occurrence in [0.0, 1.0].
        drop_rate: Missingness or loss rate in [0.0, 1.0].
        query_latency_ms: Estimated average query response time.
        cost_factor: Telemetry source query cost multiplier.
        description: Informative description of the source.
    """
    source_id: str = Field(..., description="Telemetry source identifier")
    status: TelemetryState = Field(
        default=TelemetryState.AVAILABLE,
        description="Current operational status"
    )
    reliability: float = Field(
        default=0.95,
        ge=0.0,
        le=1.0,
        description="Probability that an occurring event is captured by the sensor"
    )
    drop_rate: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Network/ingestion dropout rate"
    )
    query_latency_ms: float = Field(
        default=50.0,
        ge=0.0,
        description="Expected execution latency in milliseconds"
    )
    cost_factor: float = Field(
        default=1.0,
        ge=0.0,
        description="Relative cost weighting multiplier for this source"
    )
    description: Optional[str] = Field(
        default=None,
        description="Description of the telemetry source"
    )

    @property
    def is_accessible(self) -> bool:
        """Indicates whether this telemetry source can be actively queried."""
        return self.status not in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED)

    @property
    def effective_detection_rate(self) -> float:
        """Effective rate of capturing an event accounting for reliability and drop rate."""
        if not self.is_accessible:
            return 0.0
        return self.reliability * (1.0 - self.drop_rate)


class Hypothesis(BaseModel):
    """
    Incident hypothesis representing a suspected attack tactic or benign explanation.

    Attributes:
        id: Unique identifier for the hypothesis (e.g. 'H_RANSOMWARE').
        name: Human-readable name.
        probability: Current belief probability in [0.0, 1.0].
        is_threat: Whether this hypothesis represents a true threat or benign activity.
        description: Detailed rationale or forensic context.
        mitre_technique: MITRE ATT&CK technique identifier if applicable (e.g. 'T1059.001').
        metadata: Arbitrary metadata dictionary for research logging.
    """
    id: str = Field(..., description="Unique identifier for hypothesis")
    name: str = Field(..., description="Descriptive title of hypothesis")
    probability: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Belief probability assigned to this hypothesis"
    )
    is_threat: bool = Field(
        default=True,
        description="True if malicious/threat; False if benign/false-positive"
    )
    description: Optional[str] = Field(
        default=None,
        description="Forensic context and explanation"
    )
    mitre_technique: Optional[str] = Field(
        default=None,
        description="Associated MITRE ATT&CK technique code"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional forensic parameters"
    )


class EvidenceGap(BaseModel):
    """
    Identified absence of critical forensic telemetry or observable facts.

    Attributes:
        id: Unique identifier for the evidence gap.
        description: Description of the missing information.
        target_entity: Entity under investigation (host, user, process, IP).
        telemetry_source: Required telemetry source to address this gap.
        related_hypotheses: Hypotheses that this evidence would discriminate.
        priority_weight: Importance weighting of the gap.
        metadata: Domain-specific context.
    """
    id: str = Field(..., description="Unique identifier for the evidence gap")
    description: str = Field(..., description="Description of the missing evidence")
    target_entity: str = Field(..., description="Target host, user, network address, or process")
    telemetry_source: str = Field(..., description="Associated telemetry source")
    related_hypotheses: List[str] = Field(
        default_factory=list,
        description="IDs of hypotheses impacted by this gap"
    )
    priority_weight: float = Field(
        default=1.0,
        ge=0.0,
        description="Analytical priority weighting"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Auxiliary gap details"
    )


class CandidateQuery(BaseModel):
    """
    An executable investigative query targeting a specific telemetry source.

    Attributes:
        id: Unique query identifier.
        name: Concise query title.
        telemetry_source: The source to execute against.
        query_string: The query or filter expression.
        parameters: Concrete search parameters (time range, host, regex, etc.).
        targeted_gap_ids: Evidence gap IDs that this query addresses.
        estimated_cost: Pre-computed or model-estimated query cost.
        expected_outcomes: Discrete possible outcomes (e.g. ['events_present', 'events_absent']).
        outcome_likelihoods: Likelihood table P(outcome | hypothesis_id, query).
        metadata: Research annotations or telemetry source constraints.
    """
    id: str = Field(..., description="Unique query identifier")
    name: str = Field(..., description="Name or title of query")
    telemetry_source: str = Field(..., description="Target telemetry source")
    query_string: str = Field(..., description="Query expression or filter syntax")
    parameters: Dict[str, Any] = Field(
        default_factory=dict,
        description="Query filter parameters"
    )
    targeted_gap_ids: List[str] = Field(
        default_factory=list,
        description="Evidence gaps addressed by this query"
    )
    estimated_cost: float = Field(
        default=1.0,
        ge=0.0,
        description="Estimated compute/financial/operational cost"
    )
    expected_outcomes: List[str] = Field(
        default_factory=lambda: ["events_present", "events_absent"],
        description="Discrete set of possible query outcomes"
    )
    outcome_likelihoods: Dict[str, Dict[str, float]] = Field(
        default_factory=dict,
        description="Conditional probabilities: {hypothesis_id: {outcome: P(outcome|H_i, q)}}"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary query metadata"
    )

    @field_validator("outcome_likelihoods")
    @classmethod
    def validate_likelihoods(cls, v: Dict[str, Dict[str, float]]) -> Dict[str, Dict[str, float]]:
        """Verify that likelihood distributions for each hypothesis are non-negative and sum to ~1.0."""
        for hyp_id, outcomes in v.items():
            for outcome, prob in outcomes.items():
                if prob < 0.0 or prob > 1.0 + 1e-6:
                    raise ValueError(f"Probability for {hyp_id} outcome '{outcome}' must be in [0, 1], got {prob}")
            total = sum(outcomes.values())
            if outcomes and not (0.95 <= total <= 1.05):
                raise ValueError(
                    f"Outcome likelihoods for hypothesis '{hyp_id}' must sum to approximately 1.0, got {total:.4f}"
                )
        return v


class SelectionDecision(BaseModel):
    """
    The decision output of the Next-Best-Evidence selection engine.

    Attributes:
        selected_query: The optimal query chosen for immediate execution (None if no feasible queries).
        expected_information_gain: EIG of the selected query.
        estimated_cost: Cost of the selected query.
        cost_normalized_score: EIG / (Cost + epsilon).
        ranking: Ranked list of all evaluated candidate queries with metrics.
        rationale: Explanatory audit trail for analysts.
        timestamp: Generation timestamp.
    """
    selected_query: Optional[CandidateQuery] = Field(
        default=None,
        description="The chosen candidate query, or None if no query is feasible"
    )
    expected_information_gain: float = Field(
        default=0.0,
        ge=0.0,
        description="Expected Information Gain of selected query"
    )
    estimated_cost: float = Field(
        default=0.0,
        ge=0.0,
        description="Estimated cost of selected query"
    )
    cost_normalized_score: float = Field(
        default=0.0,
        ge=0.0,
        description="Cost-normalized efficiency score"
    )
    ranking: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Ranked candidate queries with their EIG, cost, and feasibility"
    )
    rationale: str = Field(
        default="",
        description="Human-readable decision rationale"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Decision timestamp"
    )


class QueryResult(BaseModel):
    """
    Result returned after executing an investigative query against the visible log store.

    Attributes:
        query_id: ID of the executed query.
        telemetry_source: Source queried.
        status: Execution status ('SUCCESS', 'TELEMETRY_UNAVAILABLE', 'TIMEOUT', etc.).
        outcome: Discrete outcome categorized for Bayesian updating.
        events: Retrieved matching forensic log events.
        raw_events_count: Number of records matching the query.
        execution_time_ms: Query runtime.
        actual_cost: Incurred cost for query execution.
        metadata: Execution trace metadata.
    """
    query_id: str = Field(..., description="ID of the executed query")
    telemetry_source: str = Field(..., description="Target telemetry source")
    status: str = Field(
        default="SUCCESS",
        description="Execution status code"
    )
    outcome: str = Field(
        ...,
        description="Categorized outcome (e.g. 'events_present' or 'events_absent')"
    )
    events: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="List of matched event dictionaries"
    )
    raw_events_count: int = Field(
        default=0,
        ge=0,
        description="Total matched records count"
    )
    execution_time_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Execution runtime in milliseconds"
    )
    actual_cost: float = Field(
        default=0.0,
        ge=0.0,
        description="Actual execution cost"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Execution metadata"
    )


class MetricResults(BaseModel):
    """
    Comprehensive evaluation metrics for benchmark research comparisons.

    Attributes:
        brier_score: Mean squared error of probabilistic predictions against ground truth.
        entropy: Current Shannon entropy of the hypothesis distribution.
        precision: Threat classification precision.
        recall: Threat classification recall.
        f1_score: Harmonic mean of precision and recall.
        cumulative_cost: Total cost incurred across all queries executed so far.
        events_recovered: Total relevant events extracted from telemetry.
        queries_executed: Number of investigative queries dispatched.
        correct_hypothesis_identified: True if top hypothesis matches ground truth.
        top_hypothesis_id: ID of hypothesis with highest probability.
        top_hypothesis_probability: Posterior probability of the top hypothesis.
        metadata: Benchmark details and scenario IDs.
    """
    brier_score: float = Field(..., description="Multi-class or binary Brier score")
    entropy: float = Field(..., description="Shannon entropy in bits")
    precision: float = Field(..., ge=0.0, le=1.0, description="Classification precision")
    recall: float = Field(..., ge=0.0, le=1.0, description="Classification recall")
    f1_score: float = Field(..., ge=0.0, le=1.0, description="Classification F1 score")
    cumulative_cost: float = Field(default=0.0, ge=0.0, description="Cumulative query cost")
    events_recovered: int = Field(default=0, ge=0, description="Count of retrieved events")
    queries_executed: int = Field(default=0, ge=0, description="Count of queries executed")
    correct_hypothesis_identified: bool = Field(
        default=False,
        description="Whether top hypothesis matches ground truth active hypothesis"
    )
    top_hypothesis_id: str = Field(default="", description="ID of leading hypothesis")
    top_hypothesis_probability: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Probability of leading hypothesis"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Benchmark metadata and experiment logging"
    )
