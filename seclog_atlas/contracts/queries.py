"""
Query catalog and execution contracts (contract owner: Selector/evaluation workstream).

Isolation rule: QueryExecution is what the online selector sees. It contains
returned event IDs only and never says which of them came from the withheld
pool; that fact is recorded in the executor's evaluation-only audit log.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, FrozenSet, List, Literal, Optional, Tuple

from pydantic import ConfigDict, Field, model_validator

from seclog_atlas.contracts.common import ContractModel, TimeWindow, UtcDatetime
from seclog_atlas.contracts.events import SourceType


class QueryType(str, Enum):
    FETCH_AUTH = "fetch_auth"
    FETCH_PROCESS = "fetch_process"
    FETCH_DNS = "fetch_dns"
    FETCH_NETFLOW = "fetch_netflow"
    FETCH_RELATED_ENTITY = "fetch_related_entity"
    CHECK_SOURCE_COVERAGE = "check_source_coverage"


class QuerySpec(ContractModel):
    """A finite catalog entry. Selectors may only emit queries that match a spec."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    query_type: QueryType
    description: str
    required_params: FrozenSet[str]
    optional_params: FrozenSet[str] = frozenset()
    source_types: Tuple[SourceType, ...]
    base_cost: float = Field(..., gt=0.0)
    max_results: int = Field(..., ge=1)
    max_window_seconds: int = Field(..., ge=1)


class QueryRequest(ContractModel):
    query_id: str = Field(..., pattern=r"^QRY-[A-Za-z0-9_-]+$")
    incident_id: str
    query_type: QueryType
    params: Dict[str, str]
    time_window: TimeWindow
    selector_name: str = Field(..., description="e.g. 'q_random', 'q_fixed', 'q_active'")
    rationale: str = Field(..., min_length=1)
    impact_kind: Literal["expected_information_gain", "heuristic_proxy", "none"]
    predicted_impact: Optional[float] = None
    estimated_cost: float = Field(..., ge=0.0)
    targeted_gap_ids: List[str] = Field(default_factory=list)
    hypothesis_ids: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _impact_declared(self) -> "QueryRequest":
        if (self.impact_kind == "none") != (self.predicted_impact is None):
            raise ValueError("predicted_impact must be set iff impact_kind is not 'none'")
        return self

    def validate_against(self, spec: QuerySpec) -> List[str]:
        """Return a list of violations (empty = valid) of this request against a catalog spec."""
        problems: List[str] = []
        if spec.query_type != self.query_type:
            problems.append(f"spec {spec.query_type.value} != request {self.query_type.value}")
        missing = sorted(spec.required_params - {k for k, v in self.params.items() if v})
        if missing:
            problems.append(f"unresolved required params: {missing}")
        unknown = sorted(set(self.params) - spec.required_params - spec.optional_params)
        if unknown:
            problems.append(f"params not allowed by catalog: {unknown}")
        if self.time_window.duration_seconds > spec.max_window_seconds:
            problems.append(
                f"time window {self.time_window.duration_seconds:.0f}s exceeds max {spec.max_window_seconds}s"
            )
        return problems


class QueryStatus(str, Enum):
    RESULTS_RETURNED = "results_returned"
    ZERO_RESULTS = "zero_results"              # source available, nothing matched: a real (weak) observation
    SOURCE_UNAVAILABLE = "source_unavailable"  # source not collecting: absence carries no information
    REJECTED_INVALID = "rejected_invalid"
    REJECTED_OVER_BUDGET = "rejected_over_budget"


class QueryExecution(ContractModel):
    query_id: str
    status: QueryStatus
    returned_event_ids: List[str] = Field(default_factory=list)
    truncated: bool = False
    cost_incurred: float = Field(..., ge=0.0)
    executed_at: UtcDatetime
    message: str = ""

    @model_validator(mode="after")
    def _status_consistent(self) -> "QueryExecution":
        n = len(self.returned_event_ids)
        if self.status == QueryStatus.RESULTS_RETURNED and n == 0:
            raise ValueError("RESULTS_RETURNED requires at least one event")
        if self.status != QueryStatus.RESULTS_RETURNED and n > 0:
            raise ValueError(f"{self.status.value} must not return events")
        if self.status in (QueryStatus.REJECTED_INVALID, QueryStatus.REJECTED_OVER_BUDGET) and self.cost_incurred:
            raise ValueError("Rejected queries incur no cost")
        if self.truncated and self.status != QueryStatus.RESULTS_RETURNED:
            raise ValueError("Only queries that returned results can be truncated")
        return self
