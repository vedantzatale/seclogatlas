"""
Temporal entity-evidence graph contract (contract owner: Graph/hypotheses workstream).

Observed edges come straight from a normalized event. Inferred edges come from a
rule or model and must say why. The UI and confidence model rely on this split.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, Optional, Tuple

from pydantic import Field, model_validator

from seclog_atlas.contracts.common import ContractModel, UtcDatetime


class NodeType(str, Enum):
    EVENT = "event"
    USER = "user"
    HOST = "host"
    PROCESS = "process"
    IP = "ip"
    DOMAIN = "domain"
    HYPOTHESIS = "hypothesis"
    EVIDENCE_GAP = "evidence_gap"


class EdgeType(str, Enum):
    OBSERVED_ON = "OBSERVED_ON"
    PERFORMED_BY = "PERFORMED_BY"
    SPAWNED = "SPAWNED"
    COMMUNICATED_WITH = "COMMUNICATED_WITH"
    TEMPORALLY_PRECEDES = "TEMPORALLY_PRECEDES"
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    DERIVED_FROM = "DERIVED_FROM"


class EdgeBasis(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"


class GraphNode(ContractModel):
    node_id: str = Field(..., min_length=1, description="Event ID for event nodes, entity ID otherwise")
    node_type: NodeType
    label: str = ""
    attributes: Dict[str, Any] = Field(default_factory=dict)
    provenance_event_ids: Tuple[str, ...] = ()

    @model_validator(mode="after")
    def _event_nodes_trace_to_source(self) -> "GraphNode":
        if self.node_type == NodeType.EVENT:
            if self.provenance_event_ids != (self.node_id,):
                raise ValueError("Event nodes must list exactly their own event_id as provenance")
            for key in ("source_event_id", "dataset_id"):
                if key not in self.attributes:
                    raise ValueError(f"Event node {self.node_id} missing provenance attribute '{key}'")
        return self


class GraphEdge(ContractModel):
    edge_id: str = Field(..., min_length=1)
    src: str
    dst: str
    edge_type: EdgeType
    basis: EdgeBasis
    event_time: Optional[UtcDatetime] = None
    provenance_event_ids: Tuple[str, ...] = ()
    inference_reason: Optional[str] = None
    inference_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    producer: Optional[str] = Field(default=None, description="Rule/model that created an inferred edge, with version")

    @model_validator(mode="after")
    def _basis_requirements(self) -> "GraphEdge":
        if self.basis == EdgeBasis.OBSERVED and not self.provenance_event_ids:
            raise ValueError("Observed edges must cite at least one provenance event")
        if self.basis == EdgeBasis.INFERRED and not (self.inference_reason and self.producer):
            raise ValueError("Inferred edges must record inference_reason and producer")
        return self


class GraphSnapshotMeta(ContractModel):
    graph_version: str
    dataset_id: str
    config_hash: str
    created_at: UtcDatetime
    node_count: int = Field(..., ge=0)
    edge_count: int = Field(..., ge=0)
