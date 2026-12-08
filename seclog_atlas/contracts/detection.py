"""
Detection signal contract (contract owner: Detection/confidence workstream).

A signal is an observation that something deserves attention. It is not proof
of compromise, and its score is never a calibrated probability.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union

from pydantic import ConfigDict, Field, model_validator

from seclog_atlas.contracts.common import EVENT_ID_PATTERN, ContractModel, TimeWindow, UtcDatetime, stable_hash


class DetectorType(str, Enum):
    RULE = "rule"
    ANOMALY_MODEL = "anomaly_model"
    CORRELATION = "correlation"


class SignalCategory(str, Enum):
    SECURITY = "security"
    DATA_QUALITY = "data_quality"   # telemetry problems; excluded from security predictions (FR-13)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SignalScoreType(str, Enum):
    RULE_MATCH = "rule_match"                  # binary match; score is None
    ANOMALY_SCORE = "uncalibrated_anomaly_score"  # higher = more anomalous; NOT a probability


FeatureValue = Union[float, int, str, bool, None]


class DetectionSignal(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_id: str = Field(..., pattern=r"^SIG-[0-9a-f]{16}$")
    detector_type: DetectorType
    category: SignalCategory = SignalCategory.SECURITY
    detector_id: str = Field(..., min_length=1, description="rule_id or model name")
    detector_version: str = Field(..., min_length=1, description="Rule config or model version")
    config_hash: str = Field(..., min_length=8, description="Hash of the full detection config used")
    title: str = Field(..., min_length=1)
    event_ids: Tuple[str, ...] = Field(..., min_length=1)
    entity_ids: Tuple[str, ...] = ()
    window: TimeWindow = Field(..., description="Time span covered by the cited evidence")
    severity: Severity
    score_type: SignalScoreType
    score: Optional[float] = None
    threshold: Optional[float] = None
    reason: str = Field(..., min_length=1, description="Plain-language explanation (NFR-03)")
    matched_features: Dict[str, FeatureValue] = Field(default_factory=dict)
    created_at: UtcDatetime

    @model_validator(mode="after")
    def _check(self) -> "DetectionSignal":
        bad = [e for e in self.event_ids if not re.match(EVENT_ID_PATTERN, e)]
        if bad:
            raise ValueError(f"Invalid event IDs in signal: {bad}")
        if self.score_type == SignalScoreType.ANOMALY_SCORE and self.score is None:
            raise ValueError("Anomaly-score signals must carry a score")
        if self.score_type == SignalScoreType.RULE_MATCH and self.score is not None:
            raise ValueError("Rule-match signals must not carry a numeric score")
        expected = make_signal_id(self.detector_id, self.detector_version, self.event_ids)
        if self.signal_id != expected:
            raise ValueError(f"signal_id {self.signal_id} does not match derived ID {expected}")
        return self


def make_signal_id(detector_id: str, detector_version: str, event_ids: List[str] | Tuple[str, ...]) -> str:
    return f"SIG-{stable_hash(detector_id, detector_version, *sorted(event_ids))}"


class CorrelationLink(ContractModel):
    """Why a signal joined its group. joined_on is None for the signal that opened the group."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_id: str
    joined_on: Optional[str] = Field(default=None, description="Shared entity key, e.g. 'user:U101@DOM1'")
    gap_seconds: Optional[float] = Field(default=None, ge=0)


CO_OCCURRENCE_NOTE = "Signals are grouped because they share an entity within a time window; co-occurrence is not causation."


class CorrelationGroup(ContractModel):
    """Conventional time-window correlation (baseline B2, FR-18)."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: str = Field(..., pattern=r"^GRP-[0-9a-f]{16}$")
    signal_ids: Tuple[str, ...] = Field(..., min_length=1)
    event_ids: Tuple[str, ...] = Field(..., min_length=1)
    entity_keys: Tuple[str, ...] = ()
    window: TimeWindow
    links: Tuple[CorrelationLink, ...]
    max_severity: Severity
    alert: bool
    alert_reason: str
    correlator_version: str
    config_hash: str
    note: str = CO_OCCURRENCE_NOTE

    @model_validator(mode="after")
    def _check(self) -> "CorrelationGroup":
        if [l.signal_id for l in self.links] != list(self.signal_ids):
            raise ValueError("links must list every signal of the group, in order")
        if self.links[0].joined_on is not None or any(l.joined_on is None for l in self.links[1:]):
            raise ValueError("only the opening signal may lack a joining entity")
        return self


def make_group_id(signal_ids: List[str] | Tuple[str, ...]) -> str:
    return f"GRP-{stable_hash(*signal_ids)}"


class RiskFactor(ContractModel):
    """One multiplicative or additive part of a case's risk score, with its explanation."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(..., min_length=1)
    value: float
    detail: str = Field(..., min_length=1)


class AlertCase(ContractModel):
    """
    Cross-source case (Milestone 7): detections from any source linked through shared
    users and hosts, possibly via several hops, scored by the risk engine. The unit an
    analyst triages; `priority_rank` orders the alert queue (1 = look first).
    risk_score is a ranking, not a probability.
    """
    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str = Field(..., pattern=r"^CASE-[0-9a-f]{16}$")
    signal_ids: Tuple[str, ...] = Field(..., min_length=1)
    event_ids: Tuple[str, ...] = Field(..., min_length=1)
    entity_keys: Tuple[str, ...] = ()
    window: TimeWindow
    sources: Tuple[str, ...] = Field(..., min_length=1, description="Telemetry sources of the cited events")
    anomaly_types: Tuple[str, ...] = Field(..., min_length=1, description="e.g. failed_login, unusual_process")
    detectors: Tuple[str, ...] = Field(..., min_length=1)
    risk_score: float = Field(..., ge=0)
    risk_factors: Tuple[RiskFactor, ...] = Field(..., min_length=1)
    alert: bool
    priority_rank: int = Field(..., ge=1)
    reason: str = Field(..., min_length=1)
    correlator_version: str
    config_hash: str
    note: str = CO_OCCURRENCE_NOTE


def make_case_id(signal_ids: List[str] | Tuple[str, ...]) -> str:
    return f"CASE-{stable_hash(*sorted(signal_ids))}"
