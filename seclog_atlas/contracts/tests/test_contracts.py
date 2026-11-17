"""Each test pins one rule of the frozen contracts (docs/contracts.md)."""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from seclog_atlas.contracts import (
    ConfidenceAssessment,
    ConfidenceBand,
    DetectionSignal,
    DetectorType,
    EdgeBasis,
    EdgeType,
    EvidenceGap,
    EvidenceItem,
    EvidenceRole,
    ExplanationClass,
    GapType,
    GraphEdge,
    GraphNode,
    IncidentHypothesis,
    NodeType,
    NormalizedEvent,
    QualityCode,
    QualityFlag,
    QueryExecution,
    QueryRequest,
    QuerySpec,
    QueryStatus,
    QueryType,
    ScoreType,
    Severity,
    SignalScoreType,
    SourceCoverageRecord,
    SourceStatus,
    SourceType,
    TimeWindow,
    Uncertainty,
    UncertaintyMethod,
    coverage_status,
    make_event_id,
    make_signal_id,
)

T0 = datetime(2026, 1, 5, tzinfo=timezone.utc)


def auth_event(**overrides) -> NormalizedEvent:
    fields = dict(
        dataset_id="ds",
        source_type=SourceType.AUTH,
        source_event_id="auth:2",
        event_time=T0,
        event_time_raw="3600",
        ingest_time=T0,
        host_id="C305",
        src_host_id="C17",
        dst_host_id="C305",
        user_id="U101@DOM1",
        event_action="logon",
    )
    fields.update(overrides)
    fields.setdefault("event_id", make_event_id(fields["dataset_id"], "auth", fields["source_event_id"]))
    return NormalizedEvent(**fields)


# --- events ---------------------------------------------------------------

def test_event_id_is_deterministic_and_provenance_bound():
    assert make_event_id("ds", "auth", "auth:2") == make_event_id("ds", "auth", "auth:2")
    assert make_event_id("ds", "auth", "auth:2") != make_event_id("ds", "auth", "auth:3")
    with pytest.raises(ValidationError, match="provenance"):
        auth_event(event_id=make_event_id("ds", "auth", "auth:999"))


def test_naive_timestamps_rejected_and_aware_converted_to_utc():
    with pytest.raises(ValidationError, match="timezone-aware"):
        auth_event(event_time=datetime(2026, 1, 5))
    ist = timezone(timedelta(hours=5, minutes=30))
    ev = auth_event(event_time=datetime(2026, 1, 5, 5, 30, tzinfo=ist))
    assert ev.event_time == T0 and ev.event_time.tzinfo == timezone.utc


def test_missing_core_field_requires_quality_flag():
    with pytest.raises(ValidationError, match="user_id"):
        auth_event(user_id=None)
    ev = auth_event(user_id=None, quality_flags=(QualityFlag(code=QualityCode.MISSING_FIELD, field="user_id"),))
    assert ev.user_id is None


def test_event_has_no_label_field_and_rejects_unknown_fields():
    assert "label" not in NormalizedEvent.model_fields
    with pytest.raises(ValidationError):
        auth_event(label="malicious")


def test_events_are_immutable():
    ev = auth_event()
    with pytest.raises(ValidationError):
        ev.user_id = "someone-else"


def test_entity_refs_are_canonical_and_deduplicated():
    assert auth_event().entity_refs() == ["host:C305", "host:C17", "user:U101@DOM1"]


# --- telemetry coverage ---------------------------------------------------

def test_coverage_host_outage_overrides_global_and_unknown_is_default():
    records = [
        SourceCoverageRecord(source_type=SourceType.PROCESS, window=TimeWindow(start=T0, end=T0 + timedelta(hours=3)),
                             status=SourceStatus.AVAILABLE),
        SourceCoverageRecord(source_type=SourceType.PROCESS, host_id="C1024",
                             window=TimeWindow(start=T0 + timedelta(hours=1), end=T0 + timedelta(hours=2)),
                             status=SourceStatus.UNAVAILABLE),
    ]
    mid = T0 + timedelta(minutes=90)
    assert coverage_status(records, SourceType.PROCESS, "C1024", mid) == SourceStatus.UNAVAILABLE
    assert coverage_status(records, SourceType.PROCESS, "C305", mid) == SourceStatus.AVAILABLE
    assert coverage_status(records, SourceType.DNS, "C305", mid) == SourceStatus.UNKNOWN


def test_time_window_must_be_ordered():
    with pytest.raises(ValidationError):
        TimeWindow(start=T0, end=T0 - timedelta(seconds=1))


# --- detection ------------------------------------------------------------

SIGNAL_BASE = dict(config_hash="abcdef0123456789", title="t", window=TimeWindow(start=T0, end=T0))


def test_signal_rules_never_carry_scores_and_anomalies_must():
    eid = auth_event().event_id
    common = dict(detector_id="R-AUTH-001", detector_version="1", event_ids=(eid,), severity=Severity.MEDIUM,
                  reason="4 failures then success", created_at=T0, signal_id=make_signal_id("R-AUTH-001", "1", [eid]),
                  **SIGNAL_BASE)
    DetectionSignal(detector_type=DetectorType.RULE, score_type=SignalScoreType.RULE_MATCH, **common)
    with pytest.raises(ValidationError, match="must not carry"):
        DetectionSignal(detector_type=DetectorType.RULE, score_type=SignalScoreType.RULE_MATCH, score=0.9, **common)
    with pytest.raises(ValidationError, match="must carry a score"):
        DetectionSignal(detector_type=DetectorType.ANOMALY_MODEL, score_type=SignalScoreType.ANOMALY_SCORE, **common)


def test_signal_rejects_malformed_event_ids():
    with pytest.raises(ValidationError, match="Invalid event IDs"):
        DetectionSignal(detector_type=DetectorType.RULE, detector_id="R", detector_version="1",
                        event_ids=("auth:2",), severity=Severity.LOW, score_type=SignalScoreType.RULE_MATCH,
                        reason="x", created_at=T0, signal_id=make_signal_id("R", "1", ["auth:2"]), **SIGNAL_BASE)


# --- graph ----------------------------------------------------------------

def test_event_nodes_must_trace_to_source_record():
    eid = auth_event().event_id
    GraphNode(node_id=eid, node_type=NodeType.EVENT, provenance_event_ids=(eid,),
              attributes={"source_event_id": "auth:2", "dataset_id": "ds"})
    with pytest.raises(ValidationError, match="provenance attribute"):
        GraphNode(node_id=eid, node_type=NodeType.EVENT, provenance_event_ids=(eid,), attributes={})


def test_observed_edges_need_provenance_inferred_edges_need_reason():
    with pytest.raises(ValidationError, match="Observed"):
        GraphEdge(edge_id="e1", src="a", dst="b", edge_type=EdgeType.OBSERVED_ON, basis=EdgeBasis.OBSERVED)
    with pytest.raises(ValidationError, match="Inferred"):
        GraphEdge(edge_id="e2", src="a", dst="b", edge_type=EdgeType.TEMPORALLY_PRECEDES, basis=EdgeBasis.INFERRED)
    GraphEdge(edge_id="e3", src="a", dst="b", edge_type=EdgeType.TEMPORALLY_PRECEDES, basis=EdgeBasis.INFERRED,
              inference_reason="shared host C305, 15s apart", producer="temporal_linker@1")


# --- incidents ------------------------------------------------------------

def test_hypothesis_cannot_cite_events_outside_itself():
    with pytest.raises(ValidationError, match="not in event_ids"):
        IncidentHypothesis(
            hypothesis_id="HYP-A", incident_id="INC-1", title="t", explanation_class=ExplanationClass.SUSPICIOUS,
            seed_event_ids=["EVT-1"], event_ids=["EVT-1"], candidate_narrative="consistent with ...",
            supporting_evidence=[EvidenceItem(role=EvidenceRole.SUPPORTING, event_id="EVT-2", reason="r")],
            graph_version="g1",
        )


def test_unavailable_evidence_points_at_gap_not_event():
    EvidenceItem(role=EvidenceRole.UNAVAILABLE, gap_id="GAP-1", reason="process telemetry offline")
    with pytest.raises(ValidationError):
        EvidenceItem(role=EvidenceRole.UNAVAILABLE, event_id="EVT-1", reason="r")


def test_missing_event_gap_cannot_be_declared_on_unavailable_source():
    window = TimeWindow(start=T0, end=T0 + timedelta(hours=1))
    common = dict(gap_id="GAP-1", hypothesis_id="HYP-A", gap_rule_id="GR-1", expected_evidence="process start",
                  time_window=window, reason="r")
    with pytest.raises(ValidationError, match="unavailable"):
        EvidenceGap(gap_type=GapType.MISSING_EVENT, source_status=SourceStatus.UNAVAILABLE, **common)
    with pytest.raises(ValidationError):
        EvidenceGap(gap_type=GapType.SOURCE_UNAVAILABLE, source_status=SourceStatus.AVAILABLE, **common)
    EvidenceGap(gap_type=GapType.SOURCE_UNAVAILABLE, source_status=SourceStatus.UNAVAILABLE, **common)


def test_heuristic_scores_cannot_masquerade_as_probabilities():
    common = dict(hypothesis_id="HYP-A", rank_score=0.7, supporting_event_count=3, contradicting_event_count=0,
                  uncertainty=Uncertainty(method=UncertaintyMethod.HEURISTIC, value=0.4),
                  confidence_band=ConfidenceBand.MEDIUM, assessed_at=T0)
    with pytest.raises(ValidationError, match="must not expose"):
        ConfidenceAssessment(score_type=ScoreType.HEURISTIC_RANK_SCORE, probability=0.7, **common)
    with pytest.raises(ValidationError, match="calibration_version"):
        ConfidenceAssessment(score_type=ScoreType.CALIBRATED_PROBABILITY, probability=0.7, **common)
    common["confidence_band"] = ConfidenceBand.ABSTAIN
    with pytest.raises(ValidationError, match="abstain_reason"):
        ConfidenceAssessment(score_type=ScoreType.HEURISTIC_RANK_SCORE, **common)


# --- queries --------------------------------------------------------------

AUTH_SPEC = QuerySpec(query_type=QueryType.FETCH_AUTH, description="auth events", required_params=frozenset({"host_id"}),
                      optional_params=frozenset({"user_id"}), source_types=(SourceType.AUTH,), base_cost=1.0,
                      max_results=500, max_window_seconds=3600)


def make_request(**overrides) -> QueryRequest:
    fields = dict(query_id="QRY-1", incident_id="INC-1", query_type=QueryType.FETCH_AUTH, params={"host_id": "C305"},
                  time_window=TimeWindow(start=T0, end=T0 + timedelta(minutes=30)), selector_name="q_active",
                  rationale="r", impact_kind="heuristic_proxy", predicted_impact=0.3, estimated_cost=1.0)
    fields.update(overrides)
    return QueryRequest(**fields)


def test_query_request_validated_against_catalog():
    assert make_request().validate_against(AUTH_SPEC) == []
    problems = make_request(params={"host_id": "", "process": "x"},
                            time_window=TimeWindow(start=T0, end=T0 + timedelta(hours=5))).validate_against(AUTH_SPEC)
    assert any("unresolved" in p for p in problems)
    assert any("not allowed" in p for p in problems)
    assert any("exceeds" in p for p in problems)


def test_predicted_impact_must_declare_its_kind():
    with pytest.raises(ValidationError):
        make_request(impact_kind="none", predicted_impact=0.3)


def test_zero_results_distinct_from_source_unavailable():
    QueryExecution(query_id="QRY-1", status=QueryStatus.ZERO_RESULTS, cost_incurred=1.0, executed_at=T0)
    QueryExecution(query_id="QRY-1", status=QueryStatus.SOURCE_UNAVAILABLE, cost_incurred=0.2, executed_at=T0)
    with pytest.raises(ValidationError):
        QueryExecution(query_id="QRY-1", status=QueryStatus.ZERO_RESULTS, returned_event_ids=["EVT-x"],
                       cost_incurred=1.0, executed_at=T0)
    with pytest.raises(ValidationError):
        QueryExecution(query_id="QRY-1", status=QueryStatus.RESULTS_RETURNED, cost_incurred=1.0, executed_at=T0)


def test_query_execution_exposes_no_withheld_marker():
    assert not any("withheld" in name or "reveal" in name for name in QueryExecution.model_fields)
