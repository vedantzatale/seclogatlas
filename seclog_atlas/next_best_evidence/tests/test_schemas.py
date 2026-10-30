"""
Unit tests for SecLog Atlas Pydantic schemas.
"""

import pytest
from pydantic import ValidationError
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    EvidenceGap,
    Hypothesis,
    MetricResults,
    QueryResult,
    SelectionDecision,
    TelemetryState,
    TelemetryStatus,
)


def test_hypothesis_schema_valid():
    h = Hypothesis(
        id="H_RANSOMWARE",
        name="Ransomware Encryption",
        probability=0.45,
        is_threat=True,
        description="Active ransomware deployment",
        mitre_technique="T1486"
    )
    assert h.id == "H_RANSOMWARE"
    assert h.probability == 0.45
    assert h.is_threat is True
    assert h.mitre_technique == "T1486"


def test_hypothesis_probability_bounds():
    with pytest.raises(ValidationError):
        Hypothesis(id="H_BAD", name="Bad Prob", probability=1.5)

    with pytest.raises(ValidationError):
        Hypothesis(id="H_BAD2", name="Bad Prob", probability=-0.1)


def test_telemetry_status_accessibility():
    avail = TelemetryStatus(source_id="edr", status=TelemetryState.AVAILABLE, reliability=0.9, drop_rate=0.1)
    assert avail.is_accessible is True
    assert abs(avail.effective_detection_rate - 0.81) < 1e-4

    unavail = TelemetryStatus(source_id="edr_down", status=TelemetryState.UNAVAILABLE)
    assert unavail.is_accessible is False
    assert unavail.effective_detection_rate == 0.0

    restricted = TelemetryStatus(source_id="secret_store", status=TelemetryState.RESTRICTED)
    assert restricted.is_accessible is False


def test_candidate_query_validation():
    query = CandidateQuery(
        id="q1",
        name="Process Check",
        telemetry_source="edr_endpoint",
        query_string="EventID=1",
        estimated_cost=1.5,
        expected_outcomes=["events_present", "events_absent"],
        outcome_likelihoods={
            "H_MALICIOUS": {"events_present": 0.85, "events_absent": 0.15},
            "H_BENIGN": {"events_present": 0.05, "events_absent": 0.95}
        }
    )
    assert query.id == "q1"
    assert len(query.outcome_likelihoods) == 2

    # Invalid likelihoods: probabilities not summing to ~1.0
    with pytest.raises(ValidationError):
        CandidateQuery(
            id="q_invalid",
            name="Invalid Likelihoods",
            telemetry_source="edr",
            query_string="EventID=1",
            outcome_likelihoods={
                "H_BAD": {"events_present": 0.9, "events_absent": 0.9}  # sums to 1.8
            }
        )


def test_selection_decision_and_query_result():
    decision = SelectionDecision(
        selected_query=None,
        expected_information_gain=0.35,
        estimated_cost=1.2,
        cost_normalized_score=0.29,
        ranking=[{"query_id": "q1", "score": 0.29}],
        rationale="Testing rationale"
    )
    assert decision.cost_normalized_score == 0.29
    assert len(decision.ranking) == 1

    result = QueryResult(
        query_id="q1",
        telemetry_source="edr_endpoint",
        outcome="events_present",
        events=[{"event_id": 1, "image": "cmd.exe"}],
        raw_events_count=1,
        execution_time_ms=12.4,
        actual_cost=1.2
    )
    assert result.raw_events_count == 1
    assert result.outcome == "events_present"


def test_metric_results_schema():
    metrics = MetricResults(
        brier_score=0.08,
        entropy=0.72,
        precision=1.0,
        recall=1.0,
        f1_score=1.0,
        cumulative_cost=3.5,
        events_recovered=14,
        queries_executed=2,
        correct_hypothesis_identified=True,
        top_hypothesis_id="H_MALICIOUS",
        top_hypothesis_probability=0.92
    )
    assert metrics.brier_score == 0.08
    assert metrics.correct_hypothesis_identified is True

