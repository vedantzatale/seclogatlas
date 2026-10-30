"""
End-to-End Synthetic Pipeline Integration Tests for SecLog Atlas.

Validates the full pipeline:
Entropy -> Gap Analysis -> Query Generation -> Feasibility Filtering ->
Cost-Normalized Selection -> Retrieval -> Bayesian Reassessment -> Baseline Evaluation.
"""

import pytest
from seclog_atlas.next_best_evidence.baselines import (
    FixedPriorityQuerySelector,
    RandomQuerySelector,
)
from seclog_atlas.next_best_evidence.candidate_queries import CandidateQueryGenerator
from seclog_atlas.next_best_evidence.evaluation import (
    EvaluationHarness,
    calculate_brier_score,
    calculate_metrics,
)
from seclog_atlas.next_best_evidence.evidence_gaps import EvidenceGapAnalyzer
from seclog_atlas.next_best_evidence.reassessment import BayesianReassessmentEngine
from seclog_atlas.next_best_evidence.retrieval import RetrievalEngine
from seclog_atlas.next_best_evidence.schemas import (
    Hypothesis,
    TelemetryState,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.selector import NextBestEvidenceSelector
from seclog_atlas.next_best_evidence.simulator import ControlledMissingnessSimulator
from seclog_atlas.next_best_evidence.uncertainty import calculate_entropy


@pytest.fixture
def enterprise_scenario():
    """Build a realistic synthetic enterprise scenario."""
    hypotheses = [
        Hypothesis(
            id="H_APT_LATERAL",
            name="APT Lateral Movement & Credential Dumping",
            probability=0.45,
            is_threat=True,
            mitre_technique="T1059.001"
        ),
        Hypothesis(
            id="H_RANSOMWARE_STAGING",
            name="Ransomware Staging & Ingress",
            probability=0.35,
            is_threat=True,
            mitre_technique="T1486"
        ),
        Hypothesis(
            id="H_BENIGN_ADMIN",
            name="Authorized Systems Administration Scripting",
            probability=0.20,
            is_threat=False,
            mitre_technique=None
        )
    ]

    telemetry_status = {
        "edr_endpoint": TelemetryStatus(source_id="edr_endpoint", status=TelemetryState.AVAILABLE, reliability=0.95),
        "zeek_dns": TelemetryStatus(source_id="zeek_dns", status=TelemetryState.AVAILABLE, reliability=0.90),
        "windows_auth": TelemetryStatus(source_id="windows_auth", status=TelemetryState.AVAILABLE, reliability=0.92),
        "powershell_scriptblock": TelemetryStatus(source_id="powershell_scriptblock", status=TelemetryState.UNAVAILABLE),
        "cloudtrail_iam": TelemetryStatus(source_id="cloudtrail_iam", status=TelemetryState.AVAILABLE, reliability=0.88)
    }

    ground_truth_events = [
        {
            "id": "ev_01",
            "telemetry_source": "edr_endpoint",
            "host": "host-victim-01",
            "event_id": 1,
            "cmd": "powershell.exe -enc SQBFAFgA...",
            "parent": "cmd.exe"
        },
        {
            "id": "ev_02",
            "telemetry_source": "zeek_dns",
            "source_ip": "host-victim-01",
            "domain": "api-telemetry-c2.xyz",
            "entropy": 4.1
        },
        {
            "id": "ev_03",
            "telemetry_source": "windows_auth",
            "computer": "host-victim-01",
            "event_id": 4624,
            "user": "compromised_admin"
        }
    ]

    return {
        "hypotheses": hypotheses,
        "telemetry_status": telemetry_status,
        "ground_truth_events": ground_truth_events,
        "ground_truth_id": "H_APT_LATERAL"
    }


def test_synthetic_pipeline_end_to_end(enterprise_scenario):
    hypotheses = enterprise_scenario["hypotheses"]
    telemetry_status = enterprise_scenario["telemetry_status"]
    ground_truth_events = enterprise_scenario["ground_truth_events"]
    ground_truth_id = enterprise_scenario["ground_truth_id"]

    # 1. Uncertainty calculation
    initial_entropy = calculate_entropy({h.id: h.probability for h in hypotheses})
    assert initial_entropy > 1.0

    # 2. Evidence gap identification
    gap_analyzer = EvidenceGapAnalyzer(default_entity="host-victim-01")
    gaps = gap_analyzer.identify_gaps(hypotheses, telemetry_status)
    assert len(gaps) > 0

    # 3. Candidate query generation
    query_gen = CandidateQueryGenerator(default_entity="host-victim-01")
    candidate_queries = query_gen.generate_queries_for_gaps(gaps, hypotheses)
    assert len(candidate_queries) > 0

    # 4. Selector feasibility filtering & scoring
    selector = NextBestEvidenceSelector()
    decision = selector.select(hypotheses, candidate_queries, telemetry_status)

    assert decision.selected_query is not None
    assert decision.expected_information_gain > 0.0
    assert decision.cost_normalized_score > 0.0

    # Verify that the unavailable source (powershell_scriptblock) was filtered out
    ps_ranking = [r for r in decision.ranking if r["telemetry_source"] == "powershell_scriptblock"]
    for r in ps_ranking:
        assert r["feasible"] is False
        assert "UNAVAILABLE" in r["infeasibility_reason"]

    # 5. Simulation & Retrieval
    simulator = ControlledMissingnessSimulator(random_seed=42)
    simulator.load_ground_truth(ground_truth_events)
    simulator.apply_telemetry_status(telemetry_status)

    retrieval_engine = RetrievalEngine(simulator.get_visible_events())
    query_result = retrieval_engine.execute_query(decision.selected_query, telemetry_status)
    assert query_result.status == "SUCCESS"
    assert query_result.outcome in ("events_present", "events_absent")

    # 6. Bayesian Reassessment
    reassessment_engine = BayesianReassessmentEngine()
    source_status = telemetry_status.get(decision.selected_query.telemetry_source)
    updated_hypotheses = reassessment_engine.update(
        hypotheses,
        decision.selected_query,
        query_result,
        source_status
    )

    new_entropy = calculate_entropy({h.id: h.probability for h in updated_hypotheses})
    assert len(updated_hypotheses) == len(hypotheses)

    # 7. Absence of evidence does not collapse threat hypothesis to zero
    dummy_absent_result = query_result.model_copy(update={"outcome": "events_absent", "raw_events_count": 0})
    post_absent_hypotheses = reassessment_engine.update(
        hypotheses,
        decision.selected_query,
        dummy_absent_result,
        source_status
    )
    threat_hyp = next(h for h in post_absent_hypotheses if h.id == ground_truth_id)
    # Crucial assertion: threat probability must NOT be zero
    assert threat_hyp.probability > 0.15

    # 8. Metric Evaluation
    metrics = calculate_metrics(
        hypotheses=updated_hypotheses,
        ground_truth_id=ground_truth_id,
        cumulative_cost=query_result.actual_cost,
        events_recovered=query_result.raw_events_count,
        queries_executed=1
    )
    assert 0.0 <= metrics.brier_score <= 1.0
    assert 0.0 <= metrics.f1_score <= 1.0
    assert metrics.cumulative_cost == query_result.actual_cost


def test_baseline_comparisons(enterprise_scenario):
    hypotheses = enterprise_scenario["hypotheses"]
    telemetry_status = enterprise_scenario["telemetry_status"]
    ground_truth_events = enterprise_scenario["ground_truth_events"]
    ground_truth_id = enterprise_scenario["ground_truth_id"]

    simulator = ControlledMissingnessSimulator(random_seed=42)
    simulator.load_ground_truth(ground_truth_events)
    simulator.apply_telemetry_status(telemetry_status)

    gap_analyzer = EvidenceGapAnalyzer(default_entity="host-victim-01")
    gaps = gap_analyzer.identify_gaps(hypotheses, telemetry_status)
    query_gen = CandidateQueryGenerator(default_entity="host-victim-01")
    candidate_queries = query_gen.generate_queries_for_gaps(gaps, hypotheses)

    harness = EvaluationHarness(telemetry_status, simulator)
    df_results = harness.compare_all(
        initial_hypotheses=hypotheses,
        candidate_queries=candidate_queries,
        ground_truth_id=ground_truth_id,
        max_steps=3
    )

    assert len(df_results) == 3
    assert "Strategy" in df_results.columns
    assert "Brier Score" in df_results.columns
    assert "Cum. Cost" in df_results.columns

