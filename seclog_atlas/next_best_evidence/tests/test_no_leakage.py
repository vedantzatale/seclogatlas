"""
Strict Data Leakage Isolation Tests for SecLog Atlas.

Validates that operational querying, evidence selection, and Bayesian updating
operate strictly on visible logs without leaking hidden ground-truth information.
"""

import pytest
from seclog_atlas.next_best_evidence.retrieval import RetrievalEngine
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    Hypothesis,
    TelemetryState,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.selector import NextBestEvidenceSelector
from seclog_atlas.next_best_evidence.simulator import ControlledMissingnessSimulator


def test_ground_truth_isolation_on_retrieval():
    """Verify that retrieval engine cannot observe events suppressed by missingness."""
    simulator = ControlledMissingnessSimulator(random_seed=42)

    raw_events = [
        {"id": "ev1", "telemetry_source": "edr_endpoint", "event_id": 1, "host": "victim-01", "cmd": "whoami"},
        {"id": "ev2", "telemetry_source": "zeek_dns", "source_ip": "victim-01", "domain": "evil-c2.com"},
        {"id": "ev3", "telemetry_source": "cloudtrail_iam", "event_name": "AssumeRole", "host": "victim-01"}
    ]
    simulator.load_ground_truth(raw_events)

    # Disable EDR completely
    telemetry_status = {
        "edr_endpoint": TelemetryStatus(source_id="edr_endpoint", status=TelemetryState.UNAVAILABLE),
        "zeek_dns": TelemetryStatus(source_id="zeek_dns", status=TelemetryState.AVAILABLE),
        "cloudtrail_iam": TelemetryStatus(source_id="cloudtrail_iam", status=TelemetryState.AVAILABLE)
    }
    simulator.apply_telemetry_status(telemetry_status)

    visible_events = simulator.get_visible_events()
    assert len(visible_events) == 2
    assert all(e["telemetry_source"] != "edr_endpoint" for e in visible_events)

    # Ground truth still contains all 3 events
    gt_events = simulator.get_ground_truth_events_for_evaluation()
    assert len(gt_events) == 3

    # Querying EDR via retrieval engine against visible store yields 0 events
    retrieval = RetrievalEngine(visible_events)
    q_edr = CandidateQuery(
        id="q_edr_test",
        name="EDR Process Query",
        telemetry_source="edr_endpoint",
        query_string="EventID=1",
        parameters={"host": "victim-01", "event_id": 1}
    )
    result = retrieval.execute_query(q_edr, telemetry_status)
    assert result.raw_events_count == 0
    assert result.outcome == "events_absent"


def test_deep_copy_mutation_safety():
    """Verify that mutating visible events does not corrupt or alter ground truth."""
    simulator = ControlledMissingnessSimulator(random_seed=42)
    simulator.load_ground_truth([
        {"id": "ev1", "telemetry_source": "edr_endpoint", "tampered": False}
    ])

    visible = simulator.get_visible_events()
    visible[0]["tampered"] = True
    visible[0]["new_field"] = "injected"

    gt = simulator.get_ground_truth_events_for_evaluation()
    assert gt[0]["tampered"] is False
    assert "new_field" not in gt[0]


def test_adversarial_tampering_isolation():
    """Verify adversarial log deletion purges visible logs while recording audit log."""
    simulator = ControlledMissingnessSimulator(random_seed=42)
    simulator.load_ground_truth([
        {"id": "ev1", "telemetry_source": "windows_auth", "event_id": 4624, "user": "normal_user"},
        {"id": "ev2", "telemetry_source": "windows_auth", "event_id": 4624, "user": "attacker_svc"}
    ])

    # Attacker wipes their own logon event
    purged = simulator.apply_adversarial_tampering(
        predicate=lambda e: e.get("user") == "attacker_svc",
        description="Attacker log clearing event 1102"
    )
    assert purged == 1

    visible = simulator.get_visible_events()
    assert len(visible) == 1
    assert visible[0]["user"] == "normal_user"

    # Evaluation can still audit ground truth
    gt = simulator.get_ground_truth_events_for_evaluation()
    assert len(gt) == 2


def test_selector_has_no_ground_truth_dependency():
    """Verify selector operates purely from hypotheses and telemetry metadata."""
    selector = NextBestEvidenceSelector()
    hypotheses = [
        Hypothesis(id="H_MAL", name="Malicious", probability=0.6),
        Hypothesis(id="H_BEN", name="Benign", probability=0.4)
    ]
    queries = [
        CandidateQuery(
            id="q1",
            name="Q1",
            telemetry_source="edr_endpoint",
            query_string="*",
            estimated_cost=1.0,
            outcome_likelihoods={
                "H_MAL": {"events_present": 0.8, "events_absent": 0.2},
                "H_BEN": {"events_present": 0.1, "events_absent": 0.9}
            }
        )
    ]
    telemetry_status = {
        "edr_endpoint": TelemetryStatus(source_id="edr_endpoint", status=TelemetryState.AVAILABLE)
    }

    # Selector executes successfully without any event or ground truth data
    decision = selector.select(hypotheses, queries, telemetry_status)
    assert decision.selected_query is not None
    assert decision.selected_query.id == "q1"
    assert decision.expected_information_gain > 0.0

