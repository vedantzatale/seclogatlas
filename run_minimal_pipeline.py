"""
SecLog Atlas: Next-Best-Evidence Selection Engine Minimal Pipeline.

Demonstrates end-to-end functionality for Person 4:
1. Initial hypothesis belief distribution and Shannon entropy.
2. Candidate query generation and feasibility filtering.
3. Cost-normalized EIG ranking and Next-Best-Evidence selection.
4. Isolated operational log retrieval via ControlledMissingnessSimulator.
5. Principled Bayesian posterior belief reassessment.
6. Benchmark comparison against Random and Fixed-Priority baseline selectors.
"""

import sys
from pathlib import Path

# Ensure package is on sys.path
root_dir = Path(__file__).resolve().parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

import pandas as pd
from seclog_atlas.next_best_evidence.candidate_queries import CandidateQueryGenerator
from seclog_atlas.next_best_evidence.evaluation import EvaluationHarness, calculate_metrics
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


def print_banner(title: str) -> None:
    print(f"\n{'=' * 80}\n {title}\n{'=' * 80}")


def main() -> None:
    print_banner("SECLOG ATLAS: NEXT-BEST-EVIDENCE SELECTION & EVALUATION ENGINE")

    # ---------------------------------------------------------
    # 1. INITIALIZE INCIDENT HYPOTHESES & UNCERTAINTY
    # ---------------------------------------------------------
    print("\n[Step 1] Initializing Competing Incident Hypotheses...")
    hypotheses = [
        Hypothesis(
            id="H_APT_LATERAL",
            name="APT Lateral Movement & Credential Dumping",
            probability=0.45,
            is_threat=True,
            mitre_technique="T1059.001",
            description="Attacker executing interactive PowerShell commands for internal reconnaissance."
        ),
        Hypothesis(
            id="H_RANSOMWARE",
            name="Ransomware Ingress & Staging",
            probability=0.35,
            is_threat=True,
            mitre_technique="T1486",
            description="Automated ransomware stage dropping payload in user directories."
        ),
        Hypothesis(
            id="H_BENIGN_ADMIN",
            name="Authorized Sysadmin Script Maintenance",
            probability=0.20,
            is_threat=False,
            mitre_technique=None,
            description="Routine scheduled maintenance task performed by IT infrastructure team."
        )
    ]

    initial_entropy = calculate_entropy({h.id: h.probability for h in hypotheses})
    print("\nCurrent Prior Hypothesis Distribution:")
    for h in hypotheses:
        threat_tag = "[THREAT]" if h.is_threat else "[BENIGN]"
        print(f"  * {h.id:<20} {threat_tag:<9} P = {h.probability:.3f} | {h.name}")
    print(f"\nInitial Shannon Entropy H(H): {initial_entropy:.4f} bits")

    # ---------------------------------------------------------
    # 2. OPERATIONAL TELEMETRY HEALTH & SIMULATOR SETUP
    # ---------------------------------------------------------
    print_banner("[Step 2] Configuring Telemetry Health & Controlled Missingness Simulator")
    telemetry_status = {
        "edr_endpoint": TelemetryStatus(
            source_id="edr_endpoint",
            status=TelemetryState.AVAILABLE,
            reliability=0.95,
            drop_rate=0.02,
            query_latency_ms=65.0,
            cost_factor=1.2,
            description="CrowdStrike / Defender EDR Sensor"
        ),
        "zeek_dns": TelemetryStatus(
            source_id="zeek_dns",
            status=TelemetryState.AVAILABLE,
            reliability=0.90,
            drop_rate=0.05,
            query_latency_ms=40.0,
            cost_factor=0.8,
            description="Core Switch Zeek Network Flow & DNS"
        ),
        "windows_auth": TelemetryStatus(
            source_id="windows_auth",
            status=TelemetryState.AVAILABLE,
            reliability=0.88,
            drop_rate=0.10,
            query_latency_ms=120.0,
            cost_factor=1.5,
            description="Active Directory Security Event Logs"
        ),
        "powershell_scriptblock": TelemetryStatus(
            source_id="powershell_scriptblock",
            status=TelemetryState.UNAVAILABLE,
            reliability=0.0,
            drop_rate=1.0,
            query_latency_ms=0.0,
            cost_factor=1.0,
            description="Group Policy 4104 Script Block Logging (Disabled / Misconfigured)"
        ),
        "cloudtrail_iam": TelemetryStatus(
            source_id="cloudtrail_iam",
            status=TelemetryState.AVAILABLE,
            reliability=0.92,
            drop_rate=0.01,
            query_latency_ms=250.0,
            cost_factor=2.0,
            description="AWS CloudTrail Management Events"
        )
    }

    print("\nTelemetry Pipeline Health Status:")
    for src, st in telemetry_status.items():
        print(f"  * {src:<24} State: {st.status.value:<12} Rel: {st.reliability:.2f} Drop: {st.drop_rate:.2f} Accessible: {st.is_accessible}")

    # Hidden ground-truth reality (Ground Truth ID = H_APT_LATERAL)
    ground_truth_id = "H_APT_LATERAL"
    ground_truth_events = [
        {
            "id": "ev_sysmon_001",
            "telemetry_source": "edr_endpoint",
            "host": "host-victim-01",
            "event_id": 1,
            "cmd": "cmd.exe /c powershell.exe -enc SQBFAFgA...",
            "parent": "cmd.exe",
            "target_entity": "host-victim-01"
        },
        {
            "id": "ev_dns_002",
            "telemetry_source": "zeek_dns",
            "source_ip": "host-victim-01",
            "domain": "telemetry-beacon-c2.net",
            "entropy": 4.2,
            "target_entity": "host-victim-01"
        },
        {
            "id": "ev_auth_003",
            "telemetry_source": "windows_auth",
            "computer": "host-victim-01",
            "event_id": 4624,
            "user": "victim_admin",
            "target_entity": "host-victim-01"
        }
    ]

    simulator = ControlledMissingnessSimulator(random_seed=42)
    simulator.load_ground_truth(ground_truth_events)
    dropped = simulator.apply_telemetry_status(telemetry_status)
    print(f"\nSimulator initialized with {len(ground_truth_events)} ground-truth events.")
    print(f"Operational visible store contains: {len(simulator.get_visible_events())} events (Strict isolation preserved).")

    # ---------------------------------------------------------
    # 3. EVIDENCE GAPS & CANDIDATE QUERIES
    # ---------------------------------------------------------
    print_banner("[Step 3] Formulating Evidence Gaps and Candidate Queries")
    gap_analyzer = EvidenceGapAnalyzer(default_entity="host-victim-01")
    gaps = gap_analyzer.identify_gaps(hypotheses, telemetry_status)
    print(f"Identified {len(gaps)} forensic evidence gaps:")
    for g in gaps:
        print(f"  * [{g.id}] Source: {g.telemetry_source:<22} Priority: {g.priority_weight:.2f} | {g.description}")

    query_gen = CandidateQueryGenerator(default_entity="host-victim-01")
    candidate_queries = query_gen.generate_queries_for_gaps(gaps, hypotheses)
    print(f"\nGenerated {len(candidate_queries)} candidate queries across telemetry sources.")

    # ---------------------------------------------------------
    # 4. NEXT-BEST-EVIDENCE SELECTION & RANKING
    # ---------------------------------------------------------
    print_banner("[Step 4] Next-Best-Evidence Selection: EIG vs Cost Optimization")
    selector = NextBestEvidenceSelector()
    decision = selector.select(hypotheses, candidate_queries, telemetry_status)

    df_ranking = pd.DataFrame(decision.ranking)
    print("\nCandidate Query Ranking Table:")
    cols_to_show = ["query_id", "telemetry_source", "feasible", "eig", "cost", "score", "infeasibility_reason"]
    print(df_ranking[cols_to_show].to_string(index=False))

    selected = decision.selected_query
    print(f"\n>>> SELECTION DECISION:")
    print(f"    Selected Query ID : {selected.id}")
    print(f"    Query Name        : {selected.name}")
    print(f"    Telemetry Source  : {selected.telemetry_source}")
    print(f"    EIG               : {decision.expected_information_gain:.4f} bits")
    print(f"    Est. Cost         : {decision.estimated_cost:.2f}")
    print(f"    Efficiency Score  : {decision.cost_normalized_score:.4f}")
    print(f"    Rationale         : {decision.rationale}")

    # ---------------------------------------------------------
    # 5. RETRIEVAL & EMPIRICAL QUERY EXECUTION
    # ---------------------------------------------------------
    print_banner("[Step 5] Query Execution Against Operational Visible Event Store")
    retrieval_engine = RetrievalEngine(simulator.get_visible_events())
    query_result = retrieval_engine.execute_query(selected, telemetry_status)

    print(f"Execution Status    : {query_result.status}")
    print(f"Observed Outcome    : {query_result.outcome}")
    print(f"Matched Record Count: {query_result.raw_events_count}")
    print(f"Execution Latency   : {query_result.execution_time_ms:.2f} ms")
    if query_result.events:
        print("\nRetrieved Forensic Event Details:")
        for ev in query_result.events:
            print(f"  * {ev}")

    # ---------------------------------------------------------
    # 6. BAYESIAN POSTERIOR REASSESSMENT
    # ---------------------------------------------------------
    print_banner("[Step 6] Principled Bayesian Belief Updating")
    reassessment_engine = BayesianReassessmentEngine()
    source_status = telemetry_status.get(selected.telemetry_source)
    posterior_hypotheses = reassessment_engine.update(
        hypotheses,
        selected,
        query_result,
        source_status
    )

    posterior_entropy = calculate_entropy({h.id: h.probability for h in posterior_hypotheses})
    entropy_reduction = initial_entropy - posterior_entropy

    print("\nBelief State Transition:")
    print(f"{'Hypothesis ID':<22} {'Prior Prob':<12} {'Posterior Prob':<16} {'Log-Odds Shift':<16}")
    print("-" * 70)
    for h in posterior_hypotheses:
        prior_p = h.metadata.get("prior_probability", 0.0)
        shift = h.metadata.get("log_odds_shift", 0.0)
        print(f"{h.id:<22} {prior_p:<12.4f} {h.probability:<16.4f} {shift:<+16.4f}")

    print(f"\nShannon Entropy: {initial_entropy:.4f} bits -> {posterior_entropy:.4f} bits (Delta: -{entropy_reduction:.4f} bits)")

    # Compute research metrics
    metrics = calculate_metrics(
        hypotheses=posterior_hypotheses,
        ground_truth_id=ground_truth_id,
        cumulative_cost=query_result.actual_cost,
        events_recovered=query_result.raw_events_count,
        queries_executed=1
    )
    print("\nPost-Query Evaluation Metrics:")
    print(f"  * Multi-Class Brier Score : {metrics.brier_score:.4f} (lower is better)")
    print(f"  * Threat Precision        : {metrics.precision:.4f}")
    print(f"  * Threat Recall           : {metrics.recall:.4f}")
    print(f"  * F1-Score                : {metrics.f1_score:.4f}")
    print(f"  * Top Identified State    : {metrics.top_hypothesis_id} (P = {metrics.top_hypothesis_probability:.4f})")
    print(f"  * Correct Identification  : {metrics.correct_hypothesis_identified}")

    # ---------------------------------------------------------
    # 7. EXPERIMENTAL BENCHMARK EVALUATION (MULTI-STEP)
    # ---------------------------------------------------------
    print_banner("[Step 7] Benchmark Evaluation: Next-Best-Evidence vs. Baselines")
    harness = EvaluationHarness(telemetry_status, simulator)
    benchmark_df = harness.compare_all(
        initial_hypotheses=hypotheses,
        candidate_queries=candidate_queries,
        ground_truth_id=ground_truth_id,
        max_steps=3
    )

    print("\nComparative Benchmark Results (Multi-Step Investigation):")
    print(benchmark_df.to_string(index=False))

    print("\n[SUCCESS] Minimal pipeline run completed successfully.")


if __name__ == "__main__":
    main()

