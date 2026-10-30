"""
Scientific Research Evaluation Framework for SecLog Atlas.

Calculates standardized empirical metrics:
- Brier Score (probabilistic accuracy against ground truth)
- Threat Classification Precision, Recall, and F1-Score
- Shannon Entropy reduction
- Cumulative Query Cost
- Forensic Events Recovered

Provides an EvaluationHarness to benchmark Next-Best-Evidence against baseline selectors.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Sequence
import pandas as pd
from seclog_atlas.next_best_evidence.baselines import (
    FixedPriorityQuerySelector,
    RandomQuerySelector,
)
from seclog_atlas.next_best_evidence.reassessment import BayesianReassessmentEngine
from seclog_atlas.next_best_evidence.retrieval import RetrievalEngine
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    Hypothesis,
    MetricResults,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.selector import NextBestEvidenceSelector
from seclog_atlas.next_best_evidence.simulator import ControlledMissingnessSimulator
from seclog_atlas.next_best_evidence.uncertainty import calculate_entropy, normalize_probabilities


def calculate_brier_score(
    hypotheses: Sequence[Hypothesis],
    ground_truth_id: str
) -> float:
    """
    Calculate multi-class Brier score:
        Brier = (1 / K) * sum_{k=1}^K (P(H_k) - y_k)^2
    where y_k = 1 if H_k is ground truth, 0 otherwise.

    Lower is better (0.0 = perfect probabilistic calibration).

    Args:
        hypotheses: Current belief distribution.
        ground_truth_id: True active hypothesis ID.

    Returns:
        Brier score as a float in [0.0, 1.0].
    """
    if not hypotheses:
        return 0.0

    k = len(hypotheses)
    prob_dict = normalize_probabilities({h.id: h.probability for h in hypotheses})

    squared_errors = 0.0
    for h_id, prob in prob_dict.items():
        y_k = 1.0 if h_id == ground_truth_id else 0.0
        squared_errors += (prob - y_k) ** 2

    return round(float(squared_errors / k), 6)


def calculate_metrics(
    hypotheses: Sequence[Hypothesis],
    ground_truth_id: str,
    cumulative_cost: float = 0.0,
    events_recovered: int = 0,
    queries_executed: int = 0,
    classification_threshold: float = 0.5,
    metadata: Optional[Dict[str, Any]] = None
) -> MetricResults:
    """
    Compute comprehensive research evaluation metrics for current belief state.

    Args:
        hypotheses: Evaluated hypothesis set.
        ground_truth_id: True ground truth hypothesis ID.
        cumulative_cost: Total cost incurred so far.
        events_recovered: Total relevant events extracted.
        queries_executed: Number of query steps performed.
        classification_threshold: Threat classification cutoff for binary decision.
        metadata: Scenario logging dictionary.

    Returns:
        Populated MetricResults object.
    """
    norm_probs = normalize_probabilities({h.id: h.probability for h in hypotheses})
    entropy = calculate_entropy(norm_probs)
    brier = calculate_brier_score(hypotheses, ground_truth_id)

    # Find top hypothesis
    top_hyp = max(hypotheses, key=lambda h: norm_probs.get(h.id, 0.0))
    top_id = top_hyp.id
    top_prob = norm_probs.get(top_id, 0.0)
    is_correct = (top_id == ground_truth_id)

    # Determine ground-truth threat status
    gt_hyp = next((h for h in hypotheses if h.id == ground_truth_id), None)
    gt_is_threat = gt_hyp.is_threat if gt_hyp else True

    # Aggregate probability of malicious threat
    p_threat = sum(norm_probs[h.id] for h in hypotheses if h.is_threat)
    pred_is_threat = p_threat >= classification_threshold

    # Binary confusion matrix metrics for threat vs benign
    tp = 1 if (pred_is_threat and gt_is_threat) else 0
    fp = 1 if (pred_is_threat and not gt_is_threat) else 0
    fn = 1 if (not pred_is_threat and gt_is_threat) else 0
    tn = 1 if (not pred_is_threat and not gt_is_threat) else 0

    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if tn > 0 else 0.0)
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if tn > 0 else 0.0)
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return MetricResults(
        brier_score=brier,
        entropy=round(entropy, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        cumulative_cost=round(cumulative_cost, 4),
        events_recovered=events_recovered,
        queries_executed=queries_executed,
        correct_hypothesis_identified=is_correct,
        top_hypothesis_id=top_id,
        top_hypothesis_probability=round(top_prob, 4),
        metadata=metadata or {}
    )


class EvaluationHarness:
    """
    Benchmarking harness for executing comparative experiments between
    NextBestEvidenceSelector, RandomQuerySelector, and FixedPriorityQuerySelector.
    """

    def __init__(
        self,
        telemetry_status: Dict[str, TelemetryStatus],
        simulator: ControlledMissingnessSimulator
    ):
        """
        Initialize evaluation harness.

        Args:
            telemetry_status: Environment telemetry availability status.
            simulator: ControlledMissingnessSimulator providing isolated visible logs.
        """
        self.telemetry_status = telemetry_status
        self.simulator = simulator
        self.reassessment_engine = BayesianReassessmentEngine()

    def run_strategy(
        self,
        strategy_name: str,
        selector: Any,
        initial_hypotheses: List[Hypothesis],
        candidate_queries: List[CandidateQuery],
        ground_truth_id: str,
        max_steps: int = 5,
        confidence_threshold: float = 0.90
    ) -> Dict[str, Any]:
        """
        Execute an iterative investigation using a specific selector strategy.

        Args:
            strategy_name: Name of the strategy (e.g. 'Next-Best-Evidence (Ours)').
            selector: Selector instance (NextBestEvidenceSelector, Random, etc.).
            initial_hypotheses: Starting prior hypotheses.
            candidate_queries: Full candidate query pool.
            ground_truth_id: True hypothesis ID for scoring.
            max_steps: Maximum investigative queries allowed.
            confidence_threshold: Stop early if top hypothesis probability reaches this.

        Returns:
            Dictionary containing trajectory trace, metrics, and final summary.
        """
        current_hypotheses = copy.deepcopy(initial_hypotheses)
        available_queries = list(candidate_queries)
        retrieval_engine = RetrievalEngine(self.simulator.get_visible_events())

        cumulative_cost = 0.0
        total_events_recovered = 0
        step_logs: List[Dict[str, Any]] = []

        for step in range(1, max_steps + 1):
            decision = selector.select(current_hypotheses, available_queries, self.telemetry_status)
            chosen_query = decision.selected_query

            if chosen_query is None:
                # No feasible query remaining
                break

            # Remove chosen query from candidate pool to prevent redundant looping
            available_queries = [q for q in available_queries if q.id != chosen_query.id]

            # Execute query against visible log store (strict data isolation)
            query_result = retrieval_engine.execute_query(chosen_query, self.telemetry_status)

            cumulative_cost += query_result.actual_cost
            total_events_recovered += query_result.raw_events_count

            # Perform Bayesian reassessment
            source_status = self.telemetry_status.get(chosen_query.telemetry_source)
            current_hypotheses = self.reassessment_engine.update(
                current_hypotheses,
                chosen_query,
                query_result,
                source_status
            )

            metrics = calculate_metrics(
                hypotheses=current_hypotheses,
                ground_truth_id=ground_truth_id,
                cumulative_cost=cumulative_cost,
                events_recovered=total_events_recovered,
                queries_executed=step
            )

            step_logs.append({
                "step": step,
                "selected_query": chosen_query.id,
                "telemetry_source": chosen_query.telemetry_source,
                "outcome": query_result.outcome,
                "events_found": query_result.raw_events_count,
                "step_cost": query_result.actual_cost,
                "cumulative_cost": round(cumulative_cost, 4),
                "entropy": metrics.entropy,
                "brier_score": metrics.brier_score,
                "top_hypothesis": metrics.top_hypothesis_id,
                "top_prob": metrics.top_hypothesis_probability
            })

            # Early stopping on high confidence
            if metrics.top_hypothesis_probability >= confidence_threshold:
                break

        final_metrics = calculate_metrics(
            hypotheses=current_hypotheses,
            ground_truth_id=ground_truth_id,
            cumulative_cost=cumulative_cost,
            events_recovered=total_events_recovered,
            queries_executed=len(step_logs)
        )

        return {
            "strategy": strategy_name,
            "final_metrics": final_metrics,
            "step_count": len(step_logs),
            "step_trajectory": step_logs,
            "final_hypotheses": current_hypotheses
        }

    def compare_all(
        self,
        initial_hypotheses: List[Hypothesis],
        candidate_queries: List[CandidateQuery],
        ground_truth_id: str,
        max_steps: int = 5
    ) -> pd.DataFrame:
        """
        Run comparison across Next-Best-Evidence, Random, and Fixed-Priority baselines.

        Returns:
            Pandas DataFrame summarizing comparative benchmark performance.
        """
        strategies = [
            ("Next-Best-Evidence (Cost-Normalized EIG)", NextBestEvidenceSelector()),
            ("Baseline: Random Selector", RandomQuerySelector(random_seed=42)),
            ("Baseline: Fixed Priority Selector", FixedPriorityQuerySelector())
        ]

        results = []
        for name, selector_instance in strategies:
            res = self.run_strategy(
                strategy_name=name,
                selector=selector_instance,
                initial_hypotheses=initial_hypotheses,
                candidate_queries=candidate_queries,
                ground_truth_id=ground_truth_id,
                max_steps=max_steps
            )
            m: MetricResults = res["final_metrics"]
            results.append({
                "Strategy": name,
                "Queries Run": m.queries_executed,
                "Cum. Cost": m.cumulative_cost,
                "Final Entropy (bits)": m.entropy,
                "Brier Score": m.brier_score,
                "Precision": m.precision,
                "Recall": m.recall,
                "F1-Score": m.f1_score,
                "Events Recovered": m.events_recovered,
                "Top Hypothesis": m.top_hypothesis_id,
                "Top Prob": m.top_hypothesis_probability,
                "Correct?": m.correct_hypothesis_identified
            })

        return pd.DataFrame(results)

