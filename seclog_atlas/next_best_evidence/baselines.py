"""
Baseline Query Selectors for SecLog Atlas Scientific Evaluation.

Implements benchmark comparison selectors:
1. RandomQuerySelector: Chooses randomly from feasible queries.
2. FixedPriorityQuerySelector: Selects queries based on static heuristic ordering.
3. GreedyInformationGainSelector: Maximizes raw EIG ignoring query cost.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Sequence
from seclog_atlas.next_best_evidence.query_cost import QueryCostModel
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    Hypothesis,
    SelectionDecision,
    TelemetryState,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.uncertainty import calculate_expected_information_gain


class RandomQuerySelector:
    """
    Baseline selector that uniformly randomly selects among feasible candidate queries.
    Used to establish the null hypothesis of unguided log exploration.
    """

    def __init__(self, random_seed: Optional[int] = 42, cost_model: Optional[QueryCostModel] = None):
        """
        Initialize the random selector.

        Args:
            random_seed: Random seed for deterministic reproducibility.
            cost_model: Optional cost model.
        """
        self.rng = random.Random(random_seed)
        self.cost_model = cost_model or QueryCostModel()

    def select(
        self,
        hypotheses: Sequence[Hypothesis],
        candidate_queries: Sequence[CandidateQuery],
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> SelectionDecision:
        """
        Randomly select one feasible candidate query.
        """
        feasible: List[CandidateQuery] = []
        ranking: List[Dict[str, Any]] = []

        for q in candidate_queries:
            status_obj = telemetry_status.get(q.telemetry_source)
            is_feasible = True
            reason = ""
            if status_obj and status_obj.status in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED):
                is_feasible = False
                reason = f"Telemetry {status_obj.status.value}"

            cost = self.cost_model.compute_cost(q, status_obj)
            eig = calculate_expected_information_gain(hypotheses, q) if is_feasible else 0.0

            ranking.append({
                "query_id": q.id,
                "query_name": q.name,
                "telemetry_source": q.telemetry_source,
                "feasible": is_feasible,
                "infeasibility_reason": reason,
                "eig": round(eig, 6),
                "cost": round(cost, 4),
                "score": 0.0
            })

            if is_feasible:
                feasible.append(q)

        if not feasible:
            return SelectionDecision(
                selected_query=None,
                expected_information_gain=0.0,
                estimated_cost=0.0,
                cost_normalized_score=0.0,
                ranking=ranking,
                rationale="No feasible queries available for random selection."
            )

        chosen = self.rng.choice(feasible)
        chosen_eig = calculate_expected_information_gain(hypotheses, chosen)
        source_status = telemetry_status.get(chosen.telemetry_source)
        chosen_cost = self.cost_model.compute_cost(chosen, source_status)

        return SelectionDecision(
            selected_query=chosen,
            expected_information_gain=chosen_eig,
            estimated_cost=chosen_cost,
            cost_normalized_score=round(chosen_eig / (chosen_cost + 1e-6), 6),
            ranking=ranking,
            rationale=f"Random baseline selected query '{chosen.id}' uniformly at random from {len(feasible)} feasible options."
        )


class FixedPriorityQuerySelector:
    """
    Baseline selector executing queries based on a static, hand-crafted priority list
    of telemetry sources (mimicking conventional SOC playbook runbooks).
    """

    def __init__(
        self,
        priority_order: Optional[List[str]] = None,
        cost_model: Optional[QueryCostModel] = None
    ):
        """
        Initialize the fixed priority selector.

        Args:
            priority_order: Ordered list of preferred telemetry sources.
            cost_model: Optional cost model.
        """
        self.priority_order = priority_order or [
            "edr_endpoint",
            "powershell_scriptblock",
            "windows_auth",
            "zeek_dns",
            "cloudtrail_iam"
        ]
        self.cost_model = cost_model or QueryCostModel()

    def select(
        self,
        hypotheses: Sequence[Hypothesis],
        candidate_queries: Sequence[CandidateQuery],
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> SelectionDecision:
        """
        Select query matching highest available priority in the static list.
        """
        # Map source -> feasible queries
        feasible_by_source: Dict[str, List[CandidateQuery]] = {}
        ranking: List[Dict[str, Any]] = []

        for q in candidate_queries:
            status_obj = telemetry_status.get(q.telemetry_source)
            is_feasible = True
            reason = ""
            if status_obj and status_obj.status in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED):
                is_feasible = False
                reason = f"Telemetry {status_obj.status.value}"

            cost = self.cost_model.compute_cost(q, status_obj)
            eig = calculate_expected_information_gain(hypotheses, q) if is_feasible else 0.0

            ranking.append({
                "query_id": q.id,
                "query_name": q.name,
                "telemetry_source": q.telemetry_source,
                "feasible": is_feasible,
                "infeasibility_reason": reason,
                "eig": round(eig, 6),
                "cost": round(cost, 4),
                "score": 0.0
            })

            if is_feasible:
                feasible_by_source.setdefault(q.telemetry_source, []).append(q)

        selected_query: Optional[CandidateQuery] = None

        # Check in predetermined order
        for preferred_source in self.priority_order:
            if preferred_source in feasible_by_source and feasible_by_source[preferred_source]:
                selected_query = feasible_by_source[preferred_source][0]
                break

        # Fallback to any remaining feasible query if none in priority order
        if selected_query is None:
            for source, q_list in feasible_by_source.items():
                if q_list:
                    selected_query = q_list[0]
                    break

        if selected_query is None:
            return SelectionDecision(
                selected_query=None,
                expected_information_gain=0.0,
                estimated_cost=0.0,
                cost_normalized_score=0.0,
                ranking=ranking,
                rationale="No feasible queries available matching priority order."
            )

        chosen_eig = calculate_expected_information_gain(hypotheses, selected_query)
        source_status = telemetry_status.get(selected_query.telemetry_source)
        chosen_cost = self.cost_model.compute_cost(selected_query, source_status)

        return SelectionDecision(
            selected_query=selected_query,
            expected_information_gain=chosen_eig,
            estimated_cost=chosen_cost,
            cost_normalized_score=round(chosen_eig / (chosen_cost + 1e-6), 6),
            ranking=ranking,
            rationale=f"Fixed-priority baseline selected query '{selected_query.id}' from preferred source '{selected_query.telemetry_source}'."
        )


class GreedyInformationGainSelector:
    """
    Baseline selector that greedily selects the query with the highest raw EIG,
    ignoring query execution cost entirely.
    """

    def __init__(self, cost_model: Optional[QueryCostModel] = None):
        self.cost_model = cost_model or QueryCostModel()

    def select(
        self,
        hypotheses: Sequence[Hypothesis],
        candidate_queries: Sequence[CandidateQuery],
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> SelectionDecision:
        feasible_candidates: List[tuple[CandidateQuery, float, float]] = []
        ranking: List[Dict[str, Any]] = []

        for q in candidate_queries:
            status_obj = telemetry_status.get(q.telemetry_source)
            is_feasible = True
            reason = ""
            if status_obj and status_obj.status in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED):
                is_feasible = False
                reason = f"Telemetry {status_obj.status.value}"

            cost = self.cost_model.compute_cost(q, status_obj)
            eig = calculate_expected_information_gain(hypotheses, q) if is_feasible else 0.0

            ranking.append({
                "query_id": q.id,
                "query_name": q.name,
                "telemetry_source": q.telemetry_source,
                "feasible": is_feasible,
                "infeasibility_reason": reason,
                "eig": round(eig, 6),
                "cost": round(cost, 4),
                "score": round(eig, 6)
            })

            if is_feasible:
                feasible_candidates.append((q, eig, cost))

        if not feasible_candidates:
            return SelectionDecision(
                selected_query=None,
                expected_information_gain=0.0,
                estimated_cost=0.0,
                cost_normalized_score=0.0,
                ranking=ranking,
                rationale="No feasible queries available for greedy EIG selection."
            )

        # Sort strictly by EIG descending
        feasible_candidates.sort(key=lambda x: x[1], reverse=True)
        best_q, best_eig, best_cost = feasible_candidates[0]

        return SelectionDecision(
            selected_query=best_q,
            expected_information_gain=best_eig,
            estimated_cost=best_cost,
            cost_normalized_score=round(best_eig / (best_cost + 1e-6), 6),
            ranking=ranking,
            rationale=f"Greedy EIG baseline selected query '{best_q.id}' with max raw EIG={best_eig:.4f} bits (cost ignored)."
        )

