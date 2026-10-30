"""
Next-Best-Evidence Selection Engine for SecLog Atlas.

Selects optimal investigative queries by maximizing cost-normalized
Expected Information Gain (EIG) under strict telemetry feasibility constraints:
    Score(q) = EIG(q) / (Cost(q) + epsilon)
"""

from __future__ import annotations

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


class NextBestEvidenceSelector:
    """
    Core decision-theoretic selector implementing information-gain optimization
    constrained by telemetry availability and query cost.
    """

    def __init__(
        self,
        cost_model: Optional[QueryCostModel] = None,
        epsilon: float = 1e-6
    ):
        """
        Initialize the selector.

        Args:
            cost_model: Optional custom query cost model.
            epsilon: Small positive regularizer to prevent division by zero.
        """
        self.cost_model = cost_model or QueryCostModel()
        self.epsilon = epsilon

    def check_feasibility(
        self,
        query: CandidateQuery,
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> tuple[bool, str]:
        """
        Perform strict feasibility filtering against operational telemetry states.

        Args:
            query: Candidate query to evaluate.
            telemetry_status: Current operational status of telemetry sources.

        Returns:
            Tuple of (is_feasible: bool, reason: str).
        """
        source_id = query.telemetry_source
        status_obj = telemetry_status.get(source_id)

        if status_obj is None:
            # Source unmonitored; assume accessible by default
            return True, "Telemetry source status not explicitly registered; assumed available"

        if status_obj.status == TelemetryState.UNAVAILABLE:
            return False, f"Telemetry source '{source_id}' is currently UNAVAILABLE"

        if status_obj.status == TelemetryState.RESTRICTED:
            return False, f"Telemetry source '{source_id}' is RESTRICTED (access policy / permission boundary)"

        return True, f"Telemetry source '{source_id}' is operational ({status_obj.status.value})"

    def select(
        self,
        hypotheses: Sequence[Hypothesis],
        candidate_queries: Sequence[CandidateQuery],
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> SelectionDecision:
        """
        Rank candidate queries and select the next best investigative query.

        Args:
            hypotheses: Current belief distribution across hypotheses.
            candidate_queries: Set of candidate queries to evaluate.
            telemetry_status: Telemetry health and availability lookup.

        Returns:
            SelectionDecision containing chosen query, scores, and ranked audit trail.
        """
        if not candidate_queries:
            return SelectionDecision(
                selected_query=None,
                expected_information_gain=0.0,
                estimated_cost=0.0,
                cost_normalized_score=0.0,
                ranking=[],
                rationale="No candidate queries provided for evaluation."
            )

        ranking_entries: List[Dict[str, Any]] = []
        feasible_candidates: List[tuple[CandidateQuery, float, float, float]] = []

        for query in candidate_queries:
            is_feasible, reason = self.check_feasibility(query, telemetry_status)
            source_status = telemetry_status.get(query.telemetry_source)
            cost = self.cost_model.compute_cost(query, source_status)

            if not is_feasible:
                ranking_entries.append({
                    "query_id": query.id,
                    "query_name": query.name,
                    "telemetry_source": query.telemetry_source,
                    "feasible": False,
                    "infeasibility_reason": reason,
                    "eig": 0.0,
                    "cost": cost,
                    "score": 0.0
                })
                continue

            # Calculate Expected Information Gain
            eig = calculate_expected_information_gain(hypotheses, query)
            score = eig / (cost + self.epsilon)

            feasible_candidates.append((query, eig, cost, score))
            ranking_entries.append({
                "query_id": query.id,
                "query_name": query.name,
                "telemetry_source": query.telemetry_source,
                "feasible": True,
                "infeasibility_reason": "",
                "eig": round(eig, 6),
                "cost": round(cost, 4),
                "score": round(score, 6)
            })

        # Sort all entries: feasible with highest score first, infeasible at the end
        ranking_entries.sort(key=lambda x: (x["feasible"], x["score"]), reverse=True)

        if not feasible_candidates:
            return SelectionDecision(
                selected_query=None,
                expected_information_gain=0.0,
                estimated_cost=0.0,
                cost_normalized_score=0.0,
                ranking=ranking_entries,
                rationale="All candidate queries were filtered out due to telemetry unavailability or restrictions."
            )

        # Sort feasible candidates by score descending
        feasible_candidates.sort(key=lambda item: item[3], reverse=True)
        best_query, best_eig, best_cost, best_score = feasible_candidates[0]

        rationale = (
            f"Selected query '{best_query.id}' ({best_query.name}) with EIG={best_eig:.4f} bits, "
            f"cost={best_cost:.2f}, yielding cost-normalized score={best_score:.4f}."
        )

        return SelectionDecision(
            selected_query=best_query,
            expected_information_gain=best_eig,
            estimated_cost=best_cost,
            cost_normalized_score=best_score,
            ranking=ranking_entries,
            rationale=rationale
        )

