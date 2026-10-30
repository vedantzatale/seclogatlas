"""
Query Cost Modeling Engine for SecLog Atlas.

Computes multi-dimensional computational, network, and financial costs
associated with executing telemetry queries across enterprise log stores.
"""

from __future__ import annotations

from typing import Optional
from seclog_atlas.next_best_evidence.schemas import CandidateQuery, TelemetryStatus


class QueryCostModel:
    """
    Evaluates execution costs for candidate queries based on telemetry characteristics,
    time horizon, volume scanned, and operational friction.
    """

    def __init__(
        self,
        weight_scan_volume: float = 0.05,
        weight_latency: float = 0.02,
        weight_api: float = 0.5,
        base_cost: float = 0.5,
        min_cost: float = 0.05
    ):
        """
        Initialize the cost model weights.

        Args:
            weight_scan_volume: Weight per GB of logs scanned.
            weight_latency: Weight per second of expected query latency.
            weight_api: Weight per third-party SIEM/API request dollar.
            base_cost: Fixed overhead per dispatched query.
            min_cost: Absolute lower bound to prevent numerical anomalies.
        """
        self.weight_scan_volume = weight_scan_volume
        self.weight_latency = weight_latency
        self.weight_api = weight_api
        self.base_cost = base_cost
        self.min_cost = min_cost

    def compute_cost(
        self,
        query: CandidateQuery,
        telemetry_status: Optional[TelemetryStatus] = None
    ) -> float:
        """
        Calculate the total estimated cost for executing a candidate query.

        Args:
            query: The candidate query.
            telemetry_status: Current operational status of target telemetry source.

        Returns:
            Computed cost as a positive float.
        """
        # If query has a hard-specified estimated_cost, start from that
        initial_cost = query.estimated_cost if query.estimated_cost > 0.0 else self.base_cost

        # Extract parameters if present
        lookback_minutes = query.parameters.get("lookback_minutes", 60)
        # Approximate scan volume: ~0.1 GB per minute for dense sources
        estimated_scan_gb = (lookback_minutes / 60.0) * 1.5

        # Latency contribution
        latency_sec = 0.1
        cost_multiplier = 1.0

        if telemetry_status:
            latency_sec = telemetry_status.query_latency_ms / 1000.0
            cost_multiplier = telemetry_status.cost_factor

        variable_cost = (
            self.weight_scan_volume * estimated_scan_gb +
            self.weight_latency * latency_sec
        )

        total_cost = (initial_cost + variable_cost) * cost_multiplier
        return max(self.min_cost, round(float(total_cost), 4))

