"""
Bayesian Belief Reassessment Engine for SecLog Atlas.

Performs principled Bayesian posterior belief updating over competing
incident hypotheses without naively assuming that an empty query result
implies benign behavior. Incorporates sensor unreliability, evasion, and
missingness into effective likelihood models.
"""

from __future__ import annotations

import copy
import math
from typing import Dict, List, Optional, Sequence
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    Hypothesis,
    QueryResult,
    TelemetryState,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.uncertainty import calculate_entropy, normalize_probabilities


class BayesianReassessmentEngine:
    """
    Updates posterior probability distribution over incident hypotheses
    conditioned on empirical query outcomes and telemetry reliability.
    """

    def __init__(self, min_likelihood_floor: float = 1e-4):
        """
        Initialize the reassessment engine.

        Args:
            min_likelihood_floor: Minimum likelihood to prevent zero-probability collapse.
        """
        self.min_likelihood_floor = min_likelihood_floor

    def compute_effective_likelihoods(
        self,
        query: CandidateQuery,
        outcome: str,
        telemetry_status: Optional[TelemetryStatus] = None
    ) -> Dict[str, float]:
        """
        Compute sensor-calibrated likelihood P_eff(outcome | H_i, q).

        Explicitly guards against false exoneration: an empty query result ('events_absent')
        does NOT collapse threat probability to zero because sensor drop rates,
        tampering, and evasion provide plausible alternative explanations for absence of logs.

        Args:
            query: The executed query with nominal likelihood tables.
            outcome: Observed outcome ('events_present' or 'events_absent').
            telemetry_status: Current operational status of the telemetry source.

        Returns:
            Dictionary mapping hypothesis ID to effective likelihood P(outcome | H_i).
        """
        # Sensor detection efficiency: accounts for sensor capture rate and packet loss
        sensor_efficiency = 1.0
        if telemetry_status:
            if not telemetry_status.is_accessible:
                # Telemetry completely blocked or down: query yields zero discriminative info
                # All hypotheses have equal likelihood -> no belief shift
                return {h_id: 1.0 for h_id in query.outcome_likelihoods}
            sensor_efficiency = telemetry_status.effective_detection_rate

        effective_likelihoods: Dict[str, float] = {}

        for h_id, outcome_probs in query.outcome_likelihoods.items():
            base_p_present = outcome_probs.get("events_present", 0.5)

            # Adjust probability of actually detecting an event if it took place
            eff_p_present = base_p_present * sensor_efficiency

            # Bound within valid probability interval
            eff_p_present = max(self.min_likelihood_floor, min(1.0 - self.min_likelihood_floor, eff_p_present))
            eff_p_absent = 1.0 - eff_p_present

            if outcome == "events_present":
                eff_likelihood = eff_p_present
            elif outcome == "events_absent":
                eff_likelihood = eff_p_absent
            else:
                # Custom outcome label: fallback to nominal with floor
                eff_likelihood = max(self.min_likelihood_floor, outcome_probs.get(outcome, 0.5))

            effective_likelihoods[h_id] = max(self.min_likelihood_floor, eff_likelihood)

        return effective_likelihoods

    def update(
        self,
        hypotheses: Sequence[Hypothesis],
        query: CandidateQuery,
        result: QueryResult,
        telemetry_status: Optional[TelemetryStatus] = None
    ) -> List[Hypothesis]:
        """
        Perform Bayesian belief updating on the hypothesis distribution.

        Args:
            hypotheses: Current prior belief distribution.
            query: The executed query.
            result: Empirical result from retrieval engine.
            telemetry_status: Health and capture rate of the queried telemetry source.

        Returns:
            New list of Hypothesis objects with updated posterior probabilities.
        """
        prior_probs = {h.id: h.probability for h in hypotheses}
        normalized_priors = normalize_probabilities(prior_probs)

        # 1. Compute effective likelihoods P(outcome | H_i, q)
        effective_likelihoods = self.compute_effective_likelihoods(
            query=query,
            outcome=result.outcome,
            telemetry_status=telemetry_status
        )

        # 2. Bayesian update: P(H_i | outcome) proportional to P(H_i) * P(outcome | H_i)
        unnormalized_posteriors: Dict[str, float] = {}
        for h in hypotheses:
            prior = normalized_priors[h.id]
            # Default to neutral likelihood if hypothesis wasn't registered in query
            likelihood = effective_likelihoods.get(h.id, 0.5)
            unnormalized_posteriors[h.id] = prior * likelihood

        # 3. Normalize posteriors
        normalized_posteriors = normalize_probabilities(unnormalized_posteriors)

        # 4. Construct updated hypotheses with audit metadata
        updated_hypotheses: List[Hypothesis] = []
        for h in hypotheses:
            h_copy = copy.deepcopy(h)
            new_prob = normalized_posteriors[h.id]
            prior_prob = normalized_priors[h.id]

            # Compute log-odds shift for research telemetry
            eps = 1e-12
            prior_odds = (prior_prob + eps) / (1.0 - prior_prob + eps)
            post_odds = (new_prob + eps) / (1.0 - new_prob + eps)
            log_odds_shift = math.log(post_odds / prior_odds)

            h_copy.probability = round(new_prob, 6)
            h_copy.metadata.update({
                "prior_probability": round(prior_prob, 6),
                "last_query_id": query.id,
                "last_outcome": result.outcome,
                "log_odds_shift": round(log_odds_shift, 4),
                "telemetry_source": query.telemetry_source
            })
            updated_hypotheses.append(h_copy)

        return updated_hypotheses

