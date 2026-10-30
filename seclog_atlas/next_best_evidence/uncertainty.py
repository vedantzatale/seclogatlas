"""
Uncertainty quantification and Expected Information Gain (EIG) calculation.

Implements Shannon entropy:
    H(H) = - sum_i P(H_i) * log2(P(H_i))

And Expected Information Gain for candidate query q with discrete outcomes a in A:
    EIG(q) = H(H) - sum_{a in A} P(a|q) * H(H | a, q)

Where:
    P(a|q) = sum_i P(H_i) * P(a | H_i, q)
    P(H_i | a, q) = [P(H_i) * P(a | H_i, q)] / P(a | q)
    H(H | a, q) = - sum_i P(H_i | a, q) * log2(P(H_i | a, q))
"""

from __future__ import annotations

import math
from typing import Dict, List, Sequence, Union
from seclog_atlas.next_best_evidence.schemas import CandidateQuery, Hypothesis

EPSILON = 1e-12



def normalize_probabilities(probs: Dict[str, float]) -> Dict[str, float]:
    """
    Validate and normalize a probability distribution.

    Args:
        probs: Mapping from labels to non-negative probability weights.

    Returns:
        A normalized dictionary whose values sum to approximately 1.0.

    Raises:
        ValueError: If the input is empty, contains invalid values,
                    or has no positive total probability.
    """
    if not probs:
        raise ValueError("Cannot normalize an empty probability distribution")

    for label, value in probs.items():
        if not math.isfinite(value):
            raise ValueError(
                f"Probability for '{label}' must be finite, got {value}"
            )

        if value < 0.0:
            raise ValueError(
                f"Probability for '{label}' cannot be negative, got {value}"
            )

    total = sum(probs.values())

    if not math.isfinite(total):
        raise ValueError(
        "Probability distribution must have a finite total"
    )

    if total <= 0.0:
        raise ValueError(
        "Cannot normalize a probability distribution with zero total mass"
    )

    normalized = {
        label: value / total
        for label, value in probs.items()
    }

    return normalized


def calculate_entropy(
    probabilities: Union[Sequence[float], Dict[str, float]]
) -> float:
    """
    Compute Shannon entropy in bits using base-2 logarithms.

    Probabilities must be finite, non-negative, and have positive total
    mass. Inputs are normalized before entropy is calculated.

    Raises:
        ValueError: If the distribution is empty, contains invalid values,
                    or has zero total probability.
    """
    if isinstance(probabilities, dict):
        p_vals = list(probabilities.values())
    else:
        p_vals = list(probabilities)

    if not p_vals:
        raise ValueError("Cannot calculate entropy of an empty distribution")

    for p in p_vals:
        if not math.isfinite(p):
            raise ValueError(
                f"Probabilities must be finite; got {p}"
            )
        if p < 0.0:
            raise ValueError(
                f"Probabilities cannot be negative; got {p}"
            )

    total = sum(p_vals)

    if not math.isfinite(total):
        raise ValueError(
            "Probability distribution must have a finite total"
        )

    if total == 0.0:
        return 0.0
    norm_p = [p / total for p in p_vals]

    entropy = 0.0
    for p in norm_p:
        if p > 0.0:
            entropy -= p * math.log2(p)

    return max(0.0, float(entropy))



def compute_marginal_outcome_probabilities(
    hypotheses: Sequence[Hypothesis],
    query: CandidateQuery
) -> Dict[str, float]:
    """
    Compute marginal probability P(a|q) for each possible outcome a of query q:
        P(a|q) = sum_i P(H_i) * P(a | H_i, q)

    Raises:
        ValueError: If hypotheses, expected outcomes, or likelihoods are
                    missing or invalid.
    """
    if not hypotheses:
        raise ValueError("Cannot calculate marginals without hypotheses")

    if not query.expected_outcomes:
        raise ValueError("Query must define at least one expected outcome")

    if len(set(query.expected_outcomes)) != len(query.expected_outcomes):
        raise ValueError("Query expected outcomes must be unique")

    # Normalize current hypothesis distribution
    raw_p = {h.id: h.probability for h in hypotheses}

    if len(raw_p) != len(hypotheses):
        raise ValueError("Hypothesis IDs must be unique")

    norm_p = normalize_probabilities(raw_p)

    marginals: Dict[str, float] = {
        outcome: 0.0 for outcome in query.expected_outcomes
    }

    for h_id, p_h in norm_p.items():
        h_likelihoods = query.outcome_likelihoods.get(h_id)

        if h_likelihoods is None:
            raise ValueError(
                f"Missing outcome likelihoods for hypothesis '{h_id}'"
            )

        missing_outcomes = (
            set(query.expected_outcomes) - set(h_likelihoods)
        )
        if missing_outcomes:
            raise ValueError(
                f"Missing likelihoods for hypothesis '{h_id}': "
                f"{sorted(missing_outcomes)}"
            )

        likelihood_values = [
            h_likelihoods[outcome]
            for outcome in query.expected_outcomes
        ]

        for outcome, likelihood in zip(
            query.expected_outcomes, likelihood_values
        ):
            if not math.isfinite(likelihood) or likelihood < 0.0:
                raise ValueError(
                    f"Invalid likelihood for hypothesis '{h_id}', "
                    f"outcome '{outcome}': {likelihood}"
                )

        likelihood_total = sum(likelihood_values)

        if not math.isclose(
            likelihood_total, 1.0, rel_tol=1e-6, abs_tol=1e-6
        ):
            raise ValueError(
                f"Likelihoods for hypothesis '{h_id}' must sum to 1.0; "
                f"got {likelihood_total}"
            )

        for outcome in query.expected_outcomes:
            marginals[outcome] += p_h * h_likelihoods[outcome]

    # Validate the resulting outcome distribution
    total_marginal = sum(marginals.values())

    if not math.isclose(
        total_marginal, 1.0, rel_tol=1e-6, abs_tol=1e-6
    ):
        raise ValueError(
            f"Marginal outcome probabilities must sum to 1.0; "
            f"got {total_marginal}"
        )

    return marginals


def compute_posterior_distribution(
    hypotheses: Sequence[Hypothesis],
    query: CandidateQuery,
    outcome: str
) -> Dict[str, float]:
    """
    Compute Bayesian posterior beliefs given an observed query outcome.

    Raises:
        ValueError: If hypotheses or likelihoods are missing or invalid,
                    the outcome is unknown, or the observation has zero
                    probability under all hypotheses.
    """
    if not hypotheses:
        raise ValueError("Cannot compute posterior without hypotheses")

    if not query.expected_outcomes:
        raise ValueError("Query must define at least one expected outcome")

    if outcome not in query.expected_outcomes:
        raise ValueError(
            f"Observed outcome '{outcome}' is not an expected outcome "
            f"for query '{query.id}'"
        )
    raw_p = {h.id: h.probability for h in hypotheses}

    if len(raw_p) != len(hypotheses):
        raise ValueError("Hypothesis IDs must be unique")

    norm_p = normalize_probabilities(raw_p)
    unnormalized_posteriors: Dict[str, float] = {}

    for h_id, p_h in norm_p.items():
        h_likelihoods = query.outcome_likelihoods.get(h_id)

        if h_likelihoods is None:
            raise ValueError(
                f"Missing outcome likelihoods for hypothesis '{h_id}'"
            )

        missing_outcomes = (
            set(query.expected_outcomes) - set(h_likelihoods)
        )
        if missing_outcomes:
            raise ValueError(
                f"Missing likelihoods for hypothesis '{h_id}': "
                f"{sorted(missing_outcomes)}"
            )

        likelihood_values = [
            h_likelihoods[o] for o in query.expected_outcomes
        ]

        for observed_outcome, likelihood in zip(
            query.expected_outcomes, likelihood_values
        ):
            if not math.isfinite(likelihood) or likelihood < 0.0:
                raise ValueError(
                    f"Invalid likelihood for hypothesis '{h_id}', "
                    f"outcome '{observed_outcome}': {likelihood}"
                )

        likelihood_total = sum(likelihood_values)

        if not math.isclose(
            likelihood_total, 1.0, rel_tol=1e-6, abs_tol=1e-6
        ):
            raise ValueError(
                f"Likelihoods for hypothesis '{h_id}' must sum to 1.0; "
                f"got {likelihood_total}"
            )

        p_a_given_h = h_likelihoods[outcome]
        unnormalized_posteriors[h_id] = p_h * p_a_given_h

    total = sum(unnormalized_posteriors.values())

    if not math.isfinite(total):
        raise ValueError(
            "Posterior distribution must have a finite total"
        )

    if total <= 0.0:
        raise ValueError(
            f"Observed outcome '{outcome}' has zero probability "
            "under all supplied hypotheses. Check the likelihood model "
            "or whether the observation is represented correctly."
        )

    return {
            h_id: value / total
            for h_id, value in unnormalized_posteriors.items()
        }

def calculate_conditional_entropy(
    hypotheses: Sequence[Hypothesis],
    query: CandidateQuery,
    outcome: str
) -> float:
    """
    Calculate conditional Shannon entropy H(H | a, q) following outcome a.

    Args:
        hypotheses: Current hypothesis set.
        query: Candidate query.
        outcome: Specific query outcome.

    Returns:
        Conditional entropy in bits.
    """
    posterior_dist = compute_posterior_distribution(hypotheses, query, outcome)
    return calculate_entropy(posterior_dist)


def calculate_expected_information_gain(
    hypotheses: Sequence[Hypothesis],
    query: CandidateQuery
) -> float:
    """
    Calculate Expected Information Gain (EIG) for candidate query q:
        EIG(q) = H(H) - sum_{a in A} P(a|q) * H(H | a, q)

    Args:
        hypotheses: Current belief distribution over hypotheses.
        query: The candidate query being evaluated.

    Returns:
        Expected Information Gain in bits (non-negative float).
    """
    if not hypotheses:
        return 0.0

    # 1. Base prior entropy H(H)
    prior_entropy = calculate_entropy({h.id: h.probability for h in hypotheses})

    # 2. Marginal outcome probabilities P(a|q)
    marginal_outcomes = compute_marginal_outcome_probabilities(hypotheses, query)

    # 3. Expected posterior entropy sum_{a} P(a|q) * H(H | a, q)
    expected_posterior_entropy = 0.0
    for outcome, p_outcome in marginal_outcomes.items():
        if p_outcome <= EPSILON:
            continue
        h_cond = calculate_conditional_entropy(hypotheses, query, outcome)
        expected_posterior_entropy += p_outcome * h_cond

    eig = prior_entropy - expected_posterior_entropy

    # EIG is analytically >= 0; clip negligible negative floats caused by numerical precision
    return max(0.0, float(eig))

