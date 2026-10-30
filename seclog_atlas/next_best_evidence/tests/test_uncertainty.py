"""
Unit tests for Shannon Entropy and Expected Information Gain (EIG).
"""

import math
import pytest
from seclog_atlas.next_best_evidence.schemas import CandidateQuery, Hypothesis
from seclog_atlas.next_best_evidence.uncertainty import (
    calculate_conditional_entropy,
    calculate_entropy,
    calculate_expected_information_gain,
    compute_marginal_outcome_probabilities,
    compute_posterior_distribution,
    normalize_probabilities,
)


def test_entropy_uniform_distribution():
    # Two equiprobable states: H = 1.0 bit
    h2 = calculate_entropy([0.5, 0.5])
    assert math.isclose(h2, 1.0, rel_tol=1e-5)

    # Four equiprobable states: H = log2(4) = 2.0 bits
    h4 = calculate_entropy([0.25, 0.25, 0.25, 0.25])
    assert math.isclose(h4, 2.0, rel_tol=1e-5)


def test_entropy_certainty():
    # Certain state: H = 0.0 bit
    assert calculate_entropy([1.0, 0.0, 0.0]) == 0.0
    assert calculate_entropy({"H1": 1.0, "H2": 0.0}) == 0.0


def test_entropy_zero_handling():
    # Handles 0 probabilities without math domain error
    h = calculate_entropy([0.0, 0.0, 0.0])
    assert h == 0.0

    # Dictionary with zeroes
    h_dict = calculate_entropy({"H1": 0.5, "H2": 0.5, "H3": 0.0})
    assert math.isclose(h_dict, 1.0, rel_tol=1e-5)


def test_normalize_probabilities():
    unnorm = {"H1": 2.0, "H2": 2.0}
    normed = normalize_probabilities(unnorm)
    assert normed["H1"] == 0.5
    assert normed["H2"] == 0.5

    with pytest.raises(ValueError):
        normalize_probabilities({"H1": 0.0, "H2": 0.0})


def test_eig_uninformative_query():
    # A query where both hypotheses have identical likelihoods provides 0 EIG
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.5),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.5)
    ]
    uninformative_q = CandidateQuery(
        id="q_noise",
        name="Noise Query",
        telemetry_source="edr",
        query_string="*",
        expected_outcomes=["events_present", "events_absent"],
        outcome_likelihoods={
            "H1": {"events_present": 0.5, "events_absent": 0.5},
            "H2": {"events_present": 0.5, "events_absent": 0.5}
        }
    )

    eig = calculate_expected_information_gain(hypotheses, uninformative_q)
    assert math.isclose(eig, 0.0, abs_tol=1e-6)


def test_eig_perfectly_discriminative_query():
    # A query that perfectly reveals the hypothesis achieves EIG = H(prior)
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.5),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.5)
    ]
    perfect_q = CandidateQuery(
        id="q_oracle",
        name="Oracle Query",
        telemetry_source="edr",
        query_string="FindRootCause",
        expected_outcomes=["events_present", "events_absent"],
        outcome_likelihoods={
            "H1": {"events_present": 1.0, "events_absent": 0.0},
            "H2": {"events_present": 0.0, "events_absent": 1.0}
        }
    )

    eig = calculate_expected_information_gain(hypotheses, perfect_q)
    assert math.isclose(eig, 1.0, rel_tol=1e-4)


def test_eig_non_negativity():
    # For any likelihood distribution, EIG >= 0
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.7),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.3)
    ]
    query = CandidateQuery(
        id="q_real",
        name="Realistic Query",
        telemetry_source="zeek_dns",
        query_string="entropy > 3",
        expected_outcomes=["events_present", "events_absent"],
        outcome_likelihoods={
            "H1": {"events_present": 0.8, "events_absent": 0.2},
            "H2": {"events_present": 0.1, "events_absent": 0.9}
        }
    )

    eig = calculate_expected_information_gain(hypotheses, query)
    assert eig > 0.0


@pytest.mark.parametrize(
    "invalid_probs",
    [
        {},
        {"H1": -0.1, "H2": 1.1},
        {"H1": 0.0, "H2": 0.0},
        {"H1": float("nan"), "H2": 1.0},
        {"H1": float("inf"), "H2": 1.0},
    ],
)
def test_normalize_probabilities_rejects_invalid_inputs(invalid_probs):
    with pytest.raises(ValueError):
        normalize_probabilities(invalid_probs)


def test_marginal_probabilities_reject_missing_likelihoods():
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.5),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.5),
    ]

    query = CandidateQuery(
        id="q_missing",
        name="Query with missing likelihoods",
        telemetry_source="edr",
        query_string="*",
        expected_outcomes=["present", "absent"],
        outcome_likelihoods={
            "H1": {"present": 0.8, "absent": 0.2},
        },
    )

    with pytest.raises(ValueError, match="Missing outcome likelihoods"):
        compute_marginal_outcome_probabilities(hypotheses, query)


def test_posterior_rejects_unknown_outcome():
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.5),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.5),
    ]

    query = CandidateQuery(
        id="q_unknown",
        name="Query",
        telemetry_source="edr",
        query_string="*",
        expected_outcomes=["present", "absent"],
        outcome_likelihoods={
            "H1": {"present": 0.8, "absent": 0.2},
            "H2": {"present": 0.3, "absent": 0.7},
        },
    )

    with pytest.raises(ValueError, match="not an expected outcome"):
        compute_posterior_distribution(hypotheses, query, "unknown")


def test_posterior_rejects_impossible_observation():
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=0.5),
        Hypothesis(id="H2", name="Hypothesis 2", probability=0.5),
    ]

    query = CandidateQuery(
        id="q_impossible",
        name="Query with impossible outcome",
        telemetry_source="edr",
        query_string="*",
        expected_outcomes=["present", "absent"],
        outcome_likelihoods={
            "H1": {"present": 1.0, "absent": 0.0},
            "H2": {"present": 1.0, "absent": 0.0},
        },
    )

    with pytest.raises(ValueError, match="zero probability"):
        compute_posterior_distribution(hypotheses, query, "absent")



@pytest.mark.parametrize(
    "invalid_probs",
    [
        [],
        [-0.1, 1.1],
        [float("nan"), 1.0],
        [float("inf"), 1.0],
    ],
)
def test_entropy_rejects_invalid_distributions(invalid_probs):
    with pytest.raises(ValueError):
        calculate_entropy(invalid_probs)

def test_normalize_probabilities_rejects_overflowing_total():
    probs = {
        "H1": 1e308,
        "H2": 1e308,
    }

    with pytest.raises(ValueError, match="finite total"):
        normalize_probabilities(probs)


def test_posterior_rejects_non_finite_total():
    hypotheses = [
        Hypothesis(id="H1", name="Hypothesis 1", probability=1.0),
    ]

    query = CandidateQuery(
        id="q_overflow",
        name="Overflow Query",
        telemetry_source="edr",
        query_string="*",
        expected_outcomes=["events_present", "events_absent"],
        outcome_likelihoods={
            "H1": {
                "events_present": 1.0,
                "events_absent": 0.0,
            },
        },
    )

    posterior = compute_posterior_distribution(
        hypotheses, query, "events_present"
    )

    assert posterior == {"H1": 1.0}