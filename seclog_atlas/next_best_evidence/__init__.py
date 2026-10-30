"""
SecLog Atlas: Next-Best-Evidence Selection Engine & Research Evaluation.

Module exports for Person 4:
- Schemas: Hypothesis, EvidenceGap, CandidateQuery, SelectionDecision, QueryResult, TelemetryStatus, MetricResults
- Uncertainty: calculate_entropy, calculate_expected_information_gain
- Evidence Gaps: EvidenceGapAnalyzer
- Candidate Queries: CandidateQueryGenerator
- Query Cost: QueryCostModel
- Selection: NextBestEvidenceSelector
- Simulation: ControlledMissingnessSimulator
- Retrieval: RetrievalEngine
- Reassessment: BayesianReassessmentEngine
- Baselines: RandomQuerySelector, FixedPriorityQuerySelector, GreedyInformationGainSelector
- Evaluation: calculate_brier_score, calculate_metrics, EvaluationHarness
"""

from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    EvidenceGap,
    Hypothesis,
    MetricResults,
    QueryResult,
    SelectionDecision,
    TelemetryState,
    TelemetryStatus,
)
from seclog_atlas.next_best_evidence.uncertainty import (
    calculate_conditional_entropy,
    calculate_entropy,
    calculate_expected_information_gain,
    compute_marginal_outcome_probabilities,
    compute_posterior_distribution,
    normalize_probabilities,
)
from seclog_atlas.next_best_evidence.evidence_gaps import EvidenceGapAnalyzer
from seclog_atlas.next_best_evidence.candidate_queries import CandidateQueryGenerator
from seclog_atlas.next_best_evidence.query_cost import QueryCostModel
from seclog_atlas.next_best_evidence.selector import NextBestEvidenceSelector
from seclog_atlas.next_best_evidence.simulator import ControlledMissingnessSimulator
from seclog_atlas.next_best_evidence.retrieval import RetrievalEngine
from seclog_atlas.next_best_evidence.reassessment import BayesianReassessmentEngine
from seclog_atlas.next_best_evidence.baselines import (
    FixedPriorityQuerySelector,
    GreedyInformationGainSelector,
    RandomQuerySelector,
)
from seclog_atlas.next_best_evidence.evaluation import (
    EvaluationHarness,
    calculate_brier_score,
    calculate_metrics,
)

__all__ = [
    # Schemas
    "CandidateQuery",
    "EvidenceGap",
    "Hypothesis",
    "MetricResults",
    "QueryResult",
    "SelectionDecision",
    "TelemetryState",
    "TelemetryStatus",
    # Uncertainty
    "calculate_conditional_entropy",
    "calculate_entropy",
    "calculate_expected_information_gain",
    "compute_marginal_outcome_probabilities",
    "compute_posterior_distribution",
    "normalize_probabilities",
    # Components
    "EvidenceGapAnalyzer",
    "CandidateQueryGenerator",
    "QueryCostModel",
    "NextBestEvidenceSelector",
    "ControlledMissingnessSimulator",
    "RetrievalEngine",
    "BayesianReassessmentEngine",
    # Baselines
    "FixedPriorityQuerySelector",
    "GreedyInformationGainSelector",
    "RandomQuerySelector",
    # Evaluation
    "EvaluationHarness",
    "calculate_brier_score",
    "calculate_metrics",
]

