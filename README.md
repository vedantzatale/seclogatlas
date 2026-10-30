# SecLog Atlas: Next-Best-Evidence Selection Engine & Research Evaluation

> **Role Assignment**: Person 4 — Next-Best-Evidence Selection Engine and Research Evaluation  
> **Package Location**: `SecLogs/seclog_atlas/next_best_evidence/`

---

## 📖 Executive Summary & Motivation (In Simple Terms)

When a security operations center (SOC) detects an anomaly, security analysts face a critical dilemma:
1. **Too many queries & high costs**: Scanning petabytes of SIEM logs, EDR telemetry, and network flows is slow, expensive, and overwhelms analysts.
2. **Missing & broken logs**: In reality, sensors drop packets, EDR agents get disconnected, audit policies are disabled, and attackers clear event logs.
3. **The "Absence of Evidence" Trap**: If a search returns zero results, a naive tool assumes the system is safe. But an advanced attacker could simply have evaded that single sensor or the log was dropped!

### What Does Person 4's Module Do?
This module acts as the **"brain" of the investigation**. It mathematically answers the question:
> *"Given our current uncertainty between different attack hypotheses (e.g. Ransomware vs. APT vs. Benign Admin), what is the single next best query to run that gives us the most informative evidence for the lowest cost, without wasting time on unavailable sensors?"*

Once the query is executed, the engine updates its beliefs using **Bayesian reasoning**—without naively assuming that an empty log means the attacker is innocent.

---

## 🧠 Key Concepts Made Simple

### 1. Shannon Entropy $H(\mathcal{H})$ (How Uncertain Are We?)
- If we have no idea whether an alert is Ransomware ($50\%$) or Benign ($50\%$), our entropy is at its maximum ($1.0\text{ bit}$).
- If we are $100\%$ certain what happened, entropy is $0.0\text{ bits}$.
- Our goal is to reduce entropy as quickly and cheaply as possible.

### 2. Expected Information Gain (EIG)
- Before spending time and money running a query, we calculate how much uncertainty it is expected to eliminate across all possible outcomes (`events_present` vs. `events_absent`).
- Formula:
  $$\text{EIG}(q) = H(\mathcal{H}) - \sum_{a} P(a \mid q) H(\mathcal{H} \mid a, q)$$

### 3. Cost-Normalized Score
- A query that gives slightly more information but costs $10\times$ as much is rarely worth running first.
- We rank queries using an efficiency score:
  $$\text{Score}(q) = \frac{\text{EIG}(q)}{\text{Cost}(q) + \epsilon}$$

### 4. Strict Telemetry Feasibility Filtering
- If a telemetry source (like PowerShell Script Block Logging) is disabled or unmonitored (`UNAVAILABLE` or `RESTRICTED`), the engine immediately filters out those queries with a score of `0.0`. It never wastes investigator budget on dead sensors.

### 5. Absence of Evidence $\neq$ Evidence of Absence
- When a query returns zero records, the threat hypothesis probability is **never** dropped to zero.
- The engine factors in sensor reliability ($\eta$), network drop rate ($\rho$), and attacker evasion. The threat belief decreases proportionally, but never collapses completely on a single negative result.

### 6. Strict Data Leakage Isolation
- In scientific research, an AI engine must never "peek" at the ground truth to pick queries.
- The `ControlledMissingnessSimulator` holds the hidden ground truth reality, but only exposes an isolated, degraded `visible_store` to the query and retrieval engines.

---

## 📁 Project & Package Structure

```
SecLogs/
├── requirements.txt                   # Project dependencies (Pydantic, Pandas, NumPy, Pytest)
├── run_minimal_pipeline.py            # End-to-end interactive pipeline runner
├── README.md                          # Comprehensive documentation of Person 4's work
└── seclog_atlas/
    ├── __init__.py
    └── next_best_evidence/
        ├── __init__.py                # Clean module-level exports
        ├── schemas.py                 # Pydantic v2 data models & validation
        ├── uncertainty.py             # Shannon entropy & EIG calculations
        ├── evidence_gaps.py           # Missing forensic observable identification
        ├── candidate_queries.py       # Query generator with Bayesian outcome likelihoods
        ├── query_cost.py              # Multi-dimensional compute/network cost model
        ├── selector.py                # Cost-normalized Next-Best-Evidence selector
        ├── simulator.py               # Missingness simulator & strict data isolation
        ├── retrieval.py               # Operational log retrieval against visible store
        ├── reassessment.py            # Principled Bayesian belief updater
        ├── baselines.py               # Random & Fixed-Priority comparative baselines
        ├── evaluation.py              # Brier score, Precision, Recall, F1 & Benchmark harness
        └── tests/
            ├── __init__.py
            ├── test_schemas.py        # Validation & schema integrity tests
            ├── test_uncertainty.py    # Entropy & EIG mathematical correctness tests
            ├── test_no_leakage.py     # Data isolation & anti-leakage tests
            └── test_pipeline_synthetic.py # Full end-to-end synthetic scenario tests
```

---

## 🛠️ Module Breakdown & Responsibilities

| File | What It Does | Key Functions / Classes |
| :--- | :--- | :--- |
| [`schemas.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/schemas.py) | Defines all strongly-typed Pydantic v2 models. | `Hypothesis`, `TelemetryStatus`, `EvidenceGap`, `CandidateQuery`, `SelectionDecision`, `QueryResult`, `MetricResults` |
| [`uncertainty.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/uncertainty.py) | Computes entropy, outcome probabilities, and Expected Information Gain. | `calculate_entropy()`, `calculate_expected_information_gain()`, `compute_posterior_distribution()` |
| [`evidence_gaps.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/evidence_gaps.py) | Analyzes hypotheses and telemetry health to spot missing forensic observables. | `EvidenceGapAnalyzer` |
| [`candidate_queries.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/candidate_queries.py) | Generates candidate SIEM/EDR queries and builds Bayesian likelihood tables $P(\text{outcome} \mid H_i, q)$. | `CandidateQueryGenerator` |
| [`query_cost.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/query_cost.py) | Evaluates scan volume, latency, API costs, and telemetry multipliers. | `QueryCostModel` |
| [`selector.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/selector.py) | Filters infeasible queries, computes cost-normalized scores, and selects the optimal probe. | `NextBestEvidenceSelector` |
| [`simulator.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/simulator.py) | Simulates packet loss, sensor downtime, and log clearing while enforcing data isolation. | `ControlledMissingnessSimulator` |
| [`retrieval.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/retrieval.py) | Executes queries safely against the visible operational store only. | `RetrievalEngine` |
| [`reassessment.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/reassessment.py) | Updates hypothesis probabilities using Bayes' theorem without falling for false exoneration. | `BayesianReassessmentEngine` |
| [`baselines.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/baselines.py) | Provides baseline strategies for scientific research comparison. | `RandomQuerySelector`, `FixedPriorityQuerySelector`, `GreedyInformationGainSelector` |
| [`evaluation.py`](file:///C:/Users/nehal/OneDrive/Desktop/Projects/SecLog/SecLogs/seclog_atlas/next_best_evidence/evaluation.py) | Automated metrics and multi-step investigation benchmark harness. | `calculate_brier_score()`, `calculate_metrics()`, `EvaluationHarness` |

---

## 🚀 Step-by-Step Guide to Run

### 1. Prerequisites
Ensure Python 3.10+ is installed on your machine. Check with:
```powershell
python --version
```

### 2. Install Dependencies
From the `SecLogs` directory, install the required packages:
```powershell
cd SecLogs
pip install -r requirements.txt
```
*(Dependencies: `pydantic>=2.0.0`, `pandas>=2.0.0`, `numpy>=1.24.0`, `pytest>=7.0.0`)*

---

### 3. Running All Unit & Integration Tests
To verify all 19 tests across schemas, mathematical models, anti-leakage isolation, and end-to-end synthetic scenarios:

```powershell
python -m pytest seclog_atlas/next_best_evidence/tests -v
```

Expected test output:
```
============================= test session starts =============================
collected 19 items

seclog_atlas/next_best_evidence/tests/test_no_leakage.py::test_ground_truth_isolation_on_retrieval PASSED
seclog_atlas/next_best_evidence/tests/test_no_leakage.py::test_deep_copy_mutation_safety PASSED
seclog_atlas/next_best_evidence/tests/test_no_leakage.py::test_adversarial_tampering_isolation PASSED
seclog_atlas/next_best_evidence/tests/test_no_leakage.py::test_selector_has_no_ground_truth_dependency PASSED
seclog_atlas/next_best_evidence/tests/test_pipeline_synthetic.py::test_synthetic_pipeline_end_to_end PASSED
seclog_atlas/next_best_evidence/tests/test_pipeline_synthetic.py::test_baseline_comparisons PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_hypothesis_schema_valid PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_hypothesis_probability_bounds PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_telemetry_status_accessibility PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_candidate_query_validation PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_selection_decision_and_query_result PASSED
seclog_atlas/next_best_evidence/tests/test_schemas.py::test_metric_results_schema PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_entropy_uniform_distribution PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_entropy_certainty PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_entropy_zero_handling PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_normalize_probabilities PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_eig_uninformative_query PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_eig_perfectly_discriminative_query PASSED
seclog_atlas/next_best_evidence/tests/test_uncertainty.py::test_eig_non_negativity PASSED

============================= 19 passed in 1.50s ==============================
```

---

### 4. Running the Complete Demonstration Pipeline
To run the full end-to-end synthetic scenario demonstrating query ranking, telemetry filtering, execution, Bayesian reassessment, and comparative benchmarking:

```powershell
python run_minimal_pipeline.py
```

---

## 📊 Understanding the Pipeline Output (Walkthrough)

When you run `python run_minimal_pipeline.py`, it executes 7 sequential stages:

1. **Step 1: Hypothesis Initialization & Entropy**  
   Sets up 3 hypotheses:
   - `H_APT_LATERAL` ($P = 0.45$, Threat)
   - `H_RANSOMWARE` ($P = 0.35$, Threat)
   - `H_BENIGN_ADMIN` ($P = 0.20$, Benign)  
   Calculates initial Shannon Entropy: $H = 1.5129\text{ bits}$.

2. **Step 2: Operational Telemetry & Controlled Missingness**  
   Simulates sensor status (EDR, Zeek DNS, Windows Auth, CloudTrail) and intentionally marks `powershell_scriptblock` as `UNAVAILABLE`.

3. **Step 3: Forensic Evidence Gaps & Queries**  
   Identifies 5 evidence gaps and generates 6 candidate queries targeting specific artifacts.

4. **Step 4: Next-Best-Evidence Selection**  
   Ranks all candidate queries. The unavailable PowerShell query is filtered out with `score = 0.0`. The Zeek DNS query is selected as optimal:
   $$\text{EIG} = 0.3284\text{ bits}, \quad \text{Cost} = 0.76, \quad \text{Score} = 0.4318$$

5. **Step 5: Isolated Operational Retrieval**  
   Executes the selected query against the visible store (1 relevant event recovered with $0.03\text{ ms}$ latency).

6. **Step 6: Bayesian Belief Updating**  
   Updates the belief distribution. Benign explanation drops from $0.20$ to $0.012$, and threat belief increases. Entropy reduces from $1.5129 \rightarrow 1.0709\text{ bits}$ ($\Delta H = -0.4420\text{ bits}$).

7. **Step 7: Comparative Benchmark Results**  
   Runs an automated investigation comparison across all three selectors:

| Strategy | Queries Run | Cumulative Cost | Final Entropy | Brier Score (Lower is Better) | Events Recovered | Correct Threat Found? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Next-Best-Evidence (Ours)** | **3** | **4.5** | **1.0195 bits** | **0.1277** | **2** | **Yes (56.1%)** |
| Baseline: Fixed Priority | 3 | 5.2 | 1.0665 bits | 0.1281 | 2 | Yes (55.6%) |
| Baseline: Random Selector | 3 | 5.7 | 1.4689 bits | 0.1469 | 1 | Yes (47.1%) |

**Key Research Takeaway**:  
Our Cost-Normalized Next-Best-Evidence selection achieved the **lowest cumulative cost** ($4.5$ vs $5.7$), the **lowest uncertainty/entropy** ($1.0195$ vs $1.4689$), and the **best probabilistic calibration** (Brier score $0.1277$).

---

## 🔬 Research Integrity & Anti-Leakage Guarantee

To prevent data leakage in benchmark evaluation:
- The **Selection Engine** and **Retrieval Engine** have access **only** to the post-missingness `visible_store`.
- The **Ground-Truth Store** is kept strictly private inside `ControlledMissingnessSimulator`.
- Deep copies are enforced on every read to prevent in-memory side-channel leaks.
- Unit test `test_no_leakage.py` explicitly validates that dropped events can never be observed by queries.

