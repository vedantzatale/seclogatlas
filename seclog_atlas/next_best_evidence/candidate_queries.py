"""
Candidate Query Generation & Management for SecLog Atlas.

Constructs executable queries mapped to evidence gaps and hypothesis sets,
formulating realistic conditional likelihood tables:
    P(outcome | H_i, q)
for Bayesian uncertainty reduction.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence
from seclog_atlas.next_best_evidence.schemas import CandidateQuery, EvidenceGap, Hypothesis


class CandidateQueryGenerator:
    """
    Constructs candidate queries targeting enterprise telemetry sources
    to resolve specific evidence gaps.
    """

    def __init__(self, default_entity: str = "host-victim-01"):
        self.default_entity = default_entity

    def build_query(
        self,
        query_id: str,
        name: str,
        telemetry_source: str,
        query_string: str,
        parameters: Dict[str, Any],
        targeted_gap_ids: List[str],
        estimated_cost: float,
        hypotheses: Sequence[Hypothesis],
        threat_detection_prob: float = 0.85,
        benign_false_alarm_prob: float = 0.05,
        metadata: Optional[Dict[str, Any]] = None
    ) -> CandidateQuery:
        """
        Build a CandidateQuery with calibrated Bayesian outcome likelihoods.

        Args:
            query_id: Unique query identifier.
            name: Human-readable name.
            telemetry_source: Associated telemetry pipeline.
            query_string: Filter expression or SIEM query.
            parameters: Key-value query parameters.
            targeted_gap_ids: List of evidence gap IDs.
            estimated_cost: Compute/time/financial cost.
            hypotheses: Complete set of candidate hypotheses.
            threat_detection_prob: P(events_present | H_threat, q).
            benign_false_alarm_prob: P(events_present | H_benign, q).
            metadata: Research annotations.

        Returns:
            Fully populated CandidateQuery instance.
        """
        outcomes = ["events_present", "events_absent"]
        likelihoods: Dict[str, Dict[str, float]] = {}

        for h in hypotheses:
            if h.is_threat:
                # Malicious hypothesis: high probability of forensic footprints
                # (bounded by attacker evasion/stealth)
                p_present = threat_detection_prob
            else:
                # Benign/normal activity: low baseline false positive rate
                p_present = benign_false_alarm_prob

            p_absent = max(0.0, min(1.0, 1.0 - p_present))
            likelihoods[h.id] = {
                "events_present": round(p_present, 4),
                "events_absent": round(p_absent, 4)
            }

        return CandidateQuery(
            id=query_id,
            name=name,
            telemetry_source=telemetry_source,
            query_string=query_string,
            parameters=parameters,
            targeted_gap_ids=targeted_gap_ids,
            estimated_cost=estimated_cost,
            expected_outcomes=outcomes,
            outcome_likelihoods=likelihoods,
            metadata=metadata or {}
        )

    def generate_queries_for_gaps(
        self,
        gaps: Sequence[EvidenceGap],
        hypotheses: Sequence[Hypothesis]
    ) -> List[CandidateQuery]:
        """
        Generate candidate queries covering the provided evidence gaps.

        Args:
            gaps: Identified evidence gaps.
            hypotheses: Competing incident hypotheses.

        Returns:
            List of generated CandidateQuery objects.
        """
        queries: List[CandidateQuery] = []

        for gap in gaps:
            entity = gap.target_entity
            source = gap.telemetry_source

            if source == "edr_endpoint":
                q1 = self.build_query(
                    query_id=f"q_edr_proc_spawn_{entity}",
                    name=f"EDR Process Spawning Query ({entity})",
                    telemetry_source="edr_endpoint",
                    query_string=f"EventID=1 AND (ParentImage LIKE '%cmd.exe' OR ParentImage LIKE '%powershell.exe')",
                    parameters={"host": entity, "event_id": 1, "lookback_minutes": 60},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=1.2,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.88,
                    benign_false_alarm_prob=0.08,
                    metadata={"index": "edr_events", "mitre": "T1059.001"}
                )
                queries.append(q1)

                q2 = self.build_query(
                    query_id=f"q_edr_mem_injection_{entity}",
                    name=f"EDR Memory Injection / Hollow Query ({entity})",
                    telemetry_source="edr_endpoint",
                    query_string=f"EventID=8 AND TargetImage LIKE '%lsass.exe%'",
                    parameters={"host": entity, "event_id": 8, "lookback_minutes": 60},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=2.5,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.75,
                    benign_false_alarm_prob=0.02,
                    metadata={"index": "edr_events", "mitre": "T1055"}
                )
                queries.append(q2)

            elif source == "zeek_dns":
                q = self.build_query(
                    query_id=f"q_dns_entropy_c2_{entity}",
                    name=f"Zeek DNS Anomalous / DGA Queries ({entity})",
                    telemetry_source="zeek_dns",
                    query_string=f"source_ip='{entity}' AND query_type='A' AND entropy > 3.8",
                    parameters={"source_ip": entity, "lookback_minutes": 120},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=0.8,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.82,
                    benign_false_alarm_prob=0.04,
                    metadata={"index": "zeek_dns_log", "mitre": "T1071.004"}
                )
                queries.append(q)

            elif source == "windows_auth":
                q = self.build_query(
                    query_id=f"q_auth_anomalous_logon_{entity}",
                    name=f"Windows Security Event 4624 Explicit Credential Query ({entity})",
                    telemetry_source="windows_auth",
                    query_string=f"EventID=4624 AND LogonType IN (3, 9, 10) AND Computer='{entity}'",
                    parameters={"computer": entity, "event_id": 4624, "lookback_minutes": 180},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=1.5,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.78,
                    benign_false_alarm_prob=0.12,
                    metadata={"index": "win_security", "mitre": "T1078"}
                )
                queries.append(q)

            elif source == "powershell_scriptblock":
                q = self.build_query(
                    query_id=f"q_powershell_encoded_{entity}",
                    name=f"PowerShell 4104 Obfuscated Script Block Query ({entity})",
                    telemetry_source="powershell_scriptblock",
                    query_string=f"EventID=4104 AND (ScriptBlockText LIKE '%-enc%' OR ScriptBlockText LIKE '%DownloadString%')",
                    parameters={"host": entity, "event_id": 4104, "lookback_minutes": 60},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=1.1,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.92,
                    benign_false_alarm_prob=0.03,
                    metadata={"index": "ps_scriptblock", "mitre": "T1059.001"}
                )
                queries.append(q)

            elif source == "cloudtrail_iam":
                q = self.build_query(
                    query_id=f"q_cloudtrail_sts_{entity}",
                    name=f"CloudTrail AssumeRole / STS Query ({entity})",
                    telemetry_source="cloudtrail_iam",
                    query_string=f"eventName='AssumeRole' AND userIdentity.arn LIKE '%{entity}%'",
                    parameters={"identity": entity, "lookback_minutes": 360},
                    targeted_gap_ids=[gap.id],
                    estimated_cost=2.0,
                    hypotheses=hypotheses,
                    threat_detection_prob=0.70,
                    benign_false_alarm_prob=0.05,
                    metadata={"index": "aws_cloudtrail", "mitre": "T1078.004"}
                )
                queries.append(q)

        return queries

