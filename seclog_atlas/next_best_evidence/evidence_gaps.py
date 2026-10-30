"""
Evidence Gap Analysis Engine for SecLog Atlas.

Identifies missing forensic dimensions across operational telemetry,
highlighting unverified observables necessary to discriminate competing
incident hypotheses.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Set
from seclog_atlas.next_best_evidence.schemas import (
    EvidenceGap,
    Hypothesis,
    TelemetryState,
    TelemetryStatus,
)


class EvidenceGapAnalyzer:
    """
    Analyzes current belief state and known evidence to identify critical gaps.
    
    Each gap represents a targeted observable in an enterprise network
    (e.g., parent process creation, outbound C2 beaconing, credential usage)
    whose verification would reduce analytical uncertainty.
    """

    def __init__(self, default_entity: str = "host-victim-01"):
        self.default_entity = default_entity

    def identify_gaps(
        self,
        hypotheses: Sequence[Hypothesis],
        telemetry_status: Dict[str, TelemetryStatus],
        known_evidence_keys: Optional[Set[str]] = None,
        target_entity: Optional[str] = None
    ) -> List[EvidenceGap]:
        """
        Identify evidence gaps across candidate hypotheses given available telemetry.

        Args:
            hypotheses: List of competing incident hypotheses.
            telemetry_status: Health and availability of telemetry sources.
            known_evidence_keys: Set of already collected forensic artifact keys.
            target_entity: Host or principal under investigation.

        Returns:
            List of prioritized EvidenceGap objects.
        """
        entity = target_entity or self.default_entity
        known_keys = known_evidence_keys or set()
        gaps: List[EvidenceGap] = []

        # Standard forensic telemetry mappings for incident response
        archetype_gaps = [
            {
                "id": f"gap_edr_proc_{entity}",
                "description": f"Unverified process hierarchy and execution tree on {entity}",
                "telemetry_source": "edr_endpoint",
                "key": "process_execution",
                "techniques": ["T1059", "T1059.001", "T1055"],
                "base_priority": 1.2
            },
            {
                "id": f"gap_net_c2_{entity}",
                "description": f"Unconfirmed outbound beaconing or suspicious DNS queries from {entity}",
                "telemetry_source": "zeek_dns",
                "key": "network_dns_c2",
                "techniques": ["T1071", "T1071.001", "T1071.004"],
                "base_priority": 1.1
            },
            {
                "id": f"gap_auth_lateral_{entity}",
                "description": f"Missing Kerberos / NTLM authentication tickets or remote logon events for {entity}",
                "telemetry_source": "windows_auth",
                "key": "auth_logon_4624",
                "techniques": ["T1078", "T1075", "T1021"],
                "base_priority": 1.0
            },
            {
                "id": f"gap_powershell_script_{entity}",
                "description": f"Uninspected PowerShell Script Block Logs (Event ID 4104) on {entity}",
                "telemetry_source": "powershell_scriptblock",
                "key": "powershell_script_block",
                "techniques": ["T1059.001", "T1027"],
                "base_priority": 1.15
            },
            {
                "id": f"gap_cloud_iam_{entity}",
                "description": f"CloudTrail / IAM token generation or assume-role anomalies for {entity}",
                "telemetry_source": "cloudtrail_iam",
                "key": "cloud_iam_assume_role",
                "techniques": ["T1078.004", "T1580"],
                "base_priority": 0.9
            }
        ]

        active_hyp_ids = [h.id for h in hypotheses if h.probability > 0.05]

        for item in archetype_gaps:
            gap_key = item["key"]
            if gap_key in known_keys:
                continue  # Evidence already retrieved

            source_id = item["telemetry_source"]
            t_status = telemetry_status.get(source_id)

            # Check if relevant to any hypothesis technique
            matched_hypotheses: List[str] = []
            for h in hypotheses:
                if h.mitre_technique:
                    for prefix in item["techniques"]:
                        if h.mitre_technique.startswith(prefix) or prefix in h.mitre_technique:
                            matched_hypotheses.append(h.id)
                            break
                elif h.is_threat:
                    # General threat relevance
                    matched_hypotheses.append(h.id)

            if not matched_hypotheses:
                matched_hypotheses = list(active_hyp_ids)

            # Adjust priority based on telemetry availability
            status_penalty = 1.0
            if t_status:
                if t_status.status == TelemetryState.UNAVAILABLE:
                    status_penalty = 0.1
                elif t_status.status == TelemetryState.DEGRADED:
                    status_penalty = 0.7
                elif t_status.status == TelemetryState.RESTRICTED:
                    status_penalty = 0.2

            priority = round(item["base_priority"] * status_penalty, 3)

            gap = EvidenceGap(
                id=item["id"],
                description=item["description"],
                target_entity=entity,
                telemetry_source=source_id,
                related_hypotheses=matched_hypotheses,
                priority_weight=priority,
                metadata={
                    "techniques": item["techniques"],
                    "telemetry_health": t_status.status.value if t_status else "UNKNOWN"
                }
            )
            gaps.append(gap)

        # Sort gaps by analytical priority descending
        gaps.sort(key=lambda g: g.priority_weight, reverse=True)
        return gaps

