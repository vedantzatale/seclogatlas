"""
Controlled Missingness Simulator for SecLog Atlas.

Enforces strict isolation between the hidden ground-truth incident reality
and the operational log store visible to investigative queries.
Implements realistic missingness mechanisms: sensor unavailability,
network dropout, ingestion latency, and adversarial log tampering.
"""

from __future__ import annotations

import copy
import random
from typing import Any, Callable, Dict, List, Optional
import pandas as pd
from seclog_atlas.next_best_evidence.schemas import TelemetryState, TelemetryStatus


class ControlledMissingnessSimulator:
    """
    Simulates enterprise telemetry pipelines under degradation, network packet loss,
    and adversarial tampering while maintaining strict data isolation.
    """

    def __init__(self, random_seed: Optional[int] = 42):
        """
        Initialize the simulator.

        Args:
            random_seed: Deterministic seed for reproducible missingness experiments.
        """
        self.rng = random.Random(random_seed)
        self._ground_truth_events: List[Dict[str, Any]] = []
        self._visible_events: List[Dict[str, Any]] = []
        self._missingness_log: List[Dict[str, Any]] = []

    def load_ground_truth(self, events: List[Dict[str, Any]]) -> None:
        """
        Ingest ground-truth security events. Deep-copies inputs to ensure total isolation.

        Args:
            events: List of raw ground-truth event dictionaries.
        """
        self._ground_truth_events = copy.deepcopy(events)
        # Reset visible events to clean baseline copy
        self._visible_events = copy.deepcopy(events)
        self._missingness_log.clear()

    def apply_telemetry_status(
        self,
        telemetry_status: Dict[str, TelemetryStatus]
    ) -> Dict[str, int]:
        """
        Apply operational telemetry degradation and drop rates across all events.

        Args:
            telemetry_status: Health and availability specs for each telemetry source.

        Returns:
            Dictionary recording counts of dropped events per telemetry source.
        """
        surviving_events: List[Dict[str, Any]] = []
        dropped_counts: Dict[str, int] = {k: 0 for k in telemetry_status}

        for ev in self._visible_events:
            source = ev.get("telemetry_source", "")
            status_obj = telemetry_status.get(source)

            if status_obj is None:
                # Source unaffected
                surviving_events.append(ev)
                continue

            # 1. Total unavailability or access restriction
            if status_obj.status in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED):
                dropped_counts[source] = dropped_counts.get(source, 0) + 1
                self._missingness_log.append({
                    "event_id": ev.get("id"),
                    "source": source,
                    "reason": f"Telemetry state {status_obj.status.value}"
                })
                continue

            # 2. Sensor unreliability (failure to capture occurring event)
            if self.rng.random() > status_obj.reliability:
                dropped_counts[source] = dropped_counts.get(source, 0) + 1
                self._missingness_log.append({
                    "event_id": ev.get("id"),
                    "source": source,
                    "reason": "Sensor unreliability drop"
                })
                continue

            # 3. Network / ingestion packet drop rate
            if status_obj.drop_rate > 0.0 and self.rng.random() < status_obj.drop_rate:
                dropped_counts[source] = dropped_counts.get(source, 0) + 1
                self._missingness_log.append({
                    "event_id": ev.get("id"),
                    "source": source,
                    "reason": f"Ingestion packet loss (rate={status_obj.drop_rate})"
                })
                continue

            surviving_events.append(ev)

        self._visible_events = surviving_events
        return dropped_counts

    def apply_adversarial_tampering(
        self,
        predicate: Callable[[Dict[str, Any]], bool],
        description: str = "Adversarial log deletion"
    ) -> int:
        """
        Simulate an attacker wiping or tampering with specific log entries
        (e.g., wevtutil cl Security or terminating Sysmon).

        Args:
            predicate: Function returning True for events to be purged.
            description: Research log audit note.

        Returns:
            Number of tampered/deleted events.
        """
        surviving_events: List[Dict[str, Any]] = []
        purged_count = 0

        for ev in self._visible_events:
            if predicate(ev):
                purged_count += 1
                self._missingness_log.append({
                    "event_id": ev.get("id"),
                    "source": ev.get("telemetry_source", "unknown"),
                    "reason": description
                })
            else:
                surviving_events.append(ev)

        self._visible_events = surviving_events
        return purged_count

    def get_visible_events(self) -> List[Dict[str, Any]]:
        """
        Retrieve visible operational log records available to the SOC retrieval engine.
        Returns a deep copy to prevent side-channel tampering.
        """
        return copy.deepcopy(self._visible_events)

    def get_visible_dataframe(self) -> pd.DataFrame:
        """Return visible operational log records as a pandas DataFrame."""
        return pd.DataFrame(self._visible_events)

    def get_ground_truth_events_for_evaluation(self) -> List[Dict[str, Any]]:
        """
        RESTRICTED TO EVALUATION HARNESS:
        Returns ground-truth events solely for benchmark scoring (e.g. Brier score).
        Must NEVER be called by selection or retrieval engines.
        """
        return copy.deepcopy(self._ground_truth_events)

    @property
    def missingness_audit_trail(self) -> List[Dict[str, Any]]:
        """Log of all dropped or suppressed events."""
        return list(self._missingness_log)

