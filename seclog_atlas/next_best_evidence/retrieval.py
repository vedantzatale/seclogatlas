"""
Operational Log Retrieval Engine for SecLog Atlas.

Executes candidate queries strictly against the visible operational event store,
abstracting SIEM / log lake querying without leaking ground-truth data.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Union
import pandas as pd
from seclog_atlas.next_best_evidence.schemas import (
    CandidateQuery,
    QueryResult,
    TelemetryState,
    TelemetryStatus,
)


class RetrievalEngine:
    """
    Executes investigative queries against visible telemetry logs.
    """

    def __init__(
        self,
        visible_store: Optional[Union[List[Dict[str, Any]], pd.DataFrame]] = None
    ):
        """
        Initialize the retrieval engine with visible operational data.

        Args:
            visible_store: Visible events as a list of dicts or pandas DataFrame.
        """
        self.set_visible_store(visible_store or [])

    def set_visible_store(self, visible_store: Union[List[Dict[str, Any]], pd.DataFrame]) -> None:
        """
        Update or set the visible event store.
        
        Args:
            visible_store: Visible events collection.
        """
        if isinstance(visible_store, pd.DataFrame):
            self._records: List[Dict[str, Any]] = visible_store.to_dict(orient="records")
        else:
            self._records = list(visible_store)

    def execute_query(
        self,
        query: CandidateQuery,
        telemetry_status: Optional[Dict[str, TelemetryStatus]] = None
    ) -> QueryResult:
        """
        Execute candidate query against visible records.

        Args:
            query: The CandidateQuery to dispatch.
            telemetry_status: Optional lookup of operational telemetry health.

        Returns:
            QueryResult containing outcome ('events_present' / 'events_absent'),
            matched records, and execution metrics.
        """
        start_time = time.perf_counter()

        # Check telemetry source status if provided
        source_id = query.telemetry_source
        if telemetry_status:
            status_obj = telemetry_status.get(source_id)
            if status_obj and status_obj.status in (TelemetryState.UNAVAILABLE, TelemetryState.RESTRICTED):
                return QueryResult(
                    query_id=query.id,
                    telemetry_source=source_id,
                    status=f"ERROR_{status_obj.status.value}",
                    outcome="events_absent",
                    events=[],
                    raw_events_count=0,
                    execution_time_ms=0.5,
                    actual_cost=0.0,
                    metadata={"error": f"Telemetry source {source_id} is {status_obj.status.value}"}
                )

        matched: List[Dict[str, Any]] = []

        # Filter against visible records
        for record in self._records:
            # 1. Match telemetry source
            if record.get("telemetry_source") != source_id:
                continue

            # 2. Match host / entity if specified in parameters
            param_host = (
                query.parameters.get("host") or
                query.parameters.get("computer") or
                query.parameters.get("source_ip")
            )
            if param_host:
                rec_entity = (
                    record.get("host") or
                    record.get("computer") or
                    record.get("source_ip") or
                    record.get("target_entity")
                )
                if rec_entity and str(param_host).lower() not in str(rec_entity).lower():
                    continue

            # 3. Match event_id if specified
            if "event_id" in query.parameters:
                param_eid = query.parameters["event_id"]
                rec_eid = record.get("event_id")
                if rec_eid is not None and str(rec_eid) != str(param_eid):
                    continue

            # 4. Filter text / keywords if in query string
            # Check for specific forensic markers (e.g. 'powershell', 'cmd.exe', 'lsass')
            keywords = []
            for word in ["powershell", "cmd.exe", "lsass", "entropy", "certutil", "beacon", "whoami"]:
                if word in query.query_string.lower():
                    keywords.append(word)

            if keywords:
                record_str = str(record).lower()
                if not any(k in record_str for k in keywords):
                    continue

            matched.append(record)

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        count = len(matched)
        outcome = "events_present" if count > 0 else "events_absent"

        return QueryResult(
            query_id=query.id,
            telemetry_source=source_id,
            status="SUCCESS",
            outcome=outcome,
            events=matched,
            raw_events_count=count,
            execution_time_ms=round(elapsed_ms, 2),
            actual_cost=query.estimated_cost,
            metadata={
                "matched_count": count,
                "query_string": query.query_string
            }
        )

