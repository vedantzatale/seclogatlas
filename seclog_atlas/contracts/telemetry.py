"""
Telemetry coverage contract: which source was collecting, for which host, when.

This is operational knowledge (visible to the online pipeline), distinct from
evaluation-only missingness logs. It lets gap analysis say "process evidence
unavailable" instead of "process launch did not occur".
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Optional

from pydantic import Field

from seclog_atlas.contracts.common import ContractModel, SourceStatus, TimeWindow
from seclog_atlas.contracts.events import SourceType


class SourceCoverageRecord(ContractModel):
    source_type: SourceType
    host_id: Optional[str] = Field(default=None, description="None = applies to all hosts")
    window: TimeWindow
    status: SourceStatus
    note: Optional[str] = None

    def applies_to(self, source_type: SourceType, host_id: Optional[str], moment: datetime) -> bool:
        if source_type != self.source_type or not self.window.contains(moment):
            return False
        return self.host_id is None or self.host_id == host_id


def coverage_status(
    records: Iterable[SourceCoverageRecord],
    source_type: SourceType,
    host_id: Optional[str],
    moment: datetime,
) -> SourceStatus:
    """
    Resolve availability at a point in time. Host-specific records override
    global ones; UNAVAILABLE beats AVAILABLE at equal specificity; no record
    at all yields UNKNOWN (never assumed available).
    """
    matching = [r for r in records if r.applies_to(source_type, host_id, moment)]
    if not matching:
        return SourceStatus.UNKNOWN
    specific = [r for r in matching if r.host_id is not None] or matching
    statuses = {r.status for r in specific}
    for status in (SourceStatus.UNAVAILABLE, SourceStatus.UNKNOWN, SourceStatus.AVAILABLE):
        if status in statuses:
            return status
    return SourceStatus.UNKNOWN
