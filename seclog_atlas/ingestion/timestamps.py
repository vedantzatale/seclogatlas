"""
Timestamp normalization to UTC (FR-03).

Supported bases:
- relative_seconds: integer offset from a documented anchor (LANL Cyber1)
- epoch_seconds:    Unix seconds (integer or decimal)
- iso8601:          ISO-8601 string; naive values are read as UTC and flagged
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import List, Optional, Tuple

from seclog_atlas.contracts import QualityCode, QualityFlag


class TimeBasis(str, Enum):
    RELATIVE_SECONDS = "relative_seconds"
    EPOCH_SECONDS = "epoch_seconds"
    ISO8601 = "iso8601"


# Shared instances: every LANL event carries the same flag, so don't allocate millions of them.
RELATIVE_FLAG = QualityFlag(code=QualityCode.RELATIVE_TIMESTAMP, field="event_time",
                            detail="offset from manifest time_anchor_utc")
TIMEZONE_ASSUMED_FLAG = QualityFlag(code=QualityCode.TIMEZONE_ASSUMED, field="event_time",
                                    detail="naive timestamp interpreted as UTC")


class TimestampError(ValueError):
    """Raised for timestamps that cannot be converted; the row becomes a parse error."""


def parse_timestamp(
    raw: str, basis: TimeBasis, anchor: Optional[datetime] = None
) -> Tuple[datetime, List[QualityFlag]]:
    value = raw.strip()
    if not value:
        raise TimestampError("empty timestamp")

    if basis == TimeBasis.RELATIVE_SECONDS:
        if anchor is None:
            raise TimestampError("relative timestamps need a time anchor")
        try:
            offset = int(value)
        except ValueError:
            raise TimestampError(f"relative timestamp is not an integer: {value!r}") from None
        if offset < 0:
            raise TimestampError(f"relative timestamp is negative: {offset}")
        try:
            return anchor + timedelta(seconds=offset), [RELATIVE_FLAG]
        except OverflowError:
            raise TimestampError(f"relative timestamp out of range: {value!r}") from None

    if basis == TimeBasis.EPOCH_SECONDS:
        try:
            seconds = float(value)
        except ValueError:
            raise TimestampError(f"epoch timestamp is not numeric: {value!r}") from None
        if not math.isfinite(seconds) or seconds < 0:
            raise TimestampError(f"epoch timestamp out of range: {value!r}")
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc), []
        except (OverflowError, OSError, ValueError):
            raise TimestampError(f"epoch timestamp out of range: {value!r}") from None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise TimestampError(f"not an ISO-8601 timestamp: {value!r}") from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc), [TIMEZONE_ASSUMED_FLAG]
    try:
        return parsed.astimezone(timezone.utc), []
    except OverflowError:
        raise TimestampError(f"ISO-8601 timestamp out of UTC range: {value!r}") from None
