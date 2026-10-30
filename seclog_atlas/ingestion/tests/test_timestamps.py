"""FR-03: timestamps normalized to UTC; invalid ones rejected."""

from datetime import datetime, timezone

import pytest

from seclog_atlas.contracts import QualityCode
from seclog_atlas.ingestion.timestamps import TimeBasis, TimestampError, parse_timestamp

ANCHOR = datetime(2026, 1, 5, tzinfo=timezone.utc)


def test_relative_seconds_use_anchor_and_are_flagged():
    moment, flags = parse_timestamp("3600", TimeBasis.RELATIVE_SECONDS, ANCHOR)
    assert moment == datetime(2026, 1, 5, 1, tzinfo=timezone.utc)
    assert [f.code for f in flags] == [QualityCode.RELATIVE_TIMESTAMP]


def test_epoch_seconds_converted_to_utc():
    moment, flags = parse_timestamp("0", TimeBasis.EPOCH_SECONDS)
    assert moment == datetime(1970, 1, 1, tzinfo=timezone.utc) and flags == []


def test_iso_with_offset_converted_and_naive_flagged_as_assumed_utc():
    moment, flags = parse_timestamp("2026-01-05T05:30:00+05:30", TimeBasis.ISO8601)
    assert moment == ANCHOR and flags == []
    moment, flags = parse_timestamp("2026-01-05T00:00:00", TimeBasis.ISO8601)
    assert moment == ANCHOR and [f.code for f in flags] == [QualityCode.TIMEZONE_ASSUMED]


@pytest.mark.parametrize("raw,basis", [
    ("", TimeBasis.RELATIVE_SECONDS),
    ("abc", TimeBasis.RELATIVE_SECONDS),
    ("-5", TimeBasis.RELATIVE_SECONDS),
    ("12.5", TimeBasis.RELATIVE_SECONDS),
    ("nan", TimeBasis.EPOCH_SECONDS),
    ("yesterday", TimeBasis.ISO8601),
])
def test_invalid_timestamps_rejected(raw, basis):
    with pytest.raises(TimestampError):
        parse_timestamp(raw, basis, ANCHOR)


def test_relative_without_anchor_rejected():
    with pytest.raises(TimestampError, match="anchor"):
        parse_timestamp("10", TimeBasis.RELATIVE_SECONDS, None)
