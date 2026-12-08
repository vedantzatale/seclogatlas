import itertools
from datetime import datetime, timedelta, timezone

import pytest

from seclog_atlas.contracts import EventOutcome, NormalizedEvent, QualityCode, QualityFlag, SourceType, make_event_id
from seclog_atlas.detection import load_config

T0 = datetime(2026, 1, 5, tzinfo=timezone.utc)
_seq = itertools.count(1)


def ev(t, user="U1@D", src="C1", dst="C2", ok=True, action="auth_logon", mult=1, source=SourceType.AUTH,
       missing=(), raw=None, **extra):
    """Build a valid NormalizedEvent at T0 + t seconds."""
    sid = f"{source.value}:{next(_seq)}"
    flags = tuple(QualityFlag(code=QualityCode.MISSING_FIELD, field=f) for f in missing)
    fields = dict(host_id=dst, src_host_id=src, dst_host_id=dst, user_id=user)
    if source == SourceType.AUTH:
        fields["outcome"] = EventOutcome.SUCCESS if ok else EventOutcome.FAILURE
    elif source == SourceType.DNS:
        fields = dict(src_host_id=src, host_id=src, dns_query=dst, dst_host_id=dst)
        action = "dns_resolve"
    for f in missing:
        fields[f] = None
    fields.update(extra)
    return NormalizedEvent(
        event_id=make_event_id("t", source.value, sid), dataset_id="t", source_type=source, source_event_id=sid,
        event_time=T0 + timedelta(seconds=t), event_time_raw=str(t), ingest_time=T0, event_action=action,
        multiplicity=mult, quality_flags=flags, raw_attributes=raw or {}, **fields)


def proc(t, host, name, user="U1@D", start=True):
    """A process start (or end) event on `host`."""
    return ev(t, user=user, src=None, dst=None, source=SourceType.PROCESS, host_id=host, process_name=name,
              action="process_start" if start else "process_end")


def flow(t, src, dst, port="445", nbytes=5_000):
    """A network flow from src to dst."""
    return ev(t, user=None, src=src, dst=dst, source=SourceType.NETFLOW, host_id=src, dst_port=port,
              protocol="6", action="flow", raw={"byte_count": nbytes})


def ids(signal):
    return list(signal.event_ids)


@pytest.fixture
def cfg():
    return load_config()
