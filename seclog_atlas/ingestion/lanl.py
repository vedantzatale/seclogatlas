"""
Row parsers for the LANL Cyber1 file formats (https://csr.lanl.gov/data/cyber1/).

Each parser maps one already-split row to NormalizedEvent field values plus
quality flags. Nothing is invented: absent values become None with a flag,
and the original values are kept in raw_attributes.

Field mapping (host_id = host where the event was recorded):
  auth    host_id=dst_computer, user_id=src_user, target_user_id=dst_user
  process host_id=computer
  dns     host_id=src_computer; the resolved name is a LANL computer ID, so it is
          stored both as dns_query and as dst_host_id
  netflow host_id=src_computer
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from seclog_atlas.contracts import EventOutcome, QualityCode, QualityFlag, SourceType

PLACEHOLDER = "?"


class RowParseError(ValueError):
    """The row cannot be normalized; it is reported as a ParseErrorRecord."""


ParsedFields = Dict[str, Any]


def _value(raw: str, field: str, flags: List[QualityFlag]) -> Optional[str]:
    value = raw.strip()
    if not value:
        flags.append(QualityFlag(code=QualityCode.MISSING_FIELD, field=field))
        return None
    if value == PLACEHOLDER:
        flags.append(QualityFlag(code=QualityCode.PLACEHOLDER_ENTITY, field=field, detail="source value '?'"))
        return None
    return value


def _int(raw: str, field: str) -> int:
    try:
        return int(raw.strip())
    except ValueError:
        raise RowParseError(f"{field} is not an integer: {raw!r}") from None


def parse_auth(row: List[str]) -> Tuple[ParsedFields, List[QualityFlag]]:
    _, src_user, dst_user, src_comp, dst_comp, auth_type, logon_type, orientation, success = row
    flags: List[QualityFlag] = []
    fields: ParsedFields = {
        "user_id": _value(src_user, "user_id", flags),
        "target_user_id": _value(dst_user, "target_user_id", flags),
        "src_host_id": _value(src_comp, "src_host_id", flags),
        "dst_host_id": _value(dst_comp, "dst_host_id", flags),
    }
    if fields["dst_host_id"] is None:
        flags.append(QualityFlag(code=QualityCode.MISSING_FIELD, field="host_id", detail="derived from dst_host_id"))
    fields["host_id"] = fields["dst_host_id"]

    orientation_value = _value(orientation, "event_action", flags)
    fields["event_action"] = f"auth_{orientation_value.lower()}" if orientation_value else "auth_unknown"

    outcome_raw = success.strip()
    if outcome_raw == "Success":
        fields["outcome"] = EventOutcome.SUCCESS
    elif outcome_raw == "Fail":
        fields["outcome"] = EventOutcome.FAILURE
    else:
        fields["outcome"] = EventOutcome.UNKNOWN
        flags.append(QualityFlag(code=QualityCode.UNPARSEABLE_FIELD, field="outcome", detail=repr(outcome_raw)))

    fields["raw_attributes"] = {
        "src_user": src_user, "dst_user": dst_user, "src_computer": src_comp, "dst_computer": dst_comp,
        "auth_type": auth_type, "logon_type": logon_type, "auth_orientation": orientation, "success": success,
    }
    return fields, flags


def parse_process(row: List[str]) -> Tuple[ParsedFields, List[QualityFlag]]:
    _, user, computer, process_name, start_end = row
    flags: List[QualityFlag] = []
    fields: ParsedFields = {
        "user_id": _value(user, "user_id", flags),
        "host_id": _value(computer, "host_id", flags),
        "process_name": _value(process_name, "process_name", flags),
        "outcome": EventOutcome.NOT_APPLICABLE,
    }
    marker = start_end.strip()
    if marker == "Start":
        fields["event_action"] = "process_start"
    elif marker == "End":
        fields["event_action"] = "process_end"
    else:
        fields["event_action"] = "process_unknown"
        flags.append(QualityFlag(code=QualityCode.UNPARSEABLE_FIELD, field="event_action", detail=repr(marker)))
    fields["raw_attributes"] = {"user": user, "computer": computer, "process_name": process_name,
                                "start_end": start_end}
    return fields, flags


def parse_dns(row: List[str]) -> Tuple[ParsedFields, List[QualityFlag]]:
    _, src_comp, resolved = row
    flags: List[QualityFlag] = []
    src = _value(src_comp, "src_host_id", flags)
    if src is None:
        flags.append(QualityFlag(code=QualityCode.MISSING_FIELD, field="host_id", detail="derived from src_host_id"))
    query = _value(resolved, "dns_query", flags)
    fields: ParsedFields = {
        "src_host_id": src,
        "host_id": src,
        "dns_query": query,
        "dst_host_id": query,
        "event_action": "dns_resolve",
        "outcome": EventOutcome.NOT_APPLICABLE,
        "raw_attributes": {"src_computer": src_comp, "computer_resolved": resolved},
    }
    return fields, flags


def parse_netflow(row: List[str]) -> Tuple[ParsedFields, List[QualityFlag]]:
    _, duration, src_comp, src_port, dst_comp, dst_port, protocol, packets, byte_count = row
    flags: List[QualityFlag] = []
    src = _value(src_comp, "src_host_id", flags)
    if src is None:
        flags.append(QualityFlag(code=QualityCode.MISSING_FIELD, field="host_id", detail="derived from src_host_id"))
    fields: ParsedFields = {
        "src_host_id": src,
        "host_id": src,
        "dst_host_id": _value(dst_comp, "dst_host_id", flags),
        "src_port": _value(src_port, "src_port", flags),
        "dst_port": _value(dst_port, "dst_port", flags),
        "protocol": _value(protocol, "protocol", flags),
        "event_action": "flow",
        "outcome": EventOutcome.NOT_APPLICABLE,
        "raw_attributes": {
            "duration_s": _int(duration, "duration"),
            "packet_count": _int(packets, "packet_count"),
            "byte_count": _int(byte_count, "byte_count"),
            "src_computer": src_comp, "src_port": src_port, "dst_computer": dst_comp,
            "dst_port": dst_port, "protocol": protocol,
        },
    }
    return fields, flags


PARSERS: Dict[SourceType, Callable[[List[str]], Tuple[ParsedFields, List[QualityFlag]]]] = {
    SourceType.AUTH: parse_auth,
    SourceType.PROCESS: parse_process,
    SourceType.DNS: parse_dns,
    SourceType.NETFLOW: parse_netflow,
}

SOURCE_COLUMNS = {
    SourceType.AUTH: ("time", "src_user", "dst_user", "src_computer", "dst_computer",
                      "auth_type", "logon_type", "auth_orientation", "success"),
    SourceType.PROCESS: ("time", "user", "computer", "process_name", "start_end"),
    SourceType.DNS: ("time", "src_computer", "computer_resolved"),
    SourceType.NETFLOW: ("time", "duration", "src_computer", "src_port", "dst_computer",
                         "dst_port", "protocol", "packet_count", "byte_count"),
}
EXPECTED_COLUMNS = {source: len(columns) for source, columns in SOURCE_COLUMNS.items()}
