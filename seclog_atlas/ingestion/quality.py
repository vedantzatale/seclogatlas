"""Data quality report (FR-07): completeness, rejections, duplicates, ordering, coverage."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from seclog_atlas.contracts import SCHEMA_VERSION, CORE_FIELDS, NormalizedEvent, QualityCode, SourceType
from seclog_atlas.ingestion.pipeline import IngestionResult

REPORTED_FIELDS: Dict[SourceType, List[str]] = {
    SourceType.AUTH: ["user_id", "target_user_id", "src_host_id", "dst_host_id", "host_id"],
    SourceType.PROCESS: ["user_id", "host_id", "process_name"],
    SourceType.DNS: ["src_host_id", "host_id", "dns_query"],
    SourceType.NETFLOW: ["src_host_id", "dst_host_id", "host_id", "src_port", "dst_port", "protocol"],
}


def build_quality_report(result: IngestionResult) -> Dict[str, Any]:
    by_source: Dict[SourceType, List[NormalizedEvent]] = {s: [] for s in result.stats}
    for event in result.events:
        by_source[event.source_type].append(event)

    sources: Dict[str, Any] = {}
    for source_type, stat in result.stats.items():
        events = by_source[source_type]
        n = len(events)
        completeness = {
            name: (round(sum(getattr(e, name) is not None for e in events) / n, 4) if n else None)
            for name in REPORTED_FIELDS[source_type]
        }
        flag_counts: Counter = Counter()
        for event in events:
            for flag in event.quality_flags:
                if flag.code != QualityCode.RELATIVE_TIMESTAMP:
                    flag_counts[f"{flag.code.value}:{flag.field}"] += 1
        sources[source_type.value] = {
            "rows_read": stat.rows_read,
            "events": stat.events,
            "rows_represented": sum(e.multiplicity for e in events),
            "rejected": stat.rejected,
            "duplicates_collapsed": stat.duplicates_collapsed,
            "out_of_order_rows": stat.out_of_order_rows,
            "time_range": [
                stat.first_event_time.isoformat() if stat.first_event_time else None,
                stat.last_event_time.isoformat() if stat.last_event_time else None,
            ],
            "core_fields": sorted(CORE_FIELDS[source_type]),
            "field_completeness": completeness,
            "quality_flags": dict(sorted(flag_counts.items())),
        }

    return {
        "dataset_id": result.manifest.dataset_id,
        "schema_version": SCHEMA_VERSION,
        "time_basis": result.manifest.time_basis.value,
        "time_anchor_utc": result.manifest.time_anchor_utc.isoformat() if result.manifest.time_anchor_utc else None,
        "totals": {
            "rows_read": result.rows_read,
            "events": len(result.events),
            "rejected": result.rows_rejected,
            "duplicates_collapsed": sum(s.duplicates_collapsed for s in result.stats.values()),
        },
        "sources": sources,
        "parse_error_reasons": dict(Counter(_reason_class(e.error) for e in result.parse_errors)),
        "parse_errors": [
            {"source_event_id": e.source_event_id, "line": e.line_number, "error": e.error}
            for e in result.parse_errors[:100]
        ],
        "coverage": {
            "records": len(result.coverage),
            "unavailable": [
                {"source_type": r.source_type.value, "host_id": r.host_id,
                 "start": r.window.start.isoformat(), "end": r.window.end.isoformat(), "note": r.note}
                for r in result.coverage if r.status.value == "unavailable"
            ],
            "note": None if result.coverage else "No coverage records: availability is UNKNOWN for all sources.",
        },
    }


def _reason_class(error: str) -> str:
    """Group messages like 'expected 9 columns, found 3' into stable categories."""
    return error.split(":")[0].split(",")[0].strip()


def render_quality_markdown(report: Dict[str, Any]) -> str:
    totals = report["totals"]
    lines = [
        f"# Data quality report: {report['dataset_id']}",
        "",
        f"Schema {report['schema_version']} | time basis `{report['time_basis']}`"
        + (f" anchored at {report['time_anchor_utc']}" if report["time_anchor_utc"] else ""),
        "",
        f"**Rows read:** {totals['rows_read']} | **events:** {totals['events']} | "
        f"**rejected:** {totals['rejected']} | **duplicates collapsed:** {totals['duplicates_collapsed']}",
        "",
        "| Source | Rows | Events | Rejected | Duplicates | Out of order | First | Last |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, s in report["sources"].items():
        lines.append(f"| {name} | {s['rows_read']} | {s['events']} | {s['rejected']} | "
                     f"{s['duplicates_collapsed']} | {s['out_of_order_rows']} | "
                     f"{s['time_range'][0]} | {s['time_range'][1]} |")
    lines += ["", "## Field completeness", ""]
    for name, s in report["sources"].items():
        fields = ", ".join(f"{k} {v:.0%}" if v is not None else f"{k} n/a"
                           for k, v in s["field_completeness"].items())
        lines.append(f"- **{name}**: {fields}")
        if s["quality_flags"]:
            lines.append(f"  - flags: " + ", ".join(f"{k} x{v}" for k, v in s["quality_flags"].items()))
    lines += ["", "## Rejected rows", ""]
    if report["parse_errors"]:
        lines += [f"- `{e['source_event_id']}`: {e['error']}" for e in report["parse_errors"]]
    else:
        lines.append("None.")
    lines += ["", "## Telemetry coverage", ""]
    if report["coverage"]["note"]:
        lines.append(report["coverage"]["note"])
    for gap in report["coverage"]["unavailable"]:
        lines.append(f"- {gap['source_type']} unavailable on {gap['host_id'] or 'all hosts'} "
                     f"{gap['start']} -> {gap['end']}" + (f" ({gap['note']})" if gap["note"] else ""))
    if not report["coverage"]["unavailable"] and not report["coverage"]["note"]:
        lines.append("No recorded outages.")
    return "\n".join(lines) + "\n"
