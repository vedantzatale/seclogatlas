"""
Ingestion pipeline: dataset manifest -> normalized events with provenance.

Rules (documented in docs/data-dictionary.md):
- Every source row yields exactly one RawEventReference.
- Malformed rows become ParseErrorRecords; nothing is silently dropped (NFR-09).
- Exact duplicate rows (same source, byte-identical line) collapse into the first
  occurrence, whose multiplicity counts them (FR-06). LANL contains genuinely
  repeated identical events, so the count is preserved rather than discarded.
- Output events are sorted by (event_time, source_type, line) and are fully
  deterministic for a given manifest and ingest_time (NFR-01).
"""

from __future__ import annotations

import gzip
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterator, List, Optional, TextIO, Tuple

from seclog_atlas.contracts import (
    NormalizedEvent,
    ParseErrorRecord,
    RawEventReference,
    RawRecordStatus,
    SourceCoverageRecord,
    SourceType,
    make_event_id,
)
from seclog_atlas.ingestion.lanl import EXPECTED_COLUMNS, PARSERS, RowParseError
from seclog_atlas.ingestion.manifest import DatasetManifest, load_coverage
from seclog_atlas.ingestion.timestamps import TimestampError, parse_timestamp


@dataclass
class SourceStats:
    rows_read: int = 0
    events: int = 0
    rejected: int = 0
    duplicates_collapsed: int = 0
    out_of_order_rows: int = 0
    first_event_time: Optional[datetime] = None
    last_event_time: Optional[datetime] = None


@dataclass
class IngestionResult:
    manifest: DatasetManifest
    events: List[NormalizedEvent]
    raw_references: List[RawEventReference]
    parse_errors: List[ParseErrorRecord]
    coverage: List[SourceCoverageRecord]
    stats: Dict[SourceType, SourceStats] = field(default_factory=dict)

    @property
    def rows_read(self) -> int:
        return sum(s.rows_read for s in self.stats.values())

    @property
    def rows_rejected(self) -> int:
        return sum(s.rejected for s in self.stats.values())


def open_text(path: Path) -> TextIO:
    """Open plain or gzip-compressed text; LANL ships .txt.gz files."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", newline="")
    return path.open("r", encoding="utf-8", newline="")


def iter_lines(path: Path) -> Iterator[Tuple[int, str]]:
    with open_text(path) as handle:
        for line_number, line in enumerate(handle, start=1):
            yield line_number, line.rstrip("\r\n")


def source_event_id_for(spec_path: str, line_number: int) -> str:
    stem = Path(spec_path).name.split(".")[0]
    return f"{stem}:{line_number}"


def ingest_dataset(
    manifest: DatasetManifest,
    ingest_time: datetime,
    coverage_path: Optional[Path] = None,
) -> IngestionResult:
    events: List[NormalizedEvent] = []
    raw_refs: List[RawEventReference] = []
    errors: List[ParseErrorRecord] = []
    stats: Dict[SourceType, SourceStats] = {}

    for source_type, spec in manifest.files.items():
        stat = stats.setdefault(source_type, SourceStats())
        parser = PARSERS[source_type]
        expected = EXPECTED_COLUMNS[source_type]
        if len(spec.columns) != expected:
            raise ValueError(f"Manifest declares {len(spec.columns)} columns for {source_type.value}, "
                             f"parser expects {expected}")
        first_seen: Dict[str, int] = {}   # raw line -> index into events
        previous_time: Optional[datetime] = None

        for line_number, line in iter_lines(manifest.resolve(spec.path)):
            stat.rows_read += 1
            sid = source_event_id_for(spec.path, line_number)
            digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
            ref = dict(dataset_id=manifest.dataset_id, source_type=source_type, source_event_id=sid,
                       file_path=spec.path, line_number=line_number, raw_sha256=digest)

            if line in first_seen:
                index = first_seen[line]
                original = events[index]
                events[index] = original.model_copy(update={"multiplicity": original.multiplicity + 1})
                stat.duplicates_collapsed += 1
                raw_refs.append(RawEventReference(status=RawRecordStatus.DUPLICATE_COLLAPSED,
                                                  event_id=original.event_id, **ref))
                continue

            try:
                event = _normalize_row(manifest, source_type, sid, line, expected, ingest_time)
            except (RowParseError, TimestampError, ValueError) as exc:
                stat.rejected += 1
                errors.append(ParseErrorRecord(
                    dataset_id=manifest.dataset_id, source_type=source_type, source_event_id=sid,
                    file_path=spec.path, line_number=line_number, raw_line=line,
                    error=_first_line(exc), detected_at=ingest_time,
                ))
                raw_refs.append(RawEventReference(status=RawRecordStatus.PARSE_ERROR, **ref))
                continue

            if previous_time is not None and event.event_time < previous_time:
                stat.out_of_order_rows += 1
            previous_time = event.event_time if previous_time is None else max(previous_time, event.event_time)

            first_seen[line] = len(events)
            events.append(event)
            raw_refs.append(RawEventReference(status=RawRecordStatus.PARSED, event_id=event.event_id, **ref))
            stat.events += 1
            if stat.first_event_time is None or event.event_time < stat.first_event_time:
                stat.first_event_time = event.event_time
            if stat.last_event_time is None or event.event_time > stat.last_event_time:
                stat.last_event_time = event.event_time

    order = {s: i for i, s in enumerate(SourceType)}
    events.sort(key=lambda e: (e.event_time, order[e.source_type], _line_of(e.source_event_id)))
    coverage = load_coverage(coverage_path or manifest.resolve("coverage.json"), manifest)
    return IngestionResult(manifest=manifest, events=events, raw_references=raw_refs,
                           parse_errors=errors, coverage=coverage, stats=stats)


def _normalize_row(
    manifest: DatasetManifest, source_type: SourceType, sid: str, line: str, expected: int, ingest_time: datetime,
) -> NormalizedEvent:
    if not line.strip():
        raise RowParseError("empty row")
    row = line.split(",")
    if len(row) != expected:
        raise RowParseError(f"expected {expected} columns, found {len(row)}")
    event_time, time_flags = parse_timestamp(row[0], manifest.time_basis, manifest.time_anchor_utc)
    fields, flags = PARSERS[source_type](row)
    return NormalizedEvent(
        event_id=make_event_id(manifest.dataset_id, source_type.value, sid),
        dataset_id=manifest.dataset_id,
        source_type=source_type,
        source_event_id=sid,
        event_time=event_time,
        event_time_raw=row[0],
        ingest_time=ingest_time,
        quality_flags=tuple(time_flags + flags),
        **fields,
    )


def _line_of(source_event_id: str) -> int:
    return int(source_event_id.rsplit(":", 1)[1])


def _first_line(exc: Exception) -> str:
    text = str(exc).strip().splitlines()
    return text[0] if text else type(exc).__name__
