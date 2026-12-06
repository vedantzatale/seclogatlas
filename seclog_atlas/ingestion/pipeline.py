"""
Ingestion pipeline: dataset manifest -> normalized events with provenance.

Rules (documented in docs/data-dictionary.md):
- Every source row yields exactly one raw event reference.
- Malformed rows become ParseErrorRecords; nothing is silently dropped (NFR-09).
- Exact duplicate rows (same source, byte-identical line) collapse into the first
  occurrence, whose multiplicity counts them (FR-06). LANL contains genuinely
  repeated identical events, so the count is preserved rather than discarded.
- Output order is (event_time, source_type, line) and fully deterministic for a
  given manifest and ingest_time (NFR-01).

Two entry points share one row processor (`stream_rows`):
- `ingest_dataset` keeps everything in memory. Used for fixtures, the demo and
  tests; duplicate detection is exact over the whole file.
- `ingest_to_store` streams batches into the SQLite EventStore with bounded
  memory (NFR-06). Duplicates are collapsed within a sliding window of
  `dedupe_window` distinct rows. A duplicate is a byte-identical line, so it
  carries the same timestamp; for time-sorted files (LANL, the demo) any window
  larger than the busiest second is exact. Rows that repeat further apart than
  the window are kept as separate events, never dropped.
"""

from __future__ import annotations

import gzip
import hashlib
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, TextIO, Tuple, Union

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

SOURCE_RANK: Dict[SourceType, int] = {s: i for i, s in enumerate(SourceType)}
DEFAULT_DEDUPE_WINDOW = 50_000
DEFAULT_BATCH_SIZE = 20_000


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


class RefRow(NamedTuple):
    """A raw event reference as plain values (validated into the contract on read)."""
    dataset_id: str
    source_type: SourceType
    source_event_id: str
    file_path: str
    line_number: int
    raw_sha256: str
    status: RawRecordStatus
    event_id: Optional[str]

    def to_contract(self) -> RawEventReference:
        return RawEventReference(**self._asdict())


Item = Tuple[str, Union[NormalizedEvent, RefRow, ParseErrorRecord]]


def open_text(path: Path) -> TextIO:
    """Open plain or gzip-compressed text; LANL ships .txt.gz files."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", newline="")
    return path.open("r", encoding="utf-8", newline="")


def iter_lines(path: Path) -> Iterator[Tuple[int, str]]:
    with open_text(path) as handle:
        for line_number, line in enumerate(handle, start=1):
            yield line_number, line.rstrip("\r\n")


def source_stem(spec_path: str) -> str:
    return Path(spec_path).name.split(".")[0]


def source_event_id_for(spec_path: str, line_number: int) -> str:
    return f"{source_stem(spec_path)}:{line_number}"


def stream_rows(
    manifest: DatasetManifest,
    ingest_time: datetime,
    stats: Dict[SourceType, SourceStats],
    dedupe_window: Optional[int] = None,
) -> Iterator[Item]:
    """
    Yield ("ref", RefRow), ("error", ParseErrorRecord) and ("event", NormalizedEvent)
    items. Events are held back until they leave the duplicate window, so the
    multiplicity they are yielded with is final. `dedupe_window=None` is exact
    (unbounded memory).
    """
    for source_type, spec in manifest.files.items():
        stat = stats.setdefault(source_type, SourceStats())
        expected = EXPECTED_COLUMNS[source_type]
        if len(spec.columns) != expected:
            raise ValueError(f"Manifest declares {len(spec.columns)} columns for {source_type.value}, "
                             f"parser expects {expected}")
        stem = source_stem(spec.path)
        pending: "OrderedDict[str, List]" = OrderedDict()   # raw line -> [event, multiplicity]
        previous_time: Optional[datetime] = None

        for line_number, line in iter_lines(manifest.resolve(spec.path)):
            stat.rows_read += 1
            sid = f"{stem}:{line_number}"
            digest = hashlib.sha256(line.encode("utf-8")).hexdigest()

            held = pending.get(line)
            if held is not None:
                held[1] += 1
                stat.duplicates_collapsed += 1
                yield "ref", RefRow(manifest.dataset_id, source_type, sid, spec.path, line_number, digest,
                                    RawRecordStatus.DUPLICATE_COLLAPSED, held[0].event_id)
                continue

            try:
                event = _normalize_row(manifest, source_type, sid, line, expected, ingest_time)
            except (RowParseError, TimestampError, ValueError) as exc:
                stat.rejected += 1
                yield "error", ParseErrorRecord(
                    dataset_id=manifest.dataset_id, source_type=source_type, source_event_id=sid,
                    file_path=spec.path, line_number=line_number, raw_line=line,
                    error=_first_line(exc), detected_at=ingest_time,
                )
                yield "ref", RefRow(manifest.dataset_id, source_type, sid, spec.path, line_number, digest,
                                    RawRecordStatus.PARSE_ERROR, None)
                continue

            if previous_time is not None and event.event_time < previous_time:
                stat.out_of_order_rows += 1
            previous_time = event.event_time if previous_time is None else max(previous_time, event.event_time)
            stat.events += 1
            if stat.first_event_time is None or event.event_time < stat.first_event_time:
                stat.first_event_time = event.event_time
            if stat.last_event_time is None or event.event_time > stat.last_event_time:
                stat.last_event_time = event.event_time

            yield "ref", RefRow(manifest.dataset_id, source_type, sid, spec.path, line_number, digest,
                                RawRecordStatus.PARSED, event.event_id)
            pending[line] = [event, 1]
            if dedupe_window is not None and len(pending) > dedupe_window:
                yield "event", _release(pending.popitem(last=False)[1])

        while pending:
            yield "event", _release(pending.popitem(last=False)[1])


def _release(held: List) -> NormalizedEvent:
    event, multiplicity = held
    return event if multiplicity == 1 else event.model_copy(update={"multiplicity": multiplicity})


def event_sort_key(event: NormalizedEvent) -> Tuple[datetime, int, int]:
    return event.event_time, SOURCE_RANK[event.source_type], line_of(event.source_event_id)


def ingest_dataset(
    manifest: DatasetManifest,
    ingest_time: datetime,
    coverage_path: Optional[Path] = None,
) -> IngestionResult:
    """In-memory ingestion with exact duplicate detection. For small datasets only."""
    events: List[NormalizedEvent] = []
    raw_refs: List[RawEventReference] = []
    errors: List[ParseErrorRecord] = []
    stats: Dict[SourceType, SourceStats] = {}
    for kind, item in stream_rows(manifest, ingest_time, stats, dedupe_window=None):
        if kind == "event":
            events.append(item)
        elif kind == "ref":
            raw_refs.append(item.to_contract())
        else:
            errors.append(item)
    events.sort(key=event_sort_key)
    coverage = load_coverage(coverage_path or manifest.resolve("coverage.json"), manifest)
    return IngestionResult(manifest=manifest, events=events, raw_references=raw_refs,
                           parse_errors=errors, coverage=coverage, stats=stats)


@dataclass
class StreamIngestSummary:
    manifest: DatasetManifest
    stats: Dict[SourceType, SourceStats]
    coverage: List[SourceCoverageRecord]
    quality: "object"            # QualityAccumulator (avoids an import cycle)
    seconds: float

    @property
    def rows_read(self) -> int:
        return sum(s.rows_read for s in self.stats.values())

    @property
    def rows_rejected(self) -> int:
        return sum(s.rejected for s in self.stats.values())

    @property
    def events(self) -> int:
        return sum(s.events for s in self.stats.values())

    @property
    def rows_per_second(self) -> float:
        return self.rows_read / self.seconds if self.seconds > 0 else 0.0


def ingest_to_store(
    manifest: DatasetManifest,
    store,
    ingest_time: datetime,
    coverage_path: Optional[Path] = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    dedupe_window: int = DEFAULT_DEDUPE_WINDOW,
    progress: Optional[Callable[[int], None]] = None,
    progress_every: int = 1_000_000,
    append: bool = False,
) -> StreamIngestSummary:
    """
    Stream a dataset into an EventStore in batches; memory is bounded by
    batch_size + dedupe_window rows regardless of dataset size. The dataset is
    marked complete only after the last batch, so a crashed load is detectable.
    With `append`, the manifest's sources are added to an existing complete
    dataset with the same dataset_id (e.g. process/flows/DNS cut separately).
    """
    from seclog_atlas.ingestion.quality import QualityAccumulator

    started = time.perf_counter()
    stats: Dict[SourceType, SourceStats] = {}
    quality = QualityAccumulator()
    coverage = load_coverage(coverage_path or manifest.resolve("coverage.json"), manifest)
    events: List[NormalizedEvent] = []
    refs: List[RefRow] = []
    errors: List[ParseErrorRecord] = []
    rows_seen = 0

    store.begin_dataset(manifest.dataset_id, manifest.model_dump_json(), ingest_time, append=append)
    for kind, item in stream_rows(manifest, ingest_time, stats, dedupe_window=dedupe_window):
        if kind == "event":
            events.append(item)
            quality.add_event(item)
        elif kind == "ref":
            refs.append(item)
            rows_seen += 1
            if progress and rows_seen % progress_every == 0:
                progress(rows_seen)
        else:
            errors.append(item)
            quality.add_error(item)
        if len(refs) >= batch_size:
            store.write_batch(events, refs, errors)
            events, refs, errors = [], [], []
    store.write_batch(events, refs, errors)
    store.finish_dataset(manifest.dataset_id, coverage, append=append)
    return StreamIngestSummary(manifest=manifest, stats=stats, coverage=coverage, quality=quality,
                               seconds=time.perf_counter() - started)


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


def line_of(source_event_id: str) -> int:
    return int(source_event_id.rsplit(":", 1)[1])


_line_of = line_of   # backwards-compatible alias


def _first_line(exc: Exception) -> str:
    text = str(exc).strip().splitlines()
    return text[0] if text else type(exc).__name__
