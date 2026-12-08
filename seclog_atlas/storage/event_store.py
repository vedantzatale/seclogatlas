"""
Operational event store (SQLite).

Layout (schema "store-2"): every queried field is a real column; everything else
in a NormalizedEvent (raw attributes, quality flags, optional fields) is kept as
compact JSON in `extra`, so events round-trip exactly while taking about a third
of the space of the full JSON payload. Raw event references are plain columns
with the SHA-256 stored as 32 bytes.

Loading:
- `replace_dataset` loads an in-memory dataset in one transaction.
- `begin_dataset` / `write_batch` / `finish_dataset` stream a large dataset in
  batches (NFR-06). Secondary indexes are dropped during the load and rebuilt at
  the end, which is several times faster than maintaining them per row. The
  dataset is marked 'complete' only by `finish_dataset`; readers can refuse a
  dataset left 'loading' by a crash.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from seclog_atlas.contracts import (
    EventOutcome,
    NormalizedEvent,
    ParseErrorRecord,
    QualityCode,
    QualityFlag,
    RawEventReference,
    SourceCoverageRecord,
    SourceType,
    TimeWindow,
)

STORE_SCHEMA = "store-3"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SOURCE_RANK = {s: i for i, s in enumerate(SourceType)}

_TABLES = """
CREATE TABLE IF NOT EXISTS store_info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dataset_manifest (
    dataset_id TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS normalized_event (
    event_id TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_rank INTEGER NOT NULL,
    line_number INTEGER NOT NULL,
    source_event_id TEXT NOT NULL,
    event_time_us INTEGER NOT NULL,
    ingest_time_us INTEGER NOT NULL,
    host_id TEXT, src_host_id TEXT, dst_host_id TEXT,
    user_id TEXT, target_user_id TEXT,
    event_action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    multiplicity INTEGER NOT NULL,
    extra TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS raw_event_reference (
    dataset_id TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    raw_sha256 BLOB NOT NULL,
    status TEXT NOT NULL,
    event_id TEXT
);
CREATE TABLE IF NOT EXISTS parse_error (
    dataset_id TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (dataset_id, source_event_id)
);
CREATE TABLE IF NOT EXISTS source_coverage (
    dataset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (dataset_id, seq)
);
"""

_INDEXES = {
    # Unique keys are indexes, not table keys, so a bulk load can drop them and rebuild
    # them in one sorted pass. Maintaining a random-hash key per insert made a 20M-row
    # LANL day disk-bound (about 4 h instead of about 30 min).
    "ux_event_id": "UNIQUE normalized_event(event_id)",
    "ux_raw_ref": "UNIQUE raw_event_reference(dataset_id, source_event_id)",
    "ix_event_time": "normalized_event(dataset_id, event_time_us, source_rank, line_number)",
    "ix_event_host": "normalized_event(host_id, event_time_us)",
    "ix_event_src": "normalized_event(src_host_id, event_time_us)",
    "ix_event_dst": "normalized_event(dst_host_id, event_time_us)",
    "ix_event_user": "normalized_event(user_id, event_time_us)",
    "ix_raw_event": "raw_event_reference(event_id)",
}

_DATASET_TABLES = ("normalized_event", "raw_event_reference", "parse_error", "source_coverage", "dataset_manifest")
_COLUMN_FIELDS = {"event_id", "dataset_id", "source_type", "source_event_id", "event_time", "ingest_time",
                  "host_id", "src_host_id", "dst_host_id", "user_id", "target_user_id", "event_action",
                  "outcome", "multiplicity"}
_EVENT_COLUMNS = ("event_id, dataset_id, source_type, source_event_id, event_time_us, ingest_time_us, host_id, "
                  "src_host_id, dst_host_id, user_id, target_user_id, event_action, outcome, multiplicity, extra")
_ORDER = "ORDER BY event_time_us, source_rank, line_number, event_id"


class StoreFormatError(RuntimeError):
    """The SQLite file was written by an older store layout; re-ingest it."""


def _us(moment: datetime) -> int:
    return (moment - _EPOCH) // timedelta(microseconds=1)


def _from_us(value: int) -> datetime:
    return _EPOCH + timedelta(microseconds=value)


def _line_number(source_event_id: str) -> int:
    tail = source_event_id.rsplit(":", 1)[-1]
    return int(tail) if tail.isdigit() else 0


def _event_row(e: NormalizedEvent) -> tuple:
    extra = {k: v for k, v in e.model_dump(mode="json", exclude=_COLUMN_FIELDS).items() if v is not None}
    return (e.event_id, e.dataset_id, e.source_type.value, _SOURCE_RANK[e.source_type],
            _line_number(e.source_event_id), e.source_event_id, _us(e.event_time), _us(e.ingest_time),
            e.host_id, e.src_host_id, e.dst_host_id, e.user_id, e.target_user_id,
            e.event_action, e.outcome.value, e.multiplicity, json.dumps(extra, separators=(",", ":")))


def _row_event(row: tuple) -> NormalizedEvent:
    (event_id, dataset_id, source_type, source_event_id, time_us, ingest_us, host, src, dst, user, target,
     action, outcome, multiplicity, extra) = row
    data = json.loads(extra)
    data.update(event_id=event_id, dataset_id=dataset_id, source_type=source_type,
                source_event_id=source_event_id, event_time=_from_us(time_us), ingest_time=_from_us(ingest_us),
                host_id=host, src_host_id=src, dst_host_id=dst, user_id=user, target_user_id=target,
                event_action=action, outcome=outcome, multiplicity=multiplicity)
    return NormalizedEvent.model_validate(data)


_OPTIONAL_DEFAULTS = {name: f.default for name, f in NormalizedEvent.model_fields.items()
                      if not f.is_required() and f.default_factory is None}
_EVENT_FIELDS = tuple(NormalizedEvent.model_fields)
_EVENT_FIELD_SET = frozenset(_EVENT_FIELDS)
_FLAG_FIELD_SET = frozenset(QualityFlag.model_fields)


def _trusted(cls, values: dict, fields_set: frozenset):
    """What BaseModel.model_construct does, without its per-field Python loop (hot path only)."""
    obj = cls.__new__(cls)
    object.__setattr__(obj, "__dict__", values)
    object.__setattr__(obj, "__pydantic_fields_set__", set(fields_set))
    object.__setattr__(obj, "__pydantic_extra__", None)
    object.__setattr__(obj, "__pydantic_private__", None)
    return obj


def _row_event_trusted(row: tuple) -> NormalizedEvent:
    """
    Bulk read path: rebuild without re-validating. Every stored row was validated
    as a NormalizedEvent when written, and the streamed-vs-in-memory equality tests
    check that the objects are identical. About 2x faster than _row_event.
    """
    (event_id, dataset_id, source_type, source_event_id, time_us, ingest_us, host, src, dst, user, target,
     action, outcome, multiplicity, extra) = row
    values = dict(_OPTIONAL_DEFAULTS)
    data = json.loads(extra)
    flags = data.pop("quality_flags", ())
    values.update(data)
    values.update(
        event_id=event_id, dataset_id=dataset_id, source_type=SourceType(source_type),
        source_event_id=source_event_id, event_time=_from_us(time_us), ingest_time=_from_us(ingest_us),
        host_id=host, src_host_id=src, dst_host_id=dst, user_id=user, target_user_id=target,
        event_action=action, outcome=EventOutcome(outcome), multiplicity=multiplicity,
        raw_attributes=data.get("raw_attributes", {}),
        quality_flags=tuple(_trusted(QualityFlag, {"code": QualityCode(f["code"]), "field": f.get("field"),
                                                   "detail": f.get("detail")}, _FLAG_FIELD_SET) for f in flags),
    )
    return _trusted(NormalizedEvent, {name: values[name] for name in _EVENT_FIELDS}, _EVENT_FIELD_SET)


def _row_ref(row: tuple) -> RawEventReference:
    dataset_id, sid, source_type, file_path, line, digest, status, event_id = row
    return RawEventReference(dataset_id=dataset_id, source_event_id=sid, source_type=source_type,
                             file_path=file_path, line_number=line, raw_sha256=digest.hex(),
                             status=status, event_id=event_id)


class EventStore:
    def __init__(self, path: Path | str, read_only: bool = False):
        """
        `read_only` opens an existing store without writing anything, so readers (timelines,
        the dashboard) work while a long job holds the database open.
        """
        self.path = Path(path)
        self.read_only = read_only
        if read_only:
            if not self.path.exists():
                raise FileNotFoundError(self.path)
            self._conn = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
            self._check_format()
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._check_format()
        self._conn.executescript(_TABLES)
        self._conn.execute("INSERT OR IGNORE INTO store_info VALUES ('schema', ?)", (STORE_SCHEMA,))
        self._create_indexes()
        self._conn.commit()

    def _check_format(self) -> None:
        tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        schema = None
        if "store_info" in tables:
            row = self._conn.execute("SELECT value FROM store_info WHERE key = 'schema'").fetchone()
            schema = row[0] if row else None
        if "normalized_event" in tables and schema != STORE_SCHEMA:
            self._conn.close()
            raise StoreFormatError(f"{self.path} uses store layout {schema or 'store-1'}, this code needs "
                                   f"{STORE_SCHEMA}; delete it and re-ingest")

    def _create_indexes(self) -> None:
        for name, target in _INDEXES.items():
            _, unique, target = target.rpartition("UNIQUE ")
            kind = "UNIQUE INDEX" if unique else "INDEX"
            self._conn.execute(f"CREATE {kind} IF NOT EXISTS {name} ON {target}")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- writes ---------------------------------------------------------

    def replace_dataset(
        self,
        dataset_id: str,
        manifest_json: str,
        ingested_at: datetime,
        events: Sequence[NormalizedEvent],
        raw_references: Sequence[RawEventReference],
        parse_errors: Sequence[ParseErrorRecord],
        coverage: Sequence[SourceCoverageRecord],
    ) -> None:
        """Load a whole in-memory dataset atomically (small datasets)."""
        with self._conn:
            self._delete_dataset(dataset_id)
            self._conn.execute("INSERT INTO dataset_manifest VALUES (?, ?, ?, 'complete')",
                               (dataset_id, manifest_json, ingested_at.isoformat()))
            self._insert(events, raw_references, parse_errors)
            self._insert_coverage(dataset_id, coverage)

    def begin_dataset(self, dataset_id: str, manifest_json: str, ingested_at: datetime,
                      append: bool = False) -> None:
        """
        Start a streamed load: mark the dataset 'loading' and drop secondary indexes.
        Without `append` the dataset is cleared first. With `append` (adding more sources
        to a complete dataset) existing rows are kept, the new sources must not already be
        present, and the stored manifest's `files` are merged.
        """
        self._conn.execute("PRAGMA synchronous = OFF")
        self._conn.execute("PRAGMA cache_size = -200000")       # ~200 MB page cache
        with self._conn:
            if append:
                self._prepare_append(dataset_id, manifest_json)
            else:
                self._delete_dataset(dataset_id)
                self._conn.execute("INSERT INTO dataset_manifest VALUES (?, ?, ?, 'loading')",
                                   (dataset_id, manifest_json, ingested_at.isoformat()))
            for name in _INDEXES:
                self._conn.execute(f"DROP INDEX IF EXISTS {name}")

    def _prepare_append(self, dataset_id: str, manifest_json: str) -> None:
        if self.dataset_status(dataset_id) != "complete":
            raise ValueError(f"Can only append to a completely ingested dataset; {dataset_id} is "
                             f"{self.dataset_status(dataset_id)!r}")
        existing = self.manifest_json(dataset_id)
        new = json.loads(manifest_json)
        overlap = set(existing.get("files", {})) & set(new.get("files", {}))
        if overlap:
            raise ValueError(f"Sources {sorted(overlap)} are already in {dataset_id}; re-ingest instead of appending")
        merged = {**existing, "files": {**existing.get("files", {}), **new.get("files", {})},
                  "appended": existing.get("appended", []) + [sorted(new.get("files", {}))]}
        self._conn.execute("UPDATE dataset_manifest SET manifest_json = ?, status = 'loading' WHERE dataset_id = ?",
                           (json.dumps(merged), dataset_id))

    def write_batch(self, events: Sequence[NormalizedEvent], raw_references: Sequence,
                    parse_errors: Sequence[ParseErrorRecord] = ()) -> None:
        """Append one batch in its own transaction. Raw references may be contracts or RefRows."""
        with self._conn:
            self._insert(events, raw_references, parse_errors)

    def finish_dataset(self, dataset_id: str, coverage: Sequence[SourceCoverageRecord],
                       append: bool = False) -> None:
        with self._conn:
            if append:
                # both manifests may share one coverage.json: add only records not already stored
                stored = {r[0] for r in self._conn.execute(
                    "SELECT payload FROM source_coverage WHERE dataset_id = ?", (dataset_id,))}
                new = [c.model_dump_json() for c in coverage]
                new = [p for p in dict.fromkeys(new) if p not in stored]
                offset = self._conn.execute("SELECT COALESCE(MAX(seq) + 1, 0) FROM source_coverage "
                                            "WHERE dataset_id = ?", (dataset_id,)).fetchone()[0]
                self._conn.executemany("INSERT INTO source_coverage VALUES (?, ?, ?)",
                                       ((dataset_id, offset + i, p) for i, p in enumerate(new)))
            else:
                self._insert_coverage(dataset_id, coverage)
            self._create_indexes()
            self._conn.execute("UPDATE dataset_manifest SET status = 'complete' WHERE dataset_id = ?",
                               (dataset_id,))
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("ANALYZE")

    def add_events(self, events: Iterable[NormalizedEvent]) -> None:
        """Append events (e.g. evidence revealed by a query). Existing IDs are left untouched."""
        with self._conn:
            self._conn.executemany("INSERT OR IGNORE INTO normalized_event VALUES "
                                   "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                   (_event_row(e) for e in events))

    def _delete_dataset(self, dataset_id: str) -> None:
        for table in _DATASET_TABLES:
            self._conn.execute(f"DELETE FROM {table} WHERE dataset_id = ?", (dataset_id,))

    def _insert(self, events, raw_references, parse_errors) -> None:
        self._conn.executemany("INSERT INTO normalized_event VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                               (_event_row(e) for e in events))
        self._conn.executemany(
            "INSERT INTO raw_event_reference VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ((r.dataset_id, r.source_event_id, SourceType(r.source_type).value, r.file_path, r.line_number,
              bytes.fromhex(r.raw_sha256), r.status.value, r.event_id) for r in raw_references),
        )
        self._conn.executemany(
            "INSERT INTO parse_error VALUES (?, ?, ?)",
            ((e.dataset_id, e.source_event_id, e.model_dump_json()) for e in parse_errors),
        )

    def _insert_coverage(self, dataset_id: str, coverage: Sequence[SourceCoverageRecord]) -> None:
        self._conn.executemany("INSERT INTO source_coverage VALUES (?, ?, ?)",
                               ((dataset_id, i, c.model_dump_json()) for i, c in enumerate(coverage)))

    # ---- reads ----------------------------------------------------------

    def datasets(self) -> List[str]:
        return [r[0] for r in self._conn.execute("SELECT dataset_id FROM dataset_manifest ORDER BY dataset_id")]

    def dataset_status(self, dataset_id: str) -> Optional[str]:
        row = self._conn.execute("SELECT status FROM dataset_manifest WHERE dataset_id = ?", (dataset_id,)).fetchone()
        return row[0] if row else None

    def count_events(self, dataset_id: Optional[str] = None) -> int:
        if dataset_id is None:
            return self._conn.execute("SELECT COUNT(*) FROM normalized_event").fetchone()[0]
        return self._conn.execute("SELECT COUNT(*) FROM normalized_event WHERE dataset_id = ?",
                                  (dataset_id,)).fetchone()[0]

    def get_event(self, event_id: str) -> Optional[NormalizedEvent]:
        row = self._conn.execute(f"SELECT {_EVENT_COLUMNS} FROM normalized_event WHERE event_id = ?",
                                 (event_id,)).fetchone()
        return _row_event(row) if row else None

    def query_events(
        self,
        dataset_id: Optional[str] = None,
        source_types: Optional[Sequence[SourceType]] = None,
        window: Optional[TimeWindow] = None,
        hosts: Optional[Sequence[str]] = None,
        users: Optional[Sequence[str]] = None,
        limit: Optional[int] = None,
    ) -> List[NormalizedEvent]:
        """
        Filter events. `hosts` matches host_id, src_host_id or dst_host_id;
        `users` matches user_id or target_user_id. Matching is exact (no substrings).
        Results are in ingestion order: event time, source type, source line.
        """
        clauses, params = [], []
        if dataset_id is not None:
            clauses.append("dataset_id = ?")
            params.append(dataset_id)
        if source_types:
            clauses.append(f"source_type IN ({','.join('?' * len(source_types))})")
            params += [s.value for s in source_types]
        if window is not None:
            clauses.append("event_time_us BETWEEN ? AND ?")
            params += [_us(window.start), _us(window.end)]
        if hosts:
            marks = ",".join("?" * len(hosts))
            clauses.append(f"(host_id IN ({marks}) OR src_host_id IN ({marks}) OR dst_host_id IN ({marks}))")
            params += list(hosts) * 3
        if users:
            marks = ",".join("?" * len(users))
            clauses.append(f"(user_id IN ({marks}) OR target_user_id IN ({marks}))")
            params += list(users) * 2
        sql = f"SELECT {_EVENT_COLUMNS} FROM normalized_event"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " " + _ORDER
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [_row_event(r) for r in self._conn.execute(sql, params)]

    def get_events(self, event_ids: Iterable[str]) -> List[NormalizedEvent]:
        """Fetch events by ID (missing IDs are skipped), in ingestion order."""
        ids = list(dict.fromkeys(event_ids))
        rows = []
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows += self._conn.execute(f"SELECT {_EVENT_COLUMNS}, source_rank, line_number FROM normalized_event "
                                       f"WHERE event_id IN ({','.join('?' * len(chunk))})", chunk).fetchall()
        rows.sort(key=lambda r: (r[4], r[-2], r[-1], r[0]))
        return [_row_event(r[:-2]) for r in rows]

    # Entity lookups use one indexed (column, time) range scan per column instead of an
    # OR over columns, which SQLite would answer with a full scan on a 100 M-row table.
    ENTITY_COLUMNS = {"host": ("host_id", "src_host_id", "dst_host_id"), "user": ("user_id",)}

    def entity_events(self, dataset_id: Optional[str], entity_key: str, window: TimeWindow,
                      limit: int) -> Tuple[List[NormalizedEvent], bool]:
        """
        Events naming the entity ('host:C1' or 'user:U1@D') in the closed window, in
        ingestion order, at most `limit` (the earliest). Returns (events, truncated).
        Users are matched on user_id (the indexed acting user).
        """
        kind, _, value = entity_key.partition(":")
        if kind not in self.ENTITY_COLUMNS or not value:
            raise ValueError(f"unsupported entity key {entity_key!r}")
        rows: dict = {}
        truncated = False
        for column in self.ENTITY_COLUMNS[kind]:
            sql = (f"SELECT {_EVENT_COLUMNS}, source_rank, line_number FROM normalized_event "
                   f"WHERE {column} = ? AND event_time_us BETWEEN ? AND ?")
            params: list = [value, _us(window.start), _us(window.end)]
            if dataset_id is not None:
                sql += " AND dataset_id = ?"
                params.append(dataset_id)
            sql += f" ORDER BY event_time_us LIMIT {int(limit) + 1}"
            found = self._conn.execute(sql, params).fetchall()
            truncated |= len(found) > limit
            for r in found[:limit]:
                rows[r[0]] = r
        ordered = sorted(rows.values(), key=lambda r: (r[4], r[-2], r[-1], r[0]))
        truncated |= len(ordered) > limit
        return [_row_event(r[:-2]) for r in ordered[:limit]], truncated

    def iter_events(self, dataset_id: str, window: Optional[TimeWindow] = None,
                    before: Optional[datetime] = None) -> Iterator[NormalizedEvent]:
        """Stream a dataset in ingestion order without loading it into memory; `before` is exclusive."""
        sql = f"SELECT {_EVENT_COLUMNS} FROM normalized_event WHERE dataset_id = ?"
        params: list = [dataset_id]
        if window is not None:
            sql += " AND event_time_us BETWEEN ? AND ?"
            params += [_us(window.start), _us(window.end)]
        if before is not None:
            sql += " AND event_time_us < ?"
            params.append(_us(before))
        cursor = self._conn.cursor()
        cursor.arraysize = 5000
        for row in cursor.execute(sql + " " + _ORDER, params):
            yield _row_event_trusted(row)

    # ---- time queries used by the streamed experiment's split ---------------

    def event_time_at(self, dataset_id: str, k: int) -> datetime:
        """Time of the k-th event (0-based) in time order."""
        row = self._conn.execute("SELECT event_time_us FROM normalized_event WHERE dataset_id = ? "
                                 "ORDER BY event_time_us LIMIT 1 OFFSET ?", (dataset_id, k)).fetchone()
        if row is None:
            raise IndexError(k)
        return _from_us(row[0])

    def count_time_range(self, dataset_id: str, start: datetime, end: datetime, end_inclusive: bool) -> int:
        op = "<=" if end_inclusive else "<"
        return self._conn.execute(
            f"SELECT COUNT(*) FROM normalized_event WHERE dataset_id = ? AND event_time_us >= ? "
            f"AND event_time_us {op} ?", (dataset_id, _us(start), _us(end))).fetchone()[0]

    def redteam_lookup(self, dataset_id: str, to_time):
        """
        Indexed matcher for LANL red-team rows: key (raw time, user, src, dst) -> auth event IDs.
        `to_time` converts the raw time to the event's UTC datetime (manifest time basis).
        Compares the raw time text too, so it matches exactly what the streaming matcher does.
        """
        def lookup(key):
            time_raw, user, src, dst = key
            t = _us(to_time(time_raw))
            rows = self._conn.execute(
                "SELECT event_id, extra FROM normalized_event WHERE dataset_id = ? AND event_time_us = ? "
                "AND source_type = 'auth' AND IFNULL(user_id, '') = ? AND IFNULL(src_host_id, '') = ? "
                "AND IFNULL(dst_host_id, '') = ? ORDER BY source_rank, line_number",
                (dataset_id, t, user, src, dst))
            return [event_id for event_id, extra in rows if json.loads(extra).get("event_time_raw") == time_raw]
        return lookup

    def event_times(self, event_ids: Iterable[str]) -> dict:
        ids = list(event_ids)
        out = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = self._conn.execute(f"SELECT event_id, event_time_us FROM normalized_event WHERE event_id IN "
                                      f"({','.join('?' * len(chunk))})", chunk)
            out.update((e, _from_us(t)) for e, t in rows)
        return out

    def raw_references_for(self, event_id: str) -> List[RawEventReference]:
        rows = self._conn.execute("SELECT * FROM raw_event_reference WHERE event_id = ? ORDER BY source_event_id",
                                  (event_id,))
        return [_row_ref(r) for r in rows]

    def raw_reference(self, dataset_id: str, source_event_id: str) -> Optional[RawEventReference]:
        row = self._conn.execute("SELECT * FROM raw_event_reference WHERE dataset_id = ? AND source_event_id = ?",
                                 (dataset_id, source_event_id)).fetchone()
        return _row_ref(row) if row else None

    def iter_raw_references(self, dataset_id: str) -> Iterator[RawEventReference]:
        for row in self._conn.execute("SELECT * FROM raw_event_reference WHERE dataset_id = ?", (dataset_id,)):
            yield _row_ref(row)

    def parse_errors(self, dataset_id: str) -> List[ParseErrorRecord]:
        rows = self._conn.execute("SELECT payload FROM parse_error WHERE dataset_id = ? ORDER BY source_event_id",
                                  (dataset_id,))
        return [ParseErrorRecord.model_validate_json(r[0]) for r in rows]

    def coverage(self, dataset_id: str) -> List[SourceCoverageRecord]:
        rows = self._conn.execute("SELECT payload FROM source_coverage WHERE dataset_id = ? ORDER BY seq",
                                  (dataset_id,))
        return [SourceCoverageRecord.model_validate_json(r[0]) for r in rows]

    def manifest_json(self, dataset_id: str) -> Optional[dict]:
        row = self._conn.execute("SELECT manifest_json FROM dataset_manifest WHERE dataset_id = ?",
                                 (dataset_id,)).fetchone()
        return json.loads(row[0]) if row else None
