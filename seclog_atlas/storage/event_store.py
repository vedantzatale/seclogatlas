"""
Operational event store (SQLite).

Events are stored as their full JSON payload (exact round trip) plus indexed
columns for the filters the query executor and detectors need. Re-ingesting a
dataset replaces it atomically, so ingestion is idempotent.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence

from seclog_atlas.contracts import (
    NormalizedEvent,
    ParseErrorRecord,
    RawEventReference,
    SourceCoverageRecord,
    SourceType,
    TimeWindow,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS dataset_manifest (
    dataset_id TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS normalized_event (
    event_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    event_time_us INTEGER NOT NULL,
    host_id TEXT, src_host_id TEXT, dst_host_id TEXT,
    user_id TEXT, target_user_id TEXT,
    event_action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    multiplicity INTEGER NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_event_time ON normalized_event(dataset_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_host ON normalized_event(host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_src ON normalized_event(src_host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_dst ON normalized_event(dst_host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_user ON normalized_event(user_id, event_time_us);
CREATE TABLE IF NOT EXISTS raw_event_reference (
    dataset_id TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    event_id TEXT,
    status TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (dataset_id, source_event_id)
);
CREATE INDEX IF NOT EXISTS ix_raw_event ON raw_event_reference(event_id);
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

_DATASET_TABLES = ("normalized_event", "raw_event_reference", "parse_error", "source_coverage", "dataset_manifest")


def _us(moment: datetime) -> int:
    return int(moment.timestamp() * 1_000_000)


class EventStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.executescript(_SCHEMA)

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
        with self._conn:
            for table in _DATASET_TABLES:
                self._conn.execute(f"DELETE FROM {table} WHERE dataset_id = ?", (dataset_id,))
            self._conn.execute("INSERT INTO dataset_manifest VALUES (?, ?, ?)",
                               (dataset_id, manifest_json, ingested_at.isoformat()))
            self._insert_events(events)
            self._conn.executemany(
                "INSERT INTO raw_event_reference VALUES (?, ?, ?, ?, ?)",
                ((r.dataset_id, r.source_event_id, r.event_id, r.status.value, r.model_dump_json())
                 for r in raw_references),
            )
            self._conn.executemany(
                "INSERT INTO parse_error VALUES (?, ?, ?)",
                ((e.dataset_id, e.source_event_id, e.model_dump_json()) for e in parse_errors),
            )
            self._conn.executemany(
                "INSERT INTO source_coverage VALUES (?, ?, ?)",
                ((dataset_id, i, c.model_dump_json()) for i, c in enumerate(coverage)),
            )

    def add_events(self, events: Iterable[NormalizedEvent]) -> None:
        """Append events (e.g. evidence revealed by a query). Existing IDs are left untouched."""
        with self._conn:
            self._insert_events(events, ignore_existing=True)

    def _insert_events(self, events: Iterable[NormalizedEvent], ignore_existing: bool = False) -> None:
        verb = "INSERT OR IGNORE" if ignore_existing else "INSERT"
        self._conn.executemany(
            f"{verb} INTO normalized_event VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ((e.event_id, e.dataset_id, e.source_type.value, e.source_event_id, _us(e.event_time),
              e.host_id, e.src_host_id, e.dst_host_id, e.user_id, e.target_user_id,
              e.event_action, e.outcome.value, e.multiplicity, e.model_dump_json())
             for e in events),
        )

    # ---- reads ----------------------------------------------------------

    def datasets(self) -> List[str]:
        return [r[0] for r in self._conn.execute("SELECT dataset_id FROM dataset_manifest ORDER BY dataset_id")]

    def count_events(self, dataset_id: Optional[str] = None) -> int:
        if dataset_id is None:
            return self._conn.execute("SELECT COUNT(*) FROM normalized_event").fetchone()[0]
        return self._conn.execute("SELECT COUNT(*) FROM normalized_event WHERE dataset_id = ?",
                                  (dataset_id,)).fetchone()[0]

    def get_event(self, event_id: str) -> Optional[NormalizedEvent]:
        row = self._conn.execute("SELECT payload FROM normalized_event WHERE event_id = ?", (event_id,)).fetchone()
        return NormalizedEvent.model_validate_json(row[0]) if row else None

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
        Results are ordered by event time, then event ID for stability.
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
        sql = "SELECT payload FROM normalized_event"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY event_time_us, event_id"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [NormalizedEvent.model_validate_json(r[0]) for r in self._conn.execute(sql, params)]

    def iter_events(self, dataset_id: str) -> Iterator[NormalizedEvent]:
        cursor = self._conn.execute(
            "SELECT payload FROM normalized_event WHERE dataset_id = ? ORDER BY event_time_us, event_id",
            (dataset_id,))
        for (payload,) in cursor:
            yield NormalizedEvent.model_validate_json(payload)

    def raw_references_for(self, event_id: str) -> List[RawEventReference]:
        rows = self._conn.execute(
            "SELECT payload FROM raw_event_reference WHERE event_id = ? ORDER BY source_event_id", (event_id,))
        return [RawEventReference.model_validate_json(r[0]) for r in rows]

    def raw_reference(self, dataset_id: str, source_event_id: str) -> Optional[RawEventReference]:
        row = self._conn.execute(
            "SELECT payload FROM raw_event_reference WHERE dataset_id = ? AND source_event_id = ?",
            (dataset_id, source_event_id)).fetchone()
        return RawEventReference.model_validate_json(row[0]) if row else None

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
