"""
PostgreSQL backend (Milestone 9; brief architecture: "... -> PostgreSQL -> ...").

The laptop pipeline ingests and detects on SQLite. For a multi-user deployment, a
finished SQLite store is copied into PostgreSQL (`copy_from_sqlite`, COPY in
batches), and the API and timelines read from it through the same read interface
as EventStore: datasets, get_event, get_events, entity_events, raw_references_for.

Tables, columns and indexes mirror the SQLite layout (store-3), so rows convert
with the same functions and both backends return identical contract objects.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from seclog_atlas.contracts import NormalizedEvent, RawEventReference, TimeWindow
from seclog_atlas.storage.event_store import _EVENT_COLUMNS, _row_event, _row_ref, _us

SCHEMA = """
CREATE TABLE IF NOT EXISTS dataset_manifest (
    dataset_id TEXT PRIMARY KEY, manifest_json TEXT NOT NULL, ingested_at TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS normalized_event (
    event_id TEXT PRIMARY KEY, dataset_id TEXT NOT NULL, source_type TEXT NOT NULL, source_rank INTEGER NOT NULL,
    line_number BIGINT NOT NULL, source_event_id TEXT NOT NULL, event_time_us BIGINT NOT NULL,
    ingest_time_us BIGINT NOT NULL, host_id TEXT, src_host_id TEXT, dst_host_id TEXT, user_id TEXT,
    target_user_id TEXT, event_action TEXT NOT NULL, outcome TEXT NOT NULL, multiplicity INTEGER NOT NULL,
    extra TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS raw_event_reference (
    dataset_id TEXT NOT NULL, source_event_id TEXT NOT NULL, source_type TEXT NOT NULL, file_path TEXT NOT NULL,
    line_number BIGINT NOT NULL, raw_sha256 BYTEA NOT NULL, status TEXT NOT NULL, event_id TEXT,
    PRIMARY KEY (dataset_id, source_event_id));
"""
INDEXES = """
CREATE INDEX IF NOT EXISTS ix_event_time ON normalized_event (dataset_id, event_time_us, source_rank, line_number);
CREATE INDEX IF NOT EXISTS ix_event_host ON normalized_event (host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_src ON normalized_event (src_host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_dst ON normalized_event (dst_host_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_event_user ON normalized_event (user_id, event_time_us);
CREATE INDEX IF NOT EXISTS ix_raw_event ON raw_event_reference (event_id);
"""
_REF_COLUMNS = "dataset_id, source_event_id, source_type, file_path, line_number, raw_sha256, status, event_id"
_ENTITY_COLUMNS = {"host": ("host_id", "src_host_id", "dst_host_id"), "user": ("user_id",)}


def _connect(dsn: str):
    import psycopg      # optional dependency: only needed for the PostgreSQL backend
    return psycopg.connect(dsn)


class PostgresEventStore:
    """Read side of the event store on PostgreSQL (same contract objects as EventStore)."""

    def __init__(self, dsn: str):
        self._conn = _connect(dsn)
        self._conn.read_only = True
        self._conn.autocommit = True

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresEventStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _rows(self, sql: str, params=()) -> list:
        with self._conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()

    def datasets(self) -> List[str]:
        return [r[0] for r in self._rows("SELECT dataset_id FROM dataset_manifest WHERE status = 'complete' "
                                         "ORDER BY dataset_id")]

    def get_event(self, event_id: str) -> Optional[NormalizedEvent]:
        rows = self._rows(f"SELECT {_EVENT_COLUMNS} FROM normalized_event WHERE event_id = %s", (event_id,))
        return _row_event(rows[0]) if rows else None

    def get_events(self, event_ids: Iterable[str]) -> List[NormalizedEvent]:
        ids = list(dict.fromkeys(event_ids))
        rows = self._rows(f"SELECT {_EVENT_COLUMNS}, source_rank, line_number FROM normalized_event "
                          f"WHERE event_id = ANY(%s)", (ids,)) if ids else []
        rows.sort(key=lambda r: (r[4], r[-2], r[-1], r[0]))
        return [_row_event(r[:-2]) for r in rows]

    def entity_events(self, dataset_id: Optional[str], entity_key: str, window: TimeWindow,
                      limit: int) -> Tuple[List[NormalizedEvent], bool]:
        kind, _, value = entity_key.partition(":")
        if kind not in _ENTITY_COLUMNS or not value:
            raise ValueError(f"unsupported entity key {entity_key!r}")
        rows: dict = {}
        truncated = False
        for column in _ENTITY_COLUMNS[kind]:
            sql = (f"SELECT {_EVENT_COLUMNS}, source_rank, line_number FROM normalized_event "
                   f"WHERE {column} = %s AND event_time_us BETWEEN %s AND %s")
            params: list = [value, _us(window.start), _us(window.end)]
            if dataset_id is not None:
                sql += " AND dataset_id = %s"
                params.append(dataset_id)
            found = self._rows(sql + f" ORDER BY event_time_us LIMIT {int(limit) + 1}", params)
            truncated |= len(found) > limit
            for r in found[:limit]:
                rows[r[0]] = r
        ordered = sorted(rows.values(), key=lambda r: (r[4], r[-2], r[-1], r[0]))
        truncated |= len(ordered) > limit
        return [_row_event(r[:-2]) for r in ordered[:limit]], truncated

    def raw_references_for(self, event_id: str) -> List[RawEventReference]:
        rows = self._rows(f"SELECT {_REF_COLUMNS} FROM raw_event_reference WHERE event_id = %s "
                          f"ORDER BY source_event_id", (event_id,))
        return [_row_ref((*r[:5], bytes(r[5]), *r[6:])) for r in rows]


def copy_from_sqlite(sqlite_path: Path | str, dsn: str, dataset_id: str, batch: int = 50_000,
                     progress=None) -> dict:
    """Copy one complete dataset from a SQLite store into PostgreSQL (replacing it there)."""
    src = sqlite3.connect(f"{Path(sqlite_path).resolve().as_uri()}?mode=ro", uri=True)
    manifest = src.execute("SELECT dataset_id, manifest_json, ingested_at, status FROM dataset_manifest "
                           "WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if manifest is None or manifest[3] != "complete":
        raise ValueError(f"{dataset_id} is not a complete dataset in {sqlite_path}")
    counts = {"events": 0, "raw_references": 0}
    with _connect(dsn) as pg:
        with pg.cursor() as cur:
            cur.execute(SCHEMA)
            for table in ("raw_event_reference", "normalized_event", "dataset_manifest"):
                cur.execute(f"DELETE FROM {table} WHERE dataset_id = %s", (dataset_id,))
            cur.execute("INSERT INTO dataset_manifest VALUES (%s, %s, %s, 'loading')", manifest[:3])
            event_cols = ("event_id, dataset_id, source_type, source_rank, line_number, source_event_id, "
                          "event_time_us, ingest_time_us, host_id, src_host_id, dst_host_id, user_id, "
                          "target_user_id, event_action, outcome, multiplicity, extra")
            for table, cols, key in (("normalized_event", event_cols, "events"),
                                     ("raw_event_reference", _REF_COLUMNS, "raw_references")):
                reader = src.execute(f"SELECT {cols} FROM {table} WHERE dataset_id = ?", (dataset_id,))
                with cur.copy(f"COPY {table} ({cols}) FROM STDIN") as copy:
                    while True:
                        chunk = reader.fetchmany(batch)
                        if not chunk:
                            break
                        for row in chunk:
                            copy.write_row(row)
                        counts[key] += len(chunk)
                        if progress:
                            progress(key, counts[key])
            cur.execute(INDEXES)
            cur.execute("UPDATE dataset_manifest SET status = 'complete' WHERE dataset_id = %s", (dataset_id,))
            cur.execute("ANALYZE normalized_event; ANALYZE raw_event_reference")
    src.close()
    return counts


__all__ = ["PostgresEventStore", "copy_from_sqlite"]
