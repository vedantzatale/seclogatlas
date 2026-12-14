"""
Copy an ingested dataset from a SQLite store into PostgreSQL (Milestone 9).

    python scripts/load_postgres.py --store outputs/demo/store

Set libpq PGHOST, PGPORT, PGUSER, PGDATABASE and authentication settings in the
environment. SECLOG_PG_DSN can supply additional connection options.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.storage.postgres_store import copy_from_sqlite  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--store", required=True, type=Path, help="Directory with events.sqlite")
    parser.add_argument("--dsn", help="Override connection options. Keep passwords in the environment.")
    parser.add_argument("--dataset-id")
    args = parser.parse_args(argv)
    dsn = args.dsn if args.dsn is not None else os.environ.get("SECLOG_PG_DSN", "")
    if not dsn and not os.environ.get("PGHOST"):
        parser.error("Set PGHOST and the PostgreSQL environment variables, or set SECLOG_PG_DSN.")
    path = args.store / "events.sqlite"
    dataset_id = args.dataset_id
    if dataset_id is None:
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
            datasets = [r[0] for r in conn.execute("SELECT dataset_id FROM dataset_manifest")]
        if len(datasets) != 1:
            raise SystemExit(f"--dataset-id is required; the store holds {datasets}")
        dataset_id = datasets[0]
    t = time.perf_counter()
    counts = copy_from_sqlite(path, dsn, dataset_id,
                              progress=lambda k, n: print(f"  ... {k}: {n:,}", flush=True) if n % 1_000_000 == 0
                              else None)
    seconds = time.perf_counter() - t
    print(f"{dataset_id}: {counts['events']:,} events, {counts['raw_references']:,} raw references copied "
          f"in {seconds:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
