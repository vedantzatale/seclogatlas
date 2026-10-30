"""
Evaluation-only label store, kept in its own SQLite file.

Only evaluation code may open this store. Online modules (detection, graph,
incidents, confidence, selector) are tested to never import it.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterable, List

from seclog_atlas.contracts import EvaluationLabel

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evaluation_label (
    dataset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_id TEXT,
    label_source TEXT NOT NULL,
    label TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (dataset_id, seq)
);
CREATE INDEX IF NOT EXISTS ix_label_event ON evaluation_label(event_id);
"""


class LabelStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "LabelStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def replace_labels(self, dataset_id: str, labels: Iterable[EvaluationLabel]) -> int:
        with self._conn:
            self._conn.execute("DELETE FROM evaluation_label WHERE dataset_id = ?", (dataset_id,))
            rows = [(dataset_id, i, l.event_id, l.label_source, l.label, l.model_dump_json())
                    for i, l in enumerate(labels)]
            self._conn.executemany("INSERT INTO evaluation_label VALUES (?, ?, ?, ?, ?, ?)", rows)
        return len(rows)

    def labels(self, dataset_id: str) -> List[EvaluationLabel]:
        rows = self._conn.execute("SELECT payload FROM evaluation_label WHERE dataset_id = ? ORDER BY seq",
                                  (dataset_id,))
        return [EvaluationLabel.model_validate_json(r[0]) for r in rows]
