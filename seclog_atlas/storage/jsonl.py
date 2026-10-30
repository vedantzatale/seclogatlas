"""JSONL interchange files (one contract object per line)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List

from pydantic import BaseModel

from seclog_atlas.contracts import NormalizedEvent


def write_jsonl(path: Path | str, records: Iterable[BaseModel]) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(record.model_dump_json())
            handle.write("\n")
            count += 1
    return count


def write_events_jsonl(path: Path | str, events: Iterable[NormalizedEvent]) -> int:
    return write_jsonl(path, events)


def read_events_jsonl(path: Path | str) -> List[NormalizedEvent]:
    with Path(path).open(encoding="utf-8") as handle:
        return [NormalizedEvent.model_validate_json(line) for line in handle if line.strip()]
