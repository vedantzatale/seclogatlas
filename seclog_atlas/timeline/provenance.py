"""
Provenance check: does each timeline entry still match its raw source line?

For every raw reference, the line at `line_number` of `file_path` (relative to the
dataset root) is read and its SHA-256 compared with the stored digest. Each source
file is read once, in a single streaming pass that stops after the last line needed,
so gzip sources (LANL .txt.gz) are never extracted to disk. On a multi-GB gzip file
a pass can take minutes: this is an offline check for reports, not a per-click one.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple

from seclog_atlas.contracts import RawEventReference, Timeline
from seclog_atlas.ingestion.pipeline import iter_lines

RefKey = Tuple[str, int]                 # (file_path, line_number)


def verify_references(refs: Iterable[RawEventReference], dataset_root: Path) -> Dict[RefKey, Optional[bool]]:
    """
    (file_path, line_number) -> True (matches), False (changed or line missing),
    None (source file not found).
    """
    wanted: Dict[str, Dict[int, str]] = defaultdict(dict)
    for ref in refs:
        wanted[ref.file_path][ref.line_number] = ref.raw_sha256
    result: Dict[RefKey, Optional[bool]] = {}
    for rel, lines in sorted(wanted.items()):
        path = Path(dataset_root) / rel
        if not path.exists():
            result.update(((rel, n), None) for n in lines)
            continue
        last = max(lines)
        found: Dict[int, bool] = {}
        for number, line in iter_lines(path):
            if number in lines:
                found[number] = hashlib.sha256(line.encode("utf-8")).hexdigest() == lines[number]
            if number >= last:
                break
        result.update(((rel, n), found.get(n, False)) for n in lines)
    return result


def verify_timeline(timeline: Timeline, dataset_root: Path) -> Dict[str, int]:
    """Counts of verified / mismatched / unavailable references over a timeline."""
    refs = [r for entry in timeline.entries for r in entry.raw_references]
    outcome = verify_references(refs, dataset_root)
    values = list(outcome.values())
    return {"references": len(values), "verified": sum(v is True for v in values),
            "mismatched": sum(v is False for v in values), "source_missing": sum(v is None for v in values)}


__all__ = ["verify_references", "verify_timeline"]
