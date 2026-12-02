"""
Cut a coherent, time-bounded subset out of the LANL Cyber1 release (handoff §4.4).

The full release is far too large to load, so this streams the compressed
files once, keeps rows whose time lies in [--start, --end] seconds, and stops
reading a file once it has passed --end (LANL files are time-ordered; pass
--no-early-stop to scan to the end if that assumption is in doubt).

Example:
    python scripts/prepare_lanl_subset.py --lanl-dir E:/seclog/datasets/lanl \
        --start 150000 --end 236400 --out data/lanl/day2

Produces --out/raw/{auth,proc,dns,flows}.txt, --out/protected/redteam.txt and a
dataset_manifest.json with row counts and SHA-256 checksums of every file.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, TextIO

COLUMNS = {
    "auth": ["time", "src_user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type",
             "auth_orientation", "success"],
    "proc": ["time", "user", "computer", "process_name", "start_end"],
    "dns": ["time", "src_computer", "computer_resolved"],
    "flows": ["time", "duration", "src_computer", "src_port", "dst_computer", "dst_port", "protocol",
              "packet_count", "byte_count"],
}
SOURCE_TYPE = {"auth": "auth", "proc": "process", "dns": "dns", "flows": "netflow"}
DEFAULT_ANCHOR = "2026-01-05T00:00:00Z"


def _open(path: Path) -> TextIO:
    return gzip.open(path, "rt", encoding="utf-8", newline="") if path.suffix == ".gz" else \
        path.open(encoding="utf-8", newline="")


def find_source(lanl_dir: Path, stem: str) -> Optional[Path]:
    for name in (f"{stem}.txt.gz", f"{stem}.txt"):
        if (lanl_dir / name).exists():
            return lanl_dir / name
    return None


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cut(source: Path, target: Path, start: int, end: int, max_rows: Optional[int], early_stop: bool) -> Dict:
    kept = scanned = unparseable_time = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    with _open(source) as src, target.open("w", encoding="utf-8", newline="\n") as dst:
        for line in src:
            scanned += 1
            head = line.split(",", 1)[0]
            try:
                t = int(head)
            except ValueError:
                unparseable_time += 1
                continue
            if t > end and early_stop:
                break
            if start <= t <= end:
                dst.write(line.rstrip("\r\n") + "\n")
                kept += 1
                if max_rows is not None and kept >= max_rows:
                    break
            if scanned % 5_000_000 == 0:
                print(f"  {source.name}: scanned {scanned:,} rows, kept {kept:,}", file=sys.stderr)
    return {"rows_scanned": scanned, "row_count": kept, "rows_with_unparseable_time": unparseable_time,
            "truncated_by_max_rows": max_rows is not None and kept >= max_rows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lanl-dir", required=True, type=Path, help="Folder containing auth.txt.gz etc.")
    parser.add_argument("--start", required=True, type=int, help="First second (inclusive)")
    parser.add_argument("--end", required=True, type=int, help="Last second (inclusive)")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--dataset-id", help="Default: lanl-<start>-<end>")
    parser.add_argument("--sources", default="auth,proc,dns,flows")
    parser.add_argument("--max-rows-per-source", type=int)
    parser.add_argument("--anchor", default=DEFAULT_ANCHOR, help="UTC anchor for relative seconds")
    parser.add_argument("--no-early-stop", action="store_true")
    args = parser.parse_args(argv)

    if args.end < args.start:
        parser.error("--end must be >= --start")
    dataset_id = args.dataset_id or f"lanl-{args.start}-{args.end}"
    files: Dict[str, Dict] = {}
    for stem in [s.strip() for s in args.sources.split(",") if s.strip()]:
        if stem not in COLUMNS:
            parser.error(f"unknown source {stem!r}; choose from {sorted(COLUMNS)}")
        source = find_source(args.lanl_dir, stem)
        if source is None:
            print(f"skip {stem}: no {stem}.txt(.gz) in {args.lanl_dir}", file=sys.stderr)
            continue
        print(f"cutting {source.name} ...", file=sys.stderr)
        rel = f"raw/{stem}.txt"
        info = cut(source, args.out / rel, args.start, args.end, args.max_rows_per_source, not args.no_early_stop)
        files[SOURCE_TYPE[stem]] = {"path": rel, "columns": COLUMNS[stem], "sha256": sha256_of(args.out / rel),
                                    "row_count": info["row_count"]}
        files[SOURCE_TYPE[stem]]["_cut"] = {"source_file": source.name, **info}

    if not files:
        print("No LANL source files found; nothing written.", file=sys.stderr)
        return 1

    redteam = find_source(args.lanl_dir, "redteam")
    redteam_info = None
    if redteam is not None:
        info = cut(redteam, args.out / "protected/redteam.txt", args.start, args.end, None, False)
        redteam_info = {"path": "protected/redteam.txt", "row_count": info["row_count"],
                        "sha256": sha256_of(args.out / "protected/redteam.txt")}

    cut_details = {k: v.pop("_cut") for k, v in files.items()}
    manifest = {
        "dataset_id": dataset_id,
        "kind": "lanl_cyber1_subset",
        "disclaimer": "Subset of LANL Comprehensive Multi-Source Cyber-Security Events (Kent, 2015, "
                      "doi:10.17021/1179829). Red-team labels are partial; unlabelled events are unknown, not benign.",
        "format": "lanl_cyber1",
        "time_basis": "relative_seconds",
        "time_anchor_utc": args.anchor,
        "observation_window_seconds": [args.start, args.end],
        "files": files,
        "protected_paths": ["protected/"],
        "label_completeness": "partial",
        "subset": {
            "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "filter": f"{args.start} <= time <= {args.end}",
            "max_rows_per_source": args.max_rows_per_source,
            "early_stop": not args.no_early_stop,
            "cut_details": cut_details,
            "redteam": redteam_info,
        },
        "source_event_id_convention": "<file stem>:<1-based line number> within this subset file",
        "license_notes": "LANL terms of use apply; do not redistribute. Kept out of git (data/lanl is ignored).",
    }
    (args.out / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"dataset_id": dataset_id, "rows": {k: v["row_count"] for k, v in files.items()},
                      "redteam_rows": redteam_info["row_count"] if redteam_info else None}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
