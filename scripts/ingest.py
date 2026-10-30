"""
Ingest a dataset described by a manifest (FR-01).

Example:
    python scripts/ingest.py --manifest data/fixtures/scn001/dataset_manifest.json --out outputs/scn001 --labels

Writes to --out:
    events.sqlite          operational store (events, raw references, parse errors, coverage)
    events.jsonl           normalized events (interchange contract)
    parse_errors.jsonl     rejected rows with reasons
    quality_report.json/.md
    labels.sqlite          only with --labels; evaluation-only, separate file
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.evaluation.labels import load_dataset_labels  # noqa: E402
from seclog_atlas.ingestion import DatasetManifest, build_quality_report, ingest_dataset, render_quality_markdown  # noqa: E402
from seclog_atlas.storage import EventStore, LabelStore, write_events_jsonl, write_jsonl  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--ingest-time", help="ISO-8601 UTC; fix it for byte-identical reruns (default: now)")
    parser.add_argument("--labels", action="store_true", help="Also load evaluation-only labels into labels.sqlite")
    args = parser.parse_args(argv)

    ingest_time = (datetime.fromisoformat(args.ingest_time.replace("Z", "+00:00")) if args.ingest_time
                   else datetime.now(timezone.utc).replace(microsecond=0))
    if ingest_time.tzinfo is None:
        parser.error("--ingest-time must include a timezone, e.g. 2026-01-05T00:00:00Z")

    manifest = DatasetManifest.load(args.manifest)
    result = ingest_dataset(manifest, ingest_time)
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    with EventStore(out / "events.sqlite") as store:
        store.replace_dataset(manifest.dataset_id, manifest.model_dump_json(), ingest_time, result.events,
                              result.raw_references, result.parse_errors, result.coverage)
    write_events_jsonl(out / "events.jsonl", result.events)
    write_jsonl(out / "parse_errors.jsonl", result.parse_errors)
    report = build_quality_report(result)
    (out / "quality_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "quality_report.md").write_text(render_quality_markdown(report), encoding="utf-8")

    print(f"dataset   {manifest.dataset_id}")
    print(f"read      {result.rows_read} rows")
    print(f"rejected  {result.rows_rejected} rows (see parse_errors.jsonl)")
    print(f"events    {len(result.events)} normalized "
          f"({report['totals']['duplicates_collapsed']} duplicate rows collapsed)")
    for source, stat in result.stats.items():
        print(f"  {source.value:<8} read={stat.rows_read} events={stat.events} rejected={stat.rejected}")

    if args.labels:
        labels = load_dataset_labels(manifest, result.events, result.raw_references)
        with LabelStore(out / "labels.sqlite") as label_store:
            label_store.replace_labels(manifest.dataset_id, labels)
        matched = sum(1 for l in labels if l.event_id)
        print(f"labels    {len(labels)} loaded, {matched} matched to events (evaluation-only store)")
    print(f"output    {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
