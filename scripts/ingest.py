"""
Ingest a dataset described by a manifest (FR-01), streaming into SQLite.

Memory stays bounded by --batch-size + --dedupe-window rows whatever the dataset
size (NFR-06), so the same command ingests the demo on a laptop or many days of
LANL on a larger machine; only the numbers change.

Example:
    python scripts/ingest.py --manifest data/fixtures/scn001/dataset_manifest.json --out outputs/scn001 --labels

Writes to --out:
    events.sqlite          operational store (events, raw references, parse errors, coverage)
    events.jsonl           normalized events (interchange contract); skipped with --no-jsonl
    parse_errors.jsonl     rejected rows with reasons
    quality_report.json/.md
    ingest_stats.json      rows, events, seconds, rows/second, peak memory (when measurable)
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
from seclog_atlas.ingestion import (  # noqa: E402
    DatasetManifest,
    ingest_to_store,
    parse_timestamp,
    quality_report,
    render_quality_markdown,
)
from seclog_atlas.ingestion.pipeline import DEFAULT_BATCH_SIZE, DEFAULT_DEDUPE_WINDOW  # noqa: E402
from seclog_atlas.storage import EventStore, LabelStore, write_events_jsonl, write_jsonl  # noqa: E402
from seclog_atlas.utils.resources import keep_awake, peak_memory_mb  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--ingest-time", help="ISO-8601 UTC; fix it for byte-identical reruns (default: now)")
    parser.add_argument("--labels", action="store_true", help="Also load evaluation-only labels into labels.sqlite")
    parser.add_argument("--no-jsonl", action="store_true", help="Skip events.jsonl (recommended for LANL-size data)")
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--dedupe-window", type=int, default=DEFAULT_DEDUPE_WINDOW)
    parser.add_argument("--append", action="store_true",
                        help="Add this manifest's sources to the existing complete dataset in --out "
                             "(same dataset_id); existing events and labels are kept")
    args = parser.parse_args(argv)
    if args.append and args.labels:
        parser.error("--append keeps the labels already loaded; do not combine it with --labels")

    ingest_time = (datetime.fromisoformat(args.ingest_time.replace("Z", "+00:00")) if args.ingest_time
                   else datetime.now(timezone.utc).replace(microsecond=0))
    if ingest_time.tzinfo is None:
        parser.error("--ingest-time must include a timezone, e.g. 2026-01-05T00:00:00Z")

    manifest = DatasetManifest.load(args.manifest)
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    # an appended load reports on its own sources without overwriting the first load's reports
    suffix = ("_" + "_".join(s.value for s in manifest.files)) if args.append else ""

    with EventStore(out / "events.sqlite") as store:
        summary = ingest_to_store(manifest, store, ingest_time, batch_size=args.batch_size,
                                  dedupe_window=args.dedupe_window, append=args.append,
                                  progress=lambda n: print(f"  ... {n:,} rows  {datetime.now():%H:%M:%S}",
                                                           flush=True))
        if not args.no_jsonl:
            write_events_jsonl(out / "events.jsonl", store.iter_events(manifest.dataset_id))
        write_jsonl(out / "parse_errors.jsonl", store.parse_errors(manifest.dataset_id))
        report = quality_report(manifest, summary.stats, summary.quality, summary.coverage)
        (out / f"quality_report{suffix}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (out / f"quality_report{suffix}.md").write_text(render_quality_markdown(report), encoding="utf-8")

        print(f"dataset   {manifest.dataset_id}")
        print(f"read      {summary.rows_read} rows")
        print(f"rejected  {summary.rows_rejected} rows (see parse_errors.jsonl)")
        print(f"events    {summary.events} normalized "
              f"({report['totals']['duplicates_collapsed']} duplicate rows collapsed)")
        for source, stat in summary.stats.items():
            print(f"  {source.value:<8} read={stat.rows_read} events={stat.events} rejected={stat.rejected}")

        if args.labels:
            to_time = lambda raw: parse_timestamp(raw, manifest.time_basis, manifest.time_anchor_utc)[0]  # noqa: E731
            labels = load_dataset_labels(manifest, lambda: store.iter_events(manifest.dataset_id),
                                         lambda: store.iter_raw_references(manifest.dataset_id),
                                         redteam_lookup=store.redteam_lookup(manifest.dataset_id, to_time))
            with LabelStore(out / "labels.sqlite") as label_store:
                label_store.replace_labels(manifest.dataset_id, labels)
            matched = sum(1 for l in labels if l.event_id)
            print(f"labels    {len(labels)} loaded, {matched} matched to events (evaluation-only store)")

    stats = {"dataset_id": manifest.dataset_id, "rows_read": summary.rows_read, "events": summary.events,
             "ingest_seconds": round(summary.seconds, 2), "rows_per_second": round(summary.rows_per_second),
             "batch_size": args.batch_size, "dedupe_window": args.dedupe_window,
             "peak_memory_mb": peak_memory_mb(),
             "store_mb": round((out / "events.sqlite").stat().st_size / 2**20, 1)}
    (out / f"ingest_stats{suffix}.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(f"speed     {stats['rows_per_second']:,} rows/s over {stats['ingest_seconds']} s; "
          f"peak memory {stats['peak_memory_mb']} MB; store {stats['store_mb']} MB")
    print(f"output    {out.resolve()}")
    return 0


if __name__ == "__main__":
    with keep_awake():
        raise SystemExit(main())
