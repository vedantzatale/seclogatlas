"""
Reconstruct the timeline of an alert case or of one entity (Milestone 8).

Reads the cases (groups_B3.jsonl) and detections (signals.jsonl) written by
run_baselines.py, and the events from the ingested store.

Examples:
    # the top case of the alert queue, with raw-line verification
    python scripts/timeline.py --store E:/seclog/work/demo/store --run outputs/demo --rank 1 \
        --verify-root data/demo
    # one host over a window
    python scripts/timeline.py --store E:/seclog/work/demo/store --run outputs/demo --entity host:C5 \
        --start 2026-01-08T00:00:00Z --end 2026-01-08T06:00:00Z
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.contracts import AlertCase, DetectionSignal, TimeWindow  # noqa: E402
from seclog_atlas.storage import EventStore  # noqa: E402
from seclog_atlas.timeline import (  # noqa: E402
    TimelineConfig,
    build_case_timeline,
    build_entity_timeline,
    render_text,
    verify_timeline,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--store", required=True, type=Path, help="Directory with events.sqlite")
    parser.add_argument("--run", required=True, type=Path, help="Output directory of run_baselines.py")
    parser.add_argument("--dataset-id")
    subject = parser.add_mutually_exclusive_group(required=True)
    subject.add_argument("--case", help="Case ID (CASE-...)")
    subject.add_argument("--rank", type=int, help="Queue position (1 = highest risk)")
    subject.add_argument("--entity", help="host:C5 or user:U1@DOM1")
    parser.add_argument("--start", help="Entity window start (ISO 8601, UTC)")
    parser.add_argument("--end", help="Entity window end (ISO 8601, UTC)")
    parser.add_argument("--context-seconds", type=int, default=TimelineConfig.context_seconds)
    parser.add_argument("--show-context", type=int, default=50, help="Context lines printed (all are saved)")
    parser.add_argument("--out", type=Path, help="Write the timeline as JSON here")
    parser.add_argument("--verify-root", type=Path, help="Dataset root: check every entry against its raw line")
    args = parser.parse_args(argv)

    signals = {s.signal_id: s for s in _jsonl(args.run / "signals.jsonl", DetectionSignal)}
    config = TimelineConfig(context_seconds=args.context_seconds)
    with EventStore(args.store / "events.sqlite", read_only=True) as store:
        dataset_id = args.dataset_id or _only_dataset(store)
        if args.entity:
            if not (args.start and args.end):
                raise SystemExit("--entity needs --start and --end")
            window = TimeWindow(start=_utc(args.start), end=_utc(args.end))
            timeline = build_entity_timeline(args.entity, window, store, signals.values(), config, dataset_id)
        else:
            cases = list(_jsonl(args.run / "groups_B3.jsonl", AlertCase))
            case = _pick(cases, args.case, args.rank)
            print(f"{case.case_id} rank {case.priority_rank} risk {case.risk_score:.2f} "
                  f"{'ALERT' if case.alert else 'below threshold'}: {case.reason}")
            for factor in case.risk_factors:
                print(f"  {factor.name} {factor.value}: {factor.detail}")
            timeline = build_case_timeline(case, signals, store, config, dataset_id)
    print(render_text(timeline, max_context=args.show_context))
    if args.verify_root:
        print(f"provenance: {verify_timeline(timeline, args.verify_root)}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(timeline.model_dump_json(indent=2) + "\n", encoding="utf-8")
        print(f"saved {args.out.resolve()}")
    return 0


def _jsonl(path: Path, model):
    if not path.exists():
        raise SystemExit(f"{path} not found: re-run run_baselines.py (signals.jsonl is written from M8 on)")
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield model.model_validate_json(line)


def _pick(cases, case_id, rank) -> AlertCase:
    for case in cases:
        if (case_id and case.case_id == case_id) or (rank and case.priority_rank == rank):
            return case
    raise SystemExit(f"no case {case_id or f'at rank {rank}'} among {len(cases)} cases")


def _only_dataset(store) -> str:
    datasets = store.datasets()
    if len(datasets) != 1:
        raise SystemExit(f"--dataset-id is required; the store holds {datasets}")
    return datasets[0]


def _utc(text: str) -> datetime:
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise SystemExit(f"{text}: give a timezone (e.g. Z)")
    return moment


if __name__ == "__main__":
    raise SystemExit(main())
