"""
Run detection on a dataset with trained models (UC-03). Uses no labels.

Writes to --out:
    detections.jsonl     every rule and anomaly signal (security + data-quality)
    anomaly_scores.csv   event_id, raw_score, above_threshold (uncalibrated ranking, not a probability)
    groups.jsonl         correlation groups (with --correlate)
    run_summary.json     counts by detector, category and severity; config hash; model versions

Example:
    python scripts/run_detection.py --manifest data/demo/dataset_manifest.json --model outputs/models \
        --correlate --out outputs/detection
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.detection import (  # noqa: E402
    anomaly_signals,
    correlate_detections,
    detect_rule_matches,
    extract_event_features,
    load_config,
    load_detector,
    sanitize_events,
    score,
)
from seclog_atlas.detection.anomaly_detector import MODEL_FILE  # noqa: E402
from seclog_atlas.detection.rules import RuleBaseline  # noqa: E402
from seclog_atlas.ingestion import DatasetManifest, ingest_dataset  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--model", required=True, type=Path, help="Directory written by train_detector.py")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--correlate", action="store_true")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    baseline = RuleBaseline.from_json((args.model / "rule_baseline.json").read_text(encoding="utf-8"))
    if baseline.config_hash != config.config_hash:
        print(f"warning: rule baseline was fitted with config {baseline.config_hash}, running {config.config_hash}",
              file=sys.stderr)
    manifest = DatasetManifest.load(args.manifest)
    result = ingest_dataset(manifest, manifest.time_anchor_utc or datetime(1970, 1, 1, tzinfo=timezone.utc))
    events, warnings = sanitize_events(result.events)

    table = extract_event_features(events, config, baseline)
    detector = load_detector(args.model / MODEL_FILE, expected=table)   # SchemaMismatchError if stale
    raw = score(detector, table)
    by_id = {e.event_id: e for e in events}
    signals = detect_rule_matches(events, baseline, config) + anomaly_signals(detector, table, raw, by_id, config)
    signals.sort(key=lambda s: (s.window.end, s.detector_id, s.signal_id))

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "detections.jsonl").write_text("".join(s.model_dump_json() + "\n" for s in signals), encoding="utf-8")
    with (out / "anomaly_scores.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["event_id", "raw_score", "above_threshold"])
        for event_id, value in zip(table.row_ids, raw):
            writer.writerow([event_id, f"{value:.6f}", int(value >= detector.threshold)])
    groups = []
    if args.correlate:
        groups = correlate_detections(signals, config)
        (out / "groups.jsonl").write_text("".join(g.model_dump_json() + "\n" for g in groups), encoding="utf-8")

    summary = {
        "dataset_id": manifest.dataset_id, "config_hash": config.config_hash,
        "model_version": detector.model_version, "threshold": detector.threshold,
        "events": len(events), "scored_rows": len(table), "signals": len(signals),
        "by_detector": dict(sorted(Counter(s.detector_id for s in signals).items())),
        "by_category": dict(sorted(Counter(s.category.value for s in signals).items())),
        "by_severity": dict(sorted(Counter(s.severity.value for s in signals).items())),
        "groups": len(groups), "alerting_groups": sum(g.alert for g in groups),
        "sanitize_warnings": warnings,
        "note": "Detections are leads for review, not proof of compromise. Anomaly scores are not probabilities.",
    }
    (out / "run_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"events     {len(events)}")
    print(f"signals    {len(signals)} {summary['by_detector']}")
    if args.correlate:
        print(f"groups     {len(groups)} ({summary['alerting_groups']} alerting)")
    print(f"output     {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
