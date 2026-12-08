"""
Re-score validation cases offline under different case settings (calibration on VALIDATION only).

Input: the directory written by `rule_report.py --signals-out` (validation detections plus
the training-derived hubs, critical assets and known hosts). Each --set is a config
override; each run prints the alert-queue size and where the attack cases rank.

    python scripts/calibrate_cases.py --signals E:/seclog/work/lanl-d11-13/reports/validation_signals \
        --config configs/detection_lanl.yaml --set cases.link_gap_seconds=3600 --set cases.alert_min_risk=24
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.contracts import DetectionSignal  # noqa: E402
from seclog_atlas.detection import load_config  # noqa: E402
from seclog_atlas.detection.cases import EntityContext, build_cases  # noqa: E402
from scripts.rule_report import case_queue_report, print_queue  # noqa: E402


def parse_overrides(items) -> dict:
    out: dict = {}
    for item in items or ():
        key, _, value = item.partition("=")
        node = out
        parts = key.split(".")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = yaml.safe_load(value)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--signals", required=True, type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--set", action="append", help="Override, e.g. cases.alert_min_risk=24")
    args = parser.parse_args(argv)
    config = load_config(args.config, parse_overrides(args.set))
    with (args.signals / "signals.jsonl").open(encoding="utf-8") as handle:
        signals = [DetectionSignal.model_validate_json(line) for line in handle if line.strip()]
    ctx = json.loads((args.signals / "context.json").read_text(encoding="utf-8"))
    extra = {f"user:{u}" for u in config.cases.extra_hub_users} | {f"host:{h}" for h in config.cases.extra_hub_hosts}
    context = EntityContext(hubs=set(ctx["hubs"]) | extra, critical_hosts=set(ctx["critical_hosts"]),
                            known_hosts=set(ctx["known_hosts"]))
    attacks = set(ctx["attack_events"])
    cases = build_cases(signals, config, context)
    print(f"{len(signals):,} validation signals, {len(attacks)} attack events cited, "
          f"{len(context.hubs)} hubs; config {config.config_hash}")
    print_queue(case_queue_report(cases, attacks, ctx["validation_days"]))
    top = [c for c in cases if any(e in attacks for e in c.event_ids)][:3]
    for c in top:
        print(f"  attack case rank {c.priority_rank}: risk {c.risk_score:.1f}, {len(c.signal_ids)} signals, "
              f"detectors {','.join(c.detectors)}, entities {list(c.entity_keys)[:5]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
