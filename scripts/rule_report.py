"""
Validation-only rule report, used to calibrate detection settings for a dataset
without looking at the test split.

Runs the rule baseline (training window) and the rules up to the validation|test
cut, then reports for signals created inside the VALIDATION window:
- signals per rule, and how many cite at least one labelled attack event;
- which account kinds the signals are about (user / computer account / anonymous / other);
- the busiest accounts and hosts per rule.

Test events are never read (the stream stops at the validation|test cut).

Example:
    python scripts/rule_report.py --store E:/seclog/work/lanl-d11-13/store --config configs/detection_lanl.yaml \
        --out outputs/lanl-d11-13/rule_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.contracts import SourceType  # noqa: E402
from seclog_atlas.detection import load_config  # noqa: E402
from seclog_atlas.detection.auth import sanitize_event  # noqa: E402
from seclog_atlas.detection.rules import AuthRuleEngine, RuleBaselineFitter  # noqa: E402
from seclog_atlas.evaluation.labels import attack_events  # noqa: E402
from seclog_atlas.evaluation.splits import campaign_time_cuts, campaigns_from_attacks  # noqa: E402
from seclog_atlas.evaluation.streaming import StoreTimeline, chronological_stream  # noqa: E402
from seclog_atlas.storage import EventStore, LabelStore  # noqa: E402
from seclog_atlas.utils.resources import keep_awake  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"
_COMPUTER = re.compile(r"^C\d+\$@")


def account_kind(user: str | None) -> str:
    if not user:
        return "missing"
    if user.upper().startswith("ANONYMOUS LOGON"):
        return "anonymous"
    if _COMPUTER.match(user) or "$@" in user:
        return "computer_account"
    if re.match(r"^U\d+@", user):
        return "user"
    return "other"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--dataset-id")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--split", default="0.5,0.2,0.3")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    config = load_config(args.config)
    fractions = tuple(float(x) for x in args.split.split(","))

    with EventStore(args.store / "events.sqlite") as store, LabelStore(args.store / "labels.sqlite") as ls:
        dataset_id = args.dataset_id or store.datasets()[0]
        attacks = attack_events(ls.labels(dataset_id))
        cuts = campaign_time_cuts(StoreTimeline(store, dataset_id),
                                  campaigns_from_attacks(attacks, store.event_times(attacks)), fractions)
        cut0, cut1 = cuts.cuts
        excluded = set(config.auth.exclude_actions)

        def decisions(before):
            for event in chronological_stream(store.iter_events(dataset_id, before=before)):
                event, _ = sanitize_event(event)
                if event.source_type == SourceType.AUTH and event.event_action not in excluded:
                    yield event

        fitter = RuleBaselineFitter(config)
        for event in chronological_stream(store.iter_events(dataset_id, before=cut0)):
            fitter.add(sanitize_event(event)[0])
        engine = AuthRuleEngine(fitter.result(), config)

        per_rule = defaultdict(Counter)
        kinds = defaultdict(Counter)
        accounts = defaultdict(Counter)
        validation_decisions = validation_attacks = 0
        for event in decisions(cut1):
            in_validation = event.event_time >= cut0
            if in_validation:
                validation_decisions += 1
                validation_attacks += event.event_id in attacks
            for signal in engine.process(event):
                if signal.created_at < cut0:
                    continue
                rule = signal.detector_id
                per_rule[rule]["signals"] += 1
                per_rule[rule]["with_attack"] += any(e in attacks for e in signal.event_ids)
                per_rule[rule]["cited_events"] += len(signal.event_ids)
                subject = event.user_id if rule != "R008" else event.src_host_id
                kinds[rule][account_kind(event.user_id)] += 1
                accounts[rule][subject or "?"] += 1

    report = {
        "dataset_id": dataset_id, "config_hash": config.config_hash, "split": cuts.to_dict(),
        "validation_auth_decisions": validation_decisions, "validation_attack_events": validation_attacks,
        "rules": {rule: {**dict(per_rule[rule]), "by_account_kind": dict(kinds[rule]),
                         "top_subjects": accounts[rule].most_common(10)} for rule in sorted(per_rule)},
        "note": "Validation window only; test events were not read.",
    }
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(f"validation: {validation_decisions:,} auth decisions, {validation_attacks} attack events")
    print(f"{'rule':<6}{'signals':>9}{'w/attack':>10}  account kinds")
    for rule, row in report["rules"].items():
        print(f"{rule:<6}{row.get('signals', 0):>9}{row.get('with_attack', 0):>10}  {row['by_account_kind']}")
    return 0


if __name__ == "__main__":
    with keep_awake():
        raise SystemExit(main())
