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

from seclog_atlas.contracts import SignalCategory, SourceType  # noqa: E402
from seclog_atlas.detection import load_config  # noqa: E402
from seclog_atlas.detection.auth import sanitize_event  # noqa: E402
from seclog_atlas.detection.cases import EntityContext, build_cases  # noqa: E402
from seclog_atlas.detection.host_rules import HostRuleEngine  # noqa: E402
from seclog_atlas.detection.rules import AuthRuleEngine, RuleBaselineFitter  # noqa: E402
from seclog_atlas.evaluation.labels import attack_events  # noqa: E402
from seclog_atlas.evaluation.splits import campaign_time_cuts, campaigns_from_attacks  # noqa: E402
from seclog_atlas.evaluation.streaming import StoreTimeline, chronological_stream  # noqa: E402
from seclog_atlas.storage import EventStore, LabelStore  # noqa: E402
from seclog_atlas.utils.resources import keep_awake  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"
_COMPUTER = re.compile(r"^C\d+\$@")
HOST_RULES = {"R009", "R010", "R011", "R012"}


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
    parser.add_argument("--signals-out", type=Path, help="Save validation signals + context here for re-scoring")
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

        fitter = RuleBaselineFitter(config)
        for event in chronological_stream(store.iter_events(dataset_id, before=cut0)):
            fitter.add(sanitize_event(event)[0])
        baseline = fitter.result()
        engine = AuthRuleEngine(baseline, config)
        host_engine = HostRuleEngine(baseline.hosts, config)

        per_rule = defaultdict(Counter)
        kinds = defaultdict(Counter)
        subjects = defaultdict(Counter)
        validation_events = Counter()
        validation_attacks = Counter()

        kept = []

        def record(signals, event):
            for signal in signals:
                if signal.created_at < cut0:
                    continue
                if signal.category == SignalCategory.SECURITY:
                    kept.append(signal)
                rule = signal.detector_id
                per_rule[rule]["signals"] += 1
                per_rule[rule]["with_attack"] += any(e in attacks for e in signal.event_ids)
                per_rule[rule]["cited_events"] += len(signal.event_ids)
                if rule in HOST_RULES:          # held signals are released on a later, unrelated event
                    subject = signal.entity_ids[0]
                else:
                    subject = event.user_id if rule != "R008" else event.src_host_id
                    kinds[rule][account_kind(event.user_id)] += 1
                subjects[rule][subject or "?"] += 1

        for event in chronological_stream(store.iter_events(dataset_id, before=cut1)):
            event, _ = sanitize_event(event)
            if event.event_time >= cut0:
                validation_events[event.source_type.value] += 1
                validation_attacks[event.source_type.value] += event.event_id in attacks
            record(host_engine.process(event), event)
            if event.source_type == SourceType.AUTH and event.event_action not in excluded:
                record(engine.process(event), event)
        record(host_engine.finish(), event)

    days = (cut1 - cut0).total_seconds() / 86_400
    context = EntityContext.from_baseline(baseline, config)
    if args.signals_out:
        # validation detections + training-derived context, so case settings can be re-scored offline
        args.signals_out.mkdir(parents=True, exist_ok=True)
        (args.signals_out / "signals.jsonl").write_text("".join(s.model_dump_json() + "\n" for s in kept),
                                                        encoding="utf-8")
        (args.signals_out / "context.json").write_text(json.dumps(
            {"hubs": sorted(context.hubs), "critical_hosts": sorted(context.critical_hosts),
             "known_hosts": sorted(context.known_hosts), "validation_days": days,
             "attack_events": sorted(e for e in attacks if e in {x for s in kept for x in s.event_ids})}),
            encoding="utf-8")
    queue = case_queue_report(build_cases(kept, config, context), attacks, days)
    report = {
        "dataset_id": dataset_id, "config_hash": config.config_hash, "split": cuts.to_dict(),
        "validation_days": round(days, 3),
        "validation_events_by_source": dict(validation_events),
        "validation_attack_events_by_source": dict(validation_attacks),
        "rules": {rule: {**dict(per_rule[rule]),
                         "signals_per_day": round(per_rule[rule]["signals"] / days, 1) if days else None,
                         "by_account_kind": dict(kinds[rule]),
                         "top_subjects": subjects[rule].most_common(10)} for rule in sorted(per_rule)},
        "case_queue": queue,
        "note": "Validation window only; test events were not read.",
    }
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(f"validation: {days:.2f} days, events {dict(validation_events)}, attack events {dict(validation_attacks)}")
    print(f"{'rule':<6}{'signals':>9}{'per day':>9}{'w/attack':>10}  account kinds")
    for rule, row in report["rules"].items():
        print(f"{rule:<6}{row.get('signals', 0):>9}{row['signals_per_day']:>9}{row.get('with_attack', 0):>10}  "
              f"{row['by_account_kind']}")
    print_queue(queue)
    return 0


def case_queue_report(cases, attacks, days, thresholds=(6, 12, 24, 48, 96)) -> dict:
    """Cases from rule signals only (no anomaly models): size of the alert queue at several risk thresholds."""
    with_attack = [c for c in cases if any(e in attacks for e in c.event_ids)]
    largest = max((len(c.signal_ids) for c in cases), default=0)
    return {
        "cases": len(cases), "cases_with_attack": len(with_attack), "largest_case_signals": largest,
        "first_attack_rank": min((c.priority_rank for c in with_attack), default=None),
        "attack_case_ranks": sorted(c.priority_rank for c in with_attack)[:20],
        "by_threshold": {str(t): {"alerting": sum(c.risk_score >= t for c in cases),
                                  "per_day": round(sum(c.risk_score >= t for c in cases) / days, 1) if days else None,
                                  "with_attack": sum(c.risk_score >= t for c in with_attack)} for t in thresholds},
    }


def print_queue(queue: dict) -> None:
    print(f"cases {queue['cases']} (largest {queue['largest_case_signals']} signals), with attack "
          f"{queue['cases_with_attack']}, first attack case at rank {queue['first_attack_rank']}, "
          f"attack ranks {queue['attack_case_ranks']}")
    for t, row in queue["by_threshold"].items():
        print(f"  risk >= {t:>3}: {row['alerting']:>6} alerting ({row['per_day']}/day), {row['with_attack']} with attack")


if __name__ == "__main__":
    with keep_awake():
        raise SystemExit(main())
