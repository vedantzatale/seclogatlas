"""
Run baselines B0/B1/B2 on one leakage-safe split and export results (UC-04, FR-19, FR-21).

Two modes, same protocol and same numbers:
- --manifest: ingest in memory (small datasets, e.g. the demo).
- --store:    stream from an ingested store directory (written by scripts/ingest.py),
              memory bounded by rule windows, for LANL-size data (NFR-06).

Writes predictions.csv, metrics_B*.json, groups_B2.jsonl, summary.json (deterministic)
and run_manifest.json (versions, config, split, git commit, timings, resources).

Examples:
    python scripts/run_baselines.py --manifest data/demo/dataset_manifest.json --out outputs/baselines
    python scripts/run_baselines.py --store E:/seclog/work/lanl-day8/store --out outputs/lanl-day8 \
        --config configs/detection_lanl.yaml --profile laptop
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.detection import load_config  # noqa: E402
from seclog_atlas.evaluation.experiments import export_results, load_dataset, run_experiment, summary  # noqa: E402
from seclog_atlas.evaluation.metrics import incident_table_rows  # noqa: E402
from seclog_atlas.evaluation.streaming import PROFILES, run_streaming_experiment  # noqa: E402
from seclog_atlas.ingestion import DatasetManifest  # noqa: E402
from seclog_atlas.storage import EventStore, LabelStore  # noqa: E402
from seclog_atlas.utils.resources import keep_awake  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--manifest", type=Path)
    source.add_argument("--store", type=Path, help="Directory with events.sqlite (and labels.sqlite) from ingest.py")
    parser.add_argument("--dataset-id", help="With --store: dataset to use (default: the only one in the store)")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--split", default="0.5,0.2,0.3", help="train,validation,test fractions")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="laptop", help="With --store: resource profile")
    args = parser.parse_args(argv)
    fractions = tuple(float(x) for x in args.split.split(","))
    config = load_config(args.config)

    if args.manifest:
        manifest, result, labels = load_dataset(args.manifest)
        experiment = run_experiment(result.events, labels, config, dataset_id=manifest.dataset_id,
                                    label_completeness=_completeness(manifest), fractions=fractions)
        export_results(experiment, args.out)
    else:
        experiment = _run_from_store(args, config, fractions)

    s = summary(experiment)
    print(f"dataset {s['dataset_id']} | labels {s['label_completeness']} | test rows {s['population_rows']} "
          f"| positives {s['population_positives']} (prevalence {s['prevalence']})")
    print(f"threshold {s['threshold']['value']:.4f} chosen by {s['threshold']['policy']} on validation only")
    print(f"{'':4}{'precision':>10}{'recall':>8}{'F1':>8}{'PR-AUC':>8}{'FPR':>8}{'alerts':>8}")
    for name, m in s["metrics"].items():
        cells = "".join(_cell(m[k], 10 if k == "precision" else 8) for k in ("precision", "recall", "f1", "pr_auc", "fpr"))
        print(f"{name:<4}{cells}{m['alerts']:>8}")
    for name, g in s["group_metrics"].items():
        if "alerting_cases" in g:
            print(f"{name} cases: {g['alerting_cases']} alerting ({g['alerts_per_day']}/day), "
                  f"{g['alerting_cases_with_attack']} with attack events, incident recall {g['incident_recall']}, "
                  f"precision@5 {g['precision_at_5']}, @10 {g['precision_at_10']}, "
                  f"first attack case at rank {g['first_attack_rank']}")
        else:
            print(f"{name} groups: {g['alerting_groups']} alerting, {g['alerting_groups_with_attack']} with attack "
                  f"events, incident recall {g['incident_recall']}")
    for row in incident_table_rows(s["per_incident"], list(s["metrics"])):
        print("  " + "  ".join(row))
    if s["label_caveat"]:
        print(f"caveat: {s['label_caveat']}")
    if getattr(experiment, "resources", None):
        r = experiment.resources
        print(f"resources: {r['events_streamed']:,} events, {r['events_per_second_detect']:,} events/s detection, "
              f"peak memory {r['peak_memory_mb']} MB, total {experiment.timings['total_s']:.0f} s")
    print(f"output {Path(args.out).resolve()}")
    return 0


def _run_from_store(args, config, fractions):
    store_dir: Path = args.store
    with EventStore(store_dir / "events.sqlite") as store:
        datasets = store.datasets()
        dataset_id = args.dataset_id or (datasets[0] if len(datasets) == 1 else None)
        if dataset_id is None:
            raise SystemExit(f"--dataset-id is required; the store holds {datasets}")
        manifest = DatasetManifest.model_validate(store.manifest_json(dataset_id))
        label_path = store_dir / "labels.sqlite"
        if not label_path.exists():
            raise SystemExit(f"{label_path} not found: ingest with --labels (evaluation needs ground truth)")
        with LabelStore(label_path) as label_store:
            labels = label_store.labels(dataset_id)
        experiment = run_streaming_experiment(
            store, dataset_id, labels, config, work_dir=args.out, label_completeness=_completeness(manifest),
            fractions=fractions, profile=PROFILES[args.profile],
            progress=lambda phase, n: print(f"  ... {phase}: {n:,} events", flush=True))
        export_results(experiment, args.out)
    (args.out / "resources.json").write_text(json.dumps({**experiment.resources, "timings_s": experiment.timings},
                                                        indent=2), encoding="utf-8")
    return experiment


def _completeness(manifest) -> str:
    return (manifest.model_extra or {}).get("label_completeness") or \
        ("partial" if manifest.kind.startswith("lanl") else "unknown")


def _cell(value, width: int) -> str:
    return f"{value:>{width}.3f}" if value is not None else f"{'n/a':>{width}}"


if __name__ == "__main__":
    with keep_awake():
        raise SystemExit(main())
