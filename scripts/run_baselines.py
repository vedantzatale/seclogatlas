"""
Run baselines B0/B1/B2 on one leakage-safe split and export results (UC-04, FR-19).

Writes predictions.csv, metrics_B*.json, groups_B2.jsonl, summary.json (deterministic)
and run_manifest.json (versions, config, split, git commit, timings).

Example:
    python scripts/run_baselines.py --manifest data/demo/dataset_manifest.json --out outputs/baselines
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.detection import load_config  # noqa: E402
from seclog_atlas.evaluation.experiments import export_results, load_dataset, run_experiment, summary  # noqa: E402
from seclog_atlas.evaluation.metrics import incident_table_rows  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--split", default="0.5,0.2,0.3", help="train,validation,test fractions")
    args = parser.parse_args(argv)

    manifest, result, labels = load_dataset(args.manifest)
    completeness = (manifest.model_extra or {}).get("label_completeness") or \
        ("partial" if manifest.kind.startswith("lanl") else "unknown")
    experiment = run_experiment(result.events, labels, load_config(args.config), dataset_id=manifest.dataset_id,
                                label_completeness=completeness,
                                fractions=tuple(float(x) for x in args.split.split(",")))
    export_results(experiment, args.out)
    s = summary(experiment)

    print(f"dataset {s['dataset_id']} | labels {s['label_completeness']} | test rows {s['population_rows']} "
          f"| positives {s['population_positives']} (prevalence {s['prevalence']})")
    print(f"threshold {s['threshold']['value']:.4f} chosen by {s['threshold']['policy']} on validation only")
    print(f"{'':4}{'precision':>10}{'recall':>8}{'F1':>8}{'PR-AUC':>8}{'FPR':>8}{'alerts':>8}")
    for name, m in s["metrics"].items():
        cells = "".join(_cell(m[k], 10 if k == "precision" else 8) for k in ("precision", "recall", "f1", "pr_auc", "fpr"))
        print(f"{name:<4}{cells}{m['alerts']:>8}")
    for name, g in s["group_metrics"].items():
        print(f"{name} groups: {g['alerting_groups']} alerting, {g['alerting_groups_with_attack']} with attack events, "
              f"incident recall {g['incident_recall']}")
    for row in incident_table_rows(s["per_incident"], list(s["metrics"])):
        print("  " + "  ".join(row))
    if s["label_caveat"]:
        print(f"caveat: {s['label_caveat']}")
    print(f"output {Path(args.out).resolve()}")
    return 0


def _cell(value, width: int) -> str:
    return f"{value:>{width}.3f}" if value is not None else f"{'n/a':>{width}}"


if __name__ == "__main__":
    raise SystemExit(main())
