"""
Train and evaluate the supervised attack classifier on CIC-IDS2017 (Milestone 9).

    python scripts/train_classifier.py --data data/cic-ids2017 --out outputs/cic

Writes metrics.json (cleaning counts, split sizes, validation metrics of both imbalance
variants, test metrics of the chosen one and the ablation), report.md and model.joblib.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.classification.cic import CLASSIFIER_VERSION, load_cic, run_classification  # noqa: E402
from seclog_atlas.utils.resources import keep_awake, peak_memory_mb  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", required=True, type=Path, help="Directory with the MachineLearningCVE CSVs")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-train-rows", type=int, help="Stratified subsample of the training split (laptop)")
    args = parser.parse_args(argv)

    t = time.perf_counter()
    data = load_cic(args.data)
    load_s = round(time.perf_counter() - t, 1)
    print(f"loaded {data.stats} in {load_s} s", flush=True)
    result = run_classification(data, args.seed, args.max_train_rows, progress=lambda m: print(m, flush=True))

    args.out.mkdir(parents=True, exist_ok=True)
    joblib.dump(result.model, args.out / "model.joblib")          # first: never lose a trained model
    metrics = {"classifier_version": CLASSIFIER_VERSION, "seed": args.seed, "data": result.stats,
               "split_sizes": result.split_sizes, "features": result.features,
               "validation": result.validation, "chosen_on_validation": result.chosen,
               "test": result.test, "test_ablation_other_variant": result.test_other,
               "timings_s": {"load": load_s, **result.timings}, "peak_memory_mb": peak_memory_mb()}
    (args.out / "metrics.json").write_text(json.dumps(metrics, indent=2, default=_plain), encoding="utf-8")
    report = render_report(metrics)
    (args.out / "report.md").write_text(report, encoding="utf-8")
    print(report)
    return 0


def _plain(value):
    """numpy scalars -> Python numbers for JSON."""
    if hasattr(value, "item"):
        return value.item()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")


def render_report(m: dict) -> str:
    test, det = m["test"], m["test"]["detection"]
    other = m["test_ablation_other_variant"]
    lines = [
        "# CIC-IDS2017 attack classification", "",
        f"Rows read {m['data']['rows_read']:,}; dropped {m['data']['rows_with_missing_or_infinite']:,} with "
        f"missing/infinite values and {m['data']['exact_duplicate_rows']:,} exact duplicates; "
        f"{m['data']['rows_used']:,} used. {m['data']['conflicting_label_rows']:,} rows have identical features "
        f"but different labels (kept). {len(m['features'])} features.", "",
        f"Imbalance handling chosen on validation macro-F1: **{m['chosen_on_validation']}** "
        f"(validation: " + ", ".join(f"{k} {v['macro_f1']}" for k, v in m["validation"].items()) + ").", "",
        f"**Test** (stratified 20 %, {test['rows']:,} flows): macro-F1 **{test['macro_f1']}**, weighted-F1 "
        f"{test['weighted_f1']}, accuracy {test['accuracy']}.", "",
        f"Attack vs benign: precision {det['precision']}, recall {det['recall']}, FPR {det['fpr']}, "
        f"PR-AUC {det['pr_auc']} ({det['false_alarms']:,} false alarms, {det['missed_attacks']:,} missed attacks).", "",
        "| Family | Precision | Recall | F1 | Test support |", "|---|---|---|---|---|",
    ]
    lines += [f"| {c} | {v['precision']} | {v['recall']} | {v['f1']} | {v['support']:,} |"
              for c, v in test["per_class"].items()]
    lines += ["", f"Ablation (the other variant on test, not used for any choice): macro-F1 {other['macro_f1']}; "
              "per-family recall " + ", ".join(f"{c} {v['recall']}" for c, v in other["per_class"].items()) + ".",
              "", "Stratified random split: the same attack types appear in train and test. This measures "
              "recognition of known attack families, not detection of novel attacks."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    with keep_awake():
        raise SystemExit(main())
