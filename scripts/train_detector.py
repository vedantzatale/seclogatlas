"""
Train the detection models on the training split (UC-02).

Fits the rule baseline and the Isolation Forest on training rows only (known
positives dropped), chooses the threshold on the validation split, and writes:

    rule_baseline.json, iforest_model.joblib, model_card.json/.md, split.json, train_summary.json

Example:
    python scripts/train_detector.py --manifest data/demo/dataset_manifest.json --out outputs/models
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.detection import build_model_card, load_config, render_model_card, save_detector  # noqa: E402
from seclog_atlas.evaluation.experiments import load_dataset, train_models  # noqa: E402
from seclog_atlas.evaluation.labels import attack_events  # noqa: E402

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--split", default="0.5,0.2,0.3", help="train,validation,test fractions")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    fractions = tuple(float(x) for x in args.split.split(","))
    manifest, result, labels = load_dataset(args.manifest)
    trained = train_models(result.events, attack_events(labels), config, fractions)

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "rule_baseline.json").write_text(trained.rule_baseline.to_json() + "\n", encoding="utf-8")
    save_detector(trained.detector, out)
    card = build_model_card(trained.detector, config, dataset=f"{manifest.dataset_id} ({manifest.kind})",
                            trained_at=datetime.now(timezone.utc).replace(microsecond=0),
                            evaluation={"status": "validation only; run run_baselines.py for test metrics",
                                        **trained.detector.threshold_meta})
    (out / "model_card.json").write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    (out / "model_card.md").write_text(render_model_card(card), encoding="utf-8")
    (out / "split.json").write_text(json.dumps(trained.split.to_dict(), indent=2) + "\n", encoding="utf-8")
    train_summary = {"dataset_id": manifest.dataset_id, "config_hash": config.config_hash,
                     "split_counts": trained.split.counts(), "rule_baseline_users": len(trained.rule_baseline.user_hosts),
                     "iforest_train_rows": trained.detector.train_rows,
                     "iforest_excluded_known_positives": trained.detector.excluded_rows,
                     "threshold": trained.detector.threshold, "threshold_meta": trained.detector.threshold_meta,
                     "sanitize_warnings": trained.sanitize_warnings}
    (out / "train_summary.json").write_text(json.dumps(train_summary, indent=2) + "\n", encoding="utf-8")

    print(f"dataset    {manifest.dataset_id}")
    print(f"split      {trained.split.counts()}")
    print(f"iforest    {trained.detector.train_rows} training rows "
          f"({trained.detector.excluded_rows} known positives excluded)")
    print(f"threshold  {trained.detector.threshold:.6f} ({trained.detector.threshold_meta.get('policy')}, "
          f"validation only)")
    print(f"output     {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
