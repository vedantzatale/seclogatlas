"""Train and save an operational baseline from historical logs."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.baselines import activate_baseline, baseline_root  # noqa: E402
from seclog_atlas.detection.config import load_config  # noqa: E402
from seclog_atlas.investigation import DEFAULT_CONFIG, train_from_manifest  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--baseline-root", type=Path, default=baseline_root())
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--training-fraction", type=float, default=0.7)
    parser.add_argument("--activate", action="store_true")
    args = parser.parse_args()
    try:
        info = train_from_manifest(args.manifest, args.baseline_root, load_config(args.config), args.training_fraction)
        print(f"Saved baseline {info.version}")
        if args.activate:
            activate_baseline(args.baseline_root, info.version)
            print(f"Activated baseline {info.version}")
    except (OSError, ValueError, EOFError, OverflowError) as exc:
        parser.exit(2, f"Baseline training failed: {exc}\n")


if __name__ == "__main__":
    main()
