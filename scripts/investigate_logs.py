"""Ingest and investigate unlabeled logs described by a LANL-format manifest."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.baselines import active_version, baseline_root, load_baseline  # noqa: E402
from seclog_atlas.detection.config import load_config  # noqa: E402
from seclog_atlas.investigation import DEFAULT_CONFIG, run_investigation  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="Dataset manifest beside its raw log files")
    parser.add_argument("--out", required=True, type=Path, help="New directory for store, run and raw evidence")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--baseline", help="Saved baseline version ID, or 'active', for full-dataset investigation")
    parser.add_argument("--baseline-root", type=Path, default=baseline_root())
    parser.add_argument("--investigate-from", type=datetime.fromisoformat,
                        help="UTC or offset-aware ISO timestamp. Earlier rows supply training and calibration")
    args = parser.parse_args(argv)

    try:
        saved = None
        if args.baseline is not None:
            version = active_version(args.baseline_root) if args.baseline == "active" else args.baseline
            if not version:
                raise ValueError("No baseline is active. Train and activate a version first.")
            saved = load_baseline(args.baseline_root, version)
        config = saved.config if saved else load_config(args.config)
        summary = run_investigation(args.manifest, args.out, config, args.investigate_from, baseline=saved,
                                    progress=lambda message: print(message, flush=True))
    except (OSError, ValueError, EOFError, OverflowError) as exc:
        parser.exit(2, f"Investigation failed: {exc}\n")

    print(f"{summary['signals']} signals, {summary['cases']} cases, {summary['alerting_cases']} alerting cases")
    print(f'Open with scripts/run_demo.ps1 -Investigation "{args.out.resolve()}"')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
