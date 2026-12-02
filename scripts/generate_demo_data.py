"""
Generate the seeded synthetic demo dataset (LANL auth format, labels in protected/).

Example:
    python scripts/generate_demo_data.py --out data/demo --seed 7
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.synthetic import DemoConfig, generate_demo_dataset  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=DemoConfig.seed)
    parser.add_argument("--days", type=int, default=DemoConfig.days)
    parser.add_argument("--users", type=int, default=DemoConfig.users)
    args = parser.parse_args(argv)
    info = generate_demo_dataset(args.out, DemoConfig(seed=args.seed, days=args.days, users=args.users))
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
