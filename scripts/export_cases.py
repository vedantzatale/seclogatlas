"""
Export a small, dashboard-ready bundle from a large run: the alerting cases (or the top N),
only the detections they cite, and the summary. The LANL run writes ~400 MB of detections;
the bundle is a few MB and opens in seconds.

    python scripts/export_cases.py --run E:/seclog/work/lanl-d11-13/run2 --out E:/seclog/work/lanl-d11-13/bundle --top 50
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path


def export_cases(run: Path, out: Path, top: int, max_signals_per_case: int = 2000) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    keep, wanted = [], set()
    total_cases = total_alerts = 0
    with (run / "groups_B3.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            case = json.loads(line)
            total_cases += 1
            total_alerts += bool(case["alert"])
            if case["alert"] or case["priority_rank"] <= top:
                if len(case["signal_ids"]) > max_signals_per_case:
                    continue                                     # a merged mega-case is not investigable
                keep.append(line)
                wanted.update(case["signal_ids"])
    (out / "groups_B3.jsonl").write_text("".join(keep), encoding="utf-8")
    n = total_signals = 0
    with (run / "signals.jsonl").open(encoding="utf-8") as src, \
            (out / "signals.jsonl").open("w", encoding="utf-8") as dst:
        for line in src:
            total_signals += 1
            if json.loads(line)["signal_id"] in wanted:
                dst.write(line)
                n += 1
    if (run / "run_manifest.json").exists():
        shutil.copyfile(run / "run_manifest.json", out / "run_manifest.json")
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8")) if (run / "summary.json").exists() else {}
    summary["bundle"] = {"source_run": str(run), "total_cases": total_cases, "total_alerting_cases": total_alerts,
                         "total_signals": total_signals, "cases_kept": len(keep), "signals_kept": n,
                         "max_signals_per_case": max_signals_per_case}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary["bundle"]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--top", type=int, default=50, help="also keep non-alerting cases up to this rank")
    args = parser.parse_args(argv)
    print(export_cases(args.run, args.out, args.top))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
