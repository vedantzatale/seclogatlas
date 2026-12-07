"""
Data access for the investigation dashboard (Milestone 10). No Streamlit here, so it is testable.

Inputs:
- a run directory written by scripts/run_baselines.py (groups_B3.jsonl = cases,
  signals.jsonl = detections, summary.json = evaluation summary);
- an ingested store directory (events.sqlite), always opened read-only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

from seclog_atlas.contracts import AlertCase, DetectionSignal, Timeline, TimelineRole


def load_cases(run_dir: Path) -> List[AlertCase]:
    return sorted(_jsonl(Path(run_dir) / "groups_B3.jsonl", AlertCase), key=lambda c: c.priority_rank)


def load_signals(run_dir: Path) -> Dict[str, DetectionSignal]:
    return {s.signal_id: s for s in _jsonl(Path(run_dir) / "signals.jsonl", DetectionSignal)}


def load_summary(run_dir: Path) -> Optional[dict]:
    path = Path(run_dir) / "summary.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def queue_rows(cases: List[AlertCase], alerts_only: bool = True) -> List[dict]:
    """One row per case for the alert queue table."""
    return [{
        "rank": c.priority_rank,
        "risk": round(c.risk_score, 2),
        "alert": c.alert,
        "start (UTC)": c.window.start.strftime("%Y-%m-%d %H:%M:%S"),
        "duration (min)": round(c.window.duration_seconds / 60, 1),
        "sources": ", ".join(c.sources),
        "anomaly types": ", ".join(c.anomaly_types),
        "detectors": ", ".join(c.detectors),
        "detections": len(c.signal_ids),
        "events": len(c.event_ids),
        "entities": ", ".join(c.entity_keys[:6]) + (" ..." if len(c.entity_keys) > 6 else ""),
        "case_id": c.case_id,
    } for c in cases if c.alert or not alerts_only]


def timeline_rows(timeline: Timeline, evidence_only: bool = False) -> List[dict]:
    rows = []
    for x in timeline.entries:
        if evidence_only and x.role != TimelineRole.EVIDENCE:
            continue
        ref = x.raw_references[0] if x.raw_references else None
        rows.append({
            "time (UTC)": x.event_time.strftime("%Y-%m-%d %H:%M:%S"),
            "role": x.role.value,
            "source": x.source_type.value,
            "event": x.summary,
            "detectors": ", ".join(x.detectors),
            "stage": x.stage or "",
            "raw line": f"{ref.file_path}:{ref.line_number}" if ref else "",
            "event_id": x.event_id,
        })
    return rows


def phase_rows(timeline: Timeline) -> List[dict]:
    return [{"stage": p.stage.replace("_", " "), "first (UTC)": p.window.start.strftime("%Y-%m-%d %H:%M:%S"),
             "last (UTC)": p.window.end.strftime("%Y-%m-%d %H:%M:%S"), "evidence events": p.evidence_count,
             "detectors": ", ".join(p.detectors)} for p in timeline.phases]


def metric_rows(summary: dict) -> List[dict]:
    rows = []
    for name, m in summary.get("metrics", {}).items():
        rows.append({"baseline": name, "description": summary.get("baselines", {}).get(name, ""),
                     **{k: m.get(k) for k in ("precision", "recall", "f1", "pr_auc", "fpr", "alerts")}})
    return rows


def _jsonl(path: Path, model):
    if not path.exists():
        raise FileNotFoundError(f"{path} not found: run scripts/run_baselines.py first")
    with path.open(encoding="utf-8") as handle:
        return [model.model_validate_json(line) for line in handle if line.strip()]


__all__ = ["load_cases", "load_signals", "load_summary", "metric_rows", "phase_rows", "queue_rows",
           "timeline_rows"]
