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


STAGE_COLOURS = {
    "discovery": "#4C78A8", "credential_access": "#F58518", "lateral_movement": "#E45756",
    "execution": "#B279A2", "exfiltration": "#9D2B2B", "unusual_network": "#54A24B",
}


def _q(text: str) -> str:
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"') + '"'


def attack_graph_dot(timeline: Timeline, max_edges: int = 60) -> str:
    """
    Graphviz DOT of a timeline's evidence: computers (boxes) and what flowed between them.
    One arrow per (from, to, stage), labelled with the stage, first time and count; colour = stage.
    """
    edges: Dict[tuple, dict] = {}
    notes: Dict[str, str] = {}

    def add(a: str, b: str, stage: str, when, what: str) -> None:
        e = edges.setdefault((a, b, stage), {"first": when, "n": 0, "what": what})
        e["n"] += 1
        e["first"] = min(e["first"], when)

    for x in timeline.entries:
        if x.role != TimelineRole.EVIDENCE:
            continue
        stage = x.stage or "unusual_network"
        src = x.src_host_id or x.host_id
        if x.source_type.value == "auth" and src and x.dst_host_id:
            what = f"{(x.user_id or '?').split('@')[0]} {x.event_action.lower()} {x.outcome.value}"
            add(f"host:{src}", f"host:{x.dst_host_id}", stage, x.event_time, what)
        elif x.source_type.value == "netflow" and src and x.dst_host_id:
            add(f"host:{src}", f"host:{x.dst_host_id}", stage, x.event_time, "network flow")
        elif x.source_type.value == "dns" and src:
            notes[f"dns:{src}"] = "DNS lookups"
            add(f"host:{src}", f"dns:{src}", stage, x.event_time, "name lookups")
        elif src:
            key = f"proc:{src}"
            notes[key] = "programs run"
            add(f"host:{src}", key, stage, x.event_time, x.summary[:40])
    top = sorted(edges.items(), key=lambda kv: (-kv[1]["n"], kv[1]["first"]))[:max_edges]
    lines = ["digraph G {", "rankdir=LR;", 'bgcolor="transparent";',
             'node [fontname="Helvetica", fontsize=11, style=filled, fillcolor="#F2F2F2", shape=box];',
             'edge [fontname="Helvetica", fontsize=9];']
    nodes = {n for (a, b, _), _ in top for n in (a, b)}
    for n in sorted(nodes):
        if n in notes:
            lines.append(f'{_q(n)} [label={_q(notes[n])}, shape=note, fillcolor="#FFF7D6"];')
        else:
            lines.append(f"{_q(n)} [label={_q(n.split(':', 1)[1])}];")
    for (a, b, stage), e in sorted(top, key=lambda kv: kv[1]["first"]):
        what = e["what"].replace('"', "'").replace("\\", "/")
        label = f"{stage.replace('_', ' ')}\\n{e['first']:%H:%M} {what}" + (f" x{e['n']}" if e["n"] > 1 else "")
        colour = STAGE_COLOURS.get(stage, "#888888")
        lines.append(f'{_q(a)} -> {_q(b)} [label="{label}", color="{colour}", fontcolor="{colour}", '
                     f'penwidth={1 + min(e["n"], 20) / 5:.1f}];')
    lines.append("}")
    return "\n".join(lines)


def funnel_rows(summary: Optional[dict], n_signals: int, cases: List[AlertCase]) -> List[dict]:
    """From the analyzed event window to the analyst's queue."""
    rows = []
    if summary and summary.get("investigated_events"):
        rows.append({"step": "1. Events investigated", "count": summary["investigated_events"]})
    elif summary and summary.get("population_rows"):
        rows.append({"step": "1. Events in the test period", "count": int(summary["population_rows"])})
    bundle = (summary or {}).get("bundle")                 # an exported subset: report the full run's totals
    rows += [{"step": "2. Detections (rules + models)", "count": bundle["total_signals"] if bundle else n_signals},
             {"step": "3. Cases after correlation", "count": bundle["total_cases"] if bundle else len(cases)},
             {"step": "4. Alerts for the analyst",
              "count": bundle["total_alerting_cases"] if bundle else sum(c.alert for c in cases)}]
    return rows


def activity_rows(signals: Dict[str, DetectionSignal], bucket_minutes: int = 60) -> List[dict]:
    """Detections per time bucket and kind (rule or model) for the activity chart."""
    from collections import Counter
    counts: Counter = Counter()
    step = bucket_minutes * 60
    for s in signals.values():
        t = int(s.window.end.timestamp()) // step * step
        kind = "anomaly model" if s.detector_id.startswith("iforest") else "rule"
        counts[(t, kind)] += 1
    from datetime import datetime, timezone
    return [{"time": datetime.fromtimestamp(t, tz=timezone.utc), "kind": k, "detections": n}
            for (t, k), n in sorted(counts.items())]


def risk_rows(cases: List[AlertCase]) -> List[dict]:
    return [{"rank": c.priority_rank, "risk": max(c.risk_score, 0.01), "alert": "alert" if c.alert else "no alert",
             "detections": len(c.signal_ids), "anomaly types": len(c.anomaly_types)} for c in cases]


def _jsonl(path: Path, model):
    if not path.exists():
        raise FileNotFoundError(f"{path} not found: provide a completed investigation or evaluation run")
    with path.open(encoding="utf-8") as handle:
        return [model.model_validate_json(line) for line in handle if line.strip()]


__all__ = ["STAGE_COLOURS", "activity_rows", "attack_graph_dot", "funnel_rows", "load_cases", "load_signals",
           "load_summary", "metric_rows", "phase_rows", "queue_rows", "risk_rows", "timeline_rows"]
