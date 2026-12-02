"""
Ground-truth label loading (FR-08). Reads only the dataset's protected paths.

LANL red-team rows (time,user@domain,source computer,destination computer)
do not name an event, so each row is matched to auth events with the same raw
time, source user, source and destination computer. Unmatched rows are kept
with event_id=None so label coverage can be reported honestly. Events that
match no label are 'unknown', never 'benign'.
"""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from seclog_atlas.contracts import EvaluationLabel, NormalizedEvent, RawEventReference, SourceType
from seclog_atlas.ingestion.manifest import DatasetManifest


def load_lanl_redteam(path: Path, manifest: DatasetManifest, events: Iterable[NormalizedEvent]) -> List[EvaluationLabel]:
    index: Dict[Tuple[str, str, str, str], List[str]] = defaultdict(list)
    for event in events:
        if event.source_type == SourceType.AUTH:
            key = (event.event_time_raw, event.user_id or "", event.src_host_id or "", event.dst_host_id or "")
            index[key].append(event.event_id)

    labels: List[EvaluationLabel] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        time_raw, user, src, dst = (part.strip() for part in line.split(","))
        match_key = {"time": time_raw, "user": user, "src_computer": src, "dst_computer": dst}
        matched = index.get((time_raw, user, src, dst), [])
        if not matched:
            labels.append(EvaluationLabel(dataset_id=manifest.dataset_id, label_source="lanl_redteam",
                                          label="redteam", match_key=match_key))
        for event_id in matched:
            labels.append(EvaluationLabel(dataset_id=manifest.dataset_id, label_source="lanl_redteam",
                                          label="redteam", event_id=event_id, match_key=match_key))
    return labels


def load_scenario_labels(
    path: Path, manifest: DatasetManifest, raw_references: Iterable[RawEventReference],
) -> List[EvaluationLabel]:
    """Labels from a controlled scenario manifest: each expected step and the benign alternative."""
    scenario = json.loads(path.read_text(encoding="utf-8"))
    to_event: Dict[str, Optional[str]] = {r.source_event_id: r.event_id for r in raw_references}
    labels: List[EvaluationLabel] = []

    def add(label: str, source_event_ids: List[str]) -> None:
        for sid in source_event_ids:
            event_id = to_event.get(sid)
            labels.append(EvaluationLabel(
                dataset_id=manifest.dataset_id, label_source=f"scenario:{scenario['scenario_id']}",
                label=label, event_id=event_id, match_key={"source_event_id": sid},
            ))

    for step in scenario["expected_steps"]:
        add(f"attack_step:{step['step']}", step["source_event_ids"])
    add("benign_alternative", scenario.get("benign_alternative", {}).get("source_event_ids", []))
    return labels


def load_label_csv(
    path: Path, manifest: DatasetManifest, raw_references: Iterable[RawEventReference],
) -> List[EvaluationLabel]:
    """Generator labels: source_event_id,incident_id,kind (one row per attack row)."""
    to_event: Dict[str, Optional[str]] = {r.source_event_id: r.event_id for r in raw_references}
    labels: List[EvaluationLabel] = []
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            labels.append(EvaluationLabel(
                dataset_id=manifest.dataset_id, label_source="generator", label=f"attack:{row['kind']}",
                event_id=to_event.get(row["source_event_id"]),
                match_key={"source_event_id": row["source_event_id"], "incident_id": row["incident_id"]},
            ))
    return labels


def load_dataset_labels(
    manifest: DatasetManifest, events: List[NormalizedEvent], raw_references: List[RawEventReference],
) -> List[EvaluationLabel]:
    labels: List[EvaluationLabel] = []
    for protected in manifest.protected_paths:
        root = manifest.resolve(protected)
        redteam = root / "redteam.txt"
        scenario = root / "scenario.json"
        label_csv = root / "labels.csv"
        if redteam.exists():
            labels += load_lanl_redteam(redteam, manifest, events)
        if scenario.exists():
            labels += load_scenario_labels(scenario, manifest, raw_references)
        if label_csv.exists():
            labels += load_label_csv(label_csv, manifest, raw_references)
    return labels


def attack_events(labels: Iterable[EvaluationLabel]) -> Dict[str, str]:
    """
    event_id -> incident/campaign key for every attack-labelled event, across label sources.
    LANL red-team rows carry no incident ID; they are keyed 'redteam' and grouped into
    campaigns later by time (see splits.campaigns_from_attacks).
    """
    out: Dict[str, str] = {}
    for label in labels:
        if label.event_id is None:
            continue
        if label.label_source == "lanl_redteam":
            out[label.event_id] = "redteam"
        elif label.label.startswith("attack"):
            out[label.event_id] = label.match_key.get("incident_id") or label.label_source
    return out
