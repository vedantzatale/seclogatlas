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
from typing import Callable, Dict, Iterable, List, Optional, Tuple, Union

from seclog_atlas.contracts import EvaluationLabel, NormalizedEvent, RawEventReference, SourceType
from seclog_atlas.ingestion.manifest import DatasetManifest


RedteamKey = Tuple[str, str, str, str]                  # (raw time, user, source computer, destination computer)
RedteamLookup = Callable[[RedteamKey], List[str]]       # key -> matching auth event IDs (e.g. an indexed SQL query)


def load_lanl_redteam(path: Path, manifest: DatasetManifest, events: Optional[Iterable[NormalizedEvent]] = None,
                      lookup: Optional[RedteamLookup] = None) -> List[EvaluationLabel]:
    """
    Read the (small) red-team file, then match each row either with `lookup`
    (indexed, for large stores) or with one streaming pass over `events`.
    """
    rows: List[RedteamKey] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            time_raw, user, src, dst = (part.strip() for part in line.split(","))
            rows.append((time_raw, user, src, dst))
    wanted = set(rows)
    index: Dict[RedteamKey, List[str]] = defaultdict(list)
    if lookup is not None:
        for key in sorted(wanted):
            index[key] = list(lookup(key))
    else:
        for event in events or ():
            if event.source_type == SourceType.AUTH:
                key = (event.event_time_raw, event.user_id or "", event.src_host_id or "", event.dst_host_id or "")
                if key in wanted:
                    index[key].append(event.event_id)

    labels: List[EvaluationLabel] = []
    for time_raw, user, src, dst in rows:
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
    wanted = {sid for step in scenario["expected_steps"] for sid in step["source_event_ids"]}
    wanted |= set(scenario.get("benign_alternative", {}).get("source_event_ids", []))
    to_event = _event_ids_for(wanted, raw_references)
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
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    to_event = _event_ids_for({row["source_event_id"] for row in rows}, raw_references)
    return [
        EvaluationLabel(
            dataset_id=manifest.dataset_id, label_source="generator", label=f"attack:{row['kind']}",
            event_id=to_event.get(row["source_event_id"]),
            match_key={"source_event_id": row["source_event_id"], "incident_id": row["incident_id"]},
        )
        for row in rows
    ]


def _event_ids_for(wanted: set, raw_references: Iterable[RawEventReference]) -> Dict[str, Optional[str]]:
    """One streaming pass over raw references, keeping only the rows a label names."""
    return {r.source_event_id: r.event_id for r in raw_references if r.source_event_id in wanted}


EventSource = Union[Iterable[NormalizedEvent], Callable[[], Iterable[NormalizedEvent]]]
RefSource = Union[Iterable[RawEventReference], Callable[[], Iterable[RawEventReference]]]


def load_dataset_labels(
    manifest: DatasetManifest, events: EventSource, raw_references: RefSource,
    redteam_lookup: Optional[RedteamLookup] = None,
) -> List[EvaluationLabel]:
    """
    `events` and `raw_references` are lists, or zero-argument callables returning a
    fresh iterator (e.g. EventStore.iter_events) so large datasets are streamed and
    can be read more than once. `redteam_lookup` replaces the event pass for LANL
    red-team matching (see storage.EventStore.redteam_lookup).
    """
    def fresh(source):
        return source() if callable(source) else source

    labels: List[EvaluationLabel] = []
    for protected in manifest.protected_paths:
        root = manifest.resolve(protected)
        redteam = root / "redteam.txt"
        scenario = root / "scenario.json"
        label_csv = root / "labels.csv"
        if redteam.exists():
            if redteam_lookup is not None:
                labels += load_lanl_redteam(redteam, manifest, lookup=redteam_lookup)
            else:
                labels += load_lanl_redteam(redteam, manifest, fresh(events))
        if scenario.exists():
            labels += load_scenario_labels(scenario, manifest, fresh(raw_references))
        if label_csv.exists():
            labels += load_label_csv(label_csv, manifest, fresh(raw_references))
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
