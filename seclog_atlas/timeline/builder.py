"""
Timeline reconstruction (Milestone 8; brief: timeline reconstruction).

Two views, both chronological and cross-source:
- case timeline: every event cited by the case's detections (EVIDENCE), plus the
  surrounding activity of the case's entities within +/- context_seconds of each
  piece of evidence (CONTEXT);
- entity timeline: everything one user or host did in a time window, with the
  events any detection cited marked as EVIDENCE.

Every entry carries its raw references (file, line, SHA-256 of the line), so a
timeline can be checked against the original logs (see provenance.py).

Evidence is never dropped. Context is capped (per entity and in total, keeping the
entries closest to evidence) so a busy server cannot make a timeline unreadable or
slow on a 100 M-event store; `truncated` says when that happened.

Stages are indicative, by detector (MITRE ATT&CK tactic names): they help an
analyst read the order of an attack, they are not a classification.
"""

from __future__ import annotations

import bisect
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from seclog_atlas.contracts import (
    AlertCase,
    DetectionSignal,
    NormalizedEvent,
    SignalCategory,
    SourceType,
    TimeWindow,
    Timeline,
    TimelineEntry,
    TimelinePhase,
    TimelineRole,
    make_timeline_id,
)

TIMELINE_VERSION = "m8-timeline-1.0.0"

# Kill-chain order (see stage_of for how an event cited by several detectors is staged).
STAGES = ("discovery", "credential_access", "lateral_movement", "execution", "exfiltration", "unusual_network")
DETECTOR_STAGE = {
    "R012": "discovery", "iforest_dns": "discovery",
    "R001": "credential_access", "R002": "credential_access", "R008": "credential_access",
    "R003": "lateral_movement", "R004": "lateral_movement", "R005": "lateral_movement",
    "R010": "lateral_movement", "iforest": "lateral_movement",
    "R009": "execution", "iforest_process": "execution",
    "R011": "exfiltration",
    "iforest_netflow": "unusual_network",
}
_SOURCE_ORDER = {s: i for i, s in enumerate(SourceType)}


@dataclass(frozen=True)
class TimelineConfig:
    """Presentation limits. Kept out of the detection config: they never change a detection."""
    context_seconds: int = 900            # context fetched within +/- 15 min of each evidence event
    max_context_per_entity: int = 200
    max_context_total: int = 1000
    max_entity_events: int = 5000         # entity timelines
    raw_references: bool = True

    @property
    def config_hash(self) -> str:
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def stage_of(detectors: Iterable[str]) -> Optional[str]:
    """
    Rules say more precisely what happened than anomaly models, so they decide when
    present; among several, the earliest stage wins (failed logons cited by both the
    failure rule and the multi-host rule are credential access, not lateral movement).
    """
    detectors = [d for d in detectors if d in DETECTOR_STAGE]
    rules = [d for d in detectors if not d.startswith("iforest")]
    stages = [DETECTOR_STAGE[d] for d in (rules or detectors)]
    return min(stages, key=STAGES.index) if stages else None


def summarize(e: NormalizedEvent) -> str:
    """One human-readable line per event."""
    if e.source_type == SourceType.AUTH:
        text = f"{e.user_id or '?'} {e.event_action} {e.src_host_id or '?'} -> {e.dst_host_id or '?'}"
        if e.target_user_id and e.target_user_id != e.user_id:
            text += f" as {e.target_user_id}"
        text += f" ({e.outcome.value})"
    elif e.source_type == SourceType.PROCESS:
        text = f"{e.user_id or '?'} {e.event_action} {e.process_name or '?'} on {e.host_id or '?'}"
    elif e.source_type == SourceType.NETFLOW:
        size = e.raw_attributes.get("byte_count")
        text = f"flow {e.src_host_id or '?'} -> {e.dst_host_id or '?'}:{e.dst_port or '?'}"
        if size is not None:
            text += f" {_bytes(size)}"
    elif e.source_type == SourceType.DNS:
        text = f"{e.src_host_id or e.host_id or '?'} resolved {e.dns_query or e.dst_host_id or '?'}"
    else:
        text = f"{e.event_action} on {e.host_id or '?'}"
    return text + (f" x{e.multiplicity}" if e.multiplicity > 1 else "")


def _bytes(n) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} GB"


def _order_key(e: NormalizedEvent):
    tail = e.source_event_id.rsplit(":", 1)[-1]
    return (e.event_time, _SOURCE_ORDER[e.source_type], int(tail) if tail.isdigit() else 0, e.event_id)


def entities_of(e: NormalizedEvent) -> List[str]:
    hosts = {h for h in (e.host_id, e.src_host_id, e.dst_host_id) if h}
    users = {u for u in (e.user_id, e.target_user_id) if u}
    return sorted(f"host:{h}" for h in hosts) + sorted(f"user:{u}" for u in users)


# ---- builders ---------------------------------------------------------------------------

def build_case_timeline(case: AlertCase, signals: Mapping[str, DetectionSignal], store,
                        config: TimelineConfig = TimelineConfig(), dataset_id: Optional[str] = None,
                        built_at: Optional[datetime] = None) -> Timeline:
    """Evidence of the case plus nearby activity of its entities, in time order."""
    missing = [sid for sid in case.signal_ids if sid not in signals]
    if missing:
        raise KeyError(f"signals not provided for case {case.case_id}: {missing[:3]}")
    case_signals = [signals[sid] for sid in case.signal_ids]
    notes: List[str] = []

    evidence = store.get_events(case.event_ids)
    if len(evidence) < len(set(case.event_ids)):
        notes.append(f"{len(set(case.event_ids)) - len(evidence)} cited event(s) are not in this store")
    evidence_ids = {e.event_id for e in evidence}

    pad = timedelta(seconds=config.context_seconds)
    intervals = _merge_intervals(sorted((e.event_time - pad, e.event_time + pad) for e in evidence))
    context: Dict[str, NormalizedEvent] = {}
    truncated = False
    for key in case.entity_keys:
        budget = config.max_context_per_entity
        for start, end in intervals:
            if budget <= 0:
                truncated = True
                break
            found, cut = store.entity_events(dataset_id, key, TimeWindow(start=start, end=end), budget)
            truncated |= cut
            fresh = [e for e in found if e.event_id not in evidence_ids]
            for e in fresh:
                context.setdefault(e.event_id, e)
            budget -= len(fresh)
    kept = list(context.values())
    if len(kept) > config.max_context_total:
        truncated = True
        times = sorted(e.event_time for e in evidence)
        kept = sorted(kept, key=lambda e: (_distance(e.event_time, times), _order_key(e)))[:config.max_context_total]
    if truncated:
        notes.append(f"context capped at {config.max_context_per_entity} per entity / {config.max_context_total} "
                     f"in total (closest to evidence kept); evidence is complete")
    if not case.entity_keys:
        notes.append("the case has no linking entities (hubs only); no context fetched")

    window = TimeWindow(start=min([case.window.start] + [s for s, _ in intervals]),
                        end=max([case.window.end] + [e for _, e in intervals]))
    return _assemble(f"case:{case.case_id}", dataset_id, window, evidence, kept, case_signals, store, config,
                     truncated, notes, built_at)


def build_entity_timeline(entity_key: str, window: TimeWindow, store, signals: Iterable[DetectionSignal] = (),
                          config: TimelineConfig = TimelineConfig(), dataset_id: Optional[str] = None,
                          built_at: Optional[datetime] = None) -> Timeline:
    """Everything the entity did in the window; events cited by any given signal are evidence."""
    events, truncated = store.entity_events(dataset_id, entity_key, window, config.max_entity_events)
    ids = {e.event_id for e in events}
    relevant = [s for s in signals if s.category == SignalCategory.SECURITY and ids.intersection(s.event_ids)]
    cited = {e for s in relevant for e in s.event_ids}
    notes = [f"the earliest {config.max_entity_events} events are shown; narrow the window to see more"] \
        if truncated else []
    return _assemble(entity_key, dataset_id, window, [e for e in events if e.event_id in cited],
                     [e for e in events if e.event_id not in cited], relevant, store, config, truncated, notes,
                     built_at)


def _assemble(subject, dataset_id, window, evidence, context, signals, store, config, truncated, notes,
              built_at) -> Timeline:
    cites: Dict[str, List[DetectionSignal]] = {}
    for s in sorted(signals, key=lambda s: s.signal_id):
        for e in s.event_ids:
            cites.setdefault(e, []).append(s)
    tagged = [(e, True) for e in evidence] + [(e, False) for e in context]
    entries: List[TimelineEntry] = []
    for e, is_evidence in sorted(tagged, key=lambda pair: _order_key(pair[0])):
        if is_evidence:
            by = cites.get(e.event_id, [])
            detectors = tuple(sorted({s.detector_id for s in by}))
            entries.append(_entry(e, TimelineRole.EVIDENCE, tuple(s.signal_id for s in by), detectors,
                                  stage_of(detectors), store, config))
        else:
            entries.append(_entry(e, TimelineRole.CONTEXT, (), (), None, store, config))
    n_evidence = len(evidence)
    return Timeline(
        timeline_id=make_timeline_id(subject, window, config.config_hash), subject=subject, dataset_id=dataset_id,
        window=window, entries=tuple(entries), phases=tuple(_phases(entries)), evidence_count=n_evidence,
        context_count=len(entries) - n_evidence, truncated=truncated, notes=tuple(notes),
        builder_version=TIMELINE_VERSION, config_hash=config.config_hash, built_at=built_at,
    )


def _entry(e: NormalizedEvent, role, signal_ids, detectors, stage, store, config) -> TimelineEntry:
    refs = tuple(store.raw_references_for(e.event_id)) if config.raw_references else ()
    return TimelineEntry(
        event_id=e.event_id, event_time=e.event_time, source_type=e.source_type, event_action=e.event_action,
        outcome=e.outcome, user_id=e.user_id, target_user_id=e.target_user_id, host_id=e.host_id,
        src_host_id=e.src_host_id, dst_host_id=e.dst_host_id, multiplicity=e.multiplicity, summary=summarize(e),
        role=role, signal_ids=signal_ids, detectors=detectors, stage=stage, raw_references=refs,
    )


def _phases(entries: Sequence[TimelineEntry]) -> List[TimelinePhase]:
    """One phase per stage: first to last evidence of that stage, ordered by first appearance."""
    by_stage: Dict[str, List[TimelineEntry]] = {}
    for x in entries:
        if x.role == TimelineRole.EVIDENCE and x.stage is not None:
            by_stage.setdefault(x.stage, []).append(x)
    phases = [TimelinePhase(stage=stage, window=TimeWindow(start=run[0].event_time, end=run[-1].event_time),
                            detectors=tuple(sorted({d for x in run for d in x.detectors})),
                            entities=tuple(sorted({k for x in run for k in entities_of(x)})),
                            evidence_count=len(run))
              for stage, run in by_stage.items()]
    return sorted(phases, key=lambda p: (p.window.start, STAGES.index(p.stage)))


def _merge_intervals(intervals: Sequence[Tuple[datetime, datetime]]) -> List[Tuple[datetime, datetime]]:
    merged: List[List[datetime]] = []
    for start, end in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def _distance(t: datetime, sorted_times: Sequence[datetime]) -> float:
    i = bisect.bisect_left(sorted_times, t)
    near = [sorted_times[j] for j in (i - 1, i) if 0 <= j < len(sorted_times)]
    return min(abs((t - n).total_seconds()) for n in near) if near else 0.0


def render_text(timeline: Timeline, max_context: Optional[int] = None) -> str:
    """Plain-text rendering for the CLI and reports."""
    lines = [f"Timeline {timeline.subject}  {timeline.window.start:%Y-%m-%d %H:%M:%S} -> "
             f"{timeline.window.end:%Y-%m-%d %H:%M:%S} UTC",
             f"{timeline.evidence_count} evidence, {timeline.context_count} context entries"
             + (" (context truncated)" if timeline.truncated else "")]
    if timeline.phases:
        lines.append("Phases (by first appearance):")
        lines += [f"  {p.stage:<18} {p.window.start:%Y-%m-%d %H:%M:%S} .. {p.window.end:%H:%M:%S}  "
                  f"{p.evidence_count:>3} event(s)  {', '.join(p.detectors)}" for p in timeline.phases]
    lines += [f"note: {n}" for n in timeline.notes]
    shown_context = 0
    for x in timeline.entries:
        if x.role == TimelineRole.CONTEXT:
            shown_context += 1
            if max_context is not None and shown_context > max_context:
                continue
        mark = "!" if x.role == TimelineRole.EVIDENCE else " "
        ref = x.raw_references[0] if x.raw_references else None
        where = f"{ref.file_path}:{ref.line_number}" if ref else ""
        flag = f" [{','.join(x.detectors)}; {x.stage}]" if x.detectors else ""
        lines.append(f"{mark} {x.event_time:%Y-%m-%d %H:%M:%S} {x.source_type.value:<8} {x.summary}{flag}  {where}")
    if max_context is not None and shown_context > max_context:
        lines.append(f"  ... {shown_context - max_context} more context entries")
    return "\n".join(lines)


__all__ = ["DETECTOR_STAGE", "STAGES", "TIMELINE_VERSION", "TimelineConfig", "build_case_timeline",
           "build_entity_timeline", "entities_of", "render_text", "stage_of", "summarize"]
