"""
Which test events are scored, and per-source metrics (shared by the in-memory and streamed harnesses).

The evaluation population is every security-relevant test event on every source:
authentication decisions (LogOff excluded by config), process starts, network flows
and DNS lookups. Process ends are lifecycle records, not decisions, and are left out.

Metrics are reported over the whole population and per source. On LANL only
authentication events carry red-team labels, so its per-source "auth" metrics are
the comparable headline and other sources report alert volume (all unlabelled).
"""

from __future__ import annotations

from typing import Collection, Dict, Mapping, Sequence

import numpy as np

from seclog_atlas.contracts import NormalizedEvent, SourceType
from seclog_atlas.evaluation.metrics import binary_metrics

POPULATION_DESCRIPTION = ("test-split events on all sources: authentication decisions (LogOff excluded), "
                          "process starts, network flows and DNS lookups")
SOURCE_ORDER = tuple(s.value for s in SourceType)
SOURCE_CODE = {s: i for i, s in enumerate(SourceType)}


def in_population(event: NormalizedEvent, excluded_auth_actions: Collection[str]) -> bool:
    if event.source_type == SourceType.AUTH:
        return event.event_action not in excluded_auth_actions
    if event.source_type == SourceType.PROCESS:
        return event.event_action == "process_start"
    return True


def metrics_by_source(y: Sequence[int], sources: Sequence[int], predictions: Mapping[str, Sequence[int]],
                      scores: Mapping[str, Sequence[float]]) -> Dict[str, Dict[str, Dict]]:
    """{source: {baseline: binary_metrics}} for every source present in the population."""
    y = np.asarray(y)
    src = np.asarray(sources)
    out: Dict[str, Dict[str, Dict]] = {}
    for code, source in enumerate(SourceType):
        mask = src == code
        if not mask.any():
            continue
        out[source.value] = {name: binary_metrics(y[mask], np.asarray(predictions[name])[mask],
                                                  np.asarray(scores[name])[mask])
                             for name in predictions}
    return out


def population_counts(y: Sequence[int], sources: Sequence[int]) -> Dict[str, Dict[str, int]]:
    y = np.asarray(y)
    src = np.asarray(sources)
    return {s.value: {"rows": int((src == c).sum()), "positives": int(y[src == c].sum())}
            for c, s in enumerate(SourceType) if (src == c).any()}
