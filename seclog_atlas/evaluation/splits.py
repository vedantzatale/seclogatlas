"""
Chronological, campaign-aware train/validation/test split (NFR-02, DG-02).

Boundaries start at the event-count quantiles for the requested fractions
(default 50/20/30). A boundary that falls inside an attack campaign is moved to
the campaign's nearer edge, so no campaign spans two splits. Events at the same
timestamp always land in the same split. Every adjustment is recorded.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Mapping, Protocol, Sequence, Set, Tuple

from seclog_atlas.contracts import NormalizedEvent

SPLITS = ("train", "validation", "test")
_EPS = timedelta(microseconds=1)


@dataclass
class Campaign:
    key: str
    start: datetime
    end: datetime
    events: int


@dataclass
class Split:
    assignment: Dict[str, str]                     # event_id -> split name
    boundaries: List[Dict] = field(default_factory=list)
    campaigns: Dict[str, Dict] = field(default_factory=dict)

    def ids(self, name: str) -> Set[str]:
        return {e for e, s in self.assignment.items() if s == name}

    def counts(self) -> Dict[str, int]:
        return {name: sum(1 for s in self.assignment.values() if s == name) for name in SPLITS}

    def to_dict(self) -> Dict:
        return {"counts": self.counts(), "boundaries": self.boundaries, "campaigns": self.campaigns}


def campaigns_from_attacks(
    attacks: Mapping[str, str], times: Mapping[str, datetime], gap_seconds: float = 3600,
) -> List[Campaign]:
    """Explicit incident keys are campaigns; unkeyed LANL red-team events are clustered by time gap."""
    by_key: Dict[str, List[datetime]] = defaultdict(list)
    for event_id, key in attacks.items():
        if event_id in times:
            by_key[key].append(times[event_id])
    campaigns: List[Campaign] = []
    for key, stamps in sorted(by_key.items()):
        stamps.sort()
        if key != "redteam":
            campaigns.append(Campaign(key, stamps[0], stamps[-1], len(stamps)))
            continue
        cluster = [stamps[0]]
        for t in stamps[1:]:
            if (t - cluster[-1]).total_seconds() > gap_seconds:
                campaigns.append(Campaign(f"redteam#{len(campaigns) + 1}", cluster[0], cluster[-1], len(cluster)))
                cluster = []
            cluster.append(t)
        campaigns.append(Campaign(f"redteam#{len(campaigns) + 1}", cluster[0], cluster[-1], len(cluster)))
    return campaigns


class Timeline(Protocol):
    """Read-only view of event times, so cuts can be computed in memory or in SQL."""
    def __len__(self) -> int: ...
    def time_at(self, k: int) -> datetime: ...                        # k-th time in sorted order
    def count_range(self, start: datetime, end: datetime, end_inclusive: bool) -> int: ...


class ListTimeline:
    def __init__(self, times: Sequence[datetime]):
        self.times = sorted(times)

    def __len__(self) -> int:
        return len(self.times)

    def time_at(self, k: int) -> datetime:
        return self.times[k]

    def count_range(self, start: datetime, end: datetime, end_inclusive: bool) -> int:
        hi = bisect_right(self.times, end) if end_inclusive else bisect_left(self.times, end)
        return max(0, hi - bisect_left(self.times, start))


@dataclass
class TimeCuts:
    """A split expressed as two times: train < cuts[0] <= validation < cuts[1] <= test."""
    cuts: Tuple[datetime, datetime]
    boundaries: List[Dict]
    campaigns: Dict[str, Dict]
    counts: Dict[str, int]

    def name_for(self, moment: datetime) -> str:
        return "train" if moment < self.cuts[0] else "validation" if moment < self.cuts[1] else "test"

    def to_dict(self) -> Dict:
        return {"counts": self.counts, "boundaries": self.boundaries, "campaigns": self.campaigns}


def campaign_time_cuts(
    timeline: Timeline, campaigns: List[Campaign], fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3),
) -> TimeCuts:
    if len(fractions) != 3 or abs(sum(fractions) - 1.0) > 1e-9 or min(fractions) <= 0:
        raise ValueError(f"fractions must be three positive numbers summing to 1, got {fractions}")
    n = len(timeline)
    if n < 3:
        raise ValueError("Need at least 3 events to split")

    boundaries: List[Dict] = []
    cuts: List[datetime] = []
    cumulative = 0.0
    for name, fraction in zip(("train|validation", "validation|test"), fractions[:2]):
        cumulative += fraction
        nominal = timeline.time_at(min(n - 1, round(n * cumulative)))
        cut, moves = _clear_of_campaigns(nominal, campaigns, timeline)
        boundaries.append({"boundary": name, "nominal": nominal.isoformat(), "final": cut.isoformat(),
                           "moved_because_of": moves})
        cuts.append(cut)
    if not cuts[0] < cuts[1]:
        raise ValueError(f"Campaign adjustment collapsed the validation split: {boundaries}")

    first = timeline.time_at(0)
    train = timeline.count_range(first, cuts[0], end_inclusive=False)
    validation = timeline.count_range(cuts[0], cuts[1], end_inclusive=False)
    counts = {"train": train, "validation": validation, "test": n - train - validation}
    result = TimeCuts((cuts[0], cuts[1]), boundaries, {}, counts)
    for c in campaigns:
        names = {result.name_for(c.start), result.name_for(c.end)}
        if len(names) != 1:
            raise AssertionError(f"campaign {c.key} still spans {names}")  # unreachable by construction
        result.campaigns[c.key] = {"split": names.pop(), "start": c.start.isoformat(), "end": c.end.isoformat(),
                                   "events": c.events}
    for name in SPLITS:
        if not counts[name]:
            raise ValueError(f"The {name} split is empty after campaign adjustment: {boundaries}")
    return result


def chronological_campaign_split(
    events: Sequence[NormalizedEvent], attacks: Mapping[str, str],
    fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3),
) -> Split:
    times = {e.event_id: e.event_time for e in events}
    cuts = campaign_time_cuts(ListTimeline(list(times.values())), campaigns_from_attacks(attacks, times), fractions)
    assignment = {e.event_id: cuts.name_for(e.event_time)
                  for e in sorted(events, key=lambda e: (e.event_time, e.event_id))}
    return Split(assignment=assignment, boundaries=cuts.boundaries, campaigns=cuts.campaigns)


def _clear_of_campaigns(cut: datetime, campaigns: List[Campaign], timeline: Timeline
                        ) -> Tuple[datetime, List[str]]:
    """Move `cut` (events with time < cut go earlier) until no campaign straddles it."""
    moves: List[str] = []
    for _ in range(len(campaigns) + 1):
        straddling = [c for c in campaigns if c.start < cut <= c.end]
        if not straddling:
            return cut, moves
        c = straddling[0]
        before = timeline.count_range(c.start, cut, end_inclusive=False)
        after = timeline.count_range(cut, c.end, end_inclusive=True)
        # Move the cut to whichever campaign edge displaces fewer events.
        cut = c.start if before <= after else c.end + _EPS
        moves.append(c.key)
    raise ValueError("Could not place a split boundary outside all campaigns")
