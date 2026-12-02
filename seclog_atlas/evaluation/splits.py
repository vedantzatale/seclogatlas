"""
Chronological, campaign-aware train/validation/test split (NFR-02, DG-02).

Boundaries start at the event-count quantiles for the requested fractions
(default 50/20/30). A boundary that falls inside an attack campaign is moved to
the campaign's nearer edge, so no campaign spans two splits. Events at the same
timestamp always land in the same split. Every adjustment is recorded.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Mapping, Sequence, Set, Tuple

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


def chronological_campaign_split(
    events: Sequence[NormalizedEvent], attacks: Mapping[str, str],
    fractions: Tuple[float, float, float] = (0.5, 0.2, 0.3),
) -> Split:
    if len(fractions) != 3 or abs(sum(fractions) - 1.0) > 1e-9 or min(fractions) <= 0:
        raise ValueError(f"fractions must be three positive numbers summing to 1, got {fractions}")
    ordered = sorted(events, key=lambda e: (e.event_time, e.event_id))
    if len(ordered) < 3:
        raise ValueError("Need at least 3 events to split")
    times = {e.event_id: e.event_time for e in ordered}
    campaigns = campaigns_from_attacks(attacks, times)

    boundaries: List[Dict] = []
    cuts: List[datetime] = []
    cumulative = 0.0
    for name, fraction in zip(("train|validation", "validation|test"), fractions[:2]):
        cumulative += fraction
        nominal = ordered[min(len(ordered) - 1, round(len(ordered) * cumulative))].event_time
        cut, moves = _clear_of_campaigns(nominal, campaigns, ordered)
        boundaries.append({"boundary": name, "nominal": nominal.isoformat(), "final": cut.isoformat(),
                           "moved_because_of": moves})
        cuts.append(cut)
    if not cuts[0] < cuts[1]:
        raise ValueError(f"Campaign adjustment collapsed the validation split: {boundaries}")

    assignment = {e.event_id: ("train" if e.event_time < cuts[0] else
                               "validation" if e.event_time < cuts[1] else "test") for e in ordered}
    split = Split(assignment=assignment, boundaries=boundaries)
    for c in campaigns:
        names = {"train" if c.start < cuts[0] else "validation" if c.start < cuts[1] else "test",
                 "train" if c.end < cuts[0] else "validation" if c.end < cuts[1] else "test"}
        if len(names) != 1:
            raise AssertionError(f"campaign {c.key} still spans {names}")  # unreachable by construction
        split.campaigns[c.key] = {"split": names.pop(), "start": c.start.isoformat(), "end": c.end.isoformat(),
                                  "events": c.events}
    for name in SPLITS:
        if not split.ids(name):
            raise ValueError(f"The {name} split is empty after campaign adjustment: {boundaries}")
    return split


def _clear_of_campaigns(cut: datetime, campaigns: List[Campaign], ordered: List[NormalizedEvent]
                        ) -> Tuple[datetime, List[str]]:
    """Move `cut` (events with time < cut go earlier) until no campaign straddles it."""
    moves: List[str] = []
    for _ in range(len(campaigns) + 1):
        straddling = [c for c in campaigns if c.start < cut <= c.end]
        if not straddling:
            return cut, moves
        c = straddling[0]
        before = sum(1 for e in ordered if c.start <= e.event_time < cut)
        after = sum(1 for e in ordered if cut <= e.event_time <= c.end)
        # Move the cut to whichever campaign edge displaces fewer events.
        cut = c.start if before <= after else c.end + _EPS
        moves.append(c.key)
    raise ValueError("Could not place a split boundary outside all campaigns")
