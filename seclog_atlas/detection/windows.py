"""Sliding time windows and alert episodes shared by rules and features."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Hashable, Iterator, List, Tuple

from seclog_atlas.contracts import NormalizedEvent


@dataclass
class _Item:
    t: float
    weight: int
    event: NormalizedEvent
    tags: Dict[str, Any]


class SlidingWindow:
    """
    Items with time in (now - span, now]. Keeps weighted totals and per-tag
    distinct counters up to date incrementally, so each step is O(evictions).
    """

    def __init__(self, span_seconds: float, tracked: Tuple[str, ...] = ()):
        self.span = float(span_seconds)
        self.items: Deque[_Item] = deque()
        self.total = 0
        self.weights: Counter = Counter()      # tag "flag" weights, e.g. failures
        self.distinct: Dict[str, Counter] = {name: Counter() for name in tracked}

    def evict(self, now: float) -> None:
        cutoff = now - self.span
        while self.items and self.items[0].t <= cutoff:
            item = self.items.popleft()
            self.total -= item.weight
            for name, value in item.tags.items():
                if name in self.distinct:
                    if value is not None:
                        self.distinct[name][value] -= 1
                        if self.distinct[name][value] <= 0:
                            del self.distinct[name][value]
                elif value:
                    self.weights[name] -= item.weight

    def add(self, t: float, event: NormalizedEvent, weight: int = 1, **tags: Any) -> None:
        self.items.append(_Item(t, weight, event, tags))
        self.total += weight
        for name, value in tags.items():
            if name in self.distinct:
                if value is not None:
                    self.distinct[name][value] += 1
            elif value:
                self.weights[name] += weight

    def count_distinct(self, name: str) -> int:
        return len(self.distinct[name])

    def events(self) -> List[NormalizedEvent]:
        return [item.event for item in self.items]

    def first_event_per(self, name: str) -> List[NormalizedEvent]:
        seen: Dict[Any, NormalizedEvent] = {}
        for item in self.items:
            value = item.tags.get(name)
            if value is not None and value not in seen:
                seen[value] = item.event
        return list(seen.values())

    def __iter__(self) -> Iterator[_Item]:
        return iter(self.items)


@dataclass
class Episodes:
    """
    One alert per burst: a key stays 'active' while new matching activity keeps
    arriving within `span` seconds of the previous one.
    """
    span: float
    _until: Dict[Hashable, float] = field(default_factory=dict)

    def active(self, key: Hashable, now: float) -> bool:
        until = self._until.get(key)
        if until is not None and now <= until:
            self._until[key] = now + self.span
            return True
        self._until.pop(key, None)
        return False

    def start(self, key: Hashable, now: float) -> None:
        self._until[key] = now + self.span


def ts(event: NormalizedEvent) -> float:
    return event.event_time.timestamp()


def windows_by_key(span: float, tracked: Tuple[str, ...] = ()) -> Dict[Hashable, SlidingWindow]:
    class _Factory(dict):
        def __missing__(self, key):
            value = self[key] = SlidingWindow(span, tracked)
            return value
    return _Factory()
