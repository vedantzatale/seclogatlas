"""
Explainable detection rules R001-R008 (FR-10 to FR-13, CR-01).

| Rule | Logic (defaults in configs/detection.yaml)                                      | Category     |
|------|----------------------------------------------------------------------------------|--------------|
| R001 | >= 5 failures, same user and destination host, within 600 s                      | security     |
| R002 | success preceded by >= 3 consecutive failures (same user/dest) within 1800 s     | security     |
| R003 | success to a host the user never used, once the user has >= 20 events of history | security     |
| R004 | user events in 600 s >= max(30, ceil(2.0 x user's training maximum))             | security     |
| R005 | distinct hosts in 1800 s >= max(4, ceil(1.5 x user's training maximum))          | security     |
| R006 | >= 30% of >= 10 events in a source-hour have parse quality < 0.7 or missing core | data quality |
| R007 | a source is silent for more than 3600 s                                          | data quality |
| R008 | one source host fails against >= 5 distinct accounts within 1800 s (spray)        | security     |
| R009 | rare process on a host (process telemetry; see host_rules.py)                     | security     |
| R010 | administrative-port connection to a never-contacted host (flows)                  | security     |
| R011 | large transfer to newly contacted destinations (flows)                            | security     |
| R012 | burst of never-before-resolved DNS names (DNS)                                    | security     |

A rule match is a signal for review, not proof of compromise. All counts use
event multiplicity (collapsed duplicate rows). Rules that compare with "normal"
use a baseline fitted on training data only, then extend history online with
events already seen (never future ones).

Every rule is a stateful engine fed one event at a time in chronological order
(`RuleBaselineFitter`, `AuthRuleEngine`, `QualityRule`, `GapRule`). The list
functions below drive the same engines, so in-memory and streamed detection
(seclog_atlas.evaluation.streaming) give identical signals. State is bounded by
the longest rule window plus per-entity summaries, never by dataset length.
"""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Sequence, Set

from seclog_atlas.contracts import DetectionSignal, DetectorType, NormalizedEvent, SignalCategory, SourceType
from seclog_atlas.detection.auth import auth_decisions, chronological, is_failure, is_success, missing_core_fields, parse_quality
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.host_rules import HostBaseline, HostBaselineFitter, HostRuleEngine
from seclog_atlas.detection.peers import fit_peer_groups
from seclog_atlas.detection.signals import build_signal, sort_signals
from seclog_atlas.detection.windows import Episodes, ts, windows_by_key

RULES_VERSION = "m7-rules-1.3.0"


@dataclass
class RuleBaseline:
    """Per-user and per-host behaviour and per-source arrival gaps learned from the training split only."""
    config_hash: str
    trained_events: int = 0
    user_event_counts: Dict[str, int] = field(default_factory=dict)
    user_hosts: Dict[str, Set[str]] = field(default_factory=dict)
    user_max_events_window: Dict[str, int] = field(default_factory=dict)
    user_max_hosts_window: Dict[str, int] = field(default_factory=dict)
    source_max_gap_seconds: Dict[str, float] = field(default_factory=dict)
    hosts: HostBaseline = field(default_factory=HostBaseline)
    peer_groups: Dict[str, int] = field(default_factory=dict)      # user -> cluster of similar access
    known_hosts: Set[str] = field(default_factory=set)             # every host named by any training event
    version: str = RULES_VERSION

    def to_json(self) -> str:
        return json.dumps({
            "version": self.version, "config_hash": self.config_hash, "trained_events": self.trained_events,
            "user_event_counts": self.user_event_counts,
            "user_hosts": {u: sorted(h) for u, h in sorted(self.user_hosts.items())},
            "user_max_events_window": self.user_max_events_window,
            "user_max_hosts_window": self.user_max_hosts_window,
            "source_max_gap_seconds": self.source_max_gap_seconds,
            "hosts": self.hosts.to_dict(),
            "peer_groups": self.peer_groups,
            "known_hosts": sorted(self.known_hosts),
        }, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "RuleBaseline":
        data = json.loads(text)
        if data.get("version") != RULES_VERSION:
            raise ValueError(f"Rule baseline version {data.get('version')} != {RULES_VERSION}; refit it")
        return cls(
            version=data["version"], config_hash=data["config_hash"], trained_events=data["trained_events"],
            user_event_counts=data["user_event_counts"],
            user_hosts={u: set(h) for u, h in data["user_hosts"].items()},
            user_max_events_window=data["user_max_events_window"],
            user_max_hosts_window=data["user_max_hosts_window"],
            source_max_gap_seconds=data["source_max_gap_seconds"],
            hosts=HostBaseline.from_dict(data["hosts"]),
            peer_groups=data["peer_groups"],
            known_hosts=set(data["known_hosts"]),
        )


class RuleBaselineFitter:
    """Feed ALL training events in chronological order, then call result()."""

    def __init__(self, config: DetectionConfig):
        self.baseline = RuleBaseline(config_hash=config.config_hash)
        self._excluded = set(config.auth.exclude_actions)
        self._events_window = windows_by_key(config.rules.R004.window_seconds)
        self._hosts_window = windows_by_key(config.rules.R005.window_seconds, tracked=("dst",))
        self._counts: Counter = Counter()
        self._last_seen: Dict[str, float] = {}
        self._daily_max_gap: Dict[str, Dict[int, float]] = defaultdict(dict)
        self._hosts = HostBaselineFitter(config)
        self._peer_clusters = config.features.peer_groups
        self._seed = config.anomaly.random_state

    def add(self, event: NormalizedEvent) -> None:
        now = ts(event)
        self._hosts.add(event)
        known = self.baseline.known_hosts
        for host in (event.host_id, event.src_host_id, event.dst_host_id):   # LANL DNS resolves computer names
            if host is not None:
                known.add(host)
        source = event.source_type.value
        previous = self._last_seen.get(source)
        if previous is not None:
            day = int(now // 86_400)
            daily = self._daily_max_gap[source]
            daily[day] = max(daily.get(day, 0.0), now - previous)
        self._last_seen[source] = now
        if event.source_type == SourceType.AUTH and event.event_action not in self._excluded:
            self._add_decision(event, now)

    def _add_decision(self, event: NormalizedEvent, now: float) -> None:
        user = event.user_id
        if user is None:
            return
        b = self.baseline
        self._counts[user] += event.multiplicity
        b.trained_events += event.multiplicity
        if is_success(event) and event.dst_host_id:
            b.user_hosts.setdefault(user, set()).add(event.dst_host_id)
        ew = self._events_window[user]
        ew.evict(now)
        ew.add(now, event, event.multiplicity)
        b.user_max_events_window[user] = max(b.user_max_events_window.get(user, 0), ew.total)
        hw = self._hosts_window[user]
        hw.evict(now)
        hw.add(now, event, event.multiplicity, dst=event.dst_host_id)
        b.user_max_hosts_window[user] = max(b.user_max_hosts_window.get(user, 0), hw.count_distinct("dst"))

    def result(self) -> RuleBaseline:
        self.baseline.user_event_counts = dict(self._counts)
        # Normal longest silence per source: the second-largest daily maximum when there are at
        # least 3 training days, so one outage in training does not become "normal".
        for source, daily in sorted(self._daily_max_gap.items()):
            values = sorted(daily.values(), reverse=True)
            self.baseline.source_max_gap_seconds[source] = values[1] if len(values) >= 3 else values[0]
        self.baseline.hosts = self._hosts.result()
        self.baseline.peer_groups = fit_peer_groups(self.baseline.user_hosts, self._peer_clusters, self._seed)
        return self.baseline


def fit_rule_baseline(train_events: Sequence[NormalizedEvent], config: DetectionConfig) -> RuleBaseline:
    fitter = RuleBaselineFitter(config)
    for event in chronological(train_events):
        fitter.add(event)
    return fitter.result()


def detect_rule_matches(
    events: Sequence[NormalizedEvent], baseline: RuleBaseline, config: DetectionConfig,
) -> List[DetectionSignal]:
    """Run R001-R012 over `events` (any order; processed chronologically)."""
    signals: List[DetectionSignal] = []
    engine = AuthRuleEngine(baseline, config)
    for event in chronological(auth_decisions(events, config)):
        signals += engine.process(event)
    ordered = chronological(events)
    hosts = HostRuleEngine(baseline.hosts, config)
    for event in ordered:
        signals += hosts.process(event)
    signals += hosts.finish()
    if config.rules.R006.enabled:
        rule = QualityRule(config)
        for event in ordered:
            signals += rule.process(event)
        signals += rule.finish()
    if config.rules.R007.enabled:
        gaps = GapRule(config, baseline)
        for event in ordered:
            signals += gaps.process(event)
    return sort_signals(signals)


class AuthRuleEngine:
    """R001-R005 and R008. Feed authentication decisions in chronological order."""

    def __init__(self, baseline: RuleBaseline, config: DetectionConfig):
        r = self.r = config.rules
        self.config = config
        self.baseline = baseline
        self.r001_fail = windows_by_key(r.R001.window_seconds)
        self.r001_ep = Episodes(r.R001.window_seconds)
        self.r002_pending: Dict[tuple, Deque[NormalizedEvent]] = defaultdict(deque)
        self.user_counts: Dict[str, int] = dict(baseline.user_event_counts)
        self.user_hosts: Dict[str, Set[str]] = {u: set(h) for u, h in baseline.user_hosts.items()}
        self.r004_win = windows_by_key(r.R004.window_seconds)
        self.r004_ep = Episodes(r.R004.window_seconds)
        self.r005_win = windows_by_key(r.R005.window_seconds, tracked=("dst",))
        self.r005_ep = Episodes(r.R005.window_seconds)
        self.r008_win = windows_by_key(r.R008.window_seconds, tracked=("user",))
        self.r008_ep = Episodes(r.R008.window_seconds)

    def _signal(self, rule_id: str, title: str, cited: List[NormalizedEvent], reason: str,
                features: dict) -> DetectionSignal:
        return build_signal(detector_type=DetectorType.RULE, detector_id=rule_id,
                            detector_version=self.config.version, config_hash=self.config.config_hash, title=title,
                            events=cited, severity=getattr(self.r, rule_id).severity, reason=reason,
                            matched_features=features)

    def process(self, event: NormalizedEvent) -> List[DetectionSignal]:
        r, baseline = self.r, self.baseline
        out: List[DetectionSignal] = []
        now = ts(event)
        user, dst, src, m = event.user_id, event.dst_host_id, event.src_host_id, event.multiplicity

        # R001 repeated failures
        if r.R001.enabled and user and dst and is_failure(event):
            key = (user, dst)
            win = self.r001_fail[key]
            win.evict(now)
            win.add(now, event, m)
            if not self.r001_ep.active(key, now) and win.total >= r.R001.min_failures:
                self.r001_ep.start(key, now)
                out.append(self._signal(
                    "R001", "Repeated authentication failures", win.events(),
                    f"{win.total} failed logons by {user} to {dst} within {r.R001.window_seconds}s "
                    f"(threshold {r.R001.min_failures}).",
                    {"failures": win.total, "window_seconds": r.R001.window_seconds,
                     "threshold": r.R001.min_failures}))

        # R002 success after consecutive failures
        if r.R002.enabled and user and dst:
            key = (user, dst)
            if is_failure(event):
                pending = self.r002_pending[key]
                pending.append(event)
                # Failures older than the window can never count again (time only moves forward).
                while pending and now - ts(pending[0]) > r.R002.window_seconds:
                    pending.popleft()
            elif is_success(event):
                recent = [f for f in self.r002_pending.pop(key, ()) if now - ts(f) <= r.R002.window_seconds]
                n = sum(f.multiplicity for f in recent)
                if n >= r.R002.min_consecutive_failures:
                    out.append(self._signal(
                        "R002", "Successful logon after repeated failures", recent + [event],
                        f"{user} succeeded on {dst} after {n} consecutive failures within "
                        f"{r.R002.window_seconds}s (threshold {r.R002.min_consecutive_failures}).",
                        {"consecutive_failures": n, "window_seconds": r.R002.window_seconds,
                         "threshold": r.R002.min_consecutive_failures}))

        # R003 rare user-to-host
        if user:
            history = self.user_counts.get(user, 0)
            hosts = self.user_hosts.get(user)
            if r.R003.enabled and dst and is_success(event) and history >= r.R003.min_user_history \
                    and (hosts is None or dst not in hosts):
                out.append(self._signal(
                    "R003", "Logon to a host new for this user", [event],
                    f"{user} logged on to {dst} for the first time after {history} prior authentications.",
                    {"user_history_events": history, "known_hosts": len(hosts or ()),
                     "min_user_history": r.R003.min_user_history}))
            self.user_counts[user] = history + m
            if dst and is_success(event):
                self.user_hosts.setdefault(user, set()).add(dst)

        # R004 authentication burst
        if r.R004.enabled and user:
            win = self.r004_win[user]
            win.evict(now)
            win.add(now, event, m)
            train_max = baseline.user_max_events_window.get(user, 0)
            threshold = max(r.R004.min_events, math.ceil(r.R004.training_multiplier * train_max))
            if not self.r004_ep.active(user, now) and win.total >= threshold:
                self.r004_ep.start(user, now)
                out.append(self._signal(
                    "R004", "Authentication burst", win.events(),
                    f"{user} produced {win.total} authentication events within {r.R004.window_seconds}s "
                    f"(threshold {threshold}; training maximum {train_max}).",
                    {"events": win.total, "threshold": threshold, "training_max": train_max,
                     "window_seconds": r.R004.window_seconds}))

        # R005 multi-host access
        if r.R005.enabled and user and dst:
            win = self.r005_win[user]
            win.evict(now)
            win.add(now, event, m, dst=dst)
            n_hosts = win.count_distinct("dst")
            train_max = baseline.user_max_hosts_window.get(user, 0)
            threshold = max(r.R005.min_hosts, math.ceil(r.R005.training_multiplier * train_max))
            if not self.r005_ep.active(user, now) and n_hosts >= threshold:
                self.r005_ep.start(user, now)
                out.append(self._signal(
                    "R005", "Access to many hosts", win.first_event_per("dst"),
                    f"{user} authenticated to {n_hosts} distinct hosts within {r.R005.window_seconds}s "
                    f"(threshold {threshold}; training maximum {train_max}).",
                    {"distinct_hosts": n_hosts, "threshold": threshold, "training_max": train_max,
                     "window_seconds": r.R005.window_seconds}))

        # R008 password spray
        if r.R008.enabled and src and user and is_failure(event):
            win = self.r008_win[src]
            win.evict(now)
            win.add(now, event, m, user=user)
            accounts = win.count_distinct("user")
            if not self.r008_ep.active(src, now) and accounts >= r.R008.min_users:
                self.r008_ep.start(src, now)
                out.append(self._signal(
                    "R008", "Possible password spray", win.first_event_per("user"),
                    f"{src} had failed logons for {accounts} distinct accounts within {r.R008.window_seconds}s "
                    f"(threshold {r.R008.min_users}).",
                    {"distinct_accounts": accounts, "threshold": r.R008.min_users,
                     "window_seconds": r.R008.window_seconds}))
        return out


@dataclass
class _Bucket:
    source: str
    index: int
    events: int = 0
    bad: int = 0
    cited: List[NormalizedEvent] = field(default_factory=list)


class QualityRule:
    """R006: per source and hour bucket, the share of events with missing or low-quality core fields."""

    def __init__(self, config: DetectionConfig):
        self.config = config
        self.rule = config.rules.R006
        self.open: Dict[str, _Bucket] = {}

    def process(self, event: NormalizedEvent) -> List[DetectionSignal]:
        source = event.source_type.value
        index = int(ts(event) // self.rule.bucket_seconds)
        out: List[DetectionSignal] = []
        bucket = self.open.get(source)
        if bucket is None or bucket.index != index:
            if bucket is not None:
                out += self._close(bucket)
            bucket = self.open[source] = _Bucket(source, index)
        bucket.events += 1
        if parse_quality(event) < self.rule.parse_quality_below or missing_core_fields(event) > 0:
            bucket.bad += 1
            if len(bucket.cited) <= self.rule.max_cited_events:
                bucket.cited.append(event)
        return out

    def finish(self) -> List[DetectionSignal]:
        out: List[DetectionSignal] = []
        for bucket in self.open.values():
            out += self._close(bucket)
        self.open = {}
        return out

    def _close(self, b: _Bucket) -> List[DetectionSignal]:
        rule, config = self.rule, self.config
        if b.events < rule.min_events:
            return []
        fraction = b.bad / b.events
        if fraction < rule.bad_fraction:
            return []
        start = datetime.fromtimestamp(b.index * rule.bucket_seconds, tz=timezone.utc)
        return [build_signal(
            detector_type=DetectorType.RULE, detector_id="R006", detector_version=config.version,
            config_hash=config.config_hash, title="Low telemetry quality", events=b.cited[:rule.max_cited_events],
            severity=rule.severity, category=SignalCategory.DATA_QUALITY,
            reason=(f"{b.bad}/{b.events} {b.source} events in the {rule.bucket_seconds}s bucket starting "
                    f"{start.isoformat()} have missing or low-quality core fields. Data-quality evidence, "
                    f"not a security finding."),
            matched_features={"source_type": b.source, "events": b.events, "bad_events": b.bad,
                              "bad_fraction": round(fraction, 4), "threshold": rule.bad_fraction,
                              "cited_events_truncated": b.bad > rule.max_cited_events},
        )]


class GapRule:
    """
    R007: a source silent between consecutive events for longer than
    max(max_silence_seconds, training_multiplier x that source's longest training gap).
    """

    def __init__(self, config: DetectionConfig, baseline: Optional[RuleBaseline] = None):
        self.config = config
        self.rule = config.rules.R007
        self.learned = dict(baseline.source_max_gap_seconds) if baseline else {}
        self.last: Dict[SourceType, NormalizedEvent] = {}

    def threshold(self, source: SourceType) -> float:
        learned = self.learned.get(source.value)
        floor = float(self.rule.max_silence_seconds)
        return floor if learned is None else max(floor, self.rule.training_multiplier * learned)

    def process(self, event: NormalizedEvent) -> List[DetectionSignal]:
        before: Optional[NormalizedEvent] = self.last.get(event.source_type)
        self.last[event.source_type] = event
        if before is None:
            return []
        source = event.source_type
        silence = ts(event) - ts(before)
        limit = self.threshold(source)
        if silence <= limit:
            return []
        learned = self.learned.get(source.value)
        return [build_signal(
            detector_type=DetectorType.RULE, detector_id="R007", detector_version=self.config.version,
            config_hash=self.config.config_hash, title="Telemetry gap", events=[before, event],
            severity=self.rule.severity, category=SignalCategory.DATA_QUALITY,
            reason=(f"No {source.value} events for {silence:.0f}s between {before.event_time.isoformat()} "
                    f"and {event.event_time.isoformat()} (threshold {limit:.0f}s"
                    + (f"; longest gap in training {learned:.0f}s" if learned is not None else "")
                    + "). Activity in this interval may be unobserved; absence is not evidence of inactivity."),
            matched_features={"source_type": source.value, "silence_seconds": silence, "threshold": limit,
                              "training_max_gap_seconds": learned},
        )]
