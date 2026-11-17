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

A rule match is a signal for review, not proof of compromise. All counts use
event multiplicity (collapsed duplicate rows). Rules that compare with "normal"
use a baseline fitted on training data only, then extend history online with
events already seen (never future ones).
"""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Sequence, Set

from seclog_atlas.contracts import DetectionSignal, DetectorType, NormalizedEvent, SignalCategory, SourceType
from seclog_atlas.detection.auth import auth_decisions, chronological, is_failure, is_success, missing_core_fields, parse_quality
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.signals import build_signal, sort_signals
from seclog_atlas.detection.windows import Episodes, ts, windows_by_key

RULES_VERSION = "m3-rules-1.0.0"


@dataclass
class RuleBaseline:
    """Per-user behaviour learned from the training split only."""
    config_hash: str
    trained_events: int = 0
    user_event_counts: Dict[str, int] = field(default_factory=dict)
    user_hosts: Dict[str, Set[str]] = field(default_factory=dict)
    user_max_events_window: Dict[str, int] = field(default_factory=dict)
    user_max_hosts_window: Dict[str, int] = field(default_factory=dict)
    version: str = RULES_VERSION

    def to_json(self) -> str:
        return json.dumps({
            "version": self.version, "config_hash": self.config_hash, "trained_events": self.trained_events,
            "user_event_counts": self.user_event_counts,
            "user_hosts": {u: sorted(h) for u, h in sorted(self.user_hosts.items())},
            "user_max_events_window": self.user_max_events_window,
            "user_max_hosts_window": self.user_max_hosts_window,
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
        )


def fit_rule_baseline(train_events: Sequence[NormalizedEvent], config: DetectionConfig) -> RuleBaseline:
    baseline = RuleBaseline(config_hash=config.config_hash)
    events_window = windows_by_key(config.rules.R004.window_seconds)
    hosts_window = windows_by_key(config.rules.R005.window_seconds, tracked=("dst",))
    counts: Counter = Counter()
    for event in chronological(auth_decisions(train_events, config)):
        user = event.user_id
        if user is None:
            continue
        now = ts(event)
        counts[user] += event.multiplicity
        baseline.trained_events += event.multiplicity
        if is_success(event) and event.dst_host_id:
            baseline.user_hosts.setdefault(user, set()).add(event.dst_host_id)
        ew = events_window[user]
        ew.evict(now)
        ew.add(now, event, event.multiplicity)
        baseline.user_max_events_window[user] = max(baseline.user_max_events_window.get(user, 0), ew.total)
        hw = hosts_window[user]
        hw.evict(now)
        hw.add(now, event, event.multiplicity, dst=event.dst_host_id)
        baseline.user_max_hosts_window[user] = max(baseline.user_max_hosts_window.get(user, 0),
                                                   hw.count_distinct("dst"))
    baseline.user_event_counts = dict(counts)
    return baseline


def detect_rule_matches(
    events: Sequence[NormalizedEvent], baseline: RuleBaseline, config: DetectionConfig,
) -> List[DetectionSignal]:
    """Run R001-R008 over `events` (any order; processed chronologically)."""
    signals: List[DetectionSignal] = []
    signals += _auth_rules(events, baseline, config)
    if config.rules.R006.enabled:
        signals += _r006_quality(events, config)
    if config.rules.R007.enabled:
        signals += _r007_gaps(events, config)
    return sort_signals(signals)


def _auth_rules(events: Sequence[NormalizedEvent], baseline: RuleBaseline, config: DetectionConfig
                ) -> List[DetectionSignal]:
    r = config.rules
    version, chash = config.version, config.config_hash
    out: List[DetectionSignal] = []

    def emit(rule_id: str, title: str, cited: List[NormalizedEvent], reason: str, features: dict) -> None:
        rule = getattr(r, rule_id)
        out.append(build_signal(detector_type=DetectorType.RULE, detector_id=rule_id, detector_version=version,
                                config_hash=chash, title=title, events=cited, severity=rule.severity,
                                reason=reason, matched_features=features))

    r001_fail = windows_by_key(r.R001.window_seconds)
    r001_ep = Episodes(r.R001.window_seconds)
    r002_pending: Dict[tuple, List[NormalizedEvent]] = defaultdict(list)
    user_counts: Dict[str, int] = dict(baseline.user_event_counts)
    user_hosts: Dict[str, Set[str]] = {u: set(h) for u, h in baseline.user_hosts.items()}
    r004_win = windows_by_key(r.R004.window_seconds)
    r004_ep = Episodes(r.R004.window_seconds)
    r005_win = windows_by_key(r.R005.window_seconds, tracked=("dst",))
    r005_ep = Episodes(r.R005.window_seconds)
    r008_win = windows_by_key(r.R008.window_seconds, tracked=("user",))
    r008_ep = Episodes(r.R008.window_seconds)

    for event in chronological(auth_decisions(events, config)):
        now = ts(event)
        user, dst, src, m = event.user_id, event.dst_host_id, event.src_host_id, event.multiplicity

        # R001 repeated failures
        if r.R001.enabled and user and dst and is_failure(event):
            key = (user, dst)
            win = r001_fail[key]
            win.evict(now)
            win.add(now, event, m)
            if not r001_ep.active(key, now) and win.total >= r.R001.min_failures:
                r001_ep.start(key, now)
                emit("R001", "Repeated authentication failures", win.events(),
                     f"{win.total} failed logons by {user} to {dst} within {r.R001.window_seconds}s "
                     f"(threshold {r.R001.min_failures}).",
                     {"failures": win.total, "window_seconds": r.R001.window_seconds,
                      "threshold": r.R001.min_failures})

        # R002 success after consecutive failures
        if r.R002.enabled and user and dst:
            key = (user, dst)
            if is_failure(event):
                r002_pending[key].append(event)
            elif is_success(event):
                recent = [f for f in r002_pending.pop(key, []) if now - ts(f) <= r.R002.window_seconds]
                n = sum(f.multiplicity for f in recent)
                if n >= r.R002.min_consecutive_failures:
                    emit("R002", "Successful logon after repeated failures", recent + [event],
                         f"{user} succeeded on {dst} after {n} consecutive failures within "
                         f"{r.R002.window_seconds}s (threshold {r.R002.min_consecutive_failures}).",
                         {"consecutive_failures": n, "window_seconds": r.R002.window_seconds,
                          "threshold": r.R002.min_consecutive_failures})

        # R003 rare user-to-host
        if user:
            history = user_counts.get(user, 0)
            if r.R003.enabled and dst and is_success(event) and history >= r.R003.min_user_history \
                    and dst not in user_hosts.get(user, set()):
                emit("R003", "Logon to a host new for this user", [event],
                     f"{user} logged on to {dst} for the first time after {history} prior authentications.",
                     {"user_history_events": history, "known_hosts": len(user_hosts.get(user, set())),
                      "min_user_history": r.R003.min_user_history})
            user_counts[user] = history + m
            if dst and is_success(event):
                user_hosts.setdefault(user, set()).add(dst)

        # R004 authentication burst
        if r.R004.enabled and user:
            win = r004_win[user]
            win.evict(now)
            win.add(now, event, m)
            train_max = baseline.user_max_events_window.get(user, 0)
            threshold = max(r.R004.min_events, math.ceil(r.R004.training_multiplier * train_max))
            if not r004_ep.active(user, now) and win.total >= threshold:
                r004_ep.start(user, now)
                emit("R004", "Authentication burst", win.events(),
                     f"{user} produced {win.total} authentication events within {r.R004.window_seconds}s "
                     f"(threshold {threshold}; training maximum {train_max}).",
                     {"events": win.total, "threshold": threshold, "training_max": train_max,
                      "window_seconds": r.R004.window_seconds})

        # R005 multi-host access
        if r.R005.enabled and user and dst:
            win = r005_win[user]
            win.evict(now)
            win.add(now, event, m, dst=dst)
            hosts = win.count_distinct("dst")
            train_max = baseline.user_max_hosts_window.get(user, 0)
            threshold = max(r.R005.min_hosts, math.ceil(r.R005.training_multiplier * train_max))
            if not r005_ep.active(user, now) and hosts >= threshold:
                r005_ep.start(user, now)
                emit("R005", "Access to many hosts", win.first_event_per("dst"),
                     f"{user} authenticated to {hosts} distinct hosts within {r.R005.window_seconds}s "
                     f"(threshold {threshold}; training maximum {train_max}).",
                     {"distinct_hosts": hosts, "threshold": threshold, "training_max": train_max,
                      "window_seconds": r.R005.window_seconds})

        # R008 password spray
        if r.R008.enabled and src and user and is_failure(event):
            win = r008_win[src]
            win.evict(now)
            win.add(now, event, m, user=user)
            accounts = win.count_distinct("user")
            if not r008_ep.active(src, now) and accounts >= r.R008.min_users:
                r008_ep.start(src, now)
                emit("R008", "Possible password spray", win.first_event_per("user"),
                     f"{src} had failed logons for {accounts} distinct accounts within {r.R008.window_seconds}s "
                     f"(threshold {r.R008.min_users}).",
                     {"distinct_accounts": accounts, "threshold": r.R008.min_users,
                      "window_seconds": r.R008.window_seconds})
    return out


def _r006_quality(events: Sequence[NormalizedEvent], config: DetectionConfig) -> List[DetectionSignal]:
    rule = config.rules.R006
    buckets: Dict[tuple, List[NormalizedEvent]] = defaultdict(list)
    for event in events:
        buckets[(event.source_type.value, int(ts(event) // rule.bucket_seconds))].append(event)
    out: List[DetectionSignal] = []
    for (source, bucket), members in sorted(buckets.items()):
        if len(members) < rule.min_events:
            continue
        bad = [e for e in chronological(members)
               if parse_quality(e) < rule.parse_quality_below or missing_core_fields(e) > 0]
        fraction = len(bad) / len(members)
        if fraction < rule.bad_fraction:
            continue
        start = datetime.fromtimestamp(bucket * rule.bucket_seconds, tz=timezone.utc)
        out.append(build_signal(
            detector_type=DetectorType.RULE, detector_id="R006", detector_version=config.version,
            config_hash=config.config_hash, title="Low telemetry quality", events=bad[:rule.max_cited_events],
            severity=rule.severity, category=SignalCategory.DATA_QUALITY,
            reason=(f"{len(bad)}/{len(members)} {source} events in the {rule.bucket_seconds}s bucket starting "
                    f"{start.isoformat()} have missing or low-quality core fields. Data-quality evidence, "
                    f"not a security finding."),
            matched_features={"source_type": source, "events": len(members), "bad_events": len(bad),
                              "bad_fraction": round(fraction, 4), "threshold": rule.bad_fraction,
                              "cited_events_truncated": len(bad) > rule.max_cited_events},
        ))
    return out


def _r007_gaps(events: Sequence[NormalizedEvent], config: DetectionConfig) -> List[DetectionSignal]:
    rule = config.rules.R007
    by_source: Dict[SourceType, List[NormalizedEvent]] = defaultdict(list)
    for event in events:
        by_source[event.source_type].append(event)
    out: List[DetectionSignal] = []
    for source, members in sorted(by_source.items(), key=lambda kv: kv[0].value):
        ordered = chronological(members)
        for before, after in zip(ordered, ordered[1:]):
            silence = ts(after) - ts(before)
            if silence > rule.max_silence_seconds:
                out.append(build_signal(
                    detector_type=DetectorType.RULE, detector_id="R007", detector_version=config.version,
                    config_hash=config.config_hash, title="Telemetry gap", events=[before, after],
                    severity=rule.severity, category=SignalCategory.DATA_QUALITY,
                    reason=(f"No {source.value} events for {silence:.0f}s between {before.event_time.isoformat()} "
                            f"and {after.event_time.isoformat()} (threshold {rule.max_silence_seconds}s). "
                            f"Activity in this interval may be unobserved; absence is not evidence of inactivity."),
                    matched_features={"source_type": source.value, "silence_seconds": silence,
                                      "threshold": rule.max_silence_seconds},
                ))
    return out
