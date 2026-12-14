"""
Leakage-safe behavioural features (FR-14).

Event-level features (21, or 20 with hour-of-day disabled) are read from a
history state *before* the event is added, so appending future events never
changes an earlier row, and input order never matters (events are processed in
(time, event_id) order). Entity-window features (12) summarise one user's
activity in a tumbling window and use only earlier windows for novelty.

M6 adds the brief's behavioural-baseline features: per-user destination profiles
(rarity), sequence statistics (surprisal of the user's destination transition,
counted in a fixed-memory count-min sketch), the failure streak since the last
success (low-and-slow guessing spans many windows), destination popularity, and
peer-group share (users clustered on training access in `peers.py`).

Missing information is NaN (imputed later by the model pipeline); nothing is
invented here.
"""

from __future__ import annotations

import math
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Sequence, Set, Tuple

import numpy as np

from seclog_atlas.contracts import NormalizedEvent
from seclog_atlas.detection.auth import auth_decisions, chronological, is_failure, is_success, missing_core_fields, parse_quality
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.peers import group_sizes
from seclog_atlas.detection.windows import windows_by_key, ts

FEATURE_VERSION = "m6-features-2.0.0"
NAN = float("nan")

EVENT_FEATURES: Tuple[str, ...] = (
    # ---- profiles, sequence statistics and peer groups (M6) ----
    "user_dst_rarity",               # -log((n(user,dst)+1)/(n(user)+2)) over the user's prior decisions
    "user_seq_surprisal",            # -log P(dst | user's previous dst), smoothed Markov model; NaN at first
    "user_consecutive_failures",     # log1p(failures since the user's last success): low-and-slow guessing
    "peer_dst_share",                # share of the user's peer group that used dst before; NaN without a group
    "dst_popularity",                # log1p(distinct users seen on dst before)
    # ---- windows and novelty (M3) ----
    "user_events_window",            # weighted count of the user's prior events in the window
    "user_failures_window",
    "user_successes_window",
    "user_failure_ratio_window",     # NaN when the user has no events in the window
    "user_distinct_dst_hosts_window",
    "user_distinct_actions_window",
    "dst_distinct_users_window",     # distinct users seen on this destination in the window
    "dst_failures_window",           # failures against this destination in the window
    "log_seconds_since_user_prev",   # log1p; NaN for a user's first event
    "user_is_new",
    "user_host_pair_is_new",
    "src_dst_pair_is_new",
    "hour_of_day_frequency",         # share of the user's past events in this UTC hour (optional)
    "is_failure",
    "parse_quality",
    "missing_core_fields",
)

ENTITY_WINDOW_FEATURES: Tuple[str, ...] = (
    "events", "failures", "successes", "failure_ratio",
    "distinct_src_hosts", "distinct_dst_hosts", "distinct_target_users",
    "distinct_auth_types", "distinct_logon_types",
    "max_events_per_minute", "mean_interarrival_seconds", "new_dst_hosts",
)


@dataclass
class FeatureTable:
    """Rows to score. row_event_ids lets every score point back to the exact events."""
    unit: str                                   # "event" | "entity_window"
    feature_version: str
    feature_names: Tuple[str, ...]
    row_ids: List[str]
    row_event_ids: List[Tuple[str, ...]]
    X: np.ndarray

    def __len__(self) -> int:
        return len(self.row_ids)

    def subset(self, row_ids: Set[str]) -> "FeatureTable":
        keep = [i for i, r in enumerate(self.row_ids) if r in row_ids]
        return FeatureTable(self.unit, self.feature_version, self.feature_names,
                            [self.row_ids[i] for i in keep], [self.row_event_ids[i] for i in keep],
                            self.X[keep] if keep else np.empty((0, len(self.feature_names))))


class CountMinSketch:
    """
    Approximate counts in fixed memory (2 x width int32). Estimates never undercount;
    collisions can only overcount, which makes a transition look *less* surprising
    (errs toward fewer false alarms). Hashes are CRC32 with two seeds: deterministic
    across processes, unlike Python's salted hash().
    """

    _SEEDS = (0, 0x9E3779B9)

    def __init__(self, width: int):
        self.width = width
        self.table = np.zeros((len(self._SEEDS), width), dtype=np.int32)

    def _cells(self, key: str):
        data = key.encode("utf-8")
        return [zlib.crc32(data, seed) % self.width for seed in self._SEEDS]

    def add(self, key: str, count: int = 1) -> None:
        for row, col in enumerate(self._cells(key)):
            self.table[row, col] += count

    def get(self, key: str) -> int:
        return int(min(self.table[row, col] for row, col in enumerate(self._cells(key))))


def event_feature_names(config: DetectionConfig) -> Tuple[str, ...]:
    if config.features.use_hour_of_day:
        return EVENT_FEATURES
    return tuple(n for n in EVENT_FEATURES if n != "hour_of_day_frequency")


def extract_event_features(events: Sequence[NormalizedEvent], config: DetectionConfig,
                           baseline=None, *, history: Sequence[NormalizedEvent] = ()) -> FeatureTable:
    """`baseline` (a fitted RuleBaseline) supplies peer groups; without it peer features are NaN."""
    extractor = EventFeatureExtractor(config, baseline)
    for event in chronological(auth_decisions(history, config)):
        extractor.row(event)
    rows: List[List[float]] = []
    ids: List[str] = []
    for event in chronological(auth_decisions(events, config)):
        rows.append(extractor.row(event))
        ids.append(event.event_id)
    return extractor.table(ids, rows)


class EventFeatureExtractor:
    """
    Leakage-safe event features, one authentication decision at a time in
    chronological order: `row(event)` reads history strictly before the event,
    then adds the event to history. Window state is bounded by window_seconds.
    """

    def __init__(self, config: DetectionConfig, baseline=None):
        f = config.features
        self.names = event_feature_names(config)
        span = f.window_seconds
        self.user_win = windows_by_key(span, tracked=("dst", "action"))
        self.dst_win = windows_by_key(span, tracked=("user",))
        self.user_prev: Dict[str, float] = {}
        self.users_seen: Set[str] = set()
        self.src_dst_pairs: Set[Tuple[str, str]] = set()
        self.user_hours: Dict[str, Counter] = defaultdict(Counter)
        # profiles: weighted decisions per (user, dst) and per user; distinct destinations per user
        self.user_dst: Counter = Counter()
        self.user_total: Counter = Counter()
        self.user_ndst: Counter = Counter()
        self.dst_users: Counter = Counter()
        # sequence model: user's previous destination; transitions from it (exact) and to dst (sketch)
        self.user_prev_dst: Dict[str, str] = {}
        self.trans_from: Counter = Counter()
        self.trans = CountMinSketch(f.sketch_width)
        self.alpha = f.sequence_smoothing
        self.fail_streak: Counter = Counter()
        # peer groups fitted on training (RuleBaseline.peer_groups)
        self.groups: Dict[str, int] = dict(baseline.peer_groups) if baseline is not None else {}
        self.group_size = group_sizes(self.groups)
        self.group_dst: Counter = Counter()

    def table(self, ids: List[str], rows) -> FeatureTable:
        X = np.array(rows, dtype=float) if len(rows) else np.empty((0, len(self.names)))
        return FeatureTable("event", FEATURE_VERSION, self.names, list(ids), [(i,) for i in ids], X)

    def row(self, event: NormalizedEvent) -> List[float]:
        names = self.names
        user_win, dst_win, user_prev = self.user_win, self.dst_win, self.user_prev
        users_seen, src_dst_pairs, user_hours = self.users_seen, self.src_dst_pairs, self.user_hours
        now = ts(event)
        user, dst, src, m = event.user_id, event.dst_host_id, event.src_host_id, event.multiplicity
        failed, succeeded = is_failure(event), is_success(event)
        hour = event.event_time.astimezone(timezone.utc).hour

        # ---- read history (state strictly before this event) ----
        if user is not None:
            uw = user_win[user]
            uw.evict(now)
            u_events = float(uw.total)
            u_fail = float(uw.weights["failure"])
            u_succ = float(uw.weights["success"])
            u_ratio = u_fail / u_events if u_events else NAN
            u_dsts = float(uw.count_distinct("dst"))
            u_actions = float(uw.count_distinct("action"))
            prev = user_prev.get(user)
            since = math.log1p(max(0.0, now - prev)) if prev is not None else NAN
            u_new = 0.0 if user in users_seen else 1.0
            hours = user_hours[user]
            total_hours = sum(hours.values())
            hour_freq = hours[hour] / total_hours if total_hours else NAN
            streak = math.log1p(self.fail_streak[user])
            if dst:
                n_pair = self.user_dst[(user, dst)]
                pair_new = 0.0 if n_pair else 1.0
                rarity = -math.log((n_pair + 1) / (self.user_total[user] + 2))
                prev_dst = self.user_prev_dst.get(user)
                if prev_dst is None:
                    surprisal = NAN
                else:
                    c_from = self.trans_from[(user, prev_dst)]
                    c_to = self.trans.get(f"{user}|{prev_dst}|{dst}")
                    surprisal = -math.log((c_to + self.alpha) / (c_from + self.alpha * (self.user_ndst[user] + 1)))
                group = self.groups.get(user)
                peer = (self.group_dst[(group, dst)] / self.group_size[group]) if group is not None else NAN
            else:
                pair_new = rarity = surprisal = peer = NAN
        else:
            u_events = u_fail = u_succ = u_ratio = u_dsts = u_actions = since = u_new = hour_freq = pair_new = NAN
            rarity = surprisal = streak = peer = NAN
        popularity = math.log1p(self.dst_users[dst]) if dst else NAN
        if dst is not None:
            dw = dst_win[dst]
            dw.evict(now)
            d_users = float(dw.count_distinct("user"))
            d_fail = float(dw.weights["failure"])
        else:
            d_users = d_fail = NAN
        sd_new = (0.0 if (src, dst) in src_dst_pairs else 1.0) if (src and dst) else NAN

        values = {
            "user_dst_rarity": rarity, "user_seq_surprisal": surprisal, "user_consecutive_failures": streak,
            "peer_dst_share": peer, "dst_popularity": popularity,
            "user_events_window": u_events, "user_failures_window": u_fail, "user_successes_window": u_succ,
            "user_failure_ratio_window": u_ratio, "user_distinct_dst_hosts_window": u_dsts,
            "user_distinct_actions_window": u_actions, "dst_distinct_users_window": d_users,
            "dst_failures_window": d_fail, "log_seconds_since_user_prev": since, "user_is_new": u_new,
            "user_host_pair_is_new": pair_new, "src_dst_pair_is_new": sd_new, "hour_of_day_frequency": hour_freq,
            "is_failure": 1.0 if failed else 0.0, "parse_quality": parse_quality(event),
            "missing_core_fields": float(missing_core_fields(event)),
        }
        # ---- then add this event to history ----
        if user is not None:
            user_win[user].add(now, event, m, failure=failed, success=succeeded, dst=dst, action=event.event_action)
            user_prev[user] = now
            users_seen.add(user)
            user_hours[user][hour] += m
            if failed:
                self.fail_streak[user] += m
            elif succeeded:
                self.fail_streak.pop(user, None)
            if dst:
                if not self.user_dst[(user, dst)]:
                    self.user_ndst[user] += 1
                    self.dst_users[dst] += 1
                    group = self.groups.get(user)
                    if group is not None:
                        self.group_dst[(group, dst)] += 1
                self.user_dst[(user, dst)] += m
                self.user_total[user] += m
                prev_dst = self.user_prev_dst.get(user)
                if prev_dst is not None:
                    self.trans_from[(user, prev_dst)] += m
                    self.trans.add(f"{user}|{prev_dst}|{dst}", m)
                self.user_prev_dst[user] = dst
        if dst is not None:
            dst_win[dst].add(now, event, m, failure=failed, user=user)
        if src and dst:
            src_dst_pairs.add((src, dst))
        return [values[n] for n in names]


def extract_entity_window_features(events: Sequence[NormalizedEvent], config: DetectionConfig) -> FeatureTable:
    span = config.features.window_seconds
    groups: Dict[Tuple[str, int], List[NormalizedEvent]] = defaultdict(list)
    for event in chronological(auth_decisions(events, config)):
        if event.user_id is not None:
            groups[(event.user_id, int(ts(event) // span))].append(event)

    known_hosts: Dict[str, Set[str]] = defaultdict(set)
    rows, ids, row_events = [], [], []
    # Novelty compares with *earlier* windows only, so process windows in time order.
    for (user, bucket), members in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        weights = [e.multiplicity for e in members]
        n = float(sum(weights))
        fails = float(sum(w for e, w in zip(members, weights) if is_failure(e)))
        succ = float(sum(w for e, w in zip(members, weights) if is_success(e)))
        dsts = {e.dst_host_id for e in members if e.dst_host_id}
        per_minute = Counter()
        for e, w in zip(members, weights):
            per_minute[int(ts(e) // 60)] += w
        times = [ts(e) for e in members]
        gaps = [b - a for a, b in zip(times, times[1:])]
        values = [
            n, fails, succ, fails / n if n else NAN,
            float(len({e.src_host_id for e in members if e.src_host_id})),
            float(len(dsts)),
            float(len({e.target_user_id for e in members if e.target_user_id})),
            float(len({e.raw_attributes.get("auth_type") for e in members} - {None, "?"})),
            float(len({e.raw_attributes.get("logon_type") for e in members} - {None, "?"})),
            float(max(per_minute.values())),
            float(np.mean(gaps)) if gaps else NAN,
            float(len(dsts - known_hosts[user])),
        ]
        known_hosts[user] |= dsts
        start = datetime.fromtimestamp(bucket * span, tz=timezone.utc).isoformat()
        rows.append(values)
        ids.append(f"{user}|{start}")
        row_events.append(tuple(e.event_id for e in members))

    X = np.array(rows, dtype=float) if rows else np.empty((0, len(ENTITY_WINDOW_FEATURES)))
    return FeatureTable("entity_window", FEATURE_VERSION, ENTITY_WINDOW_FEATURES, ids, row_events, X)
