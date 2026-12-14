"""
Leakage-safe anomaly features for process, flow and DNS events (one model per source).

Same contract as the authentication features (features.py): each row is read from
history strictly before the event, then the event is added, so future events
never change an earlier row and input order does not matter. Counters are keyed
by joined strings ("host|process") to keep memory per pair small on LANL-size data.

| Source  | Features |
|---------|----------|
| process | host_proc_rarity, user_proc_rarity, proc_fleet_hosts, host_new_procs_window, host_starts_window |
| netflow | pair_rarity, port_rarity, dst_popularity, log_bytes, log_packets, log_duration, log_bytes_per_packet, |
|         | src_new_dsts_window, src_bytes_window, is_admin_port |
| dns     | name_rarity, name_popularity, src_new_names_window, src_lookups_window |

Rarity is -log((n(pair)+1)/(n(entity)+2)): about 0.7 for an entity with no history,
large for something rare in a long history, near 0 for the habitual.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from seclog_atlas.contracts import NormalizedEvent, SourceType
from seclog_atlas.detection.auth import chronological
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.features import FeatureTable
from seclog_atlas.detection.windows import ts, windows_by_key

SOURCE_FEATURE_VERSION = "m6-source-features-1.0.0"
NAN = float("nan")

SOURCE_FEATURES: Dict[str, Tuple[str, ...]] = {
    "process": ("host_proc_rarity", "user_proc_rarity", "proc_fleet_hosts", "host_new_procs_window",
                "host_starts_window"),
    "netflow": ("pair_rarity", "port_rarity", "dst_popularity", "log_bytes", "log_packets", "log_duration",
                "log_bytes_per_packet", "src_new_dsts_window", "src_bytes_window", "is_admin_port"),
    "dns": ("name_rarity", "name_popularity", "src_new_names_window", "src_lookups_window"),
}
MODELLED_SOURCES = tuple(SOURCE_FEATURES)


def modelled_source(event: NormalizedEvent) -> Optional[str]:
    """The per-source model that scores this event, or None (auth and process ends are not scored here)."""
    if event.source_type == SourceType.PROCESS:
        ok = event.event_action == "process_start" and event.host_id is not None and event.process_name is not None
        return "process" if ok else None
    if event.source_type == SourceType.NETFLOW:
        return "netflow" if event.src_host_id is not None and event.dst_host_id is not None else None
    if event.source_type == SourceType.DNS:
        return "dns" if event.src_host_id is not None and event.dns_query is not None else None
    return None


def _rarity(pair_count: int, entity_count: int) -> float:
    return -math.log((pair_count + 1) / (entity_count + 2))


def _log_attr(event: NormalizedEvent, key: str) -> float:
    value = event.raw_attributes.get(key)
    return math.log1p(value) if isinstance(value, int) and value >= 0 else NAN


class SourceFeatureExtractor:
    """Online features for process starts, flows and DNS lookups. Feed every event chronologically."""

    def __init__(self, config: DetectionConfig):
        span = config.features.window_seconds
        self.admin_ports = set(config.rules.R010.admin_ports)
        self.count: Counter = Counter()          # "kind|a|b" pair counts and "kind|a" entity counts
        self.distinct: Counter = Counter()       # "kind|b" -> distinct a's seen with b
        self.proc_win = windows_by_key(span)
        self.flow_win = windows_by_key(span)
        self.bytes_win = windows_by_key(span)
        self.dns_win = windows_by_key(span)

    def _pair(self, kind: str, a: str, b: str, weight: int) -> Tuple[int, int, bool]:
        """(count of the pair before, count of `a` before, pair is new); then records the pair."""
        key, entity = f"{kind}|{a}|{b}", f"{kind}|{a}"
        before, total = self.count[key], self.count[entity]
        if not before:
            self.distinct[f"{kind}|{b}"] += 1
        self.count[key] = before + weight
        self.count[entity] = total + weight
        return before, total, not before

    def row(self, event: NormalizedEvent) -> Optional[Tuple[str, List[float]]]:
        """(source, feature row) for a modelled event; None otherwise (state is not changed)."""
        source = modelled_source(event)
        if source is None:
            return None
        return source, getattr(self, f"_{source}")(event, ts(event), event.multiplicity)

    def _process(self, e: NormalizedEvent, now: float, m: int) -> List[float]:
        host, proc = e.host_id, e.process_name
        fleet = math.log1p(self.distinct[f"hp|{proc}"])
        win = self.proc_win[host]
        win.evict(now)
        new_in_window, starts = float(win.weights["new"]), math.log1p(win.total)
        if e.user_id is not None:
            u_pair, u_total = self.count[f"up|{e.user_id}|{proc}"], self.count[f"up|{e.user_id}"]
            user_rarity = _rarity(u_pair, u_total)
            self._pair("up", e.user_id, proc, m)
        else:
            user_rarity = NAN
        pair, total, is_new = self._pair("hp", host, proc, m)
        win.add(now, e, m, new=is_new)
        return [_rarity(pair, total), user_rarity, fleet, new_in_window, starts]

    def _netflow(self, e: NormalizedEvent, now: float, m: int) -> List[float]:
        src, dst, port = e.src_host_id, e.dst_host_id, e.dst_port or "?"
        popularity = math.log1p(self.distinct[f"sd|{dst}"])
        p_pair, p_total = self.count[f"sp|{src}|{port}"], self.count[f"sp|{src}"]
        port_rarity = _rarity(p_pair, p_total)
        self._pair("sp", src, port, m)
        win, bytes_win = self.flow_win[src], self.bytes_win[src]
        win.evict(now)
        bytes_win.evict(now)
        new_dsts, window_bytes = float(win.weights["new"]), math.log1p(bytes_win.total)
        pair, total, is_new = self._pair("sd", src, dst, m)
        byte_count = e.raw_attributes.get("byte_count")
        packets = e.raw_attributes.get("packet_count")
        size = byte_count * m if isinstance(byte_count, int) and byte_count > 0 else 0
        win.add(now, e, m, new=is_new)
        bytes_win.add(now, e, size)                 # weight = bytes, so total = bytes in the window
        per_packet = (math.log1p(byte_count / packets)
                      if isinstance(byte_count, int) and isinstance(packets, int) and packets > 0 else NAN)
        return [_rarity(pair, total), port_rarity, popularity, _log_attr(e, "byte_count"),
                _log_attr(e, "packet_count"), _log_attr(e, "duration_s"), per_packet, new_dsts, window_bytes,
                1.0 if port in self.admin_ports else 0.0]

    def _dns(self, e: NormalizedEvent, now: float, m: int) -> List[float]:
        src, name = e.src_host_id, e.dns_query
        popularity = math.log1p(self.distinct[f"sn|{name}"])
        win = self.dns_win[src]
        win.evict(now)
        new_names, lookups = float(win.weights["new"]), math.log1p(win.total)
        pair, total, is_new = self._pair("sn", src, name, m)
        win.add(now, e, m, new=is_new)
        return [_rarity(pair, total), popularity, new_names, lookups]

    @staticmethod
    def table(source: str, ids: List[str], rows) -> FeatureTable:
        names = SOURCE_FEATURES[source]
        X = np.array(rows, dtype=float) if len(rows) else np.empty((0, len(names)))
        return FeatureTable(f"{source}_event", SOURCE_FEATURE_VERSION, names, list(ids), [(i,) for i in ids], X)


def extract_source_features(events: Sequence[NormalizedEvent], config: DetectionConfig, *,
                            history: Sequence[NormalizedEvent] = ()) -> Dict[str, FeatureTable]:
    """One FeatureTable per modelled source present in `events` (chronological rows)."""
    extractor = SourceFeatureExtractor(config)
    for event in chronological(history):
        extractor.row(event)
    ids: Dict[str, List[str]] = {s: [] for s in MODELLED_SOURCES}
    rows: Dict[str, List[List[float]]] = {s: [] for s in MODELLED_SOURCES}
    for event in chronological(events):
        out = extractor.row(event)
        if out is not None:
            source, values = out
            ids[source].append(event.event_id)
            rows[source].append(values)
    return {s: extractor.table(s, ids[s], rows[s]) for s in MODELLED_SOURCES if ids[s]}


__all__ = ["MODELLED_SOURCES", "SOURCE_FEATURES", "SOURCE_FEATURE_VERSION", "SourceFeatureExtractor",
           "extract_source_features", "modelled_source"]
