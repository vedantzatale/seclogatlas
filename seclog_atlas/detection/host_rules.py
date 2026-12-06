"""
Device-behaviour rules on process, flow and DNS telemetry (R009-R012).

| Rule | Logic (defaults in configs/detection.yaml)                                                  | Anomaly type     |
|------|----------------------------------------------------------------------------------------------|------------------|
| R009 | a process starts on a host that never ran it, the host has >= 20 process starts of history,  | unusual process  |
|      | and <= 3 hosts ran it in training; held 1800 s and dropped if by then >= 5 hosts run it      |                  |
|      | (a software rollout, not a tool)                                                              |                  |
| R010 | a flow to an administrative port (445, 135, 3389, 22, 5985, ...) between a host pair never    | unusual access   |
|      | seen before, from a host with >= 20 flows of history or a device never seen in training      |                  |
| R011 | bytes sent by a host (>= 5 flows of history) within 3600 s to destinations it first          | volume           |
|      | contacted within that window >= max(10 MB, 2 x the host's training maximum of that measure)  |                  |
| R012 | a host resolves >= max(10, 2 x its training maximum) names it never resolved before, 3600 s  | DNS recon        |

"Device baseline" = what each host did in the training split (processes it runs, hosts it
talks to, names it resolves, how much it sends to new destinations), extended online with
events already seen, never future ones. The fitted state lives in `HostBaseline`, which is
part of the persisted RuleBaseline.

Memory is bounded by the number of distinct (host, process), (host, destination) and
(host, name) pairs plus the rule windows, never by the number of events.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Set, Tuple

from seclog_atlas.contracts import DetectionSignal, DetectorType, NormalizedEvent, SourceType
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.signals import build_signal
from seclog_atlas.detection.windows import Episodes, ts, windows_by_key


@dataclass
class HostBaseline:
    """Per-host behaviour learned from the training split only."""
    host_processes: Dict[str, Set[str]] = field(default_factory=dict)
    host_process_starts: Dict[str, int] = field(default_factory=dict)
    process_fleet: Dict[str, int] = field(default_factory=dict)          # hosts that ran each process
    src_destinations: Dict[str, Set[str]] = field(default_factory=dict)
    src_flows: Dict[str, int] = field(default_factory=dict)
    src_max_new_dst_bytes: Dict[str, int] = field(default_factory=dict)
    src_names: Dict[str, Set[str]] = field(default_factory=dict)
    src_max_new_names: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "host_processes": {h: sorted(p) for h, p in sorted(self.host_processes.items())},
            "host_process_starts": self.host_process_starts,
            "process_fleet": self.process_fleet,
            "src_destinations": {h: sorted(d) for h, d in sorted(self.src_destinations.items())},
            "src_flows": self.src_flows,
            "src_max_new_dst_bytes": self.src_max_new_dst_bytes,
            "src_names": {h: sorted(n) for h, n in sorted(self.src_names.items())},
            "src_max_new_names": self.src_max_new_names,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "HostBaseline":
        return cls(
            host_processes={h: set(p) for h, p in data["host_processes"].items()},
            host_process_starts=data["host_process_starts"], process_fleet=data["process_fleet"],
            src_destinations={h: set(d) for h, d in data["src_destinations"].items()},
            src_flows=data["src_flows"], src_max_new_dst_bytes=data["src_max_new_dst_bytes"],
            src_names={h: set(n) for h, n in data["src_names"].items()},
            src_max_new_names=data["src_max_new_names"],
        )


def flow_bytes(event: NormalizedEvent) -> int:
    value = event.raw_attributes.get("byte_count")
    return (value if isinstance(value, int) and value > 0 else 0) * event.multiplicity


class _HostState:
    """
    Online per-host state shared by fitting and detection, so "new" and "window" mean
    exactly the same thing in training and in test.
    """

    def __init__(self, base: HostBaseline, config: DetectionConfig):
        r = config.rules
        self.procs = {h: set(p) for h, p in base.host_processes.items()}
        self.proc_starts = Counter(base.host_process_starts)
        self.fleet = Counter(base.process_fleet)
        self.dsts = {h: set(d) for h, d in base.src_destinations.items()}
        self.flows = Counter(base.src_flows)
        self.names = {h: set(n) for h, n in base.src_names.items()}
        self.first_contact: Dict[Tuple[str, str], float] = {}           # pairs first seen online
        self.first_contact_q: Deque[Tuple[float, Tuple[str, str]]] = deque()
        self.contact_span = r.R011.window_seconds
        self.min_volume_history = r.R011.min_src_history
        self.new_bytes = windows_by_key(r.R011.window_seconds)
        self.new_names = windows_by_key(r.R012.window_seconds, tracked=("name",))

    # each method returns what the rules need to know about the event *before* it is learned

    def process_start(self, host: str, name: str) -> Tuple[bool, int, int]:
        known = self.procs.setdefault(host, set())
        is_new = name not in known
        history, fleet = self.proc_starts[host], self.fleet[name]
        if is_new:
            known.add(name)
            self.fleet[name] += 1
        self.proc_starts[host] += 1
        return is_new, history, fleet

    def flow(self, event: NormalizedEvent, now: float) -> Tuple[bool, int, int]:
        """(pair is new, src flow history, bytes to recently-new destinations in the window)."""
        src, dst = event.src_host_id, event.dst_host_id
        known = self.dsts.setdefault(src, set())
        is_new = dst not in known
        history = self.flows[src]
        self.flows[src] += event.multiplicity
        if is_new:
            known.add(dst)
            self.first_contact[(src, dst)] = now
            self.first_contact_q.append((now, (src, dst)))
        while self.first_contact_q and self.first_contact_q[0][0] <= now - self.contact_span:
            self.first_contact.pop(self.first_contact_q.popleft()[1], None)
        win = self.new_bytes[src]
        win.evict(now)
        # Everything is "new" at the very start of the data: count only once the host has history.
        if (src, dst) in self.first_contact and history >= self.min_volume_history:
            win.add(now, event, flow_bytes(event))
        return is_new, history, win.total

    def resolve(self, event: NormalizedEvent, now: float) -> int:
        """Distinct never-before-resolved names for this host in the window, including this one."""
        src, name = event.src_host_id, event.dns_query
        known = self.names.setdefault(src, set())
        win = self.new_names[src]
        win.evict(now)
        if name not in known:
            known.add(name)
            win.add(now, event, event.multiplicity, name=name)
        return win.count_distinct("name")


def _is_process_start(e: NormalizedEvent) -> bool:
    return e.source_type == SourceType.PROCESS and e.event_action == "process_start" \
        and e.host_id is not None and e.process_name is not None


def _is_flow(e: NormalizedEvent) -> bool:
    return e.source_type == SourceType.NETFLOW and e.src_host_id is not None and e.dst_host_id is not None \
        and e.src_host_id != e.dst_host_id


def _is_resolve(e: NormalizedEvent) -> bool:
    return e.source_type == SourceType.DNS and e.src_host_id is not None and e.dns_query is not None


class HostBaselineFitter:
    """Feed ALL training events chronologically (other sources are ignored), then result()."""

    def __init__(self, config: DetectionConfig):
        self.base = HostBaseline()
        self.state = _HostState(self.base, config)
        self.max_new_bytes: Dict[str, int] = {}
        self.max_new_names: Dict[str, int] = {}

    def add(self, event: NormalizedEvent) -> None:
        now = ts(event)
        if _is_process_start(event):
            self.state.process_start(event.host_id, event.process_name)
        elif _is_flow(event):
            _, _, new_bytes = self.state.flow(event, now)
            src = event.src_host_id
            if new_bytes > self.max_new_bytes.get(src, 0):
                self.max_new_bytes[src] = new_bytes
        elif _is_resolve(event):
            n = self.state.resolve(event, now)
            src = event.src_host_id
            if n > self.max_new_names.get(src, 0):
                self.max_new_names[src] = n

    def result(self) -> HostBaseline:
        s = self.state
        return HostBaseline(
            host_processes=s.procs, host_process_starts=dict(s.proc_starts), process_fleet=dict(s.fleet),
            src_destinations=s.dsts, src_flows=dict(s.flows), src_max_new_dst_bytes=dict(self.max_new_bytes),
            src_names=s.names, src_max_new_names=dict(self.max_new_names),
        )


@dataclass
class _Held:
    event: NormalizedEvent
    due: float
    history: int
    fleet: int


class HostRuleEngine:
    """R009-R012. Feed every event in chronological order; call finish() at the end."""

    def __init__(self, base: HostBaseline, config: DetectionConfig):
        self.config = config
        self.r = config.rules
        self.base = base
        self.state = _HostState(base, config)
        self.held: Deque[_Held] = deque()
        self.r011_ep = Episodes(self.r.R011.window_seconds)
        self.r012_ep = Episodes(self.r.R012.window_seconds)
        self.admin_ports = set(self.r.R010.admin_ports)
        # "unknown device" needs a baseline that saw flows; with none, every host would be unknown
        self.trained = bool(base.src_flows)

    @property
    def oldest_held_time(self) -> float:
        """Time of the oldest R009 candidate still on hold (inf if none): it may still be cited."""
        return ts(self.held[0].event) if self.held else math.inf

    def _signal(self, rule_id: str, title: str, cited: List[NormalizedEvent], reason: str,
                features: dict) -> DetectionSignal:
        return build_signal(detector_type=DetectorType.RULE, detector_id=rule_id,
                            detector_version=self.config.version, config_hash=self.config.config_hash, title=title,
                            events=cited, severity=getattr(self.r, rule_id).severity, reason=reason,
                            matched_features=features)

    def process(self, event: NormalizedEvent) -> List[DetectionSignal]:
        r = self.r
        now = ts(event)
        out = self._release(now)

        if _is_process_start(event):
            is_new, history, fleet = self.state.process_start(event.host_id, event.process_name)
            if r.R009.enabled and is_new and history >= r.R009.min_host_history and fleet <= r.R009.max_fleet_hosts:
                self.held.append(_Held(event, now + r.R009.hold_seconds, history, fleet))

        elif _is_flow(event):
            is_new, history, new_bytes = self.state.flow(event, now)
            src, dst = event.src_host_id, event.dst_host_id
            unknown_device = self.trained and src not in self.base.src_flows
            if r.R010.enabled and is_new and event.dst_port in self.admin_ports \
                    and (history >= r.R010.min_src_history or unknown_device):
                why = ("a device never seen in training" if unknown_device
                       else f"after {history} prior flows")
                out.append(self._signal(
                    "R010", "Administrative connection to a new host", [event],
                    f"{src} connected to {dst} on port {event.dst_port} for the first time, from {why}.",
                    {"dst_port": event.dst_port, "src_flow_history": history, "unknown_device": unknown_device,
                     "min_src_history": r.R010.min_src_history}))
            if r.R011.enabled:
                train_max = self.base.src_max_new_dst_bytes.get(src, 0)
                threshold = max(r.R011.min_bytes, math.ceil(r.R011.training_multiplier * train_max))
                if new_bytes >= threshold and not self.r011_ep.active(src, now):
                    self.r011_ep.start(src, now)
                    cited = self.state.new_bytes[src].events()
                    out.append(self._signal(
                        "R011", "Large transfer to new destinations", cited,
                        f"{src} sent {new_bytes:,} bytes within {r.R011.window_seconds}s to destinations it first "
                        f"contacted in that window (threshold {threshold:,}; training maximum {train_max:,}).",
                        {"bytes": new_bytes, "threshold": threshold, "training_max": train_max,
                         "window_seconds": r.R011.window_seconds}))

        elif _is_resolve(event) and r.R012.enabled:
            src = event.src_host_id
            n = self.state.resolve(event, now)
            train_max = self.base.src_max_new_names.get(src, 0)
            threshold = max(r.R012.min_new_names, math.ceil(r.R012.training_multiplier * train_max))
            if n >= threshold and not self.r012_ep.active(src, now):
                self.r012_ep.start(src, now)
                out.append(self._signal(
                    "R012", "Burst of new DNS names", self.state.new_names[src].first_event_per("name"),
                    f"{src} resolved {n} names it had never resolved before within {r.R012.window_seconds}s "
                    f"(threshold {threshold}; training maximum {train_max}).",
                    {"new_names": n, "threshold": threshold, "training_max": train_max,
                     "window_seconds": r.R012.window_seconds}))
        return out

    def finish(self) -> List[DetectionSignal]:
        return self._release(math.inf)

    def _release(self, now: float) -> List[DetectionSignal]:
        """Emit held R009 candidates whose hold expired, unless the process spread like a rollout."""
        out: List[DetectionSignal] = []
        r = self.r.R009
        while self.held and self.held[0].due < now:
            h = self.held.popleft()
            spread = self.state.fleet[h.event.process_name]
            if spread >= r.rollout_min_hosts:
                continue
            e = h.event
            out.append(self._signal(
                "R009", "Rare process on a host", [e],
                f"{e.process_name} started on {e.host_id}, which had never run it in {h.history} prior process "
                f"starts; {h.fleet} host(s) ran it in training and {spread} by the end of the "
                f"{r.hold_seconds}s hold (rollout threshold {r.rollout_min_hosts}).",
                {"host_history": h.history, "training_fleet_hosts": h.fleet, "fleet_hosts_after_hold": spread,
                 "max_fleet_hosts": r.max_fleet_hosts, "rollout_min_hosts": r.rollout_min_hosts}))
        return out


__all__ = ["HostBaseline", "HostBaselineFitter", "HostRuleEngine", "flow_bytes"]
