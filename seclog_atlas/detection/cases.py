"""
Cross-source correlation and risk engine (Milestone 7; brief: event correlation, alert prioritisation).

Correlation
-----------
Security detections from every source (rules R001-R012 and the per-source anomaly
models) are processed in time order. A detection joins every open case that shares
a linking entity (user or host) with it and whose latest detection is at most
`link_gap_seconds` earlier; if it touches several such cases they are MERGED, so
an attack chain (attacker host -> target -> further servers) stays one case. A case
never spans more than `max_span_seconds`; if merging would exceed it, the detection
joins only the most recent case that still fits, or opens a new one.

Hub entities never link: a host used by a large share of users in training
(domain controllers, file servers) or a user active on a large share of hosts
(e.g. ANONYMOUS LOGON). Without this, everything would merge on real data.

Risk score (a ranking, not a probability)
----------------------------------------
    risk = evidence x diversity x context
- evidence: per detector, the strongest detection's weight (rules: severity
  low 1 / medium 2 / high 3; anomaly models: 1-3 by how far the score is above the
  model's threshold) times (1 + 0.5 log2(number of its detections)), summed over
  detectors. Repeats add little; different detectors add fully.
- diversity: 1 + 0.5 per extra anomaly type + 0.25 per extra telemetry source.
  Multi-stage attacks cross types (failed login -> unusual access -> process -> volume).
- context: x1.5 if a critical asset is involved (a host used by many users in
  training), x1.5 if a device never seen in training is involved.
A case alerts when risk >= alert_min_risk. All cases are ranked by risk (the queue).

Every factor is recorded on the case with a plain-language explanation.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from seclog_atlas.contracts import AlertCase, DetectionSignal, DetectorType, RiskFactor, SignalCategory, TimeWindow
from seclog_atlas.contracts.detection import make_case_id
from seclog_atlas.detection.anomaly_detector import rank_scores
from seclog_atlas.detection.config import DetectionConfig

CASES_VERSION = "m7-cases-1.0.0"

# The brief's anomaly types, by detector.
ANOMALY_TYPE = {
    "R001": "failed_login", "R002": "failed_login", "R008": "failed_login",
    "R003": "unusual_access", "R005": "unusual_access", "R010": "unusual_access", "iforest": "unusual_access",
    "R004": "volume", "R011": "volume",
    "R009": "unusual_process", "iforest_process": "unusual_process",
    "R012": "dns_reconnaissance", "iforest_dns": "dns_reconnaissance",
    "iforest_netflow": "unusual_network",
}
SEVERITY_WEIGHT = {"info": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0}


def signal_source(signal: DetectionSignal) -> str:
    did = signal.detector_id
    if did in ("R009", "iforest_process"):
        return "process"
    if did in ("R010", "R011", "iforest_netflow"):
        return "netflow"
    if did in ("R012", "iforest_dns"):
        return "dns"
    return "auth"


def signal_weight(signal: DetectionSignal) -> float:
    if signal.detector_type == DetectorType.ANOMALY_MODEL and signal.score is not None and signal.threshold:
        r = float(rank_scores([signal.score], signal.threshold)[0])        # threshold -> 0.5, max -> 1
        return 1.0 + 2.0 * min(1.0, max(0.0, (r - 0.5) / 0.5))
    return SEVERITY_WEIGHT[signal.severity.value]


@dataclass
class EntityContext:
    """What the risk engine knows about entities, from the training baseline only."""
    hubs: Set[str] = field(default_factory=set)               # entity keys that never link cases
    critical_hosts: Set[str] = field(default_factory=set)     # "host:C1" used by many users in training
    known_hosts: Set[str] = field(default_factory=set)        # "host:C1" seen anywhere in training

    @classmethod
    def from_baseline(cls, baseline, config: DetectionConfig) -> "EntityContext":
        c = config.cases
        if baseline is None:
            return cls()
        host_users: Counter = Counter()
        for hosts in baseline.user_hosts.values():
            host_users.update(hosts)
        n_users, n_hosts = len(baseline.user_hosts), len(host_users)
        hub_users = max(c.hub_min_users, c.hub_fraction * n_users)
        hub_hosts = max(c.hub_min_hosts, c.hub_fraction * n_hosts)
        hubs = {f"host:{h}" for h, n in host_users.items() if n >= hub_users}
        hubs |= {f"user:{u}" for u, hosts in baseline.user_hosts.items() if len(hosts) >= hub_hosts}
        # flow destinations contacted by a large share of sources (e.g. a DNS or proxy server)
        dst_sources: Counter = Counter()
        for dsts in baseline.hosts.src_destinations.values():
            dst_sources.update(dsts)
        n_src = len(baseline.hosts.src_destinations)
        hub_flow = max(c.hub_min_users, c.hub_fraction * n_src)
        hubs |= {f"host:{d}" for d, n in dst_sources.items() if n >= hub_flow}
        hubs |= {f"user:{u}" for u in c.extra_hub_users} | {f"host:{h}" for h in c.extra_hub_hosts}
        critical = {f"host:{h}" for h, n in host_users.items() if n >= c.critical_asset_min_users}
        return cls(hubs=hubs, critical_hosts=critical, known_hosts={f"host:{h}" for h in baseline.known_hosts})


@dataclass
class _Case:
    signals: List[DetectionSignal] = field(default_factory=list)
    keys: Set[str] = field(default_factory=set)
    start: Optional[object] = None
    last: Optional[object] = None

    def add(self, signal: DetectionSignal, keys: Set[str]) -> None:
        self.signals.append(signal)
        self.keys |= keys
        self.start = signal.window.start if self.start is None else min(self.start, signal.window.start)
        self.last = signal.window.end if self.last is None else max(self.last, signal.window.end)

    def absorb(self, other: "_Case") -> None:
        self.signals += other.signals
        self.keys |= other.keys
        self.start = min(self.start, other.start)
        self.last = max(self.last, other.last)


def linking_keys(signal: DetectionSignal, config: DetectionConfig, context: EntityContext) -> Set[str]:
    c = config.cases
    types = set(c.entity_types)
    if signal.detector_id in c.user_only_link_detectors:
        types &= {"user"}
    keys = {e for e in signal.entity_ids if e.split(":", 1)[0] in types and e not in context.hubs}
    if not c.link_computer_accounts:                    # machine accounts (NAME$@DOMAIN) touch everything
        keys = {e for e in keys if not (e.startswith("user:") and ("$@" in e or e.endswith("$")))}
    if c.max_link_keys and len(keys) > c.max_link_keys:  # wide detections would bridge unrelated cases
        return set()
    return keys


def build_cases(signals: Sequence[DetectionSignal], config: DetectionConfig,
                context: Optional[EntityContext] = None) -> List[AlertCase]:
    """Correlate security detections into cases, score them, and rank the queue."""
    context = context or EntityContext()
    c = config.cases
    security = sorted((s for s in signals if s.category == SignalCategory.SECURITY),
                      key=lambda s: (s.window.end, s.window.start, s.signal_id))
    cases: Dict[int, _Case] = {}
    index: Dict[str, Set[int]] = defaultdict(set)          # linking key -> open case ids
    next_id = 0
    for signal in security:
        keys = linking_keys(signal, config, context)
        now = signal.window.end
        candidates = sorted({cid for k in keys for cid in index.get(k, ())
                             if (now - cases[cid].last).total_seconds() <= c.link_gap_seconds},
                            key=lambda cid: (cases[cid].last, -cid), reverse=True)
        target: Optional[int] = None
        if not c.anomaly_links and signal.detector_type == DetectorType.ANOMALY_MODEL:
            # model detections corroborate an open case but never link or merge cases
            for cid in candidates:
                if (now - min(cases[cid].start, signal.window.start)).total_seconds() <= c.max_span_seconds:
                    target = cid
                    break
            if target is None:                        # a case of its own, never indexed, so never joined
                target, next_id = next_id, next_id + 1
                cases[target] = _Case()
                cases[target].add(signal, keys)
            else:
                cases[target].add(signal, set())
            continue
        if candidates:
            start = min([signal.window.start] + [cases[cid].start for cid in candidates])
            if (now - start).total_seconds() <= c.max_span_seconds:
                target = min(candidates)                        # oldest case id survives the merge
                for cid in candidates:
                    if cid != target:
                        _merge(cases, index, target, cid)
            else:
                for cid in candidates:                          # most recent case that still fits
                    if (now - min(cases[cid].start, signal.window.start)).total_seconds() <= c.max_span_seconds:
                        target = cid
                        break
        if target is None:
            target, next_id = next_id, next_id + 1
            cases[target] = _Case()
        cases[target].add(signal, keys)
        for k in keys:
            index[k].add(target)
    scored = [_score(case, config, context) for case in cases.values()]
    scored.sort(key=lambda item: (-item[0], item[1].start, item[2]))
    return [_freeze(case, risk, factors, rank, config, context)
            for rank, (risk, case, _, factors) in enumerate(scored, start=1)]


def _merge(cases: Dict[int, _Case], index: Dict[str, Set[int]], target: int, other: int) -> None:
    for k in cases[other].keys:
        index[k].discard(other)
        index[k].add(target)
    cases[target].absorb(cases.pop(other))


def _score(case: _Case, config: DetectionConfig, context: EntityContext):
    c = config.cases
    by_detector: Dict[str, List[float]] = defaultdict(list)
    for s in case.signals:
        by_detector[s.detector_id].append(signal_weight(s))
    evidence = sum(max(ws) * (1 + 0.5 * math.log2(len(ws))) for ws in by_detector.values())
    types = sorted({ANOMALY_TYPE.get(d, "other") for d in by_detector})
    sources = sorted({signal_source(s) for s in case.signals})
    diversity = 1 + c.type_bonus * (len(types) - 1) + c.source_bonus * (len(sources) - 1)
    entities = {e for s in case.signals for e in s.entity_ids}
    critical = sorted(e for e in entities if e in context.critical_hosts)
    unknown = sorted(e for e in entities if e.startswith("host:") and context.known_hosts
                     and e not in context.known_hosts)
    context_factor = (1 + c.critical_asset_bonus * bool(critical)) * (1 + c.unknown_device_bonus * bool(unknown))
    risk = evidence * diversity * context_factor
    detail_detectors = ", ".join(f"{d} x{len(ws)}" for d, ws in sorted(by_detector.items()))
    factors = [
        RiskFactor(name="evidence", value=round(evidence, 4),
                   detail=f"strongest detection per detector, repeats discounted: {detail_detectors}"),
        RiskFactor(name="diversity", value=round(diversity, 4),
                   detail=f"{len(types)} anomaly type(s) {types}; {len(sources)} source(s) {sources}"),
        RiskFactor(name="context", value=round(context_factor, 4),
                   detail=(f"critical assets {critical[:5]}" if critical else "no critical asset")
                   + "; " + (f"devices never seen in training {unknown[:5]}" if unknown else "no unknown device")),
    ]
    ids = tuple(sorted(s.signal_id for s in case.signals))
    return risk, case, ids, factors


def _freeze(case: _Case, risk: float, factors: List[RiskFactor], rank: int, config: DetectionConfig,
            context: EntityContext) -> AlertCase:
    c = config.cases
    ordered = sorted(case.signals, key=lambda s: (s.window.end, s.window.start, s.signal_id))
    signal_ids = tuple(s.signal_id for s in ordered)
    alert = risk >= c.alert_min_risk
    types = sorted({ANOMALY_TYPE.get(s.detector_id, "other") for s in ordered})
    sources = sorted({signal_source(s) for s in ordered})
    detectors = sorted({s.detector_id for s in ordered})
    reason = (f"risk {risk:.2f} {'>=' if alert else '<'} {c.alert_min_risk} from {len(ordered)} detection(s) "
              f"by {', '.join(detectors)} across {', '.join(sources)}")
    return AlertCase(
        case_id=make_case_id(signal_ids), signal_ids=signal_ids,
        event_ids=tuple(dict.fromkeys(e for s in ordered for e in s.event_ids)),
        entity_keys=tuple(sorted(case.keys)), window=TimeWindow(start=case.start, end=case.last),
        sources=tuple(sources), anomaly_types=tuple(types), detectors=tuple(detectors),
        risk_score=round(risk, 6), risk_factors=tuple(factors), alert=alert, priority_rank=rank, reason=reason,
        correlator_version=CASES_VERSION, config_hash=config.config_hash,
    )


def risk_rank_score(risk: float, threshold: float) -> float:
    """Map risk into [0, 1) with the alert threshold at 0.5 (for ranking events by their case)."""
    return risk / (risk + threshold) if risk > 0 else 0.0


__all__ = ["ANOMALY_TYPE", "CASES_VERSION", "EntityContext", "build_cases", "risk_rank_score", "signal_source",
           "signal_weight"]
