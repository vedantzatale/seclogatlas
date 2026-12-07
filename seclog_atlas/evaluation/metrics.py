"""
Detection metrics with explicit undefined handling (NFR-05).

A metric that cannot be computed (no alerts, no positives) is None, and the
reason is recorded under "undefined"; it is never silently reported as 0.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

import numpy as np
from sklearn.metrics import average_precision_score

from seclog_atlas.contracts import CorrelationGroup


def binary_metrics(y_true: Sequence[int], y_pred: Sequence[int], scores: Optional[Sequence[float]] = None) -> Dict:
    y = np.asarray(y_true, dtype=int)
    p = np.asarray(y_pred, dtype=int)
    if y.shape != p.shape:
        raise ValueError("y_true and y_pred differ in length")
    tp = int(((p == 1) & (y == 1)).sum())
    fp = int(((p == 1) & (y == 0)).sum())
    fn = int(((p == 0) & (y == 1)).sum())
    tn = int(((p == 0) & (y == 0)).sum())
    undefined: Dict[str, str] = {}

    def ratio(num: int, den: int, name: str, why: str) -> Optional[float]:
        if den == 0:
            undefined[name] = why
            return None
        return round(num / den, 6)

    precision = ratio(tp, tp + fp, "precision", "no alerts")
    recall = ratio(tp, tp + fn, "recall", "no positive labels")
    fpr = ratio(fp, fp + tn, "fpr", "no negative labels")
    if precision is None or recall is None:
        f1 = None
        undefined["f1"] = "precision or recall undefined"
    else:
        f1 = round(2 * precision * recall / (precision + recall), 6) if precision + recall else 0.0
    pr_auc = None
    if scores is None:
        undefined["pr_auc"] = "no scores"
    elif tp + fn == 0 or tn + fp == 0:
        undefined["pr_auc"] = "needs both positive and negative labels"
    else:
        pr_auc = round(float(average_precision_score(y, np.asarray(scores, dtype=float))), 6)
    return {"precision": precision, "recall": recall, "f1": f1, "pr_auc": pr_auc, "fpr": fpr,
            "alerts": tp + fp, "positives": tp + fn, "rows": int(y.size),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "undefined": undefined}


def group_metrics(groups: Iterable[CorrelationGroup], attacks: Mapping[str, str]) -> Dict:
    groups = list(groups)
    alerting = [g for g in groups if g.alert]
    with_attack = [g for g in alerting if any(e in attacks for e in g.event_ids)]
    incidents = set(attacks.values())
    found = {attacks[e] for g in alerting for e in g.event_ids if e in attacks}
    undefined: Dict[str, str] = {}
    group_precision = round(len(with_attack) / len(alerting), 6) if alerting else None
    if group_precision is None:
        undefined["group_precision"] = "no alerting groups"
    incident_recall = round(len(found) / len(incidents), 6) if incidents else None
    if incident_recall is None:
        undefined["incident_recall"] = "no incidents in population"
    return {"groups": len(groups), "alerting_groups": len(alerting), "alerting_groups_with_attack": len(with_attack),
            "group_precision": group_precision, "incidents": len(incidents), "incidents_detected": len(found),
            "incident_recall": incident_recall, "undefined": undefined}


def queue_metrics(cases, attacks: Mapping[str, str], days: Optional[float], ks=(5, 10, 20)) -> Dict:
    """
    Alert-queue quality for ranked cases (AlertCase.priority_rank): the share of the top-k
    cases that contain an attack event, the rank of the first attack case, alerts per day,
    and how many incidents have at least one event in an alerting case.
    """
    ranked = sorted(cases, key=lambda c: c.priority_rank)
    hit = [any(e in attacks for e in c.event_ids) for c in ranked]
    out = group_metrics(ranked, attacks)
    out = {("cases" if k == "groups" else k.replace("groups", "cases").replace("group_", "case_")): v
           for k, v in out.items()}
    for k in ks:
        out[f"precision_at_{k}"] = round(sum(hit[:k]) / min(k, len(hit)), 6) if hit else None
    out["first_attack_rank"] = hit.index(True) + 1 if any(hit) else None
    alerting = sum(1 for c in ranked if c.alert)
    out["alerts_per_day"] = round(alerting / days, 3) if days else None
    return out


def per_incident_detection(attacks: Mapping[str, str], predictions: Mapping[str, Mapping[str, int]]) -> Dict:
    """{incident: {"events": n, baseline: detected events}} for attack events in the population."""
    totals = Counter(attacks.values())
    table: Dict[str, Dict[str, int]] = defaultdict(dict)
    for incident, n in sorted(totals.items()):
        table[incident]["events"] = n
        for baseline, pred in predictions.items():
            table[incident][baseline] = sum(1 for e, i in attacks.items() if i == incident and pred.get(e))
    return dict(table)


def incident_table_rows(table: Mapping[str, Mapping[str, int]], baselines: List[str]) -> List[List[str]]:
    return [[incident] + [f"{row[b]}/{row['events']}" for b in baselines] for incident, row in table.items()]
