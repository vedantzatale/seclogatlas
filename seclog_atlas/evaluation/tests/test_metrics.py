"""Metrics are correct and undefined values are explicit, never silently zero."""

from seclog_atlas.evaluation.metrics import binary_metrics, per_incident_detection


def test_counts_and_ratios():
    m = binary_metrics([1, 1, 0, 0, 0], [1, 0, 1, 0, 0], [0.9, 0.2, 0.8, 0.1, 0.0])
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 2)
    assert (m["precision"], m["recall"], m["f1"]) == (0.5, 0.5, 0.5)
    assert m["fpr"] == round(1 / 3, 6) and m["pr_auc"] is not None and m["undefined"] == {}


def test_no_alerts_makes_precision_undefined_not_zero():
    m = binary_metrics([1, 0], [0, 0], [0.1, 0.2])
    assert m["precision"] is None and m["f1"] is None
    assert m["undefined"]["precision"] == "no alerts"


def test_no_positives_makes_recall_and_pr_auc_undefined():
    m = binary_metrics([0, 0], [1, 0], [0.9, 0.1])
    assert m["recall"] is None and m["pr_auc"] is None
    assert set(m["undefined"]) >= {"recall", "pr_auc", "f1"}


def test_per_incident_table():
    attacks = {"e1": "INC-1", "e2": "INC-1", "e3": "INC-2"}
    table = per_incident_detection(attacks, {"B0": {"e1": 1, "e2": 0, "e3": 0}, "B1": {"e1": 1, "e2": 1, "e3": 1}})
    assert table == {"INC-1": {"events": 2, "B0": 1, "B1": 2}, "INC-2": {"events": 1, "B0": 0, "B1": 1}}
