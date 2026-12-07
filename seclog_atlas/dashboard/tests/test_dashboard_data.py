"""Dashboard data layer: run outputs load back and turn into the tables the UI shows."""

import json

from seclog_atlas.dashboard.data import load_cases, load_signals, load_summary, metric_rows, queue_rows
from seclog_atlas.detection import load_config
from seclog_atlas.detection.cases import build_cases
from seclog_atlas.detection.signals import build_signal
from seclog_atlas.contracts import DetectorType, Severity
from seclog_atlas.detection.tests.conftest import ev, proc


def test_run_outputs_round_trip_into_queue_rows(tmp_path):
    cfg = load_config()

    def sig(detector, events):
        return build_signal(detector_type=DetectorType.RULE, detector_id=detector, detector_version="t",
                            config_hash=cfg.config_hash, title="t", events=events, severity=Severity.HIGH,
                            reason="t", matched_features={})

    signals = [sig("R002", [ev(0, src="C900", dst="C5", ok=False)]), sig("R009", [proc(60, "C5", "P9")]),
               sig("R003", [ev(10, user="U7@D", src="C70", dst="C71")])]
    cases = build_cases(signals, cfg)
    (tmp_path / "groups_B3.jsonl").write_text("".join(c.model_dump_json() + "\n" for c in cases))
    (tmp_path / "signals.jsonl").write_text("".join(s.model_dump_json() + "\n" for s in signals))
    (tmp_path / "summary.json").write_text(json.dumps({"metrics": {"B3": {"f1": 0.8, "alerts": 3}},
                                                       "baselines": {"B3": "full"}}))
    loaded = load_cases(tmp_path)
    assert loaded == sorted(cases, key=lambda c: c.priority_rank)
    assert set(load_signals(tmp_path)) == {s.signal_id for s in signals}
    every = queue_rows(loaded, alerts_only=False)
    assert [r["rank"] for r in every] == [1, 2] and every[0]["alert"]
    assert len(queue_rows(loaded)) == sum(c.alert for c in loaded)
    assert metric_rows(load_summary(tmp_path)) == [{"baseline": "B3", "description": "full", "precision": None,
                                                    "recall": None, "f1": 0.8, "pr_auc": None, "fpr": None,
                                                    "alerts": 3}]


def test_overview_chart_rows(tmp_path):
    from seclog_atlas.dashboard.data import activity_rows, funnel_rows, risk_rows
    cfg = load_config()
    signals = [build_signal(detector_type=DetectorType.RULE, detector_id=d, detector_version="t",
                            config_hash=cfg.config_hash, title="t", events=e, severity=Severity.HIGH, reason="t",
                            matched_features={}) for d, e in (("R002", [ev(0, src="C9", dst="C5", ok=False)]),
                                                              ("R009", [proc(7200, "C5", "P9")]))]
    cases = build_cases(signals, cfg)
    funnel = funnel_rows({"population_rows": 1000}, len(signals), cases)
    assert [r["count"] for r in funnel] == [1000, 2, len(cases), sum(c.alert for c in cases)]
    assert funnel_rows(None, 2, cases)[0]["step"].startswith("2.")
    rows = activity_rows({s.signal_id: s for s in signals})
    assert sum(r["detections"] for r in rows) == 2 and len(rows) == 2 and {r["kind"] for r in rows} == {"rule"}
    assert [r["rank"] for r in risk_rows(cases)] == [c.priority_rank for c in cases]


def test_export_bundle_keeps_alerting_cases_and_their_detections(tmp_path):
    from scripts.export_cases import export_cases
    from seclog_atlas.dashboard.data import funnel_rows
    cfg = load_config()
    signals = [build_signal(detector_type=DetectorType.RULE, detector_id=d, detector_version="t",
                            config_hash=cfg.config_hash, title="t", events=e, severity=Severity.HIGH, reason="t",
                            matched_features={}) for d, e in (("R002", [ev(0, src="C9", dst="C5", ok=False)]),
                                                              ("R009", [proc(60, "C5", "P9")]),
                                                              ("R003", [ev(10, user="U7@D", src="C70", dst="C71")]))]
    cases = build_cases(signals, cfg)
    run = tmp_path / "run"
    run.mkdir()
    (run / "groups_B3.jsonl").write_text("".join(c.model_dump_json() + "\n" for c in cases))
    (run / "signals.jsonl").write_text("".join(s.model_dump_json() + "\n" for s in signals))
    (run / "summary.json").write_text(json.dumps({"population_rows": 500}))
    info = export_cases(run, tmp_path / "out", top=0)
    kept = load_cases(tmp_path / "out")
    assert all(c.alert for c in kept) and info["cases_kept"] == len(kept) == sum(c.alert for c in cases)
    assert set(load_signals(tmp_path / "out")) == {s for c in kept for s in c.signal_ids}
    summary = load_summary(tmp_path / "out")
    assert [r["count"] for r in funnel_rows(summary, 1, kept)] == [500, 3, len(cases), sum(c.alert for c in cases)]
