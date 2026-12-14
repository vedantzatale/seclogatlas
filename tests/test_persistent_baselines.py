"""Persistent profiles and full-dataset operational coverage."""

import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from seclog_atlas.api.app import create_app
from seclog_atlas.baselines import activate_baseline, active_version, baseline_versions, load_baseline
from seclog_atlas.contracts import SourceType
from seclog_atlas.dashboard import uploads
from seclog_atlas.dashboard.uploads import run_uploaded_investigation, train_uploaded_baseline
from seclog_atlas.detection.config import load_config
from seclog_atlas.ingestion.timestamps import TimeBasis
from seclog_atlas.storage import EventStore
from seclog_atlas.timeline import verify_timeline
from seclog_atlas.contracts import Timeline

ANCHOR = datetime(2026, 1, 5, tzinfo=timezone.utc)
BASIS = TimeBasis.RELATIVE_SECONDS


def auth_line(t, user="U1", dst="C2", outcome="Success", action="LogOn"):
    return f"{t},{user}@DOM1,{user}@DOM1,C1,{dst},Kerberos,Network,{action},{outcome}\n"


def auth_file(rows):
    return {SourceType.AUTH: ("auth.txt", "".join(rows).encode())}


@pytest.fixture
def registry(tmp_path, monkeypatch):
    config = load_config(overrides={"anomaly": {"n_estimators": 6}, "features": {"sketch_width": 1024}})
    monkeypatch.setattr(uploads, "load_config", lambda _: config)
    logs = auth_file(auth_line(t) for t in range(100))
    root = tmp_path / "baselines"
    info = train_uploaded_baseline(root, logs, BASIS, ANCHOR, 0.7, progress=lambda _: None)
    return root, info, logs


def test_full_investigation_keeps_baseline_unchanged(registry, tmp_path, monkeypatch):
    root, info, _ = registry
    activate_baseline(root, info.version)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert (info.training_events, info.calibration_events) == (70, 30)
    assert info.training_through < info.calibration_from
    saved = load_baseline(root, active_version(root))

    def unexpected_fit(*args, **kwargs):
        pytest.fail("Investigation must not fit or calibrate a model")

    monkeypatch.setattr("seclog_atlas.baselines.fit_calibrated_detector", unexpected_fit)
    rows = [auth_line(t + offset, f"U{i + 9}", f"C{i + 20}", "Fail")
            for i, t in enumerate((1000, 20_000, 40_000)) for offset in range(5)]
    files = auth_file(rows + [rows[0], auth_line(2050, action="LogOff"), "broken\n"])
    files[SourceType.DNS] = ("dns.txt", b"1002,C7,C8\n")
    result = run_uploaded_investigation(tmp_path / "uploads", files, BASIS, ANCHOR,
                                        baseline=saved, progress=lambda _: None)
    with TestClient(create_app(result / "run", lambda: EventStore(result / "store/events.sqlite", read_only=True),
                               registry=root)) as client:
        summary = client.get("/summary").json()
        assert summary["baseline_version"] == info.version
        assert summary["training_events"] == summary["calibration_events"] == 0
        assert summary["ingestion"]["duplicates_collapsed"] == summary["ingestion"]["rejected"] == 1
        coverage = summary["coverage"]
        assert coverage["normalized_events"] == coverage["rule_scanned_events"] == 17
        assert coverage["ml_eligible_events"] == 16 and coverage["ml_scored_events"] == 15
        assert coverage["by_source"]["dns"]["ml_no_saved_model"] == 1
        assert coverage["by_source"]["auth"]["ml_ineligible"] == 1
        assert client.get("/baselines").json()["active_baseline_version"] == info.version
        case = client.get("/cases?alerts_only=false").json()[0]
        timeline = Timeline.model_validate(client.get(f"/cases/{case['case_id']}/timeline").json())
        verified = verify_timeline(timeline, result / "data")
        assert verified["verified"] > 0 and verified["mismatched"] == verified["source_missing"] == 0

    signals = [json.loads(line) for line in (result / "run/signals.jsonl").read_text().splitlines()]
    assert sum(signal["detector_id"] == "R001" for signal in signals) == 3
    unscored = [json.loads(line) for line in (result / "run/ml_unscored.jsonl").read_text().splitlines()]
    assert {row["reason"] for row in unscored} == {"ineligible_event", "no_saved_model"}
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


def test_restore_version_and_reject_changed_artifacts(registry):
    root, old, logs = registry
    new = train_uploaded_baseline(root, logs, BASIS, ANCHOR, 0.6, progress=lambda _: None)
    assert {info.version for info in baseline_versions(root)} == {new.version, old.version}
    activate_baseline(root, new.version)
    assert active_version(root) == new.version
    activate_baseline(root, old.version)
    assert active_version(root) == old.version
    (root / new.version / "profiles.json").write_text("{}")
    with pytest.raises(ValueError, match="missing or changed"):
        activate_baseline(root, new.version)
    assert active_version(root) == old.version


def test_reject_overlap_and_insufficient_history(registry, tmp_path):
    root, info, logs = registry
    saved = load_baseline(root, info.version)
    with pytest.raises(ValueError, match="All investigation events must be later"):
        run_uploaded_investigation(tmp_path / "uploads", logs, BASIS, ANCHOR,
                                   baseline=saved, progress=lambda _: None)
    with pytest.raises(ValueError, match="Insufficient history"):
        train_uploaded_baseline(root, auth_file([auth_line(0)]), BASIS, ANCHOR, 0.7, progress=lambda _: None)
    assert [version.version for version in baseline_versions(root)] == [info.version]
