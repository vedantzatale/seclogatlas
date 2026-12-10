"""Label-free CLI ingestion and investigation through the existing UI and API."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from scripts.investigate_logs import main
from seclog_atlas.api.app import create_app
from seclog_atlas.contracts import Timeline
from seclog_atlas.dashboard.data import load_cases, load_signals, load_summary
from seclog_atlas.storage import EventStore, LabelStore
from seclog_atlas.timeline import verify_timeline

AUTH_COLUMNS = ("time src_user dst_user src_computer dst_computer auth_type logon_type auth_orientation success"
                .split())
APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"


def _auth(offset, user="U1", host="C1", outcome="Success"):
    return f"{offset},{user}@DOM1,{user}@DOM1,{host},C2,Kerberos,Network,LogOn,{outcome}"


def _input(root, rows):
    root.mkdir()
    manifest = root / "dataset_manifest.json"
    (root / "auth.txt").write_text("".join(row + "\n" for row in rows), encoding="utf-8")
    manifest.write_text(json.dumps({
        "dataset_id": "unlabeled-fixture", "kind": "controlled_synthetic", "format": "lanl_cyber1",
        "time_basis": "relative_seconds", "time_anchor_utc": "2026-01-01T00:00:00Z",
        "files": {"auth": {"path": "auth.txt", "columns": AUTH_COLUMNS}},
        "protected_paths": ["protected/"], "incident_notes": "evaluation metadata to discard",
    }), encoding="utf-8")
    return manifest


def _run(manifest, out, *args):
    assert main(["--manifest", str(manifest), "--out", str(out), *args]) == 0
    return load_summary(out / "run")


def test_unlabeled_cases_api_and_provenance(tmp_path, monkeypatch):
    earlier = [_auth(n * 60) for n in range(24)]
    later = [_auth(1500 + n, "NEW", "C99", "Fail") for n in range(5)]
    later += [_auth(1510, "NEW", "C99")]
    manifest = _input(tmp_path / "inputs", earlier + later)
    protected = manifest.parent / "protected"
    protected.mkdir()
    (protected / "scenario.json").write_text("This must never be read", encoding="utf-8")

    original_open = Path.open

    def checked_open(path, *args, **kwargs):
        assert not path.resolve().is_relative_to(protected.resolve())
        return original_open(path, *args, **kwargs)

    def unexpected_label_store(*args, **kwargs):
        pytest.fail("The operational CLI accessed the label store")

    monkeypatch.setattr(Path, "open", checked_open)
    monkeypatch.setattr(LabelStore, "__init__", unexpected_label_store)
    out = tmp_path / "output"
    summary = _run(manifest, out, "--investigate-from", "2026-01-01T00:25:00Z")
    assert summary["mode"] == "investigation"
    assert summary["investigated_events"] == 6
    assert "metrics" not in summary
    assert not (out / "store" / "labels.sqlite").exists()
    assert not (out / "data" / "protected").exists()
    assert "incident_notes" not in (out / "data" / "dataset_manifest.json").read_text()
    assert {"R001", "R002"} <= {s.detector_id for s in load_signals(out / "run").values()}
    cases = load_cases(out / "run")
    assert cases and cases[0].alert
    assert "host:C99" in cases[0].entity_keys and "user:NEW@DOM1" in cases[0].entity_keys

    with TestClient(create_app(out / "run", lambda: EventStore(out / "store" / "events.sqlite", read_only=True))) as api:
        assert api.get("/summary").json() == summary
        queue = api.get("/cases")
        assert queue.status_code == 200 and queue.json()[0]["case_id"] == cases[0].case_id
        response = api.get(f"/cases/{cases[0].case_id}/timeline")
        assert response.status_code == 200
    timeline = Timeline.model_validate(response.json())
    verification = verify_timeline(timeline, out / "data")
    assert verification["verified"] == verification["references"] > 0


@pytest.mark.parametrize("rows", [[], [_auth(n * 60) for n in range(12)]], ids=["empty", "normal"])
def test_quiet_logs_never_require_a_case(tmp_path, monkeypatch, rows):
    manifest = _input(tmp_path / "inputs", rows)
    out = tmp_path / "output"
    summary = _run(manifest, out)
    assert summary["ingestion"]["events"] == len(rows)
    assert summary["alerting_cases"] == summary["cases"] == 0
    assert load_cases(out / "run") == []

    monkeypatch.setattr(sys, "argv", [str(APP), "--store", str(out / "store"), "--run", str(out / "run"),
                                    "--data-root", str(out / "data")])
    dashboard = AppTest.from_file(str(APP)).run()
    assert not dashboard.exception
    assert any("Unlabeled investigation" in node.value for node in dashboard.caption)
    dashboard.sidebar.radio[0].set_value("Case investigation").run()
    assert not dashboard.exception
    assert any("No cases" in node.value for node in dashboard.info)


def test_quality_retains_missing_optional_fields_and_counts_bad_rows(tmp_path):
    optional = "0,?,U1@DOM1,C1,C2,?,Network,LogOn,Success"
    manifest = _input(tmp_path / "inputs", [optional, optional, "bad,row", _auth(10**30)])
    out = tmp_path / "output"
    summary = _run(manifest, out)
    assert summary["ingestion"] == {"rows_read": 4, "events": 1, "rejected": 2, "duplicates_collapsed": 1}
    with EventStore(out / "store" / "events.sqlite", read_only=True) as store:
        event, = store.iter_events("unlabeled-fixture")
        assert event.multiplicity == 2
        assert event.user_id is None and any(flag.field == "user_id" for flag in event.quality_flags)
        assert event.raw_attributes["auth_type"] == "?"
        assert len(store.raw_references_for(event.event_id)) == 2
        assert any("out of range" in e.error for e in store.parse_errors(event.dataset_id))


def test_investigation_suffix_does_not_change_baseline_or_threshold(tmp_path):
    history = [_auth(n * 60, f"U{n % 3}") for n in range(90)]
    from_time = "2026-01-01T01:30:00Z"
    outputs = [tmp_path / "one", tmp_path / "two"]
    summaries = []
    for i, later in enumerate(([_auth(5400)], [_auth(5400), _auth(5401, "NEW", "C99", "Fail")])):
        manifest = _input(tmp_path / f"input{i}", history + later)
        summaries.append(_run(manifest, outputs[i], "--investigate-from", from_time))
    assert [s["investigated_events"] for s in summaries] == [1, 2]
    first, second = (s["models"]["auth"] for s in summaries)
    assert first["status"] == second["status"] == "fitted"
    assert first["threshold"] == second["threshold"]
    assert first["policy"] == second["policy"] == "quantile"
    assert first["training_rows"] + first["calibration_rows"] == 90
    assert (outputs[0] / "run/rule_baseline.json").read_bytes() == (outputs[1] / "run/rule_baseline.json").read_bytes()


def test_existing_output_is_preserved(tmp_path, capsys):
    manifest = _input(tmp_path / "input", [])
    out = tmp_path / "output"
    out.mkdir()
    sentinel = out / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")
    with pytest.raises(SystemExit, match="2"):
        main(["--manifest", str(manifest), "--out", str(out)])
    assert "Output already exists" in capsys.readouterr().err
    assert list(out.iterdir()) == [sentinel]


def test_manifest_cannot_point_at_an_absolute_windows_path(tmp_path, capsys):
    manifest = _input(tmp_path / "input", [])
    payload = json.loads(manifest.read_text())
    payload["files"]["auth"]["path"] = "C:/outside/raw/auth.txt"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    out = tmp_path / "output"
    with pytest.raises(SystemExit, match="2"):
        main(["--manifest", str(manifest), "--out", str(out)])
    assert "dataset-relative path" in capsys.readouterr().err
    assert not out.exists()
