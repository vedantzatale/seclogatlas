from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from seclog_atlas.contracts import SourceType
from seclog_atlas.dashboard import uploads
from seclog_atlas.dashboard.uploads import completed_uploads, run_uploaded_investigation, upload_fingerprint
from seclog_atlas.ingestion.timestamps import TimeBasis
from seclog_atlas.storage.event_store import EventStore

AUTH = b"1,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n"
ANCHOR = datetime(2026, 1, 5, tzinfo=timezone.utc)
APP = Path(__file__).resolve().parents[3] / "dashboard" / "app.py"


def test_uploads_keep_bytes_and_generate_manifest_for_declared_sources(tmp_path):
    root = tmp_path / "uploads"
    dns = gzip.compress(b"1,C1,C2\n")
    files = {SourceType.AUTH: ("first.csv", AUTH), SourceType.DNS: ("second.txt.gz", dns),
             SourceType.PROCESS: ("empty.txt", b"")}
    progress = []
    first = run_uploaded_investigation(root, files, TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=progress.append)
    second = run_uploaded_investigation(root, files, TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=progress.append)
    assert first != second and set(completed_uploads(root)) == {first, second}
    assert (first / "data/raw/auth.txt").read_bytes() == AUTH
    assert (first / "data/raw/dns.txt.gz").read_bytes() == dns
    snapshot = json.loads((first / "data/dataset_manifest.json").read_text())
    assert set(snapshot["files"]) == {"auth", "dns", "process"}
    summary = json.loads((first / "run/summary.json").read_text())
    assert summary["ingestion"]["events"] == 2 and summary["cases"] == summary["alerting_cases"] == 0
    performance = json.loads((first / "run/performance.json").read_text())
    assert performance["normalized_events"] == 2
    assert performance["total_seconds"] >= performance["feature_extraction_seconds"]
    assert any("Extracting chronological features" == message for message in progress)
    with EventStore(first / "store/events.sqlite", read_only=True) as store:
        events = list(store.iter_events(snapshot["dataset_id"]))
        assert {e.source_type for e in events} == {SourceType.AUTH, SourceType.DNS}
        assert all(store.raw_references_for(e.event_id) for e in events)


@pytest.mark.parametrize("filename,payload,error", [
    ("../auth.txt", AUTH, "without a directory path"),
    ("C:\\auth.txt", AUTH, "without a directory path"),
    ("auth.json", AUTH, "Choose a"),
    ("auth.txt.gz", AUTH, "not gzip"),
    ("auth.txt.gz", b"\x1f\x8b", "corrupt or incomplete"),
    ("auth.txt", b"\xff", "UTF-8"),
    ("auth.txt", b"\x00", "NUL"),
])
def test_invalid_upload_never_creates_workspace(tmp_path, filename, payload, error):
    root = tmp_path / "uploads"
    with pytest.raises(ValueError, match=error):
        run_uploaded_investigation(root, {SourceType.AUTH: (filename, payload)},
                                   TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    assert not root.exists()


def test_payload_and_decompression_limits(tmp_path, monkeypatch):
    root = tmp_path / "uploads"
    monkeypatch.setattr(uploads, "MAX_UPLOAD_MIB", 0)
    with pytest.raises(ValueError, match="upload limit"):
        run_uploaded_investigation(root, {SourceType.AUTH: ("auth.txt", AUTH)},
                                   TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    monkeypatch.setattr(uploads, "MAX_UPLOAD_MIB", 16)
    monkeypatch.setattr(uploads, "MAX_EXPANDED_BYTES", 60)
    with pytest.raises(ValueError, match="Decoded log exceeds"):
        run_uploaded_investigation(root, {SourceType.AUTH: ("auth.txt.gz", gzip.compress(AUTH * 2))},
                                   TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    monkeypatch.setattr(uploads, "MAX_TOTAL_EXPANDED_BYTES", 60)
    with pytest.raises(ValueError, match="Combined"):
        run_uploaded_investigation(root, {SourceType.AUTH: ("auth.txt", AUTH), SourceType.DNS: ("dns.txt", AUTH)},
                                   TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    assert not root.exists()


def test_shared_event_limit_leaves_incomplete_run_out_of_history(tmp_path, monkeypatch):
    root = tmp_path / "uploads"
    monkeypatch.setattr("seclog_atlas.investigation.MAX_EVENTS", 1)
    with pytest.raises(ValueError, match="1-event limit"):
        run_uploaded_investigation(root, {SourceType.AUTH: ("auth.txt", AUTH),
                                         SourceType.DNS: ("dns.txt", b"1,C1,C2\n")},
                                   TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    assert completed_uploads(root) == []
    assert len(list(root.iterdir())) == 1


def test_identical_submission_fingerprint_tracks_source_and_bytes():
    first = {SourceType.AUTH: ("a.txt", AUTH), SourceType.DNS: ("b.txt", b"")}
    assert upload_fingerprint(first, TimeBasis.RELATIVE_SECONDS, ANCHOR) == upload_fingerprint(
        dict(reversed(list(first.items()))), TimeBasis.RELATIVE_SECONDS, ANCHOR)
    assert upload_fingerprint(first, TimeBasis.RELATIVE_SECONDS, ANCHOR) != upload_fingerprint(
        {**first, SourceType.DNS: ("b.txt", b"1,C1,C2\n")}, TimeBasis.RELATIVE_SECONDS, ANCHOR)


def test_previous_upload_can_be_reopened_from_the_dashboard(tmp_path, monkeypatch):
    root = tmp_path / "uploads"
    monkeypatch.setenv("SECLOG_UPLOAD_ROOT", str(root))
    investigation = run_uploaded_investigation(root, {SourceType.AUTH: ("auth.txt", AUTH)},
                                               TimeBasis.RELATIVE_SECONDS, ANCHOR, progress=lambda _: None)
    at = AppTest.from_file(str(APP)).run()
    at.sidebar.radio[0].set_value("New Investigation").run()
    assert not at.exception
    at.button[-1].click().run()
    assert not at.exception
    assert at.sidebar.radio[0].value == "Overview"
    assert any(investigation.parent.name in item.value for item in at.caption)
