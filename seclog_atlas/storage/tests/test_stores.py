"""Event store round trip, exact filtering, idempotent re-ingest, provenance lookup, label isolation."""

from datetime import timedelta

import pytest

from seclog_atlas.contracts import SourceType, TimeWindow
from seclog_atlas.evaluation.labels import load_dataset_labels
from seclog_atlas.ingestion import DatasetManifest, ingest_dataset
from seclog_atlas.ingestion.tests.conftest import FIXTURE_MANIFEST, INGEST_TIME
from seclog_atlas.storage import EventStore, LabelStore, read_events_jsonl, write_events_jsonl


@pytest.fixture(scope="module")
def result():
    return ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), INGEST_TIME)


@pytest.fixture
def store(tmp_path, result):
    with EventStore(tmp_path / "events.sqlite") as s:
        s.replace_dataset(result.manifest.dataset_id, result.manifest.model_dump_json(), INGEST_TIME,
                          result.events, result.raw_references, result.parse_errors, result.coverage)
        yield s


def test_round_trip_is_exact(store, result):
    assert list(store.iter_events("fixture-scn001")) == result.events


def test_reingest_replaces_instead_of_duplicating(store, result):
    store.replace_dataset(result.manifest.dataset_id, "{}", INGEST_TIME, result.events, result.raw_references,
                          result.parse_errors, result.coverage)
    assert store.count_events("fixture-scn001") == 22


def test_host_filter_is_exact_not_substring(store):
    hosts = {e.source_event_id for e in store.query_events(hosts=["C1"])}
    assert hosts == set(), "C1 must not match C17/C1024"
    c1024 = {e.source_event_id for e in store.query_events(hosts=["C1024"])}
    assert c1024 == {"auth:7", "dns:1", "flows:1", "flows:2"}


def test_combined_filters(store, result):
    anchor = result.manifest.time_anchor_utc
    window = TimeWindow(start=anchor + timedelta(seconds=3600), end=anchor + timedelta(seconds=3625))
    events = store.query_events(source_types=[SourceType.AUTH], users=["U101@DOM1"], window=window)
    assert [e.source_event_id for e in events] == ["auth:2", "auth:3", "auth:4", "auth:5", "auth:6"]
    assert len(store.query_events(source_types=[SourceType.AUTH], limit=3)) == 3


def test_event_traces_to_raw_record(store, result):
    event = next(e for e in result.events if e.source_event_id == "auth:7")
    [ref] = store.raw_references_for(event.event_id)
    assert (ref.file_path, ref.line_number) == ("raw/auth.txt", 7)
    assert store.raw_reference("fixture-scn001", "auth:13").status.value == "parse_error"


def test_parse_errors_and_coverage_persisted(store):
    assert [e.source_event_id for e in store.parse_errors("fixture-scn001")] == ["auth:13"]
    assert any(c.host_id == "C1024" for c in store.coverage("fixture-scn001"))


def test_add_events_is_idempotent(store, result):
    store.add_events(result.events[:3])
    assert store.count_events() == 22


def test_jsonl_round_trip(tmp_path, result):
    write_events_jsonl(tmp_path / "e.jsonl", result.events)
    assert read_events_jsonl(tmp_path / "e.jsonl") == result.events


def test_labels_live_in_a_separate_file(tmp_path, store, result):
    labels = load_dataset_labels(result.manifest, result.events, result.raw_references)
    with LabelStore(tmp_path / "labels.sqlite") as label_store:
        assert label_store.replace_labels("fixture-scn001", labels) == len(labels)
        assert label_store.labels("fixture-scn001") == labels
    tables = {r[0] for r in store._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert not any("label" in t for t in tables)
