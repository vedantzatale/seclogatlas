"""
Streaming ingestion (NFR-06): the batched SQLite path must produce exactly what the
in-memory path produces, with bounded memory, and a crashed load must be detectable.
"""

import sqlite3

import pytest

from seclog_atlas.contracts import NormalizedEvent
from seclog_atlas.evaluation.labels import load_dataset_labels
from seclog_atlas.ingestion import DatasetManifest, build_quality_report, ingest_dataset, ingest_to_store, quality_report
from seclog_atlas.ingestion.tests.conftest import FIXTURE_MANIFEST, INGEST_TIME
from seclog_atlas.storage import EventStore
from seclog_atlas.storage.event_store import StoreFormatError
from seclog_atlas.synthetic import DemoConfig, generate_demo_dataset


@pytest.fixture(scope="module")
def demo_manifest(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    generate_demo_dataset(out, DemoConfig(days=4))
    return DatasetManifest.load(out / "dataset_manifest.json")


def _stream(manifest, path, **kwargs):
    store = EventStore(path)
    summary = ingest_to_store(manifest, store, INGEST_TIME, **kwargs)
    return store, summary


@pytest.mark.parametrize("which", ["fixture", "demo"])
def test_streamed_store_equals_in_memory_ingestion(tmp_path, demo_manifest, which):
    manifest = DatasetManifest.load(FIXTURE_MANIFEST) if which == "fixture" else demo_manifest
    expected = ingest_dataset(manifest, INGEST_TIME)
    store, summary = _stream(manifest, tmp_path / "s.sqlite", batch_size=7, dedupe_window=50)
    with store:
        assert list(store.iter_events(manifest.dataset_id)) == expected.events
        assert sorted(store.iter_raw_references(manifest.dataset_id), key=lambda r: r.source_event_id) == \
            sorted(expected.raw_references, key=lambda r: r.source_event_id)
        assert store.parse_errors(manifest.dataset_id) == sorted(expected.parse_errors,
                                                                 key=lambda e: e.source_event_id)
        assert store.dataset_status(manifest.dataset_id) == "complete"
    assert quality_report(manifest, summary.stats, summary.quality, summary.coverage) == build_quality_report(expected)


def test_demo_duplicates_are_collapsed_by_a_small_window(tmp_path, demo_manifest):
    expected = ingest_dataset(demo_manifest, INGEST_TIME)
    collapsed = sum(s.duplicates_collapsed for s in expected.stats.values())
    assert collapsed > 0
    _, summary = _stream(demo_manifest, tmp_path / "s.sqlite", dedupe_window=5)
    assert sum(s.duplicates_collapsed for s in summary.stats.values()) == collapsed


def test_rows_repeating_beyond_the_window_are_kept_not_dropped(tmp_path, make_dataset):
    line = "100,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success"
    rows = [line] + [f"{100 + i},U{i}@DOM1,U{i}@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for i in range(1, 4)]
    manifest = DatasetManifest.load(make_dataset("window-test", auth=rows + [line]))
    store, summary = _stream(manifest, tmp_path / "s.sqlite", dedupe_window=2)
    with store:
        assert summary.rows_read == 5 and summary.events == 5          # nothing lost
        assert store.count_events("window-test") == 5
    exact = ingest_dataset(manifest, INGEST_TIME)
    assert len(exact.events) == 4                                       # exact path collapses it


def test_labels_from_store_streams_match_in_memory_labels(tmp_path, demo_manifest):
    expected = ingest_dataset(demo_manifest, INGEST_TIME)
    store, _ = _stream(demo_manifest, tmp_path / "s.sqlite")
    with store:
        streamed = load_dataset_labels(demo_manifest, lambda: store.iter_events(demo_manifest.dataset_id),
                                       lambda: store.iter_raw_references(demo_manifest.dataset_id))
    assert streamed == load_dataset_labels(demo_manifest, expected.events, expected.raw_references)
    assert {l.match_key["incident_id"] for l in streamed} == {"INC-001"}    # a 4-day demo holds only INC-001
    assert all(l.event_id for l in streamed)


def test_indexed_redteam_matching_equals_streaming_matching(tmp_path):
    from seclog_atlas.ingestion import parse_timestamp

    manifest = DatasetManifest.load(FIXTURE_MANIFEST)
    expected = ingest_dataset(manifest, INGEST_TIME)
    store, _ = _stream(manifest, tmp_path / "s.sqlite")
    with store:
        lookup = store.redteam_lookup(
            manifest.dataset_id, lambda raw: parse_timestamp(raw, manifest.time_basis, manifest.time_anchor_utc)[0])
        indexed = load_dataset_labels(manifest, lambda: iter(()), lambda: store.iter_raw_references(
            manifest.dataset_id), redteam_lookup=lookup)
    streamed = load_dataset_labels(manifest, expected.events, expected.raw_references)
    assert indexed == streamed
    assert any(l.label_source == "lanl_redteam" and l.event_id for l in indexed)


def test_trusted_bulk_read_equals_validated_read(tmp_path, demo_manifest):
    """iter_events skips re-validation for speed; every object must equal a validated rebuild."""
    store, _ = _stream(demo_manifest, tmp_path / "s.sqlite")
    with store:
        events = list(store.iter_events(demo_manifest.dataset_id))
        assert events and all(store.get_event(e.event_id) == e for e in events)
        assert all(NormalizedEvent.model_validate(e.model_dump()) == e for e in events)
        assert any(e.quality_flags for e in events) and any(e.multiplicity > 1 for e in events)


def test_interrupted_load_stays_marked_loading(tmp_path, demo_manifest):
    store = EventStore(tmp_path / "s.sqlite")
    with store:
        store.begin_dataset(demo_manifest.dataset_id, "{}", INGEST_TIME)
        assert store.dataset_status(demo_manifest.dataset_id) == "loading"


def test_reingest_replaces_the_dataset(tmp_path, demo_manifest):
    path = tmp_path / "s.sqlite"
    for _ in range(2):
        store, summary = _stream(demo_manifest, path)
        store.close()
    with EventStore(path) as store:
        assert store.count_events(demo_manifest.dataset_id) == summary.events


def _only(manifest, *sources):
    part = manifest.model_copy(update={"files": {s: f for s, f in manifest.files.items() if s.value in sources}})
    part._root = manifest._root
    return part


def test_appending_sources_equals_one_load(tmp_path, demo_manifest):
    """LANL's process/flows/DNS are cut separately from auth and appended to the same dataset."""
    expected = ingest_dataset(demo_manifest, INGEST_TIME)
    store = EventStore(tmp_path / "s.sqlite")
    with store:
        ingest_to_store(_only(demo_manifest, "auth"), store, INGEST_TIME)
        ingest_to_store(_only(demo_manifest, "process", "netflow", "dns"), store, INGEST_TIME, append=True)
        assert list(store.iter_events(demo_manifest.dataset_id)) == expected.events
        assert store.count_events(demo_manifest.dataset_id) == len(expected.events)
        assert store.coverage(demo_manifest.dataset_id) == expected.coverage
        assert set(store.manifest_json(demo_manifest.dataset_id)["files"]) == {s.value for s in demo_manifest.files}
        assert store.dataset_status(demo_manifest.dataset_id) == "complete"
        with pytest.raises(ValueError, match="already in"):
            ingest_to_store(_only(demo_manifest, "dns"), store, INGEST_TIME, append=True)


def test_append_requires_a_complete_dataset(tmp_path, demo_manifest):
    with EventStore(tmp_path / "s.sqlite") as store:
        with pytest.raises(ValueError, match="completely ingested"):
            ingest_to_store(_only(demo_manifest, "dns"), store, INGEST_TIME, append=True)


def test_old_store_layout_is_refused(tmp_path):
    path = tmp_path / "old.sqlite"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE normalized_event (event_id TEXT PRIMARY KEY, payload TEXT)")
    with pytest.raises(StoreFormatError):
        EventStore(path)
