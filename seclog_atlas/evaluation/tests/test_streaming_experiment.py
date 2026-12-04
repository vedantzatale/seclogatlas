"""
The streamed experiment (bounded memory, over the SQLite store) must reproduce the
in-memory harness exactly: same split, threshold, predictions, groups and metrics.
"""

import csv
from datetime import datetime, timezone

import numpy as np
import pytest

from seclog_atlas.detection import load_config
from seclog_atlas.detection.tests.conftest import ev
from seclog_atlas.evaluation.experiments import export_results, load_dataset, run_experiment, summary
from seclog_atlas.evaluation.labels import load_dataset_labels
from seclog_atlas.evaluation.streaming import (
    StreamProfile,
    chronological_stream,
    run_streaming_experiment,
)
from seclog_atlas.ingestion import DatasetManifest, ingest_to_store
from seclog_atlas.storage import EventStore
from seclog_atlas.synthetic import generate_demo_dataset


@pytest.fixture(scope="module")
def both(tmp_path_factory):
    root = tmp_path_factory.mktemp("stream-exp")
    generate_demo_dataset(root / "data")
    manifest_path = root / "data" / "dataset_manifest.json"
    cfg = load_config()

    manifest, result, labels = load_dataset(manifest_path)
    memory = run_experiment(result.events, labels, cfg, dataset_id=manifest.dataset_id,
                            label_completeness=manifest.label_completeness)

    manifest = DatasetManifest.load(manifest_path)
    store = EventStore(root / "events.sqlite")
    ingest_to_store(manifest, store, manifest.time_anchor_utc, batch_size=1000, dedupe_window=500)
    stream_labels = load_dataset_labels(manifest, lambda: store.iter_events(manifest.dataset_id),
                                        lambda: store.iter_raw_references(manifest.dataset_id))
    streamed = run_streaming_experiment(store, manifest.dataset_id, stream_labels, cfg, work_dir=root / "work",
                                        label_completeness=manifest.label_completeness,
                                        profile=StreamProfile(score_chunk=333, progress_every=10**9))
    yield root, memory, streamed
    store.close()


def test_summary_is_identical(both):
    _, memory, streamed = both
    assert summary(streamed) == summary(memory)


def test_predictions_and_groups_are_identical(both):
    _, memory, streamed = both
    population = list(streamed.population_ids())
    assert population == memory.population
    for name in ("B0", "B1", "B2"):
        assert [int(v) for v in streamed.predictions[name]] == [memory.predictions[name][e] for e in population]
        np.testing.assert_allclose(streamed.scores[name], [memory.scores[name][e] for e in population], rtol=0, atol=0)
    assert [g.group_id for g in streamed.groups["B2"]] == [g.group_id for g in memory.groups["B2"]]
    assert [s.signal_id for s in streamed.data_quality_signals] == \
        sorted([s.signal_id for s in memory.data_quality_signals],
               key=[s.signal_id for s in streamed.data_quality_signals].index)


def test_exported_predictions_are_identical(both):
    root, memory, streamed = both
    export_results(memory, root / "out_memory")
    export_results(streamed, root / "out_stream")
    for name in ("predictions.csv", "summary.json", "metrics_B0.json", "metrics_B1.json", "metrics_B2.json",
                 "groups_B2.jsonl"):
        assert (root / "out_memory" / name).read_bytes() == (root / "out_stream" / name).read_bytes(), name


def test_training_sample_cap_is_used_and_reported(both, tmp_path):
    root, _, full = both
    manifest = DatasetManifest.load(root / "data" / "dataset_manifest.json")
    with EventStore(root / "events.sqlite") as store:
        labels = load_dataset_labels(manifest, lambda: store.iter_events(manifest.dataset_id),
                                     lambda: store.iter_raw_references(manifest.dataset_id))
        capped = run_streaming_experiment(store, manifest.dataset_id, labels, load_config(), work_dir=tmp_path,
                                          profile=StreamProfile(train_sample_max=500))
    assert capped.resources["train_sampled"] and capped.trained.train_rows_used == 500
    assert capped.trained.train_rows_seen == full.trained.train_rows_seen
    assert capped.trained.split.to_dict() == full.trained.split.to_dict()     # the split never depends on it


def test_incomplete_dataset_is_refused(tmp_path):
    with EventStore(tmp_path / "s.sqlite") as store:
        store.begin_dataset("half", "{}", datetime(2026, 1, 5, tzinfo=timezone.utc))
        with pytest.raises(ValueError, match="not completely ingested"):
            run_streaming_experiment(store, "half", [], load_config(), work_dir=tmp_path)


def test_chronological_stream_orders_ties_by_event_id_and_rejects_disorder():
    events = [ev(1), ev(1), ev(1), ev(2), ev(2)]
    assert [e.event_id for e in chronological_stream(events)] == \
        [e.event_id for e in sorted(events, key=lambda e: (e.event_time, e.event_id))]
    with pytest.raises(ValueError):
        list(chronological_stream([ev(2), ev(1)]))


def test_population_file_matches_prediction_rows(both):
    root, _, streamed = both
    with (root / "out_stream" / "predictions.csv").open() as handle:
        rows = list(csv.DictReader(handle))
    assert [r["event_id"] for r in rows] == list(streamed.population_ids())
