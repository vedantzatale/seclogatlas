"""FR-08: separate ground-truth labels; LANL red-team matching; partial labels stay partial."""

import pytest

from seclog_atlas.evaluation.labels import load_dataset_labels, load_lanl_redteam
from seclog_atlas.ingestion import DatasetManifest, ingest_dataset
from seclog_atlas.ingestion.tests.conftest import FIXTURE_MANIFEST, INGEST_TIME


@pytest.fixture(scope="module")
def result():
    return ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), INGEST_TIME)


def by_sid(result):
    return {e.event_id: e.source_event_id for e in result.events}


def test_redteam_row_matches_the_lateral_logon(result):
    labels = load_lanl_redteam(result.manifest.resolve("protected/redteam.txt"), result.manifest, result.events)
    assert [by_sid(result)[l.event_id] for l in labels] == ["auth:7"]


def test_unmatched_redteam_rows_are_kept_without_event(tmp_path, result):
    path = tmp_path / "redteam.txt"
    path.write_text("3900,U101@DOM1,C305,C1024\n9999,U1@DOM1,C1,C2\n")
    labels = load_lanl_redteam(path, result.manifest, result.events)
    assert [l.event_id is None for l in labels] == [False, True]


def test_scenario_labels_resolve_through_raw_references(result):
    labels = load_dataset_labels(result.manifest, result.events, result.raw_references)
    scenario = [l for l in labels if l.label_source == "scenario:SCN-001"]
    steps = {by_sid(result)[l.event_id]: l.label for l in scenario}
    assert steps["auth:2"] == "attack_step:1" and steps["auth:7"] == "attack_step:5"
    assert steps["auth:8"] == "benign_alternative"
    assert "auth:1" not in steps, "background events are unknown, not labelled benign"
