"""TC-09, TC-12, TC-15: same test population for all baselines, no test-label leakage, reproducible."""

import json

import pytest

from seclog_atlas.contracts import EvaluationLabel
from seclog_atlas.detection import load_config
from seclog_atlas.evaluation.experiments import (
    BaselineContext,
    export_results,
    load_dataset,
    register_baseline,
    registered_baselines,
    run_experiment,
    summary,
)
from seclog_atlas.synthetic import generate_demo_dataset


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    generate_demo_dataset(out)
    manifest, result, labels = load_dataset(out / "dataset_manifest.json")
    return manifest, result.events, labels


@pytest.fixture(scope="module")
def experiment(dataset):
    manifest, events, labels = dataset
    return run_experiment(events, labels, load_config(), dataset_id=manifest.dataset_id,
                          label_completeness="complete")


def test_all_baselines_score_the_same_test_population(experiment):
    test_ids = experiment.trained.split.ids("test")
    assert set(experiment.population) <= test_ids
    for name in ("B0", "B1", "B2"):
        assert list(experiment.predictions[name]) == experiment.population
        assert experiment.metrics[name]["rows"] == len(experiment.population)


def test_each_incident_lies_in_exactly_one_split(experiment):
    campaigns = experiment.trained.split.campaigns
    assert {k: v["split"] for k, v in campaigns.items()} == {
        "INC-001": "train", "INC-002": "validation", "INC-003": "validation",
        "INC-004": "test", "INC-005": "test", "INC-006": "test"}


def test_known_positives_excluded_from_training(experiment):
    assert experiment.trained.detector.excluded_rows == 13               # INC-001 rows in train


def test_test_labels_do_not_influence_predictions(dataset, experiment):
    """Flip every label on test events: threshold and all predictions must be unchanged."""
    manifest, events, labels = dataset
    test_ids = experiment.trained.split.ids("test")
    kept = [l for l in labels if l.event_id not in test_ids]
    flipped_on = [EvaluationLabel(dataset_id=manifest.dataset_id, label_source="generator", label="attack:flipped",
                                  event_id=e, match_key={"incident_id": "FLIP"})
                  for e in experiment.population if e not in experiment.attacks_in_test]
    flipped = run_experiment(events, kept + flipped_on, load_config(), dataset_id=manifest.dataset_id,
                             label_completeness="complete")
    assert flipped.trained.detector.threshold == experiment.trained.detector.threshold
    assert flipped.predictions == experiment.predictions
    assert flipped.metrics["B1"] != experiment.metrics["B1"]          # labels did change, so metrics must


def test_baselines_never_receive_labels():
    assert not any("label" in name or "attack" in name for name in BaselineContext.__dataclass_fields__)


def test_rerun_is_byte_identical_except_timings(tmp_path, dataset, experiment):
    manifest, events, labels = dataset
    again = run_experiment(events, labels, load_config(), dataset_id=manifest.dataset_id,
                           label_completeness="complete")
    a, b = export_results(experiment, tmp_path / "a"), export_results(again, tmp_path / "b")
    for key in a:
        if key != "run_manifest":
            assert a[key].read_bytes() == b[key].read_bytes(), key
    ma, mb = (json.loads(p.read_text()) for p in (a["run_manifest"], b["run_manifest"]))
    for volatile in ("timings_s", "created_at"):
        ma.pop(volatile), mb.pop(volatile)
    assert ma == mb


def test_export_contents(tmp_path, experiment):
    paths = export_results(experiment, tmp_path)
    assert {"predictions", "summary", "run_manifest", "metrics_B0", "metrics_B1", "metrics_B2", "groups_B2"} <= set(paths)
    s = json.loads(paths["summary"].read_text())
    assert s["label_completeness"] == "complete" and s["label_caveat"] is None
    assert "not probabilities" in s["note"]
    manifest = json.loads(paths["run_manifest"].read_text())
    assert manifest["config_hash"] == load_config().config_hash and manifest["random_state"] == 42


def test_partial_labels_add_a_caveat(dataset):
    manifest, events, labels = dataset
    partial = run_experiment(events, labels, load_config(), dataset_id="x", label_completeness="partial",
                             baselines=["B0"])
    assert "lower bound" in summary(partial)["label_caveat"]


def test_new_strategy_can_register(dataset):
    manifest, events, labels = dataset
    register_baseline("ALL", "flag everything (test only)",
                      lambda ctx: ({e: 1 for e in ctx.population}, {e: 1.0 for e in ctx.population}, None))
    try:
        result = run_experiment(events, labels, load_config(), dataset_id="x", baselines=["ALL"])
        assert result.metrics["ALL"]["recall"] == 1.0 and result.metrics["ALL"]["pr_auc"] is not None
    finally:
        from seclog_atlas.evaluation import experiments
        experiments._REGISTRY.pop("ALL")
    assert "ALL" not in registered_baselines()
