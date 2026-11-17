"""TC-08, TC-09, TC-10: Isolation Forest training, scoring, thresholds, persistence, explanations."""

import random

import numpy as np
import pytest

from seclog_atlas.contracts import DetectorType, SignalScoreType
from seclog_atlas.detection import (
    SchemaMismatchError,
    anomaly_signals,
    build_model_card,
    explain,
    extract_event_features,
    fit_detector,
    load_config,
    load_detector,
    render_model_card,
    save_detector,
    score,
    select_threshold,
    set_threshold,
)
from seclog_atlas.detection.config import ThresholdConfig
from seclog_atlas.detection.tests.conftest import T0, ev


@pytest.fixture(scope="module")
def data():
    """Regular users with stable habits, plus one user hammering a new host with failures."""
    rng = random.Random(7)
    normal = []
    for i in range(400):
        u = rng.randint(1, 8)
        normal.append(ev(i * 120 + rng.randint(0, 60), user=f"U{u}@D", src=f"C{u}", dst=f"C{100 + u % 3}",
                         ok=rng.random() > 0.05))
    attack = [ev(60_000 + i * 2, user="U66@D", src="C66", dst="C999", ok=i == 19) for i in range(20)]
    events = normal + attack
    cfg = load_config()
    table = extract_event_features(events, cfg)
    train = table.subset({e.event_id for e in normal[:300]})
    return cfg, events, table, train, {e.event_id for e in attack}


def test_training_is_deterministic(data):
    cfg, _, table, train, _ = data
    a, b = fit_detector(train, cfg), fit_detector(train, cfg)
    np.testing.assert_array_equal(score(a, table), score(b, table))


def test_scores_are_in_unit_interval_and_attack_ranks_higher(data):
    cfg, _, table, train, attack = data
    s = score(fit_detector(train, cfg), table)
    assert ((s > 0) & (s <= 1)).all()
    is_attack = np.array([r in attack for r in table.row_ids])
    assert s[is_attack].mean() > s[~is_attack].mean()


def test_excluded_rows_are_not_used_for_training(data):
    cfg, _, _, train, _ = data
    excluded = set(train.row_ids[:50])
    detector = fit_detector(train, cfg, exclude_row_ids=excluded)
    assert (detector.train_rows, detector.excluded_rows) == (250, 50)


def test_max_f1_threshold():
    t, meta = select_threshold([0.9, 0.8, 0.7, 0.2], [1, 1, 0, 0], ThresholdConfig(policy="max_f1", quantile=0.99))
    assert t == 0.8 and meta["validation_f1"] == 1.0


def test_max_f1_never_splits_tied_scores():
    t, meta = select_threshold([0.9, 0.5, 0.5, 0.1], [1, 1, 0, 0], ThresholdConfig(policy="max_f1", quantile=0.99))
    assert t in (0.9, 0.5)
    assert meta["validation_precision"] in (1.0, round(2 / 3, 6))


def test_auto_policy_falls_back_to_quantile_without_positives():
    scores = np.linspace(0, 1, 101)
    t, meta = select_threshold(scores, [0] * 101, ThresholdConfig(policy="auto", quantile=0.9))
    assert meta["policy"] == "quantile" and t == pytest.approx(0.9)
    t, meta = select_threshold(scores, None, ThresholdConfig(policy="auto", quantile=0.9))
    assert meta["policy"] == "quantile"


def test_fixed_and_invalid_policies():
    assert select_threshold([0.1], None, ThresholdConfig(policy="fixed", quantile=0.9, fixed=0.6))[0] == 0.6
    with pytest.raises(ValueError):
        select_threshold([0.1], None, ThresholdConfig(policy="max_f1", quantile=0.9))
    with pytest.raises(ValueError):
        select_threshold([], None, ThresholdConfig(policy="quantile", quantile=0.9))


def test_signals_require_threshold_and_carry_provenance(data):
    cfg, events, table, train, attack = data
    detector = fit_detector(train, cfg)
    s = score(detector, table)
    by_id = {e.event_id: e for e in events}
    with pytest.raises(ValueError, match="threshold"):
        anomaly_signals(detector, table, s, by_id, cfg)
    set_threshold(detector, float(np.quantile(s, 0.97)), {"policy": "quantile"})
    signals = anomaly_signals(detector, table, s, by_id, cfg)
    assert signals and all(sig.score >= detector.threshold for sig in signals)
    for sig in signals:
        assert sig.detector_type == DetectorType.ANOMALY_MODEL
        assert sig.score_type == SignalScoreType.ANOMALY_SCORE
        assert "Not a probability" in sig.reason
        assert len([k for k in sig.matched_features if k.endswith("__robust_z")]) == cfg.anomaly.explanation_top_k


def test_explanation_points_at_the_unusual_feature(data):
    cfg, _, table, train, attack = data
    detector = fit_detector(train, cfg)
    last_attack = max(i for i, r in enumerate(table.row_ids) if r in attack)
    top = [name for name, _, _ in explain(detector, table.X[last_attack], 3)]
    assert {"user_failures_window", "user_events_window", "dst_failures_window"} & set(top)


def test_save_load_gives_identical_scores(tmp_path, data):
    cfg, _, table, train, _ = data
    detector = set_threshold(fit_detector(train, cfg), 0.6, {"policy": "fixed"})
    loaded = load_detector(save_detector(detector, tmp_path), expected=table)
    np.testing.assert_array_equal(score(detector, table), score(loaded, table))
    assert loaded.threshold == 0.6


def test_schema_mismatch_is_refused(tmp_path, data):
    cfg, events, _, train, _ = data
    path = save_detector(fit_detector(train, cfg), tmp_path)
    other = extract_event_features(events, load_config(overrides={"features": {"use_hour_of_day": False}}))
    with pytest.raises(SchemaMismatchError):
        load_detector(path, expected=other)
    with pytest.raises(SchemaMismatchError):
        score(load_detector(path), other)


def test_model_card_states_limits(data):
    cfg, _, _, train, _ = data
    detector = set_threshold(fit_detector(train, cfg), 0.6, {"policy": "fixed"})
    card = build_model_card(detector, cfg, dataset="unit-test synthetic", trained_at=T0)
    assert "Not a probability" in card["score"] and card["training"]["rows_used"] == 300
    assert "Limitations" in render_model_card(card)
