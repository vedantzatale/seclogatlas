"""TC-07: features are correct, leakage-safe (past only) and order-independent."""

import math
import random

import numpy as np

from seclog_atlas.detection import extract_entity_window_features, extract_event_features, load_config
from seclog_atlas.detection.features import ENTITY_WINDOW_FEATURES, EVENT_FEATURES
from seclog_atlas.detection.tests.conftest import ev


def row(table, event):
    return dict(zip(table.feature_names, table.X[table.row_ids.index(event.event_id)]))


def stream(n=60, seed=3):
    rng = random.Random(seed)
    return [ev(i * 37, user=f"U{rng.randint(1, 4)}@D", src=f"C{rng.randint(1, 3)}", dst=f"C{rng.randint(4, 9)}",
               ok=rng.random() > 0.3) for i in range(n)]


def test_sixteen_event_features():
    assert len(EVENT_FEATURES) == 16 and len(ENTITY_WINDOW_FEATURES) == 12


def test_first_event_sees_empty_history(cfg):
    first = ev(0, ok=False)
    r = row(extract_event_features([first], cfg), first)
    assert r["user_events_window"] == 0 and r["user_is_new"] == 1 and r["user_host_pair_is_new"] == 1
    assert math.isnan(r["user_failure_ratio_window"]) and math.isnan(r["log_seconds_since_user_prev"])
    assert r["is_failure"] == 1 and r["parse_quality"] == 1 and r["missing_core_fields"] == 0


def test_window_counts_use_prior_events_only(cfg):
    a, b, c, d = ev(0, ok=False), ev(10, ok=False, mult=2), ev(20), ev(30, dst="C3")
    r = row(extract_event_features([a, b, c, d], cfg), d)
    assert r["user_events_window"] == 4        # 1 + 2 (multiplicity) + 1, not counting d itself
    assert r["user_failures_window"] == 3 and r["user_successes_window"] == 1
    assert r["user_failure_ratio_window"] == 0.75
    assert r["user_distinct_dst_hosts_window"] == 1 and r["user_host_pair_is_new"] == 1
    assert r["log_seconds_since_user_prev"] == math.log1p(10)


def test_window_expires_old_events(cfg):
    old, new = ev(0), ev(cfg.features.window_seconds + 1)
    assert row(extract_event_features([old, new], cfg), new)["user_events_window"] == 0


def test_destination_features_track_other_users(cfg):
    a, b, c = ev(0, user="A@D", ok=False), ev(5, user="B@D", ok=False), ev(9, user="C@D")
    r = row(extract_event_features([a, b, c], cfg), c)
    assert r["dst_distinct_users_window"] == 2 and r["dst_failures_window"] == 2


def test_missing_core_fields_reported(cfg):
    e = ev(0, missing=("user_id",))
    r = row(extract_event_features([e], cfg), e)
    assert r["missing_core_fields"] == 1 and r["parse_quality"] == 0.75
    assert math.isnan(r["user_events_window"])


def test_future_events_never_change_earlier_rows(cfg):
    events = stream()
    full = extract_event_features(events, cfg)
    for k in (1, 10, 30):
        prefix = extract_event_features(events[:k], cfg)
        assert prefix.row_ids == full.row_ids[:k]
        np.testing.assert_array_equal(prefix.X, full.X[:k])


def test_input_order_does_not_matter(cfg):
    events = stream()
    shuffled = events[:]
    random.Random(0).shuffle(shuffled)
    a, b = extract_event_features(events, cfg), extract_event_features(shuffled, cfg)
    assert a.row_ids == b.row_ids
    np.testing.assert_array_equal(a.X, b.X)


def test_hour_of_day_can_be_disabled_for_lanl():
    cfg = load_config(overrides={"features": {"use_hour_of_day": False}})
    table = extract_event_features(stream(5), cfg)
    assert "hour_of_day_frequency" not in table.feature_names and table.X.shape[1] == 15


def test_entity_window_features_and_novelty(cfg):
    w = cfg.features.window_seconds
    events = [ev(0, ok=False, dst="C2"), ev(30, dst="C2"), ev(w + 5, dst="C2"), ev(w + 9, dst="C8")]
    table = extract_entity_window_features(events, cfg)
    assert len(table) == 2
    first, second = (dict(zip(table.feature_names, x)) for x in table.X)
    assert (first["events"], first["failures"], first["failure_ratio"], first["new_dst_hosts"]) == (2, 1, 0.5, 1)
    assert second["new_dst_hosts"] == 1          # C8 new; C2 was seen in an earlier window
    assert table.row_event_ids[0] == (events[0].event_id, events[1].event_id)
