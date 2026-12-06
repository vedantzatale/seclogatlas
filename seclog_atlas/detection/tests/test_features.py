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


def test_feature_counts():
    assert len(EVENT_FEATURES) == 21 and len(ENTITY_WINDOW_FEATURES) == 12


# ---- profiles, sequence statistics, peer groups (M6) --------------------------------

def test_rarity_and_popularity_use_the_users_own_history(cfg):
    events = [ev(t, dst="C2") for t in range(0, 80, 10)] + [ev(100, dst="C2"), ev(110, dst="C9")]
    table = extract_event_features(events, cfg)
    usual, new = row(table, events[-2]), row(table, events[-1])
    assert usual["user_dst_rarity"] == -math.log(9 / 10)          # 8 of 8 prior decisions went to C2
    assert new["user_dst_rarity"] == -math.log(1 / 11)
    assert usual["dst_popularity"] == math.log1p(1) and new["dst_popularity"] == 0


def test_sequence_surprisal_is_high_for_an_unseen_hop(cfg):
    a = cfg.features.sequence_smoothing
    loop = [ev(t, dst="C2" if t % 20 == 0 else "C3") for t in range(0, 200, 10)]     # C2, C3, C2, C3 ...
    usual, odd = ev(200, dst="C2"), ev(210, dst="C7")
    table = extract_event_features(loop + [usual, odd], cfg)
    r_usual, r_odd = row(table, usual), row(table, odd)
    # before `usual`: 9 completed hops out of C3 (the last C3 has no successor yet), all to C2;
    # the user has 2 destinations
    assert r_usual["user_seq_surprisal"] == -math.log((9 + a) / (9 + a * 3))
    assert r_odd["user_seq_surprisal"] > r_usual["user_seq_surprisal"] + 2
    assert math.isnan(row(table, loop[0])["user_seq_surprisal"])


def test_consecutive_failures_span_windows_and_reset_on_success(cfg):
    slow = [ev(t * 1800, ok=False) for t in range(9)]                 # 30 min apart: no window holds them
    success, after = ev(9 * 1800), ev(9 * 1800 + 5)
    table = extract_event_features(slow + [success, after], cfg)
    assert row(table, success)["user_consecutive_failures"] == math.log1p(9)
    assert row(table, success)["user_failures_window"] <= 1
    assert row(table, after)["user_consecutive_failures"] == 0


def test_peer_share_uses_groups_fitted_on_training(cfg):
    from seclog_atlas.detection import fit_rule_baseline

    team_a = [ev(i, user=f"A{k}@D", dst=f"C{10 + i % 3}") for k in range(4) for i in range(6)]
    team_b = [ev(i, user=f"B{k}@D", dst=f"C{20 + i % 3}") for k in range(4) for i in range(6)]
    two = load_config(overrides={"features": {"peer_groups": 2}})
    baseline = fit_rule_baseline(team_a + team_b, two)
    assert len({baseline.peer_groups[f"A{k}@D"] for k in range(4)}) == 1
    assert baseline.peer_groups["A0@D"] != baseline.peer_groups["B0@D"]
    usual, foreign, stranger = ev(100, user="A0@D", dst="C11"), ev(101, user="A0@D", dst="C21"), ev(102, user="Z@D")
    table = extract_event_features(team_a + team_b + [usual, foreign, stranger], two, baseline)
    assert row(table, usual)["peer_dst_share"] == 1.0                 # all 4 of team A used C11
    assert row(table, foreign)["peer_dst_share"] == 0.0               # only team B used C21
    assert math.isnan(row(table, stranger)["peer_dst_share"])         # not in training: no peer group
    assert math.isnan(row(extract_event_features([usual], two), usual)["peer_dst_share"])   # no baseline


def test_count_min_sketch_never_undercounts():
    from seclog_atlas.detection.features import CountMinSketch

    sketch = CountMinSketch(1024)
    truth = {f"k{i}": i % 7 + 1 for i in range(5000)}               # far more keys than columns
    for key, n in truth.items():
        sketch.add(key, n)
    assert all(sketch.get(k) >= n for k, n in truth.items())
    exact = CountMinSketch(1 << 20)
    exact.add("a|b|c", 3)
    assert exact.get("a|b|c") == 3 and exact.get("a|b|d") == 0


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
    assert "hour_of_day_frequency" not in table.feature_names and table.X.shape[1] == 20


def test_entity_window_features_and_novelty(cfg):
    w = cfg.features.window_seconds
    events = [ev(0, ok=False, dst="C2"), ev(30, dst="C2"), ev(w + 5, dst="C2"), ev(w + 9, dst="C8")]
    table = extract_entity_window_features(events, cfg)
    assert len(table) == 2
    first, second = (dict(zip(table.feature_names, x)) for x in table.X)
    assert (first["events"], first["failures"], first["failure_ratio"], first["new_dst_hosts"]) == (2, 1, 0.5, 1)
    assert second["new_dst_hosts"] == 1          # C8 new; C2 was seen in an earlier window
    assert table.row_event_ids[0] == (events[0].event_id, events[1].event_id)
