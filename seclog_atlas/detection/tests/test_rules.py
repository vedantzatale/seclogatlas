"""TC-04, TC-05, TC-06: every rule fires on its scenario and not on its hard negative."""

from datetime import datetime, timezone

import pytest

from seclog_atlas.contracts import Severity, SignalCategory, SourceType
from seclog_atlas.detection import detect_rule_matches, fit_rule_baseline, load_config, sanitize_events
from seclog_atlas.detection.rules import RULES_VERSION, RuleBaseline
from seclog_atlas.detection.tests.conftest import T0, ev, ids
from seclog_atlas.ingestion import DatasetManifest, ingest_dataset
from seclog_atlas.ingestion.tests.conftest import FIXTURE_MANIFEST


def run(events, cfg, train=()):
    return detect_rule_matches(events, fit_rule_baseline(list(train), cfg), cfg)


def only(signals, rule):
    return [s for s in signals if s.detector_id == rule]


# R001 -----------------------------------------------------------------------

def test_r001_fires_once_per_burst(cfg):
    events = [ev(t, ok=False) for t in range(0, 100, 10)]  # 10 failures in 90 s
    [signal] = only(run(events, cfg), "R001")
    assert ids(signal) == [e.event_id for e in events[:5]]
    assert signal.severity == Severity.MEDIUM and signal.matched_features["failures"] == 5


def test_r001_hard_negatives(cfg):
    four = [ev(t, ok=False) for t in (0, 10, 20, 30)]
    spread = [ev(t, ok=False) for t in (0, 200, 400, 600, 800)]       # never 5 inside 600 s
    other_dst = [ev(t, ok=False, dst=f"C{t}") for t in range(0, 50, 10)]
    for events in (four, spread, other_dst):
        assert only(run(events, cfg), "R001") == []


def test_r001_counts_collapsed_duplicates(cfg):
    assert len(only(run([ev(0, ok=False, mult=5)], cfg), "R001")) == 1


def test_r001_new_burst_after_quiet_period_fires_again(cfg):
    events = [ev(t, ok=False) for t in (0, 1, 2, 3, 4)] + [ev(t, ok=False) for t in (2000, 2001, 2002, 2003, 2004)]
    assert len(only(run(events, cfg), "R001")) == 2


# R002 -----------------------------------------------------------------------

def test_r002_success_after_failures_is_high(cfg):
    events = [ev(0, ok=False), ev(5, ok=False), ev(9, ok=False), ev(12)]
    [signal] = only(run(events, cfg), "R002")
    assert signal.severity == Severity.HIGH and ids(signal) == [e.event_id for e in events]


def test_r002_hard_negatives(cfg):
    two = [ev(0, ok=False), ev(5, ok=False), ev(9)]
    stale = [ev(0, ok=False), ev(5, ok=False), ev(9, ok=False), ev(4000)]
    interrupted = [ev(0, ok=False), ev(5, ok=False), ev(6), ev(9, ok=False), ev(12)]
    other_dst = [ev(0, ok=False, dst="C9"), ev(5, ok=False, dst="C9"), ev(9, ok=False, dst="C9"), ev(12)]
    for events in (two, stale, interrupted, other_dst):
        assert only(run(events, cfg), "R002") == []


def test_fixture_fires_r002_for_u101_only():
    cfg = load_config()
    result = ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), datetime(2026, 1, 5, 3, tzinfo=timezone.utc))
    sid = {e.event_id: e.source_event_id for e in result.events}
    signals = run(result.events, cfg)
    assert [(s.detector_id, [sid[e] for e in s.event_ids]) for s in signals] == \
        [("R002", ["auth:2", "auth:3", "auth:4", "auth:5", "auth:6"])]


# R003 -----------------------------------------------------------------------

def test_r003_new_host_after_enough_history(cfg):
    train = [ev(t, dst="C2") for t in range(20)]
    new = ev(1000, dst="C99")
    [signal] = only(run([new], cfg, train), "R003")
    assert ids(signal) == [new.event_id] and signal.severity == Severity.LOW


def test_r003_hard_negatives(cfg):
    train = [ev(t, dst="C2") for t in range(20)]
    assert only(run([ev(1000, dst="C2")], cfg, train), "R003") == []            # known host
    assert only(run([ev(1000, dst="C99")], cfg, train[:5]), "R003") == []      # too little history
    assert only(run([ev(1000, dst="C99", ok=False)], cfg, train), "R003") == []  # failure is not access


def test_r003_history_grows_online_but_fires_once_per_pair(cfg):
    events = [ev(t, dst="C2") for t in range(20)] + [ev(100, dst="C7"), ev(200, dst="C7")]
    assert len(only(run(events, cfg), "R003")) == 1


# R004 -----------------------------------------------------------------------

def test_r004_burst_for_quiet_user(cfg):
    train = [ev(t * 60) for t in range(5)]
    burst = [ev(10_000 + t) for t in range(30)]
    [signal] = only(run(burst, cfg, train), "R004")
    assert signal.matched_features["threshold"] == 30


def test_r004_high_volume_backup_account_is_not_a_burst(cfg):
    train = [ev(t, user="backup@D") for t in range(40)]           # training max 40 -> threshold 80
    burst = [ev(10_000 + t, user="backup@D") for t in range(50)]
    assert only(run(burst, cfg, train), "R004") == []


# R005 -----------------------------------------------------------------------

def test_r005_many_hosts(cfg):
    events = [ev(t * 60, dst=f"C{t}") for t in range(4)]
    [signal] = only(run(events, cfg), "R005")
    assert signal.matched_features["distinct_hosts"] == 4 and len(signal.event_ids) == 4


def test_r005_service_account_with_wide_baseline_is_not_flagged(cfg):
    train = [ev(t, user="svc@D", dst=f"C{t}") for t in range(10)]   # training max 10 -> threshold 15
    events = [ev(10_000 + t, user="svc@D", dst=f"C{t}") for t in range(12)]
    assert only(run(events, cfg, train), "R005") == []


# R006 / R007 ----------------------------------------------------------------

def test_r006_low_quality_hour_is_data_quality_evidence(cfg):
    good = [ev(t) for t in range(6)]
    bad = [ev(10 + t, missing=("user_id",)) for t in range(4)]
    [signal] = only(run(good + bad, cfg), "R006")
    assert signal.category == SignalCategory.DATA_QUALITY and signal.severity == Severity.INFO
    assert set(ids(signal)) == {e.event_id for e in bad}


def test_r006_hard_negatives(cfg):
    mostly_good = [ev(t) for t in range(8)] + [ev(10 + t, missing=("user_id",)) for t in range(2)]
    too_few = [ev(t, missing=("user_id",)) for t in range(5)]
    for events in (mostly_good, too_few):
        assert only(run(events, cfg), "R006") == []


def test_r007_silent_source_cites_bounding_events(cfg):
    before, after = ev(0, source=SourceType.DNS), ev(4000, source=SourceType.DNS)
    [signal] = only(run([before, ev(100), after], cfg), "R007")
    assert ids(signal) == [before.event_id, after.event_id]
    assert signal.category == SignalCategory.DATA_QUALITY
    assert only(run([ev(0, source=SourceType.DNS), ev(3000, source=SourceType.DNS)], cfg), "R007") == []


def _daily(source, gap_hours, days=4, start_day=0):
    """One quiet period of gap_hours per day for a source, otherwise an event every 10 minutes."""
    out = []
    for day in range(start_day, start_day + days):
        base = day * 86_400
        out += [ev(base + t, source=source) for t in range(0, int((24 - gap_hours) * 3600), 600)]
    return out


def test_r007_learns_a_sources_normal_silence(cfg):
    # DNS is quiet 10 h every night in training: a 10 h silence later is normal, a 30 h one is not.
    baseline = fit_rule_baseline(_daily(SourceType.DNS, 10), cfg)
    assert 10 * 3600 <= baseline.source_max_gap_seconds["dns"] <= 11 * 3600
    normal = _daily(SourceType.DNS, 10, days=2, start_day=4)
    assert only(detect_rule_matches(normal, baseline, cfg), "R007") == []
    outage = [ev(4 * 86_400, source=SourceType.DNS), ev(4 * 86_400 + 30 * 3600, source=SourceType.DNS)]
    [signal] = only(detect_rule_matches(outage, baseline, cfg), "R007")
    assert signal.matched_features["training_max_gap_seconds"] == baseline.source_max_gap_seconds["dns"]


def test_r007_one_outage_in_training_does_not_become_normal(cfg):
    events = _daily(SourceType.AUTH, 1, days=5)
    events = [e for e in events if not (2 * 86_400 + 3600 <= e.event_time.timestamp() - T0.timestamp()
                                        < 2 * 86_400 + 9 * 3600)]           # 8 h outage on day 2
    baseline = fit_rule_baseline(events, cfg)
    assert baseline.source_max_gap_seconds["auth"] < 2 * 3600


# R008 -----------------------------------------------------------------------

def test_r008_password_spray(cfg):
    events = [ev(t * 30, user=f"U{t}@D", src="C66", dst=f"C{t}", ok=False) for t in range(5)]
    [signal] = only(run(events, cfg), "R008")
    assert signal.matched_features["distinct_accounts"] == 5


def test_r008_hard_negative_four_accounts(cfg):
    events = [ev(t * 30, user=f"U{t}@D", src="C66", ok=False) for t in range(4)]
    assert only(run(events, cfg), "R008") == []


# cross-cutting --------------------------------------------------------------

def test_logoff_is_not_an_authentication_decision(cfg):
    events = [ev(t, ok=False, action="auth_logoff") for t in range(10)]
    assert only(run(events, cfg), "R001") == []


def test_every_signal_is_explained_and_traceable(cfg):
    events = [ev(t, ok=False) for t in range(6)] + [ev(10)]
    signals = run(events, cfg)
    assert signals
    known = {e.event_id for e in events}
    for s in signals:
        assert s.reason and s.title and s.matched_features and s.config_hash == cfg.config_hash
        assert set(s.event_ids) <= known and s.entity_ids


def test_rules_are_order_independent_and_reproducible(cfg):
    events = [ev(t, ok=False) for t in range(6)] + [ev(10)] + [ev(t * 30, user=f"U{t}@D", ok=False) for t in range(5)]
    assert run(events, cfg) == run(list(reversed(events)), cfg)


def test_label_like_raw_attributes_are_stripped_with_warning():
    leaky = ev(0, raw={"auth_type": "NTLM", "label": "malicious", "Is_Attack": 1})
    [clean], warnings = sanitize_events([leaky])
    assert clean.raw_attributes == {"auth_type": "NTLM"}
    assert len(warnings) == 1 and "label" in warnings[0]


def test_baseline_round_trips_and_rejects_other_versions(cfg):
    baseline = fit_rule_baseline([ev(t, dst=f"C{t % 3}") for t in range(30)], cfg)
    assert RuleBaseline.from_json(baseline.to_json()) == baseline
    with pytest.raises(ValueError, match="refit"):
        RuleBaseline.from_json(baseline.to_json().replace(RULES_VERSION, "m3-rules-0.1"))
