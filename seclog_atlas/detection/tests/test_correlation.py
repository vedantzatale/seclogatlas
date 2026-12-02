"""TC-11: correlation requires a shared entity, respects gap/span limits, never merges groups."""

import pytest
from pydantic import ValidationError

from seclog_atlas.contracts import CorrelationGroup, Severity, SignalCategory
from seclog_atlas.detection import correlate_detections, load_config
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.signals import build_signal
from seclog_atlas.contracts import DetectorType
from seclog_atlas.detection.tests.conftest import ev


def sig(t, user="U1@D", src="C1", dst="C2", severity=Severity.MEDIUM, category=SignalCategory.SECURITY, rule="R005"):
    return build_signal(detector_type=DetectorType.RULE, detector_id=rule, detector_version="v", config_hash="h" * 16,
                        title="t", events=[ev(t, user=user, src=src, dst=dst)], severity=severity, reason="r",
                        matched_features={}, category=category)


def groups_of(signals, cfg: DetectionConfig = None):
    return correlate_detections(signals, cfg or load_config())


def test_shared_user_within_gap_groups_and_alerts():
    a, b = sig(0), sig(600, src="C8", dst="C9")
    [group] = groups_of([a, b])
    assert group.signal_ids == (a.signal_id, b.signal_id) and group.alert
    assert group.links[1].joined_on == "user:U1@D" and group.links[1].gap_seconds == 600
    assert "not causation" in group.note


def test_no_shared_entity_never_groups():
    signals = [sig(0, user="A@D", src="C1", dst="C2"), sig(10, user="B@D", src="C3", dst="C4")]
    assert len(groups_of(signals)) == 2


def test_gap_limit_splits_groups():
    assert len(groups_of([sig(0), sig(3601)])) == 2
    assert len(groups_of([sig(0), sig(3600)])) == 1


def test_span_limit_splits_long_chains():
    chain = [sig(t) for t in range(0, 30_000, 3000)]          # gaps 3000 s, total span 27000 s
    groups = groups_of(chain)
    assert len(groups) == 2
    assert all((g.window.end - g.window.start).total_seconds() <= 21_600 for g in groups)


def test_groups_are_never_merged():
    # A and B open separate groups; C shares entities with both and joins only the most recent one.
    a = sig(0, user="A@D", src="C10", dst="C11")
    b = sig(100, user="B@D", src="C20", dst="C21")
    c = sig(200, user="A@D", src="C20", dst="C99")
    groups = groups_of([a, b, c])
    assert len(groups) == 2
    assert [len(g.signal_ids) for g in groups] == [1, 2]
    assert groups[1].links[1].joined_on == "host:C20"


def test_alert_rules():
    [single_medium] = groups_of([sig(0)])
    [single_high] = groups_of([sig(0, severity=Severity.HIGH)])
    assert not single_medium.alert and single_high.alert
    assert "high" in single_high.alert_reason


def test_data_quality_signals_never_join():
    groups = groups_of([sig(0, category=SignalCategory.DATA_QUALITY, severity=Severity.INFO), sig(10)])
    assert len(groups) == 1 and len(groups[0].signal_ids) == 1


def test_excluded_entities_do_not_link():
    cfg = load_config(overrides={"correlation": {"exclude_entity_values": ["host:C586"]}})
    a = sig(0, user="A@D", src="C1", dst="C586")
    b = sig(10, user="B@D", src="C2", dst="C586")
    assert len(groups_of([a, b], cfg)) == 2
    assert len(groups_of([a, b])) == 1


def test_order_independent():
    signals = [sig(0), sig(100, src="C8"), sig(50, user="Z@D", src="C70", dst="C71")]
    assert groups_of(signals) == groups_of(list(reversed(signals)))


def test_group_contract_requires_complete_links():
    [group] = groups_of([sig(0), sig(10)])
    data = group.model_dump()
    data["links"] = data["links"][:1]
    with pytest.raises(ValidationError):
        CorrelationGroup.model_validate(data)
