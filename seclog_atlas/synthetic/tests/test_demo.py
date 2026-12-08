"""The demo generator is deterministic, keeps labels protected, and contains its designed cases."""

import json
from collections import Counter

import pytest

from seclog_atlas.contracts import SignalCategory
from seclog_atlas.detection import detect_rule_matches, fit_rule_baseline, load_config
from seclog_atlas.evaluation.experiments import load_dataset
from seclog_atlas.evaluation.labels import attack_events
from seclog_atlas.synthetic import DemoConfig, generate_demo_dataset


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    info = generate_demo_dataset(out)
    manifest, result, labels = load_dataset(out / "dataset_manifest.json")
    return out, info, result, labels


def test_same_seed_is_byte_identical_and_other_seed_differs(tmp_path, demo):
    out = demo[0]
    generate_demo_dataset(tmp_path / "again")
    for rel in ("raw/auth.txt", "protected/labels.csv", "dataset_manifest.json"):
        assert (out / rel).read_bytes() == (tmp_path / "again" / rel).read_bytes()
    generate_demo_dataset(tmp_path / "other", DemoConfig(seed=8))
    assert (out / "raw/auth.txt").read_bytes() != (tmp_path / "other/raw/auth.txt").read_bytes()


def test_labels_only_under_protected_path(demo):
    out = demo[0]
    manifest = json.loads((out / "dataset_manifest.json").read_text())
    assert manifest["protected_paths"] == ["protected/"] and manifest["label_completeness"] == "complete"
    assert all(not spec["path"].startswith("protected") for spec in manifest["files"].values())
    assert "incident" not in (out / "raw/auth.txt").read_text()


def test_ingests_with_designed_quality_cases(demo):
    _, info, result, labels = demo
    assert result.rows_rejected == 3                                     # three malformed rows
    assert sum(s.duplicates_collapsed for s in result.stats.values()) > 0
    assert any(e.user_id is None for e in result.events)                 # '?' rows kept, flagged
    attacks = attack_events(labels)
    assert len(attacks) == sum(info["attack_rows_by_source"].values())
    source_of = {e.event_id: e.source_type.value for e in result.events}
    auth_attacks = {e: i for e, i in attacks.items() if source_of[e] == "auth"}
    assert len(auth_attacks) == info["attack_rows"] == 78
    assert Counter(auth_attacks.values()) == {"INC-001": 13, "INC-002": 16, "INC-003": 10,
                                              "INC-004": 13, "INC-005": 10, "INC-006": 16}
    # every incident leaves cross-source evidence (DNS, flows, tool process, exfiltration)
    other = Counter(source_of[e] for e in attacks if source_of[e] != "auth")
    assert set(other) == {"process", "netflow", "dns"}


def test_auth_file_is_independent_of_extra_sources(tmp_path):
    with_extra = generate_demo_dataset(tmp_path / "a")
    auth_only = generate_demo_dataset(tmp_path / "b", DemoConfig(extra_sources=False))
    assert (tmp_path / "a/raw/auth.txt").read_bytes() == (tmp_path / "b/raw/auth.txt").read_bytes()
    assert set(with_extra["rows_by_source"]) == {"auth", "proc", "flows", "dns"}
    assert set(auth_only["rows_by_source"]) == {"auth"}


def test_designed_detections_and_hard_negatives(demo):
    _, _, result, labels = demo
    cfg = load_config()
    attacks = attack_events(labels)
    first_days = [e for e in result.events if e.event_time.day <= 8]    # train-like history
    signals = detect_rule_matches(result.events, fit_rule_baseline(first_days, cfg), cfg)
    by_rule = Counter(s.detector_id for s in signals)
    assert by_rule["R006"] == 1 and by_rule["R007"] == 1                 # bad-quality hour, outage
    assert all(s.category == SignalCategory.DATA_QUALITY for s in signals if s.detector_id in ("R006", "R007"))
    flagged_users = {e.user_id for s in signals if s.detector_id in ("R004", "R005")
                     for e in result.events if e.event_id in s.event_ids}
    assert "svc_backup@DOM1" not in flagged_users and "svc_monitor@DOM1" not in flagged_users
    spray = [s for s in signals if s.detector_id == "R008"]
    assert spray and all(attacks.get(e, "").startswith("INC-00") for s in spray for e in s.event_ids)
    brute = [s for s in signals if s.detector_id == "R002"]
    assert {attacks[e] for s in brute for e in s.event_ids if e in attacks} == {"INC-001", "INC-004"}
