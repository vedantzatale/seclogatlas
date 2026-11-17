"""NFR-08: thresholds come from YAML; the config hash identifies the exact settings."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from seclog_atlas.detection import detect_rule_matches, fit_rule_baseline, load_config
from seclog_atlas.detection.tests.conftest import ev

YAML = Path(__file__).resolve().parents[3] / "configs" / "detection.yaml"


def test_shipped_yaml_equals_code_defaults():
    assert load_config(YAML) == load_config()
    assert load_config(YAML).config_hash == load_config().config_hash


def test_unknown_keys_are_errors_not_ignored():
    with pytest.raises(ValidationError):
        load_config(overrides={"rules": {"R001": {"min_failure": 3}}})


def test_changing_yaml_changes_behaviour_and_hash(tmp_path):
    custom = tmp_path / "d.yaml"
    custom.write_text("rules:\n  R001:\n    min_failures: 3\n")
    strict, loose = load_config(), load_config(custom)
    assert strict.config_hash != loose.config_hash
    events = [ev(t, ok=False) for t in (0, 10, 20)]
    assert detect_rule_matches(events, fit_rule_baseline([], strict), strict) == []
    [signal] = [s for s in detect_rule_matches(events, fit_rule_baseline([], loose), loose) if s.detector_id == "R001"]
    assert signal.config_hash == loose.config_hash
