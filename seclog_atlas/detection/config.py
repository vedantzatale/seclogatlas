"""
Detection configuration (NFR-08): code defaults, deep-merged with YAML, validated, hashed.

The defaults equal configs/detection.yaml, so a missing file never silently
changes behaviour. config_hash is the SHA-256 of the canonical merged config.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field

from seclog_atlas.contracts import Severity

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": "m6-detection-1.2.0",
    "auth": {"exclude_actions": ["auth_logoff"]},
    "rules": {
        "R001": {"enabled": True, "min_failures": 5, "window_seconds": 600, "severity": "medium"},
        "R002": {"enabled": True, "min_consecutive_failures": 3, "window_seconds": 1800, "severity": "high"},
        "R003": {"enabled": True, "min_user_history": 20, "severity": "low"},
        "R004": {"enabled": True, "window_seconds": 600, "min_events": 30, "training_multiplier": 2.0,
                 "severity": "low"},
        "R005": {"enabled": True, "window_seconds": 1800, "min_hosts": 4, "training_multiplier": 1.5,
                 "severity": "medium"},
        "R006": {"enabled": True, "bucket_seconds": 3600, "min_events": 10, "bad_fraction": 0.30,
                 "parse_quality_below": 0.7, "severity": "info", "max_cited_events": 100},
        "R007": {"enabled": True, "max_silence_seconds": 3600, "training_multiplier": 1.5, "severity": "info"},
        "R008": {"enabled": True, "window_seconds": 1800, "min_users": 5, "severity": "medium"},
        "R009": {"enabled": True, "min_host_history": 20, "max_fleet_hosts": 3, "hold_seconds": 1800,
                 "rollout_min_hosts": 5, "severity": "medium"},
        "R010": {"enabled": True, "admin_ports": ["445", "135", "139", "3389", "22", "5985", "5986"],
                 "min_src_history": 20, "severity": "low"},
        "R011": {"enabled": True, "window_seconds": 3600, "min_bytes": 10_000_000, "training_multiplier": 2.0,
                 "min_src_history": 5, "severity": "medium"},
        "R012": {"enabled": True, "window_seconds": 3600, "min_new_names": 10, "training_multiplier": 2.0,
                 "severity": "low"},
    },
    "features": {"window_seconds": 600, "use_hour_of_day": True, "peer_groups": 12,
                 "sequence_smoothing": 0.5, "sketch_width": 4_194_304},
    "anomaly": {"n_estimators": 200, "max_samples": "auto", "random_state": 42, "severity": "medium",
                "explanation_top_k": 3, "sources": ["process", "netflow", "dns"],
                "unlabelled_source_quantile": 0.999},
    "threshold": {"policy": "auto", "quantile": 0.99, "fixed": None},
    "correlation": {"max_gap_seconds": 3600, "max_span_seconds": 21600, "min_detections_for_alert": 2,
                    "alert_on_severity": "high", "entity_types": ["user", "host"], "exclude_entity_values": []},
    "cases": {"link_gap_seconds": 14400, "max_span_seconds": 86400, "entity_types": ["user", "host"],
              "hub_min_users": 50, "hub_min_hosts": 50, "hub_fraction": 0.05, "extra_hub_users": [],
              "extra_hub_hosts": [], "critical_asset_min_users": 10, "type_bonus": 0.5, "source_bonus": 0.25,
              "critical_asset_bonus": 0.5, "unknown_device_bonus": 0.5, "alert_min_risk": 6.0},
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AuthConfig(_Strict):
    exclude_actions: List[str]


class RuleBase(_Strict):
    enabled: bool
    severity: Severity


class R001Config(RuleBase):
    min_failures: int = Field(..., ge=1)
    window_seconds: int = Field(..., ge=1)


class R002Config(RuleBase):
    min_consecutive_failures: int = Field(..., ge=1)
    window_seconds: int = Field(..., ge=1)


class R003Config(RuleBase):
    min_user_history: int = Field(..., ge=0)


class R004Config(RuleBase):
    window_seconds: int = Field(..., ge=1)
    min_events: int = Field(..., ge=1)
    training_multiplier: float = Field(..., gt=0)


class R005Config(RuleBase):
    window_seconds: int = Field(..., ge=1)
    min_hosts: int = Field(..., ge=1)
    training_multiplier: float = Field(..., gt=0)


class R006Config(RuleBase):
    bucket_seconds: int = Field(..., ge=1)
    min_events: int = Field(..., ge=1)
    bad_fraction: float = Field(..., gt=0, le=1)
    parse_quality_below: float = Field(..., gt=0, le=1)
    max_cited_events: int = Field(..., ge=1)


class R007Config(RuleBase):
    # A source is "silent" when no event arrives for longer than
    # max(max_silence_seconds, training_multiplier x the longest gap seen for that source in training).
    # Sources that are naturally quiet at night or sparse (DNS) learn a longer normal gap.
    max_silence_seconds: int = Field(..., ge=1)
    training_multiplier: float = Field(..., gt=0)


class R008Config(RuleBase):
    window_seconds: int = Field(..., ge=1)
    min_users: int = Field(..., ge=2)


class R009Config(RuleBase):
    # A process new to a host is held for hold_seconds; if by then >= rollout_min_hosts hosts
    # run it, it is a software rollout and the candidate is dropped.
    min_host_history: int = Field(..., ge=0)
    max_fleet_hosts: int = Field(..., ge=0)
    hold_seconds: int = Field(..., ge=0)
    rollout_min_hosts: int = Field(..., ge=2)


class R010Config(RuleBase):
    admin_ports: List[str] = Field(..., min_length=1)
    min_src_history: int = Field(..., ge=0)


class R011Config(RuleBase):
    window_seconds: int = Field(..., ge=1)
    min_bytes: int = Field(..., ge=1)
    training_multiplier: float = Field(..., gt=0)
    min_src_history: int = Field(..., ge=0)   # flows before "new destination" means anything


class R012Config(RuleBase):
    window_seconds: int = Field(..., ge=1)
    min_new_names: int = Field(..., ge=1)
    training_multiplier: float = Field(..., gt=0)


class RulesConfig(_Strict):
    R001: R001Config
    R002: R002Config
    R003: R003Config
    R004: R004Config
    R005: R005Config
    R006: R006Config
    R007: R007Config
    R008: R008Config
    R009: R009Config
    R010: R010Config
    R011: R011Config
    R012: R012Config


class FeaturesConfig(_Strict):
    window_seconds: int = Field(..., ge=1)
    use_hour_of_day: bool
    peer_groups: int = Field(..., ge=0)               # k-means clusters of users by host access; 0 disables
    sequence_smoothing: float = Field(..., gt=0)      # additive smoothing of the destination-transition model
    sketch_width: int = Field(..., ge=1024)           # count-min sketch columns for transition counts (memory)


class AnomalyConfig(_Strict):
    n_estimators: int = Field(..., ge=1)
    max_samples: Union[Literal["auto"], int, float]
    random_state: int
    severity: Severity
    explanation_top_k: int = Field(..., ge=1)
    # one extra Isolation Forest per listed source (process starts, flows, DNS lookups); [] disables
    sources: List[Literal["process", "netflow", "dns"]]
    # threshold quantile for those models when validation has no labelled positives for the source
    unlabelled_source_quantile: float = Field(..., gt=0, lt=1)


class ThresholdConfig(_Strict):
    policy: Literal["auto", "max_f1", "quantile", "fixed"]
    quantile: float = Field(..., gt=0, lt=1)
    fixed: Optional[float] = None


class CorrelationConfig(_Strict):
    max_gap_seconds: int = Field(..., ge=1)
    max_span_seconds: int = Field(..., ge=1)
    min_detections_for_alert: int = Field(..., ge=1)
    alert_on_severity: Severity
    entity_types: List[str] = Field(..., min_length=1)
    exclude_entity_values: List[str] = Field(default_factory=list, description="e.g. a host every user touches")


class CasesConfig(_Strict):
    """Cross-source correlation and risk engine (detection/cases.py)."""
    link_gap_seconds: int = Field(..., ge=1)          # a detection joins cases active this recently
    max_span_seconds: int = Field(..., ge=1)          # a case never spans longer than this
    entity_types: List[str] = Field(..., min_length=1)
    hub_min_users: int = Field(..., ge=1)             # host used by >= max(this, fraction x users) users: hub
    hub_min_hosts: int = Field(..., ge=1)             # user active on >= max(this, fraction x hosts) hosts: hub
    hub_fraction: float = Field(..., gt=0, le=1)
    extra_hub_users: List[str] = Field(default_factory=list)
    extra_hub_hosts: List[str] = Field(default_factory=list)
    link_computer_accounts: bool = True               # False: NAME$@DOMAIN users never link cases
    user_only_link_detectors: List[str] = Field(default_factory=list)  # these link on the user only
    anomaly_links: bool = True                        # False: model detections join open cases but never link them
    max_link_keys: int = Field(0, ge=0)               # a detection naming more linkable entities links none; 0 = no cap
    critical_asset_min_users: int = Field(..., ge=1)  # host used by this many users in training: critical
    type_bonus: float = Field(..., ge=0)              # risk diversity per extra anomaly type
    source_bonus: float = Field(..., ge=0)            # ... per extra telemetry source
    critical_asset_bonus: float = Field(..., ge=0)
    unknown_device_bonus: float = Field(..., ge=0)
    alert_min_risk: float = Field(..., gt=0)


class DetectionConfig(_Strict):
    version: str
    auth: AuthConfig
    rules: RulesConfig
    features: FeaturesConfig
    anomaly: AnomalyConfig
    threshold: ThresholdConfig
    correlation: CorrelationConfig
    cases: CasesConfig

    @property
    def config_hash(self) -> str:
        canonical = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_config(path: Optional[Path | str] = None, overrides: Optional[Dict[str, Any]] = None) -> DetectionConfig:
    """Defaults <- YAML file <- overrides. Unknown keys are errors, not ignored."""
    merged = DEFAULT_CONFIG
    if path is not None:
        loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{path} must contain a YAML mapping")
        merged = deep_merge(merged, loaded)
    if overrides:
        merged = deep_merge(merged, overrides)
    return DetectionConfig.model_validate(merged)
