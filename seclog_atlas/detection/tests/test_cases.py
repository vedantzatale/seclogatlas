"""Cross-source cases and the risk engine (Milestone 7)."""

from seclog_atlas.contracts import DetectorType, Severity, SignalCategory
from seclog_atlas.detection.cases import EntityContext, build_cases, risk_rank_score, signal_weight
from seclog_atlas.detection.signals import build_signal
from seclog_atlas.detection.tests.conftest import ev, flow, proc

HOUR = 3600


def sig(detector, events, severity=Severity.MEDIUM, score=None, threshold=None,
        category=SignalCategory.SECURITY, cfg_hash="0" * 16):
    kind = DetectorType.ANOMALY_MODEL if score is not None else DetectorType.RULE
    return build_signal(detector_type=kind, detector_id=detector, detector_version="t", config_hash=cfg_hash,
                        title="t", events=events, severity=severity, reason="t", matched_features={},
                        category=category, score=score, threshold=threshold)


def test_attack_chain_across_sources_becomes_one_case_via_hops(cfg):
    # failures from attacker C900 on target C5 (user U1), a tool on C5, then C5 sends data to C900
    brute = sig("R002", [ev(0, src="C900", dst="C5", ok=False), ev(10, src="C900", dst="C5")], Severity.HIGH)
    tool = sig("R009", [proc(2 * HOUR, "C5", "P777", user="U1@D")])
    exfil = sig("R011", [flow(3 * HOUR, "C5", "C900", port="443", nbytes=50_000_000)])
    [case] = build_cases([exfil, tool, brute], cfg)
    assert set(case.signal_ids) == {brute.signal_id, tool.signal_id, exfil.signal_id}
    assert case.sources == ("auth", "netflow", "process")
    assert case.anomaly_types == ("failed_login", "unusual_process", "volume")
    assert case.alert and case.priority_rank == 1


def test_two_open_cases_merge_when_a_detection_links_both(cfg):
    a = sig("R003", [ev(0, user="U1@D", src="C1", dst="C2")])
    b = sig("R003", [ev(60, user="U2@D", src="C7", dst="C8")])
    bridge = sig("R005", [ev(120, user="U1@D", src="C7", dst="C9")])       # shares U1 with a, C7 with b
    [case] = build_cases([a, b, bridge], cfg)
    assert len(case.signal_ids) == 3


def test_link_gap_and_span_limits(cfg):
    early = sig("R003", [ev(0, user="U1@D")])
    late = sig("R003", [ev(5 * HOUR, user="U1@D")])                         # gap 5 h > 4 h
    assert len(build_cases([early, late], cfg)) == 2
    chain = [sig("R003", [ev(k * 3 * HOUR, user="U1@D", dst=f"C{k}")]) for k in range(10)]   # 27 h of 3 h steps
    cases = build_cases(chain, cfg)
    assert len(cases) == 2 and all((c.window.end - c.window.start).total_seconds() <= 86_400 for c in cases)


def test_hubs_do_not_link(cfg):
    a = sig("R003", [ev(0, user="U1@D", src="C1", dst="DC")])
    b = sig("R003", [ev(60, user="U2@D", src="C7", dst="DC")])
    assert len(build_cases([a, b], cfg)) == 1
    assert len(build_cases([a, b], cfg, EntityContext(hubs={"host:DC"}))) == 2


def test_lanl_linking_options(cfg):
    from seclog_atlas.detection.cases import linking_keys
    c = cfg.model_copy(update={"cases": cfg.cases.model_copy(update={
        "link_computer_accounts": False, "user_only_link_detectors": ["R003"], "max_link_keys": 2})})
    a = sig("R003", [ev(0, user="U1@D", src="C1", dst="DC")])
    b = sig("R003", [ev(60, user="U2@D", src="C7", dst="DC")])
    assert len(build_cases([a, b], cfg)) == 1 and len(build_cases([a, b], c)) == 2   # R003 links on user only
    machine = sig("R001", [ev(0, user="C5$@D", src="C5", dst="C6", ok=False)])
    assert linking_keys(machine, c, EntityContext()) == {"host:C5", "host:C6"}
    wide = sig("R001", [ev(0, user="U1@D", src="C1", dst="C2", ok=False)])
    assert linking_keys(wide, c, EntityContext()) == set()                             # 3 keys > cap 2


def test_anomaly_detections_never_link_cases(cfg):
    c = cfg.model_copy(update={"cases": cfg.cases.model_copy(update={"anomaly_links": False})})
    a = sig("R003", [ev(0, user="U1@D", src="C1", dst="C2")])
    b = sig("R003", [ev(60, user="U2@D", src="C7", dst="C8")])
    model = sig("iforest", [ev(120, user="U1@D", src="C7", dst="C9")], score=0.9, threshold=0.6)
    assert len(build_cases([a, b, model], cfg)) == 1                 # linking model detection merges a and b
    cases = build_cases([a, b, model], c)
    assert len(cases) == 2                                           # it joins the most recent case only
    assert sorted(len(x.signal_ids) for x in cases) == [1, 2]
    lone = sig("iforest", [ev(0, user="U9@D", src="C90", dst="C91")], score=0.9, threshold=0.6)
    late = sig("R003", [ev(60, user="U9@D", src="C90", dst="C92")])
    assert len(build_cases([lone, late], c)) == 2                    # its own case is never joined


def test_hub_context_from_baseline(cfg):
    from seclog_atlas.detection import fit_rule_baseline
    from seclog_atlas.detection.config import load_config

    small = load_config(overrides={"cases": {"hub_min_users": 5, "hub_min_hosts": 50, "critical_asset_min_users": 3}})
    train = [ev(i, user=f"U{i}@D", dst="DC") for i in range(6)] + [ev(10 + i, user=f"U{i}@D", dst="FS")
                                                                 for i in range(3)]
    context = EntityContext.from_baseline(fit_rule_baseline(train, small), small)
    assert "host:DC" in context.hubs and "host:FS" not in context.hubs
    assert {"host:DC", "host:FS"} <= context.critical_hosts
    assert "host:C1" in context.known_hosts and "host:C999" not in context.known_hosts


def test_risk_prefers_diverse_evidence_over_repeats(cfg):
    repeats = [sig("R003", [ev(k * 60, user="U1@D", src="C1", dst=f"C{k + 10}")]) for k in range(8)]
    diverse = [sig("R003", [ev(0, user="U2@D", src="C2", dst="C50")]),
               sig("R004", [ev(60, user="U2@D", src="C2", dst="C51")]),
               sig("R009", [proc(120, "C51", "P777", user="U2@D")])]
    cases = build_cases(repeats + diverse, cfg)
    by_user = {("U2@D" in "".join(c.entity_keys)): c for c in cases}
    assert by_user[True].risk_score > by_user[False].risk_score
    assert by_user[True].priority_rank == 1
    names = [f.name for f in by_user[True].risk_factors]
    assert names == ["evidence", "diversity", "context"] and all(f.detail for f in by_user[True].risk_factors)


def test_context_unknown_device_and_critical_asset(cfg):
    s = sig("R003", [ev(0, user="U1@D", src="C999", dst="C2")])
    plain = build_cases([s], cfg)[0].risk_score
    ctx = EntityContext(critical_hosts={"host:C2"}, known_hosts={"host:C1", "host:C2"})
    assert build_cases([s], cfg, ctx)[0].risk_score == plain * 1.5 * 1.5


def test_anomaly_weight_grows_with_score_above_threshold(cfg):
    at = sig("iforest", [ev(0)], score=0.6, threshold=0.6)
    far = sig("iforest", [ev(1)], score=0.95, threshold=0.6)
    assert signal_weight(at) == 1.0 and 2.5 < signal_weight(far) <= 3.0


def test_data_quality_signals_never_join_cases(cfg):
    dq = sig("R007", [ev(0)], Severity.INFO, category=SignalCategory.DATA_QUALITY)
    assert build_cases([dq], cfg) == []


def test_cases_are_order_independent_and_ids_stable(cfg):
    signals = [sig("R003", [ev(k * 60, user=f"U{k % 3}@D", dst=f"C{k}")]) for k in range(9)]
    a, b = build_cases(signals, cfg), build_cases(list(reversed(signals)), cfg)
    assert a == b


def test_risk_rank_score_puts_the_threshold_at_half():
    assert risk_rank_score(6.0, 6.0) == 0.5 and risk_rank_score(0.0, 6.0) == 0.0
    assert risk_rank_score(60.0, 6.0) > 0.9
