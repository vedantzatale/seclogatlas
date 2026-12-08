"""R009-R012 device-behaviour rules: each fires on its scenario and not on its hard negative."""

from seclog_atlas.contracts import SourceType
from seclog_atlas.detection import detect_rule_matches, fit_rule_baseline
from seclog_atlas.detection.rules import RuleBaseline
from seclog_atlas.detection.tests.conftest import ev, flow, ids, proc

DAY = 86_400


def run(events, cfg, train=()):
    return detect_rule_matches(events, fit_rule_baseline(list(train), cfg), cfg)


def only(signals, rule):
    return [s for s in signals if s.detector_id == rule]


def habits(hosts, days=2, names=("P1", "P2", "P3")):
    """Each host starts its usual processes 10 times a day."""
    return [proc(d * DAY + k * 600 + i, h, n) for d in range(days) for i, h in enumerate(hosts)
            for k in range(10) for n in names]


# R009 rare process --------------------------------------------------------------

def test_r009_rare_tool_on_one_host_fires_after_the_hold(cfg):
    train = habits(["C1", "C2"])
    tool = proc(3 * DAY, "C1", "P777")
    [signal] = only(run([tool], cfg, train), "R009")
    assert ids(signal) == [tool.event_id]
    assert signal.matched_features["training_fleet_hosts"] == 0
    assert signal.created_at == tool.event_time                 # stamped with the event, not the hold expiry


def test_r009_hard_negatives(cfg):
    hosts = [f"C{i}" for i in range(1, 9)]
    train = habits(hosts)
    rollout = [proc(3 * DAY + 60 * i, h, "P900") for i, h in enumerate(hosts)]       # 8 hosts in 8 minutes
    assert only(run(rollout, cfg, train), "R009") == []
    common = habits(hosts, names=("P5",))                         # P5 runs on 8 hosts in training
    assert only(run([proc(3 * DAY, "C1", "P5")], cfg, train + common[: 10 * 3]), "R009") == []
    assert only(run([proc(3 * DAY, "C1", "P1")], cfg, train), "R009") == []           # known on this host
    assert only(run([proc(3 * DAY, "C9", "P777")], cfg, train), "R009") == []         # host has no history
    assert only(run([proc(3 * DAY, "C1", "P777", start=False)], cfg, train), "R009") == []   # an end


# R010 administrative connection to a new host -------------------------------------

def _habitual_flows(src="C1", dsts=("C50", "C51"), n=30):
    return [flow(k * 600, src, dsts[k % len(dsts)]) for k in range(n)]


def test_r010_new_admin_connection(cfg):
    lateral = flow(DAY, "C1", "C77", port="445")
    [signal] = only(run([lateral], cfg, _habitual_flows()), "R010")
    assert ids(signal) == [lateral.event_id] and signal.matched_features["unknown_device"] is False


def test_r010_unknown_device_needs_no_history(cfg):
    [signal] = only(run([flow(DAY, "C999", "C50", port="3389")], cfg, _habitual_flows()), "R010")
    assert signal.matched_features["unknown_device"] is True


def test_r010_hard_negatives(cfg):
    train = _habitual_flows()
    assert only(run([flow(DAY, "C1", "C50")], cfg, train), "R010") == []                # known pair
    assert only(run([flow(DAY, "C1", "C77", port="80")], cfg, train), "R010") == []     # not an admin port
    assert only(run([flow(DAY, "C1", "C77")], cfg, train[:5]), "R010") == []           # too little history
    assert only(run([flow(DAY, "C999", "C50")], cfg), "R010") == []                    # no flow baseline at all


# R011 large transfer to new destinations -------------------------------------------

def test_r011_exfiltration_to_a_new_destination(cfg):
    train = _habitual_flows()
    exfil = [flow(DAY + k * 60, "C1", "C666", port="443", nbytes=4_000_000) for k in range(3)]
    [signal] = only(run(exfil, cfg, train), "R011")
    assert ids(signal) == [e.event_id for e in exfil] and signal.matched_features["bytes"] == 12_000_000


def test_r011_hard_negatives(cfg):
    train = _habitual_flows()
    backup = [flow(DAY, "C1", "C50", nbytes=500_000_000)]                     # huge, but to a known host
    assert only(run(backup, cfg, train), "R011") == []
    small = [flow(DAY, "C1", "C666", port="443", nbytes=9_000_000)]           # new host, under 10 MB
    assert only(run(small, cfg, train), "R011") == []
    spread = [flow(DAY + k * 3700, "C1", f"C6{k}", port="443", nbytes=6_000_000) for k in range(3)]
    assert only(run(spread, cfg, train), "R011") == []                        # never 10 MB inside one hour


def test_r011_learns_a_host_that_routinely_sends_to_new_destinations(cfg):
    # C1 uploads 30 MB to a different new destination every day in training -> threshold 60 MB
    train = _habitual_flows() + [flow(DAY * d + 7200, "C1", f"C7{d}", port="443", nbytes=30_000_000)
                                 for d in range(1, 4)]
    baseline = fit_rule_baseline(train, cfg)
    assert baseline.hosts.src_max_new_dst_bytes["C1"] == 30_000_000
    test = [flow(5 * DAY, "C1", "C799", port="443", nbytes=40_000_000)]
    assert only(detect_rule_matches(test, baseline, cfg), "R011") == []


# R012 burst of new DNS names -----------------------------------------------------------

def dns(t, src, name):
    return ev(t, src=src, dst=name, source=SourceType.DNS)


def test_r012_recon_burst(cfg):
    train = [dns(k * 600, "C1", f"C5{k % 3}") for k in range(30)]
    recon = [dns(DAY + k * 20, "C1", f"C8{k:02d}") for k in range(12)]
    [signal] = only(run(recon, cfg, train), "R012")
    assert signal.matched_features["new_names"] == 10 and len(signal.event_ids) == 10


def test_r012_hard_negatives(cfg):
    train = [dns(k * 600, "C1", f"C5{k % 3}") for k in range(30)]
    known = [dns(DAY + k * 20, "C1", f"C5{k % 3}") for k in range(30)]               # many lookups, all known
    assert only(run(known, cfg, train), "R012") == []
    slow = [dns(DAY + k * 400, "C1", f"C8{k:02d}") for k in range(12)]               # 12 new names over 80 min
    assert only(run(slow, cfg, train), "R012") == []
    # an inventory host resolving 15 new names every day in training learns a threshold of 30
    inventory = [dns(d * DAY + k * 30, "C2", f"W{d}-{k}") for d in range(3) for k in range(15)]
    today = [dns(4 * DAY + k * 30, "C2", f"W9-{k}") for k in range(20)]
    assert only(run(today, cfg, inventory), "R012") == []


# persistence ---------------------------------------------------------------------------

def test_host_baseline_round_trips(cfg):
    train = habits(["C1"]) + _habitual_flows() + [dns(k * 600, "C1", f"C5{k % 3}") for k in range(30)]
    baseline = fit_rule_baseline(train, cfg)
    assert baseline.hosts.host_processes["C1"] == {"P1", "P2", "P3"}
    assert RuleBaseline.from_json(baseline.to_json()) == baseline
