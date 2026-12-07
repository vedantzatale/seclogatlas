"""Timeline reconstruction (Milestone 8): order, roles, phases, limits and provenance to raw lines."""

import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from seclog_atlas.contracts import (
    DetectorType,
    EventOutcome,
    Severity,
    SourceType,
    TimeWindow,
    TimelineEntry,
    TimelineRole,
)
from seclog_atlas.detection import load_config
from seclog_atlas.detection.cases import build_cases
from seclog_atlas.detection.signals import build_signal
from seclog_atlas.ingestion import DatasetManifest
from seclog_atlas.ingestion.pipeline import ingest_to_store
from seclog_atlas.storage import EventStore
from seclog_atlas.timeline import (
    TimelineConfig,
    build_case_timeline,
    build_entity_timeline,
    render_text,
    stage_of,
    verify_timeline,
)

T0 = datetime(2026, 1, 5, tzinfo=timezone.utc)
INGEST = datetime(2026, 1, 6, tzinfo=timezone.utc)
COLUMNS = {
    "auth": ["time", "src_user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type",
             "auth_orientation", "success"],
    "process": ["time", "user", "computer", "process_name", "start_end"],
    "dns": ["time", "src_computer", "computer_resolved"],
    "netflow": ["time", "duration", "src_computer", "src_port", "dst_computer", "dst_port", "protocol",
                "packet_count", "byte_count"],
}
SOURCES = {
    "dns": ["50,C900,C5"],
    "auth": ["100,U1@D,U1@D,C900,C5,NTLM,Network,LogOn,Fail",
             "110,U1@D,U1@D,C900,C5,NTLM,Network,LogOn,Success",
             "200,U2@D,U2@D,C7,C8,Kerberos,Network,LogOn,Success",      # unrelated entities
             "5000,U1@D,U1@D,C1,C5,Kerberos,Network,LogOn,Success"],     # related, but far from any evidence
    "process": ["300,U1@D,C5,P777,Start", "400,U1@D,C5,P1,Start"],
    "netflow": ["1000,5,C5,N1,C900,443,6,10,50000000"],
}
STEM = {"process": "proc", "netflow": "flows"}


def _write(root, gz=False):
    files = {}
    for source, lines in SOURCES.items():
        rel = f"raw/{STEM.get(source, source)}.txt" + (".gz" if gz else "")
        data = "".join(line + "\n" for line in lines).encode("utf-8")
        (root / "raw").mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(gzip.compress(data) if gz else data)
        files[source] = {"path": rel, "columns": COLUMNS[source]}
    path = root / "dataset_manifest.json"
    path.write_text(json.dumps({"dataset_id": "tl", "kind": "test", "time_basis": "relative_seconds",
                                "time_anchor_utc": "2026-01-05T00:00:00Z", "files": files}))
    return path


@pytest.fixture(params=[False, True], ids=["plain", "gzip"])
def world(tmp_path, request):
    manifest = DatasetManifest.load(_write(tmp_path, gz=request.param))
    store = EventStore(tmp_path / "events.sqlite")
    ingest_to_store(manifest, store, INGEST)
    by_sid = {e.source_event_id: e for e in store.iter_events("tl")}
    config = load_config()

    def sig(detector, sids, kind=DetectorType.RULE):
        return build_signal(detector_type=kind, detector_id=detector, detector_version="t",
                            config_hash=config.config_hash, title="t", events=[by_sid[s] for s in sids],
                            severity=Severity.HIGH, reason="t", matched_features={})

    signals = [sig("R012", ["dns:1"]), sig("R002", ["auth:1", "auth:2"]), sig("R009", ["proc:1"]),
               sig("R011", ["flows:1"])]
    [case] = build_cases(signals, config)
    yield {"store": store, "case": case, "signals": {s.signal_id: s for s in signals}, "by_sid": by_sid,
           "root": tmp_path}
    store.close()


def test_case_timeline_orders_evidence_and_context_across_sources(world):
    tl = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
    sids = [(world["store"].get_event(x.event_id).source_event_id, x.role) for x in tl.entries]
    E, C = TimelineRole.EVIDENCE, TimelineRole.CONTEXT
    assert sids == [("dns:1", E), ("auth:1", E), ("auth:2", E), ("proc:1", E), ("proc:2", C), ("flows:1", E)]
    assert (tl.evidence_count, tl.context_count, tl.truncated) == (5, 1, False)
    assert [p.stage for p in tl.phases] == ["discovery", "credential_access", "execution", "exfiltration"]
    first_fail = tl.entries[1]
    assert first_fail.detectors == ("R002",) and first_fail.outcome == EventOutcome.FAILURE
    assert first_fail.summary == "U1@D auth_logon C900 -> C5 (failure)"
    assert tl.entries[-1].summary == "flow C5 -> C900:443 50.0 MB"
    assert tl.subject == f"case:{world['case'].case_id}"


def test_every_entry_verifies_against_its_raw_line_and_tampering_is_caught(world):
    tl = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
    assert all(len(x.raw_references) == 1 for x in tl.entries)
    assert verify_timeline(tl, world["root"]) == {"references": 6, "verified": 6, "mismatched": 0,
                                                 "source_missing": 0}
    ref = tl.entries[0].raw_references[0]                    # dns line 1
    path = world["root"] / ref.file_path
    tampered = "50,C900,C6\n".encode()
    path.write_bytes(gzip.compress(tampered) if path.suffix == ".gz" else tampered)
    result = verify_timeline(tl, world["root"])
    assert result["mismatched"] == 1 and result["verified"] == 5


def test_context_is_capped_but_evidence_never_dropped(world):
    tiny = TimelineConfig(max_context_per_entity=0, max_context_total=0)
    tl = build_case_timeline(world["case"], world["signals"], world["store"], tiny, dataset_id="tl")
    assert tl.evidence_count == 5 and tl.context_count == 0 and tl.truncated
    assert any("evidence is complete" in n for n in tl.notes)


def test_entity_timeline_marks_cited_events(world):
    window = TimeWindow(start=T0, end=T0 + timedelta(hours=2))
    tl = build_entity_timeline("host:C5", window, world["store"], world["signals"].values(), dataset_id="tl")
    assert len(tl.entries) == 7                     # everything naming C5, including the far logon at 5000 s
    assert tl.evidence_count == 5
    late = tl.entries[-1]
    assert late.role == TimelineRole.CONTEXT and late.event_time == T0 + timedelta(seconds=5000)
    user = build_entity_timeline("user:U2@D", window, world["store"], world["signals"].values(), dataset_id="tl")
    assert [x.role for x in user.entries] == [TimelineRole.CONTEXT]


def test_entity_timeline_limit_is_reported(world):
    window = TimeWindow(start=T0, end=T0 + timedelta(hours=2))
    tl = build_entity_timeline("host:C5", window, world["store"], (), TimelineConfig(max_entity_events=2),
                               dataset_id="tl")
    assert len(tl.entries) == 2 and tl.truncated and tl.notes


def test_timeline_is_deterministic_and_renders(world):
    a = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
    b = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
    assert a == b
    text = render_text(a)
    assert "discovery" in text and "raw/" in text and text.count("\n! ") == 5


def test_read_only_store_serves_timelines_while_another_connection_writes(world, tmp_path):
    import sqlite3
    path = world["store"].path
    writer = sqlite3.connect(path, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")                  # a long job holding the write lock
    try:
        with EventStore(path, read_only=True) as reader:
            tl = build_case_timeline(world["case"], world["signals"], reader, dataset_id="tl")
            assert tl.evidence_count == 5
            with pytest.raises(sqlite3.OperationalError):          # and it can never modify the store
                reader._conn.execute("DELETE FROM normalized_event")
    finally:
        writer.rollback()
        writer.close()
    with pytest.raises(FileNotFoundError):
        EventStore(tmp_path / "absent.sqlite", read_only=True)


def test_missing_signals_are_an_error(world):
    with pytest.raises(KeyError):
        build_case_timeline(world["case"], {}, world["store"], dataset_id="tl")


def test_stage_rules_decide_and_earliest_wins():
    assert stage_of(["R001", "R002", "R005", "iforest"]) == "credential_access"
    assert stage_of(["R003", "iforest_dns"]) == "lateral_movement"       # a rule outranks a model
    assert stage_of(["iforest_dns"]) == "discovery"
    assert stage_of(["R012"]) == "discovery" and stage_of(["R006"]) is None


def test_phases_are_one_span_per_stage(world):
    tl = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
    cred = [p for p in tl.phases if p.stage == "credential_access"]
    assert len(cred) == 1 and cred[0].evidence_count == 2 and cred[0].detectors == ("R002",)


def test_entry_contract_requires_citations_for_evidence():
    common = dict(event_id="EVT-" + "0" * 16, event_time=T0, source_type=SourceType.AUTH, event_action="x",
                  outcome=EventOutcome.SUCCESS, summary="x")
    with pytest.raises(ValidationError):
        TimelineEntry(role=TimelineRole.EVIDENCE, **common)
    with pytest.raises(ValidationError):
        TimelineEntry(role=TimelineRole.CONTEXT, signal_ids=("s",), **common)


def test_attack_graph_draws_evidence_between_hosts(world):
    from seclog_atlas.dashboard.data import attack_graph_dot
    dot = attack_graph_dot(build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl"))
    assert dot.startswith("digraph G {") and dot.rstrip().endswith("}")
    assert '"host:C5"' in dot and "->" in dot and "credential access" in dot
    assert "programs run" in dot and "DNS lookups" in dot          # process and DNS evidence become notes
    assert dot.count("{") == dot.count("}")
