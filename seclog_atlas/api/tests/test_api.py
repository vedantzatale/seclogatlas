"""REST API (Milestone 9) over a real ingested mini-dataset; PostgreSQL parity when a server is available."""

import json
import os

import pytest
from fastapi.testclient import TestClient

from seclog_atlas.api.app import create_app
from seclog_atlas.storage import EventStore
from seclog_atlas.timeline import build_case_timeline
from seclog_atlas.timeline.tests.test_timeline import world  # noqa: F401  (fixture: plain + gzip sources)


@pytest.fixture
def client(world, tmp_path):  # noqa: F811
    run = tmp_path / "run"
    run.mkdir()
    (run / "groups_B3.jsonl").write_text(world["case"].model_dump_json() + "\n")
    (run / "signals.jsonl").write_text("".join(s.model_dump_json() + "\n" for s in world["signals"].values()))
    (run / "summary.json").write_text(json.dumps({"dataset_id": "tl", "metrics": {}}))
    path = world["store"].path
    return TestClient(create_app(run, lambda: EventStore(path, read_only=True)))


def test_health_and_queue(client, world):  # noqa: F811
    health = client.get("/health").json()
    assert health["status"] == "ok" and health["datasets"] == ["tl"] and health["alerting_cases"] == 1
    queue = client.get("/cases").json()
    assert [c["case_id"] for c in queue] == [world["case"].case_id] and queue[0]["priority_rank"] == 1


def test_case_detail_and_timeline(client, world):  # noqa: F811
    cid = world["case"].case_id
    detail = client.get(f"/cases/{cid}").json()
    assert {s["detector_id"] for s in detail["signals"]} == {"R002", "R009", "R011", "R012"}
    tl = client.get(f"/cases/{cid}/timeline").json()
    assert (tl["evidence_count"], tl["context_count"]) == (5, 1)
    assert all(e["raw_references"] for e in tl["entries"])
    assert client.get(f"/cases/{cid}/timeline", params={"context_minutes": 0}).json()["context_count"] == 0


def test_entity_timeline_and_event(client, world):  # noqa: F811
    tl = client.get("/entities/host:C5/timeline",
                    params={"start": "2026-01-05T00:00:00Z", "end": "2026-01-05T02:00:00Z"}).json()
    assert len(tl["entries"]) == 7 and tl["evidence_count"] == 5
    eid = tl["entries"][0]["event_id"]
    event = client.get(f"/events/{eid}").json()
    assert event["event"]["event_id"] == eid and event["raw_references"][0]["line_number"] == 1


@pytest.mark.parametrize("path,params,code", [
    ("/cases/CASE-0000000000000000", {}, 404),
    ("/events/EVT-0000000000000000", {}, 404),
    ("/entities/host:C5/timeline", {"start": "2026-01-05T00:00:00", "end": "2026-01-05T01:00:00"}, 422),
    ("/entities/host:C5/timeline", {"start": "2026-01-05T00:00:00Z", "end": "2026-01-09T00:00:00Z"}, 422),
    ("/entities/pc:C5/timeline", {"start": "2026-01-05T00:00:00Z", "end": "2026-01-05T01:00:00Z"}, 422),
])
def test_errors_are_explicit(client, path, params, code):
    assert client.get(path, params=params).status_code == code


@pytest.mark.skipif(not os.environ.get("SECLOG_TEST_PG_DSN"), reason="set SECLOG_TEST_PG_DSN to test PostgreSQL")
def test_postgres_backend_returns_identical_timelines(world):  # noqa: F811
    from seclog_atlas.storage.postgres_store import PostgresEventStore, copy_from_sqlite
    dsn = os.environ["SECLOG_TEST_PG_DSN"]
    sqlite = world["store"]
    counts = copy_from_sqlite(sqlite.path, dsn, "tl")
    assert counts == {
        "events": sqlite.count_events("tl"),
        "raw_references": sum(1 for _ in sqlite.iter_raw_references("tl")),
    }
    with PostgresEventStore(dsn) as pg:
        a = build_case_timeline(world["case"], world["signals"], world["store"], dataset_id="tl")
        b = build_case_timeline(world["case"], world["signals"], pg, dataset_id="tl")
    assert a == b
