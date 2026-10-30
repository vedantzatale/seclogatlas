"""
Integrity checks for the controlled fixture SCN-001 (data/fixtures/scn001).

These guard the fixture itself, so later pipeline tests can trust it.
"""

import csv
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "data" / "fixtures" / "scn001"
MANIFEST = json.loads((FIXTURE / "dataset_manifest.json").read_text())
SCENARIO = json.loads((FIXTURE / "protected" / "scenario.json").read_text())


def read_rows(source: str):
    spec = MANIFEST["files"][source]
    path = FIXTURE / spec["path"]
    with path.open(newline="") as fh:
        return Path(spec["path"]).stem, spec["columns"], list(csv.reader(fh))


def all_source_event_ids():
    ids = set()
    for source in MANIFEST["files"]:
        stem, _, rows = read_rows(source)
        ids.update(f"{stem}:{i}" for i in range(1, len(rows) + 1))
    return ids


@pytest.mark.parametrize("source", list(MANIFEST["files"]))
def test_rows_match_declared_columns_except_known_malformed(source):
    stem, columns, rows = read_rows(source)
    malformed = set(SCENARIO["quality_cases"]["malformed_rows"])
    for line_no, row in enumerate(rows, start=1):
        sid = f"{stem}:{line_no}"
        if sid in malformed:
            assert len(row) != len(columns), f"{sid} is declared malformed but parses cleanly"
        else:
            assert len(row) == len(columns), f"{sid} has {len(row)} columns, expected {len(columns)}"


@pytest.mark.parametrize("source", list(MANIFEST["files"]))
def test_rows_are_time_ordered_within_observation_window(source):
    _, _, rows = read_rows(source)
    lo, hi = MANIFEST["observation_window_seconds"]
    times = [int(r[0]) for r in rows]
    assert times == sorted(times)
    assert all(lo <= t <= hi for t in times)


def test_every_scenario_reference_exists():
    known = all_source_event_ids()
    referenced = set()
    for step in SCENARIO["expected_steps"]:
        referenced.update(step["source_event_ids"])
    for key in ("benign_alternative", "background_benign"):
        referenced.update(SCENARIO[key]["source_event_ids"])
    referenced.update(SCENARIO["missingness"]["withheld_source_event_ids"])
    for ids in SCENARIO["quality_cases"].values():
        referenced.update(ids)
    assert referenced - known == set()


def test_every_row_is_classified_exactly_once():
    buckets = [s["source_event_ids"] for s in SCENARIO["expected_steps"]]
    buckets += [SCENARIO[k]["source_event_ids"] for k in ("benign_alternative", "background_benign")]
    buckets += list(SCENARIO["quality_cases"].values())
    flat = [sid for bucket in buckets for sid in bucket]
    assert len(flat) == len(set(flat)), "a row is classified twice"
    assert set(flat) == all_source_event_ids(), "some rows are unclassified"


def test_withheld_records_are_part_of_the_attack_path():
    attack = {sid for s in SCENARIO["expected_steps"] for sid in s["source_event_ids"]}
    assert set(SCENARIO["missingness"]["withheld_source_event_ids"]) <= attack


def test_outage_in_scenario_matches_operational_coverage():
    coverage = json.loads((FIXTURE / "coverage.json").read_text())
    unavailable = [
        {"source_type": r["source_type"], "host_id": r["host_id"], "window_seconds": r["window_seconds"]}
        for r in coverage["records"] if r["status"] == "unavailable"
    ]
    assert unavailable == SCENARIO["missingness"]["source_outages"]


def test_redteam_labels_are_partial_and_isolated():
    redteam_path = FIXTURE / "protected" / "redteam.txt"
    rows = list(csv.reader(redteam_path.open(newline="")))
    attack_rows = sum(len(s["source_event_ids"]) for s in SCENARIO["expected_steps"])
    assert 0 < len(rows) < attack_rows, "labels should be partial, like LANL red-team annotations"
    assert "protected/" in MANIFEST["protected_paths"]
    assert not any(p.startswith("protected") for p in (f["path"] for f in MANIFEST["files"].values()))
