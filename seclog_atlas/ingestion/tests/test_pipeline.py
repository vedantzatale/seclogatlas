"""FR-01, FR-05, FR-06, FR-07, NFR-01, NFR-09 on the fixture and on targeted edge cases."""

import hashlib

import pytest

from seclog_atlas.contracts import QualityCode, RawRecordStatus, SourceStatus, SourceType, coverage_status
from seclog_atlas.ingestion import DatasetManifest, build_quality_report, ingest_dataset, render_quality_markdown
from seclog_atlas.ingestion.tests.conftest import FIXTURE_MANIFEST, INGEST_TIME


@pytest.fixture(scope="module")
def scn001():
    return ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), INGEST_TIME)


def test_fixture_counts_read_and_rejected(scn001):
    assert scn001.rows_read == 23
    assert scn001.rows_rejected == 1
    assert len(scn001.events) == 22
    assert {s: (st.rows_read, st.events) for s, st in scn001.stats.items()} == {
        SourceType.AUTH: (13, 12), SourceType.PROCESS: (5, 5), SourceType.DNS: (2, 2), SourceType.NETFLOW: (3, 3)}


def test_malformed_row_reported_not_dropped(scn001):
    [error] = scn001.parse_errors
    assert error.source_event_id == "auth:13" and "columns" in error.error
    assert error.raw_line == "9000,U77@DOM1,C99"


def test_every_row_has_exactly_one_raw_reference_with_true_checksum(scn001):
    manifest = scn001.manifest
    assert len(scn001.raw_references) == scn001.rows_read
    for ref in scn001.raw_references:
        line = manifest.resolve(ref.file_path).read_text(encoding="utf-8").splitlines()[ref.line_number - 1]
        assert hashlib.sha256(line.encode()).hexdigest() == ref.raw_sha256
    parsed = {r.event_id for r in scn001.raw_references if r.status == RawRecordStatus.PARSED}
    assert parsed == {e.event_id for e in scn001.events}


def test_events_sorted_by_time(scn001):
    times = [e.event_time for e in scn001.events]
    assert times == sorted(times)


def test_placeholder_row_kept_with_flags(scn001):
    [event] = [e for e in scn001.events if e.source_event_id == "auth:12"]
    assert event.user_id is None
    assert any(f.code == QualityCode.PLACEHOLDER_ENTITY and f.field == "user_id" for f in event.quality_flags)


def test_ingestion_is_deterministic(scn001):
    again = ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), INGEST_TIME)
    assert [e.model_dump_json() for e in again.events] == [e.model_dump_json() for e in scn001.events]


def test_coverage_loaded_from_operational_file(scn001):
    moment = scn001.manifest.relative_to_utc(4000)
    assert coverage_status(scn001.coverage, SourceType.PROCESS, "C1024", moment) == SourceStatus.UNAVAILABLE
    assert coverage_status(scn001.coverage, SourceType.PROCESS, "C305", moment) == SourceStatus.AVAILABLE


def test_exact_duplicates_collapse_with_multiplicity(make_dataset):
    row = "10,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Fail"
    manifest = DatasetManifest.load(make_dataset(auth=[row, row, "11,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", row]))
    result = ingest_dataset(manifest, INGEST_TIME)
    assert len(result.events) == 2
    failure = result.events[0]
    assert failure.multiplicity == 3 and failure.source_event_id == "auth:1"
    collapsed = [r for r in result.raw_references if r.status == RawRecordStatus.DUPLICATE_COLLAPSED]
    assert [r.source_event_id for r in collapsed] == ["auth:2", "auth:4"]
    assert all(r.event_id == failure.event_id for r in collapsed)
    assert build_quality_report(result)["sources"]["auth"]["rows_represented"] == 4


def test_out_of_order_rows_counted_and_sorted(make_dataset):
    manifest = DatasetManifest.load(make_dataset(dns=["20,C1,C2", "10,C1,C3", "30,C1,C4"]))
    result = ingest_dataset(manifest, INGEST_TIME)
    assert result.stats[SourceType.DNS].out_of_order_rows == 1
    assert [e.event_time_raw for e in result.events] == ["10", "20", "30"]


@pytest.mark.parametrize("bad_line,reason", [
    ("", "empty row"),
    ("x,C1,C2", "not an integer"),
    ("-1,C1,C2", "negative"),
    ("1,C1,C2,C3", "columns"),
])
def test_bad_rows_rejected_with_reason(make_dataset, bad_line, reason):
    manifest = DatasetManifest.load(make_dataset(dns=["1,C1,C2", bad_line]))
    result = ingest_dataset(manifest, INGEST_TIME)
    assert len(result.events) == 1
    assert reason in result.parse_errors[0].error


def test_gzip_input_supported(make_dataset):
    manifest = DatasetManifest.load(make_dataset(suffix=".gz", dns=["1,C1,C2", "2,C1,C3"]))
    result = ingest_dataset(manifest, INGEST_TIME)
    assert [e.source_event_id for e in result.events] == ["dns:1", "dns:2"]


def test_manifest_refuses_data_files_under_protected_paths(tmp_path):
    with pytest.raises(ValueError, match="protected"):
        DatasetManifest.model_validate({
            "dataset_id": "d", "kind": "k", "time_basis": "relative_seconds", "time_anchor_utc": "2026-01-05T00:00:00Z",
            "files": {"auth": {"path": "protected/auth.txt", "columns": ["a"] * 9}}, "protected_paths": ["protected/"]})


def test_manifest_refuses_paths_outside_dataset_root():
    with pytest.raises(ValueError, match="relative"):
        DatasetManifest.model_validate({
            "dataset_id": "d", "kind": "k", "time_basis": "epoch_seconds",
            "files": {"dns": {"path": "../elsewhere/dns.txt", "columns": ["a"] * 3}}})


def test_quality_report_contents(scn001):
    report = build_quality_report(scn001)
    assert report["totals"] == {"rows_read": 23, "events": 22, "rejected": 1, "duplicates_collapsed": 0}
    assert report["sources"]["auth"]["field_completeness"]["user_id"] == round(11 / 12, 4)
    assert report["coverage"]["unavailable"][0]["host_id"] == "C1024"
    markdown = render_quality_markdown(report)
    assert "auth:13" in markdown and markdown.isascii()


def test_ingestion_never_opens_protected_paths(monkeypatch):
    import pathlib
    opened = []
    real_open = pathlib.Path.open

    def spy(self, *args, **kwargs):
        opened.append(self.as_posix())
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "open", spy)
    ingest_dataset(DatasetManifest.load(FIXTURE_MANIFEST), INGEST_TIME)
    assert any(p.endswith("raw/auth.txt") for p in opened), "spy did not observe data reads"
    assert not any("/protected/" in p for p in opened)
