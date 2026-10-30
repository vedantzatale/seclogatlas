"""TC-01 at system level: the CLI tools run as separate processes and write their outputs."""

import gzip
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "data" / "fixtures" / "scn001" / "dataset_manifest.json"


def run(*args):
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, check=False)


def test_ingest_cli_reports_counts_and_writes_outputs(tmp_path):
    proc = run("scripts/ingest.py", "--manifest", str(FIXTURE), "--out", str(tmp_path),
               "--ingest-time", "2026-01-05T03:00:00Z", "--labels")
    assert proc.returncode == 0, proc.stderr
    assert "read      23 rows" in proc.stdout and "rejected  1 rows" in proc.stdout
    for name in ("events.sqlite", "events.jsonl", "parse_errors.jsonl", "quality_report.json",
                 "quality_report.md", "labels.sqlite"):
        assert (tmp_path / name).exists(), name


def test_ingest_cli_is_byte_reproducible(tmp_path):
    for sub in ("a", "b"):
        assert run("scripts/ingest.py", "--manifest", str(FIXTURE), "--out", str(tmp_path / sub),
                   "--ingest-time", "2026-01-05T03:00:00Z").returncode == 0
    for name in ("events.jsonl", "quality_report.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_prepare_lanl_subset_cuts_window_and_writes_checksummed_manifest(tmp_path):
    lanl = tmp_path / "lanl"
    lanl.mkdir()
    auth = [f"{t},U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success" for t in (1, 5, 10, 15, 20)]
    (lanl / "auth.txt.gz").write_bytes(gzip.compress(("\n".join(auth) + "\n").encode()))
    (lanl / "dns.txt.gz").write_bytes(gzip.compress(b"2,C1,C2\n12,C1,C3\n30,C1,C4\n"))
    (lanl / "redteam.txt.gz").write_bytes(gzip.compress(b"10,U1@D,C1,C2\n99,U1@D,C1,C9\n"))
    out = tmp_path / "subset"

    proc = run("scripts/prepare_lanl_subset.py", "--lanl-dir", str(lanl), "--start", "5", "--end", "15",
               "--out", str(out))
    assert proc.returncode == 0, proc.stderr
    manifest = json.loads((out / "dataset_manifest.json").read_text())
    assert manifest["files"]["auth"]["row_count"] == 3
    assert manifest["files"]["dns"]["row_count"] == 1
    assert "process" not in manifest["files"]
    assert (out / "protected" / "redteam.txt").read_text() == "10,U1@D,C1,C2\n"

    ingest = run("scripts/ingest.py", "--manifest", str(out / "dataset_manifest.json"), "--out",
                 str(tmp_path / "ingested"), "--labels")
    assert ingest.returncode == 0, ingest.stderr
    assert "events    4 normalized" in ingest.stdout
    assert "labels    1 loaded, 1 matched" in ingest.stdout
