import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

FIXTURE_MANIFEST = Path(__file__).resolve().parents[3] / "data" / "fixtures" / "scn001" / "dataset_manifest.json"
INGEST_TIME = datetime(2026, 1, 5, 3, 0, tzinfo=timezone.utc)

COLUMNS = {
    "auth": ["time", "src_user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type",
             "auth_orientation", "success"],
    "process": ["time", "user", "computer", "process_name", "start_end"],
    "dns": ["time", "src_computer", "computer_resolved"],
    "netflow": ["time", "duration", "src_computer", "src_port", "dst_computer", "dst_port", "protocol",
                "packet_count", "byte_count"],
}


@pytest.fixture
def make_dataset(tmp_path):
    """Write a tiny LANL-format dataset: make_dataset(auth=[...lines], process=[...]) -> manifest path."""
    def _make(dataset_id="tmp-ds", suffix=".txt", **sources):
        files = {}
        for source, lines in sources.items():
            rel = f"raw/{ {'process': 'proc', 'netflow': 'flows'}.get(source, source) }.txt"
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = "".join(line + "\n" for line in lines).encode("utf-8")
            if suffix == ".gz":
                import gzip
                rel += ".gz"
                (tmp_path / rel).write_bytes(gzip.compress(data))
            else:
                path.write_bytes(data)
            files[source] = {"path": rel, "columns": COLUMNS[source]}
        manifest = {"dataset_id": dataset_id, "kind": "test", "time_basis": "relative_seconds",
                    "time_anchor_utc": "2026-01-05T00:00:00Z", "files": files, "protected_paths": ["protected/"]}
        manifest_path = tmp_path / "dataset_manifest.json"
        manifest_path.write_text(json.dumps(manifest))
        return manifest_path
    return _make
