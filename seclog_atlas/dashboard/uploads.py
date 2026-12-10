"""Validate local uploads and hand their manifest to the shared investigation workflow."""

from __future__ import annotations

import codecs
import gzip
import hashlib
import io
import json
import zlib
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import Callable
from uuid import uuid4

from seclog_atlas.contracts import SourceType
from seclog_atlas.detection.config import load_config
from seclog_atlas.ingestion.lanl import SOURCE_COLUMNS
from seclog_atlas.ingestion.manifest import DatasetManifest, FileSpec
from seclog_atlas.ingestion.timestamps import TimeBasis
from seclog_atlas.investigation import DEFAULT_CONFIG, run_investigation

MIB = 1024 ** 2
MAX_UPLOAD_MIB = 16
MAX_EXPANDED_BYTES = 64 * MIB
MAX_TOTAL_EXPANDED_BYTES = 128 * MIB
LogFiles = dict[SourceType, tuple[str, bytes]]


def upload_fingerprint(files: LogFiles, time_basis: TimeBasis, anchor: datetime | None) -> str:
    contents = [(source.value, name, hashlib.sha256(payload).hexdigest())
                for source, (name, payload) in sorted(files.items())]
    return hashlib.sha256(repr((time_basis, anchor, contents)).encode()).hexdigest()


def _validate_upload(name: str, payload: bytes, budget: int) -> tuple[str, int]:
    lower = name.lower()
    if "/" in name or "\\" in name or PureWindowsPath(name).drive:
        raise ValueError("Upload a log filename without a directory path")
    if lower.endswith((".txt.gz", ".csv.gz")):
        suffix = ".txt.gz"
    elif lower.endswith((".txt", ".csv")):
        suffix = ".txt"
    else:
        raise ValueError("Choose a .txt, .csv, .txt.gz or .csv.gz log in the declared source layout")
    if len(payload) > MAX_UPLOAD_MIB * MIB:
        raise ValueError(f"File exceeds the {MAX_UPLOAD_MIB} MiB upload limit")
    if suffix.endswith(".gz") and not payload.startswith(b"\x1f\x8b"):
        raise ValueError("File suffix indicates gzip but the bytes are not gzip data")
    if suffix == ".txt" and payload.startswith(b"\x1f\x8b"):
        raise ValueError("Gzip files need a .txt.gz or .csv.gz extension")

    decoder = codecs.getincrementaldecoder("utf-8")()
    total = 0
    try:
        stream = gzip.GzipFile(fileobj=io.BytesIO(payload)) if suffix.endswith(".gz") else io.BytesIO(payload)
        with stream:
            while chunk := stream.read(MIB):
                total += len(chunk)
                if total > MAX_EXPANDED_BYTES:
                    raise ValueError(f"Decoded log exceeds {MAX_EXPANDED_BYTES // MIB} MiB")
                if total > budget:
                    raise ValueError(f"Combined decoded logs exceed {MAX_TOTAL_EXPANDED_BYTES // MIB} MiB")
                if b"\x00" in chunk:
                    raise ValueError("Log contains NUL bytes; use UTF-8 text")
                decoder.decode(chunk)
            decoder.decode(b"", final=True)
    except UnicodeError:
        raise ValueError("Log must be UTF-8 text") from None
    except (OSError, EOFError, zlib.error):
        raise ValueError("Gzip file is corrupt or incomplete") from None
    return suffix, total


def run_uploaded_investigation(
    root: Path, files: LogFiles, time_basis: TimeBasis, anchor: datetime | None,
    *, progress: Callable[[str], None],
) -> Path:
    if not files:
        raise ValueError("Choose at least one log file")
    if time_basis == TimeBasis.RELATIVE_SECONDS and (anchor is None or anchor.utcoffset() is None):
        raise ValueError("Relative timestamps require an ISO-8601 anchor with a timezone")

    budget = MAX_TOTAL_EXPANDED_BYTES
    specs = {}
    for source, (name, payload) in files.items():
        progress(f"Validating {source.value} upload")
        try:
            suffix, expanded = _validate_upload(name, payload, budget)
        except ValueError as exc:
            raise ValueError(f"{source.value}: {exc}") from exc
        budget -= expanded
        specs[source] = FileSpec(path=f"raw/{source.value}{suffix}", columns=list(SOURCE_COLUMNS[source]))

    investigation_id = uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    workspace = root / investigation_id
    workspace.mkdir(exist_ok=False)
    input_dir = workspace / "input"
    (input_dir / "raw").mkdir(parents=True)
    manifest = DatasetManifest(dataset_id=investigation_id, kind="dashboard_upload", time_basis=time_basis,
                               time_anchor_utc=anchor, files=specs)
    for source, spec in specs.items():
        with (input_dir / spec.path).open("xb") as raw:
            raw.write(files[source][1])
    (workspace / "original_names.json").write_text(
        json.dumps({source.value: name for source, (name, _) in files.items()}, indent=2), encoding="utf-8")
    manifest_path = input_dir / "dataset_manifest.json"
    manifest_path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")
    result = workspace / "result"
    run_investigation(manifest_path, result, load_config(DEFAULT_CONFIG), progress=progress)
    return result


def completed_uploads(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    completed = [p / "result" for p in root.iterdir()
                 if len(p.name) == 32 and all(ch in "0123456789abcdef" for ch in p.name)
                 and (p / "result/run/summary.json").is_file()]
    return sorted(completed, key=lambda p: (p / "run/summary.json").stat().st_mtime, reverse=True)
