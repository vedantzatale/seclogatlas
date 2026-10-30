"""
Dataset manifest and operational coverage loading.

The manifest is the single description of a dataset subset: where files are,
their columns, how time is encoded, and which paths are evaluation-only.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from seclog_atlas.contracts import SourceCoverageRecord, SourceStatus, SourceType, TimeWindow
from seclog_atlas.contracts.common import UtcDatetime
from seclog_atlas.ingestion.timestamps import TimeBasis


class FileSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    columns: List[str] = Field(..., min_length=1)
    sha256: Optional[str] = None
    row_count: Optional[int] = None


class DatasetManifest(BaseModel):
    # Informational keys (disclaimer, notes, licence) are kept but not interpreted.
    model_config = ConfigDict(extra="allow")

    dataset_id: str = Field(..., min_length=1)
    kind: str
    format: str = "lanl_cyber1"
    time_basis: TimeBasis
    time_anchor_utc: Optional[UtcDatetime] = None
    observation_window_seconds: Optional[Tuple[int, int]] = None
    files: Dict[SourceType, FileSpec]
    protected_paths: List[str] = Field(default_factory=list)

    _root: Path = PrivateAttr(default=Path("."))

    @model_validator(mode="after")
    def _check(self) -> "DatasetManifest":
        if self.format != "lanl_cyber1":
            raise ValueError(f"Unsupported dataset format {self.format!r}")
        if self.time_basis == TimeBasis.RELATIVE_SECONDS and self.time_anchor_utc is None:
            raise ValueError("relative_seconds datasets must declare time_anchor_utc")
        for source, spec in self.files.items():
            path = PurePosixPath(spec.path)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"{source.value} path must be relative to the dataset root: {spec.path}")
            for protected in self.protected_paths:
                if spec.path.startswith(protected):
                    raise ValueError(f"{source.value} file {spec.path} lies under protected path {protected}")
        return self

    @classmethod
    def load(cls, manifest_path: Path | str) -> "DatasetManifest":
        manifest_path = Path(manifest_path)
        manifest = cls.model_validate(json.loads(manifest_path.read_text(encoding="utf-8")))
        manifest._root = manifest_path.resolve().parent
        return manifest

    @property
    def root(self) -> Path:
        return self._root

    def resolve(self, relative: str) -> Path:
        return self._root / relative

    def relative_to_utc(self, seconds: int) -> datetime:
        if self.time_anchor_utc is None:
            raise ValueError("Manifest has no time anchor")
        return self.time_anchor_utc + timedelta(seconds=seconds)


def load_coverage(coverage_path: Path | str, manifest: DatasetManifest) -> List[SourceCoverageRecord]:
    """
    Read operational telemetry coverage. Windows may be given as
    'window_seconds' (relative to the manifest anchor) or 'window' (ISO start/end).
    A missing file means coverage is unknown, which is represented by no records.
    """
    coverage_path = Path(coverage_path)
    if not coverage_path.exists():
        return []
    payload = json.loads(coverage_path.read_text(encoding="utf-8"))
    if payload.get("dataset_id") not in (None, manifest.dataset_id):
        raise ValueError(f"Coverage file belongs to {payload['dataset_id']}, not {manifest.dataset_id}")
    records: List[SourceCoverageRecord] = []
    for entry in payload.get("records", []):
        if "window_seconds" in entry:
            start, end = entry["window_seconds"]
            window = TimeWindow(start=manifest.relative_to_utc(start), end=manifest.relative_to_utc(end))
        else:
            window = TimeWindow(start=entry["window"]["start"], end=entry["window"]["end"])
        records.append(SourceCoverageRecord(
            source_type=SourceType(entry["source_type"]),
            host_id=entry.get("host_id"),
            window=window,
            status=SourceStatus(entry["status"]),
            note=entry.get("note"),
        ))
    return records
