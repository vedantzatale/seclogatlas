"""
Ingestion layer (FR-01 to FR-08): raw files -> NormalizedEvent + provenance + parse errors.

This package never reads evaluation-only paths; labels are loaded by
seclog_atlas.evaluation.labels.
"""

from seclog_atlas.ingestion.manifest import DatasetManifest, FileSpec, load_coverage
from seclog_atlas.ingestion.pipeline import IngestionResult, SourceStats, ingest_dataset
from seclog_atlas.ingestion.quality import build_quality_report, render_quality_markdown
from seclog_atlas.ingestion.timestamps import TimeBasis, parse_timestamp

__all__ = [
    "DatasetManifest",
    "FileSpec",
    "IngestionResult",
    "SourceStats",
    "TimeBasis",
    "build_quality_report",
    "ingest_dataset",
    "load_coverage",
    "parse_timestamp",
    "render_quality_markdown",
]
