"""Shared file-to-case investigation workflow for the CLI and the dashboard."""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Callable

from seclog_atlas.baselines import BaselineInfo, SavedBaseline, investigate_with_baseline, train_baseline
from seclog_atlas.detection.config import DetectionConfig
from seclog_atlas.detection.investigation import investigate
from seclog_atlas.ingestion.lanl import EXPECTED_COLUMNS
from seclog_atlas.ingestion.manifest import DatasetManifest, FileSpec
from seclog_atlas.ingestion.pipeline import ingest_to_store
from seclog_atlas.ingestion.quality import quality_report
from seclog_atlas.storage.event_store import EventStore
from seclog_atlas.storage.jsonl import write_jsonl
from seclog_atlas.utils.resources import peak_memory_mb

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "detection.yaml"
MAX_EVENTS = 250_000


def _raw_files(manifest: DatasetManifest, manifest_path: Path) -> dict:
    if not manifest.files:
        raise ValueError("The manifest must declare at least one supported log file")
    protected = [manifest.resolve(path).resolve() for path in manifest.protected_paths]
    inputs = {}
    for source, spec in manifest.files.items():
        if PureWindowsPath(spec.path).drive or "\\" in spec.path:
            raise ValueError(f"{source.value} must use a dataset-relative path with forward slashes")
        raw_path = manifest.resolve(spec.path).resolve()
        if (not raw_path.is_relative_to(manifest.root) or raw_path == manifest_path.resolve()
                or any(raw_path.is_relative_to(path) for path in protected)):
            raise ValueError(f"{source.value} must point to a raw log inside the dataset root, outside protected paths")
        if not raw_path.is_file():
            raise ValueError(f"{source.value} log file is missing: {spec.path}")
        if raw_path in inputs.values():
            raise ValueError(f"The same raw file was declared for multiple sources: {spec.path}")
        expected = EXPECTED_COLUMNS[source]
        if len(spec.columns) != expected:
            raise ValueError(f"{source.value} must declare {expected} columns in parser order")
        inputs[source] = raw_path
    return inputs


def _normalize(manifest, store_dir: Path, progress):
    progress("Normalizing logs and recording raw-line provenance")
    with EventStore(store_dir / "events.sqlite") as store:
        ingested = ingest_to_store(manifest, store, datetime.now(timezone.utc).replace(microsecond=0),
                                   progress=lambda n: progress(f"Read {n:,} raw rows"), progress_every=25_000)
        report = quality_report(manifest, ingested.stats, ingested.quality, ingested.coverage)
        write_jsonl(store_dir / "parse_errors.jsonl", store.parse_errors(manifest.dataset_id))
        (store_dir / "quality_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if ingested.events > MAX_EVENTS:
            raise ValueError(f"{ingested.events:,} events exceed this workflow's {MAX_EVENTS:,}-event limit. "
                             "Select a smaller time window and use a new output directory.")
        events = list(store.iter_events(manifest.dataset_id))
    progress(f"Read {ingested.rows_read:,} rows, normalized {len(events):,}, rejected {ingested.rows_rejected:,}")
    return ingested, report, events


def train_from_manifest(
    manifest_path: Path, root: Path, config: DetectionConfig, training_fraction: float = 0.7,
    *, progress: Callable[[str], None] = print,
) -> BaselineInfo:
    manifest = DatasetManifest.load(manifest_path)
    _raw_files(manifest, manifest_path)
    with TemporaryDirectory(prefix="seclog-history-") as temp:
        _, report, events = _normalize(manifest, Path(temp), progress)
        return train_baseline(root, events, config, manifest.dataset_id, report["totals"], training_fraction,
                              progress=progress)


def run_investigation(
    manifest_path: Path, out: Path, config: DetectionConfig, investigate_from: datetime | None = None,
    *, baseline: SavedBaseline | None = None, progress: Callable[[str], None] = print,
) -> dict:
    """Create a new investigation. The summary appears only after all artifacts are written."""
    started = perf_counter()
    manifest = DatasetManifest.load(manifest_path)
    inputs = _raw_files(manifest, manifest_path)
    if investigate_from is not None and investigate_from.utcoffset() is None:
        raise ValueError("--investigate-from needs a timezone, for example 2026-01-14T09:00:00Z")
    if baseline is not None and investigate_from is not None:
        raise ValueError("A saved baseline investigates the full dataset. Omit --investigate-from.")
    if baseline is None and config.threshold.policy == "max_f1":
        raise ValueError("Use an unlabeled threshold policy: auto, quantile, or fixed")
    if out.exists():
        raise ValueError(f"Output already exists: {out}. Choose a new directory.")
    out.mkdir(parents=True, exist_ok=False)
    data, store_dir, run = (out / name for name in ("data", "store", "run"))
    (data / "raw").mkdir(parents=True)
    store_dir.mkdir()

    progress("Copying declared raw logs into the investigation workspace")
    files = {}
    for source, raw_path in inputs.items():
        suffix = ".txt.gz" if raw_path.suffix.lower() == ".gz" else ".txt"
        relative = f"raw/{source.value}{suffix}"
        shutil.copyfile(raw_path, data / relative)
        files[source] = FileSpec(path=relative, columns=manifest.files[source].columns)
    snapshot = DatasetManifest(dataset_id=manifest.dataset_id, kind=manifest.kind, format=manifest.format,
                               time_basis=manifest.time_basis, time_anchor_utc=manifest.time_anchor_utc, files=files)
    snapshot_path = data / "dataset_manifest.json"
    snapshot_path.write_text(snapshot.model_dump_json(indent=2) + "\n", encoding="utf-8")
    snapshot = DatasetManifest.load(snapshot_path)

    ingested, report, events = _normalize(snapshot, store_dir, progress)
    timings = {}
    if baseline is None:
        summary = investigate(events, config, run, investigate_from, progress=progress, timings=timings)
    else:
        summary = investigate_with_baseline(events, baseline, run, progress=progress, timings=timings)
    elapsed = perf_counter() - started
    summary.update(mode="investigation", dataset_id=snapshot.dataset_id, ingestion=report["totals"],
                   processing_seconds=round(elapsed, 4))
    performance = {
        "rows_read": ingested.rows_read,
        "normalized_events": ingested.events,
        "ingestion_seconds": round(ingested.seconds, 4),
        **{key: round(value, 4) for key, value in timings.items()},
        "total_seconds": round(elapsed, 4),
        "normalized_events_per_second": round(ingested.events / elapsed, 1),
        "peak_process_rss_mb": peak_memory_mb(),
    }
    (run / "performance.json").write_text(json.dumps(performance, indent=2) + "\n", encoding="utf-8")
    temporary = run / "summary.json.tmp"
    temporary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    temporary.replace(run / "summary.json")
    return summary
