"""Ingest and investigate unlabeled logs described by a LANL-format manifest."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from seclog_atlas.detection.config import load_config  # noqa: E402
from seclog_atlas.detection.investigation import investigate  # noqa: E402
from seclog_atlas.ingestion.lanl import EXPECTED_COLUMNS  # noqa: E402
from seclog_atlas.ingestion.manifest import DatasetManifest, FileSpec  # noqa: E402
from seclog_atlas.ingestion.pipeline import ingest_to_store  # noqa: E402
from seclog_atlas.ingestion.quality import quality_report  # noqa: E402
from seclog_atlas.storage.event_store import EventStore  # noqa: E402
from seclog_atlas.storage.jsonl import write_jsonl  # noqa: E402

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="Dataset manifest beside its raw log files")
    parser.add_argument("--out", required=True, type=Path, help="New directory for store, run and raw evidence")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--investigate-from", type=datetime.fromisoformat,
                        help="UTC or offset-aware ISO timestamp. Earlier rows supply training and calibration")
    args = parser.parse_args(argv)

    try:
        manifest = DatasetManifest.load(args.manifest)
        inputs = _raw_files(manifest, args.manifest)
        config = load_config(args.config)
        if args.investigate_from is not None and args.investigate_from.utcoffset() is None:
            raise ValueError("--investigate-from needs a timezone, for example 2026-01-14T09:00:00Z")
        if config.threshold.policy == "max_f1":
            raise ValueError("Use an unlabeled threshold policy: auto, quantile, or fixed")
        if args.out.exists():
            raise ValueError(f"Output already exists: {args.out}. Choose a new directory.")
        args.out.mkdir(parents=True, exist_ok=False)
        data, store_dir, run = (args.out / name for name in ("data", "store", "run"))
        (data / "raw").mkdir(parents=True)
        store_dir.mkdir()

        print("Copying declared raw logs into the investigation workspace", flush=True)
        files = {}
        for source, raw_path in inputs.items():
            suffix = ".txt.gz" if raw_path.suffix.lower() == ".gz" else ".txt"
            relative = f"raw/{source.value}{suffix}"
            shutil.copyfile(raw_path, data / relative)
            files[source] = FileSpec(path=relative, columns=manifest.files[source].columns)
        snapshot = DatasetManifest(dataset_id=manifest.dataset_id, kind=manifest.kind, format=manifest.format,
                                   time_basis=manifest.time_basis, time_anchor_utc=manifest.time_anchor_utc,
                                   files=files)
        snapshot_path = data / "dataset_manifest.json"
        snapshot_path.write_text(snapshot.model_dump_json(indent=2) + "\n", encoding="utf-8")
        snapshot = DatasetManifest.load(snapshot_path)

        print("Normalizing logs and recording raw-line provenance", flush=True)
        with EventStore(store_dir / "events.sqlite") as store:
            ingested = ingest_to_store(snapshot, store, datetime.now(timezone.utc).replace(microsecond=0),
                                       progress=lambda n: print(f"  Read {n:,} rows", flush=True),
                                       progress_every=25_000)
            report = quality_report(snapshot, ingested.stats, ingested.quality, ingested.coverage)
            write_jsonl(store_dir / "parse_errors.jsonl", store.parse_errors(snapshot.dataset_id))
            (store_dir / "quality_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            if ingested.events > MAX_EVENTS:
                raise ValueError(f"{ingested.events:,} events exceed this workflow's {MAX_EVENTS:,}-event limit. "
                                 "Select a smaller time window and use a new output directory.")
            events = list(store.iter_events(snapshot.dataset_id))

        print(f"Read {ingested.rows_read:,} rows, normalized {len(events):,}, rejected {ingested.rows_rejected:,}",
              flush=True)
        print("Fitting chronological baselines and scoring the investigation window", flush=True)
        summary = investigate(events, config, run, args.investigate_from)
        summary.update(mode="investigation", dataset_id=snapshot.dataset_id, ingestion=report["totals"])
        (run / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, EOFError, OverflowError) as exc:
        parser.exit(2, f"Investigation failed: {exc}\n")

    print(f"{summary['signals']} signals, {summary['cases']} cases, {summary['alerting_cases']} alerting cases")
    print(f"Open with scripts/run_demo.ps1 -Investigation \"{args.out.resolve()}\"")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
