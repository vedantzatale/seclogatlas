"""TC-14: the four detection CLIs run as separate processes, in sequence, and write their outputs."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    proc = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_generate_train_detect_baselines(tmp_path):
    data, models, det, base = (tmp_path / n for n in ("data", "models", "detection", "baselines"))
    run("scripts/generate_demo_data.py", "--out", str(data))
    manifest = str(data / "dataset_manifest.json")

    out = run("scripts/train_detector.py", "--manifest", manifest, "--out", str(models))
    assert "validation only" in out
    for name in ("rule_baseline.json", "iforest_model.joblib", "model_card.json", "model_card.md", "split.json"):
        assert (models / name).exists(), name

    out = run("scripts/run_detection.py", "--manifest", manifest, "--model", str(models), "--correlate",
              "--out", str(det))
    summary = json.loads((det / "run_summary.json").read_text())
    assert summary["signals"] > 0 and summary["by_category"]["data_quality"] == 2
    assert (det / "groups.jsonl").read_text().strip()
    header = (det / "anomaly_scores.csv").read_text().splitlines()[0]
    assert header == "event_id,raw_score,above_threshold"

    out = run("scripts/run_baselines.py", "--manifest", manifest, "--out", str(base))
    assert "B0" in out and "B2 groups" in out
    for name in ("predictions.csv", "metrics_B0.json", "metrics_B1.json", "metrics_B2.json", "summary.json",
                 "run_manifest.json", "groups_B2.jsonl"):
        assert (base / name).exists(), name


def test_store_mode_reproduces_manifest_mode(tmp_path):
    """ingest.py --labels then run_baselines.py --store gives the same summary as --manifest."""
    data = tmp_path / "data"
    run("scripts/generate_demo_data.py", "--out", str(data))
    manifest = str(data / "dataset_manifest.json")
    run("scripts/ingest.py", "--manifest", manifest, "--out", str(tmp_path / "store"), "--labels", "--no-jsonl",
        "--ingest-time", "2026-01-05T00:00:00Z")
    run("scripts/run_baselines.py", "--manifest", manifest, "--out", str(tmp_path / "memory"))
    out = run("scripts/run_baselines.py", "--store", str(tmp_path / "store"), "--out", str(tmp_path / "stream"))
    assert "peak memory" in out
    assert (tmp_path / "memory" / "summary.json").read_text() == (tmp_path / "stream" / "summary.json").read_text()
    assert (tmp_path / "memory" / "predictions.csv").read_text() == (tmp_path / "stream" / "predictions.csv").read_text()
    assert json.loads((tmp_path / "stream" / "resources.json").read_text())["profile"] == "laptop"


def test_run_detection_refuses_a_stale_model(tmp_path):
    data, models = tmp_path / "data", tmp_path / "models"
    run("scripts/generate_demo_data.py", "--out", str(data), "--days", "8")
    manifest = str(data / "dataset_manifest.json")
    run("scripts/train_detector.py", "--manifest", manifest, "--out", str(models))
    no_hour = tmp_path / "no_hour.yaml"
    no_hour.write_text("features:\n  use_hour_of_day: false\n")
    proc = subprocess.run([sys.executable, "scripts/run_detection.py", "--manifest", manifest, "--model", str(models),
                           "--config", str(no_hour), "--out", str(tmp_path / "det")],
                          cwd=ROOT, capture_output=True, text=True)
    assert proc.returncode != 0 and "SchemaMismatchError" in proc.stderr
