"""CIC-IDS2017 preparation and classifier on a small CSV with the real file's quirks."""

import numpy as np
import pytest

from seclog_atlas.classification.cic import family_of, load_cic, run_classification, split

HEADER = [" Destination Port", " Flow Duration", " Flow Bytes/s", " Fwd Header Length", " Fwd Header Length",
          " Bwd PSH Flags", " Label"]


def _write(path, rows):
    path.write_bytes(("".join(",".join(map(str, r)) + "\n" for r in [HEADER] + rows)).encode("latin-1"))


@pytest.fixture
def csv_dir(tmp_path):
    rng = np.random.default_rng(0)
    rows = []
    for i in range(300):
        rows.append([443, 1000 + i, round(rng.uniform(10, 50), 3), 20, 20, 0, "BENIGN"])
    for i in range(60):
        rows.append([80, 50 + i, round(rng.uniform(5000, 9000), 3), 40, 40, 0, "DoS Hulk"])
    for i in range(30):
        rows.append([22, 9000 + i, round(rng.uniform(200, 400), 3), 32, 32, 0, "SSH-Patator"])
    for i in range(12):
        rows.append([80, 400 + i, round(rng.uniform(900, 1200), 3), 60, 60, 0, "Web Attack \x96 XSS"])
    rows.append([443, 1, "Infinity", 20, 20, 0, "BENIGN"])            # infinite value
    rows.append([443, 2, "", 20, 20, 0, "BENIGN"])                    # missing value
    rows += [rows[0], rows[1]]                                         # exact duplicates
    rows.append(rows[2][:-1] + ["DoS Hulk"])                           # same features, different label
    _write(tmp_path / "a.csv", rows[:200])
    _write(tmp_path / "b.csv", rows[200:])
    return tmp_path


def test_cleaning_counts_every_dropped_row(csv_dir):
    data = load_cic(csv_dir)
    s = data.stats
    assert (s["files"], s["rows_read"]) == (2, 407)
    assert s["rows_with_missing_or_infinite"] == 2 and s["exact_duplicate_rows"] == 2
    assert s["conflicting_label_rows"] == 2 and s["rows_used"] == 403
    assert list(data.X.columns) == ["Destination Port", "Flow Duration", "Flow Bytes/s", "Fwd Header Length",
                                    "Bwd PSH Flags"]
    assert set(data.y) == {"benign", "dos", "brute_force", "web_attack"}


def test_label_families():
    assert family_of("Web Attack \x96 Sql Injection") == "web_attack"
    assert family_of(" DoS slowloris") == "dos" and family_of("DDoS") == "ddos"
    assert family_of("FTP-Patator") == "brute_force" and family_of("BENIGN") == "benign"
    with pytest.raises(ValueError):
        family_of("Something new")


def test_split_is_stratified_disjoint_and_deterministic(csv_dir):
    data = load_cic(csv_dir)
    a, b = split(data), split(data)
    assert all(np.array_equal(a[k], b[k]) for k in a)
    parts = [set(a[k]) for k in ("train", "validation", "test")]
    assert not (parts[0] & parts[1] or parts[0] & parts[2] or parts[1] & parts[2])
    assert sum(map(len, parts)) == len(data.y)
    assert set(data.y[a["test"]]) == set(data.y)            # every family reaches test


def test_cli_writes_model_metrics_and_report(csv_dir, tmp_path):
    import json
    from scripts.train_classifier import main
    out = tmp_path / "out"
    assert main(["--data", str(csv_dir), "--out", str(out)]) == 0
    metrics = json.loads((out / "metrics.json").read_text())
    assert metrics["split_sizes"]["train"]["benign"] > 0 and (out / "model.joblib").exists()
    assert "macro-F1" in (out / "report.md").read_text()


def test_classifier_chooses_on_validation_and_separates_families(csv_dir):
    result = run_classification(load_cic(csv_dir))
    assert result.chosen in ("unweighted", "balanced_weights")
    assert set(result.validation) == {"unweighted", "balanced_weights"}
    assert "Bwd PSH Flags" not in result.features           # constant in training
    assert result.test["macro_f1"] > 0.8 and result.test["detection"]["pr_auc"] > 0.9
    assert result.test["confusion"]["labels"][0] == "benign"
