"""
Supervised attack classification on CIC-IDS2017 (Milestone 9; brief: classification,
class imbalance, fully labelled data).

CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) "MachineLearningCVE": 8 CSVs,
one per capture session, 78 bidirectional-flow features (CICFlowMeter) plus a label.

Data preparation (each step counted in the report):
- column names are stripped (they carry leading spaces); the duplicated
  'Fwd Header Length' column is dropped;
- +/-inf (Flow Bytes/s, Flow Packets/s) become missing; rows with missing values are dropped;
- exact duplicate rows are removed BEFORE splitting, otherwise identical flows land in
  both train and test and inflate the scores (a known issue of this dataset);
- the 15 raw labels are grouped into 9 families (benign, dos, ddos, portscan,
  brute_force, web_attack, bot, infiltration, heartbleed).

Split: stratified 60/20/20 train/validation/test with a fixed seed. Attack types were
recorded on different days, so a day-based split would test on attack types never seen in
training; that is a different question (novel attack detection, which the unsupervised
detectors on LANL answer).

Class imbalance: gradient-boosted trees trained without and with balanced class weights;
the variant is chosen on VALIDATION macro-F1 and only then evaluated on test.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

CLASSIFIER_VERSION = "m9-cic-1.0.0"
LABEL_COLUMN = "Label"
BENIGN = "benign"
FAMILIES = ("benign", "dos", "ddos", "portscan", "brute_force", "web_attack", "bot", "infiltration", "heartbleed")


def family_of(label: str) -> str:
    text = str(label).strip().lower()
    if text == "benign":
        return "benign"
    if text == "ddos":
        return "ddos"
    if text.startswith("dos "):
        return "dos"
    if text == "portscan":
        return "portscan"
    if text.endswith("-patator"):
        return "brute_force"
    if text.startswith("web attack"):
        return "web_attack"
    if text == "bot":
        return "bot"
    if text == "infiltration":
        return "infiltration"
    if text == "heartbleed":
        return "heartbleed"
    raise ValueError(f"unknown CIC-IDS2017 label {label!r}")


@dataclass
class PreparedData:
    X: pd.DataFrame
    y: np.ndarray                      # family names
    raw_labels: np.ndarray
    stats: Dict[str, int] = field(default_factory=dict)


def load_cic(directory: Path | str, files: Optional[Sequence[Path]] = None) -> PreparedData:
    """Load and clean every CSV in the directory (searched recursively)."""
    paths = sorted(files or Path(directory).rglob("*.csv"))
    if not paths:
        raise FileNotFoundError(f"no CSV files under {directory}")
    frames = []
    for path in paths:
        # latin-1: the web-attack labels contain a non-UTF-8 dash byte
        frame = pd.read_csv(path, encoding="latin-1", low_memory=False)
        frame.columns = [c.strip() for c in frame.columns]
        frames.append(frame)
    data = pd.concat(frames, ignore_index=True)
    stats = {"files": len(paths), "rows_read": len(data)}
    data = data.drop(columns=[c for c in data.columns if c.endswith(".1")])       # duplicated header column
    labels = data.pop(LABEL_COLUMN).astype(str).str.strip()
    features = data.apply(pd.to_numeric, errors="coerce").astype(np.float32)
    features = features.replace([np.inf, -np.inf], np.nan)
    missing = features.isna().any(axis=1).to_numpy()
    stats["rows_with_missing_or_infinite"] = int(missing.sum())
    features, labels = features[~missing], labels[~missing]
    combined = features.assign(**{LABEL_COLUMN: labels.to_numpy()})
    duplicate = combined.duplicated().to_numpy()
    stats["exact_duplicate_rows"] = int(duplicate.sum())
    features, labels = features[~duplicate].reset_index(drop=True), labels[~duplicate].reset_index(drop=True)
    # exact duplicates are gone, so identical feature rows left now carry different labels
    stats["conflicting_label_rows"] = int(features.duplicated(keep=False).sum())
    stats["rows_used"] = len(features)
    return PreparedData(X=features, y=labels.map(family_of).to_numpy(), raw_labels=labels.to_numpy(), stats=stats)


def split(data: PreparedData, seed: int = 42, fractions=(0.6, 0.2, 0.2)) -> Dict[str, np.ndarray]:
    """Stratified train/validation/test row indices."""
    idx = np.arange(len(data.y))
    train, rest = train_test_split(idx, train_size=fractions[0], stratify=data.y, random_state=seed)
    val_share = fractions[1] / (fractions[1] + fractions[2])
    val, test = train_test_split(rest, train_size=val_share, stratify=data.y[rest], random_state=seed)
    return {"train": np.sort(train), "validation": np.sort(val), "test": np.sort(test)}


def make_model(weighted: bool, seed: int = 42) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=63,
                                          early_stopping=True, validation_fraction=0.1, n_iter_no_change=10,
                                          class_weight="balanced" if weighted else None, random_state=seed)


def evaluate(model, X: pd.DataFrame, y: np.ndarray) -> Dict:
    """Per-family and macro metrics, plus attack-vs-benign detection metrics."""
    pred = model.predict(X)
    classes = [c for c in FAMILIES if c in set(y) | set(model.classes_)]
    p, r, f, support = precision_recall_fscore_support(y, pred, labels=classes, zero_division=0)
    proba = model.predict_proba(X)
    benign_col = list(model.classes_).index(BENIGN)
    attack_score = 1.0 - proba[:, benign_col]
    is_attack = (y != BENIGN).astype(int)
    pred_attack = (pred != BENIGN).astype(int)
    tp = int(((pred_attack == 1) & (is_attack == 1)).sum())
    fp = int(((pred_attack == 1) & (is_attack == 0)).sum())
    fn = int(((pred_attack == 0) & (is_attack == 1)).sum())
    negatives = int((is_attack == 0).sum())
    return {
        "rows": int(len(y)),
        "macro_f1": round(float(f1_score(y, pred, labels=classes, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y, pred, labels=classes, average="weighted", zero_division=0)), 4),
        "accuracy": round(float((pred == y).mean()), 6),
        "per_class": {c: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4),
                          "f1": round(float(f[i]), 4), "support": int(support[i])} for i, c in enumerate(classes)},
        "detection": {
            "precision": round(tp / (tp + fp), 6) if tp + fp else None,
            "recall": round(tp / (tp + fn), 6) if tp + fn else None,
            "fpr": round(fp / negatives, 6) if negatives else None,
            "pr_auc": round(float(average_precision_score(is_attack, attack_score)), 6) if is_attack.any() else None,
            "false_alarms": fp, "missed_attacks": fn,
        },
        "confusion": {"labels": classes,
                      "matrix": confusion_matrix(y, pred, labels=classes).tolist()},
    }


@dataclass
class ClassificationResult:
    stats: Dict[str, int]
    split_sizes: Dict[str, Dict[str, int]]
    features: List[str]
    validation: Dict[str, Dict]          # variant -> metrics on validation
    chosen: str
    test: Dict                           # chosen variant on test
    test_other: Dict                     # the other variant on test (ablation, reported, not used to choose)
    timings: Dict[str, float]
    model: object = None


def run_classification(data: PreparedData, seed: int = 42, max_train_rows: Optional[int] = None,
                       progress=None) -> ClassificationResult:
    idx = split(data, seed)
    train = idx["train"]
    if max_train_rows and len(train) > max_train_rows:      # laptop option: stratified subsample of TRAIN only
        train, _ = train_test_split(train, train_size=max_train_rows, stratify=data.y[train], random_state=seed)
        train = np.sort(train)
    X_train = data.X.iloc[train]
    constant = [c for c in X_train.columns if X_train[c].nunique(dropna=False) <= 1]
    features = [c for c in X_train.columns if c not in constant]
    X = data.X[features]
    timings: Dict[str, float] = {}
    models, val_metrics = {}, {}
    for name, weighted in (("unweighted", False), ("balanced_weights", True)):
        if progress:
            progress(f"training {name} on {len(train):,} rows x {len(features)} features")
        t = time.perf_counter()
        model = make_model(weighted, seed).fit(X.iloc[train], data.y[train])
        timings[f"train_{name}_s"] = round(time.perf_counter() - t, 1)
        models[name] = model
        val_metrics[name] = evaluate(model, X.iloc[idx["validation"]], data.y[idx["validation"]])
    chosen = max(val_metrics, key=lambda n: (val_metrics[n]["macro_f1"], n == "balanced_weights"))
    other = next(n for n in models if n != chosen)
    t = time.perf_counter()
    test = evaluate(models[chosen], X.iloc[idx["test"]], data.y[idx["test"]])
    timings["test_s"] = round(time.perf_counter() - t, 1)
    sizes = {part: {str(k): int(v) for k, v in pd.Series(data.y[rows]).value_counts().sort_index().items()}
             for part, rows in (("train", train), ("validation", idx["validation"]), ("test", idx["test"]))}
    return ClassificationResult(
        stats={**data.stats, "constant_features_dropped": len(constant)}, split_sizes=sizes, features=features,
        validation=val_metrics, chosen=chosen, test=test,
        test_other=evaluate(models[other], X.iloc[idx["test"]], data.y[idx["test"]]),
        timings=timings, model=models[chosen])


__all__ = ["CLASSIFIER_VERSION", "FAMILIES", "PreparedData", "ClassificationResult", "evaluate", "family_of",
           "load_cic", "make_model", "run_classification", "split"]
