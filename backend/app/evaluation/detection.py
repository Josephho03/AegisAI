"""Detection experiment: rules vs Isolation Forest vs both vs supervised, on one held-out split."""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from ..detection import anomaly
from ..detection.dataset import generate
from ..detection.features import FEATURES, auth_rule, rule_flag


def metrics(truth: np.ndarray, predicted: np.ndarray, scores: np.ndarray | None = None) -> dict[str, Any]:
    tp = int(((predicted == 1) & (truth == 1)).sum())
    fp = int(((predicted == 1) & (truth == 0)).sum())
    fn = int(((predicted == 0) & (truth == 1)).sum())
    tn = int(((predicted == 0) & (truth == 0)).sum())
    precision, recall = tp / (tp + fp) if tp + fp else 0.0, tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "pr_auc": round(float(average_precision_score(truth, scores)), 4) if scores is not None else None}


def run() -> dict[str, Any]:
    loaded = anomaly.load()
    if loaded is None:
        anomaly.train()
        loaded = anomaly.load()
    if loaded is None:
        raise RuntimeError("No model")
    bundle, manifest = loaded
    cfg = manifest["config"]
    parts = anomaly.split(generate(cfg["seed"], cfg["days"]), cfg)
    x_train, y_train = anomaly.matrix(parts["train"])
    x_val, y_val = anomaly.matrix(parts["validation"])
    x_test, y_test = anomaly.matrix(parts["test"])
    kinds = np.array([w.kind for w in parts["test"]])

    methods: dict[str, dict[str, Any]] = {}
    flags: dict[str, np.ndarray] = {}

    def add(key: str, label: str, predicted: np.ndarray, scores: np.ndarray | None, ms: float, note: str) -> None:
        flags[key] = predicted
        methods[key] = {"label": label, "note": note, "ms_per_window": round(ms / len(x_test), 4),
                        **metrics(y_test, predicted, scores),
                        "recall_by_kind": {k: round(float(predicted[kinds == k].mean()), 3)
                                           for k in sorted(set(kinds[y_test == 1]))}}

    t = time.perf_counter()
    rules = np.array([int(rule_flag(r)) for r in x_test])
    add("rules", "Rules only", rules, None, (time.perf_counter() - t) * 1000, "No score, so PR-AUC does not apply")
    t = time.perf_counter()
    iso = -bundle["model"].score_samples(x_test)
    iso_ms = (time.perf_counter() - t) * 1000
    iso_flag = (iso >= bundle["threshold"]).astype(int)
    add("isolation_forest", "Isolation Forest", iso_flag, iso, iso_ms, "Trained on nominal windows only")
    add("combined", "Rules or Isolation Forest", np.maximum(rules, iso_flag), None, iso_ms, "Everything the pipeline marks, including hints that only appear beside an incident")
    pages = np.array([int(auth_rule(r)) for r in x_test])
    add("interrupts", "Opens an incident by itself", pages, None, 0.0, "The part that interrupts a person. Changed files are found by their hash instead, so they do not count here")
    for key, label, model in (
        ("logistic", "Logistic regression", make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))),
        ("boosting", "Gradient-boosted trees", HistGradientBoostingClassifier(random_state=0, max_iter=80)),
    ):
        model.fit(x_train, y_train)
        cut = anomaly.pick_threshold(model.predict_proba(x_val)[:, 1], y_val, cfg["max_validation_fpr"])
        t = time.perf_counter()
        p = model.predict_proba(x_test)[:, 1]
        add(key, label, (p >= cut).astype(int), p, (time.perf_counter() - t) * 1000,
            "Supervised: needs labeled attacks, which a new site rarely has")

    precision, recall, _ = precision_recall_curve(y_test, iso)
    keep = np.linspace(0, len(precision) - 1, min(60, len(precision))).astype(int)
    combined = flags["combined"]
    # Fresh data the threshold never saw, to show how much one split can mislead.
    repeats = []
    for seed in range(101, 106):
        x, y = anomaly.matrix(generate(seed, 15))
        repeats.append(metrics(y, (-bundle["model"].score_samples(x) >= bundle["threshold"]).astype(int)))
    errors = [{"kind": str(kinds[i]), "truth": "abnormal" if y_test[i] else "benign",
               "features": {f: round(float(v), 2) for f, v in zip(FEATURES, x_test[i], strict=True) if v}}
              for i in np.flatnonzero(combined != y_test)[:12]]
    return {
        "methods": methods, "pr_curve": [{"recall": round(float(recall[i]), 4), "precision": round(float(precision[i]), 4)} for i in keep],
        "base_rate": round(float(y_test.mean()), 4), "threshold": round(bundle["threshold"], 4), "errors": errors,
        "false_positives_by_kind": {k: int(((combined == 1) & (kinds == k)).sum()) for k in sorted(set(kinds[y_test == 0]))},
        "repeat_seeds": {m: {"mean": round(float(np.mean([r[m] for r in repeats])), 4),
                             "sd": round(float(np.std([r[m] for r in repeats])), 4)} for m in ("precision", "recall", "f1", "fpr")},
        "model_version": manifest["version"], "data": manifest["data"],
        "limitations": "Synthetic data written by this project's author. It shows the method works end to end, not how it would perform on real users. "
                       "The sign-in rule was improved after looking at its mistakes on this same data, so its precision here is optimistic.",
    }
