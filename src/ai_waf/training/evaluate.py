"""FPR-constrained threshold calibration, metrics, and matplotlib training/evaluation graphs."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from ai_waf.inspectors.ai_classifier import DEFAULT_BENIGN_LABELS
from ai_waf.training.datasets import WAFSample


def _validate_eval_arrays(
    y_true: Sequence[int] | np.ndarray,
    y_prob: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    y_true_arr = np.asarray(y_true, dtype=np.int64)
    y_prob_arr = np.asarray(y_prob, dtype=np.float64)
    if y_prob_arr.ndim != 2:
        raise ValueError(f"y_prob must be 2D (n_samples, n_classes), got shape {y_prob_arr.shape}")
    if y_true_arr.shape[0] != y_prob_arr.shape[0]:
        raise ValueError(
            f"Length mismatch between y_true ({y_true_arr.shape[0]}) and y_prob ({y_prob_arr.shape[0]})"
        )
    if y_true_arr.size == 0:
        raise ValueError("Evaluation arrays must not be empty")
    return y_true_arr, y_prob_arr


def _fpr_tpr_at_threshold(
    y_true: np.ndarray,
    pred_idx: np.ndarray,
    max_prob: np.ndarray,
    benign_indices: set[int] | frozenset[int],
    threshold: float,
) -> tuple[float, float]:
    is_benign_true = np.isin(y_true, list(benign_indices))
    is_attack_pred = (~np.isin(pred_idx, list(benign_indices))) & (max_prob >= threshold)

    n_benign = int(np.sum(is_benign_true))
    n_attack = int(np.sum(~is_benign_true))
    fpr = float(np.sum(is_attack_pred & is_benign_true) / n_benign) if n_benign > 0 else 0.0
    tpr = float(np.sum(is_attack_pred & (~is_benign_true)) / n_attack) if n_attack > 0 else 0.0
    return fpr, tpr


def calibrate_threshold_for_fpr(
    y_true: Sequence[int] | np.ndarray,
    y_prob: np.ndarray,
    benign_indices: set[int] | frozenset[int] = frozenset({0}),
    max_fpr: float = 0.01,
) -> float:
    """Select the lowest threshold in [0.50, 0.99] maximizing attack TPR while keeping FPR <= max_fpr."""
    y_true_arr, y_prob_arr = _validate_eval_arrays(y_true, y_prob)
    pred_idx = np.argmax(y_prob_arr, axis=1)
    max_prob = np.max(y_prob_arr, axis=1)

    candidates = np.round(np.linspace(0.50, 0.99, 50), 4)
    best_threshold: float | None = None
    best_tpr = -1.0

    for thresh in candidates:
        fpr, tpr = _fpr_tpr_at_threshold(y_true_arr, pred_idx, max_prob, benign_indices, float(thresh))
        if fpr <= max_fpr and tpr > best_tpr:
            best_tpr = tpr
            best_threshold = float(thresh)

    if best_threshold is not None:
        return best_threshold
    return 0.99


def compute_classification_metrics(
    y_true: Sequence[int] | np.ndarray,
    y_prob: np.ndarray,
    id2label: Mapping[int, str],
    benign_labels: frozenset[str] = DEFAULT_BENIGN_LABELS,
    threshold: float = 0.9,
) -> dict[str, Any]:
    """Compute accuracy, per-class F1, confusion matrix, and binary attack FPR/TPR using numpy."""
    y_true_arr, y_prob_arr = _validate_eval_arrays(y_true, y_prob)
    num_classes = y_prob_arr.shape[1]
    pred_idx = np.argmax(y_prob_arr, axis=1)
    max_prob = np.max(y_prob_arr, axis=1)

    confusion = np.zeros((num_classes, num_classes), dtype=np.int64)
    for t_idx, p_idx in zip(y_true_arr, pred_idx):
        if 0 <= t_idx < num_classes and 0 <= p_idx < num_classes:
            confusion[t_idx, p_idx] += 1

    per_class: dict[str, dict[str, float]] = {}
    f1_scores: list[float] = []
    for idx in range(num_classes):
        label = id2label.get(idx, str(idx))
        tp = float(confusion[idx, idx])
        fp = float(np.sum(confusion[:, idx]) - tp)
        fn = float(np.sum(confusion[idx, :]) - tp)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        per_class[label] = {"precision": precision, "recall": recall, "f1": f1}
        f1_scores.append(f1)

    benign_lower = {label.lower() for label in benign_labels}
    benign_indices = {idx for idx, label in id2label.items() if label.lower() in benign_lower}
    if not benign_indices:
        benign_indices = {0}
    fpr, tpr = _fpr_tpr_at_threshold(y_true_arr, pred_idx, max_prob, benign_indices, threshold)

    return {
        "accuracy": float(np.mean(pred_idx == y_true_arr)),
        "macro_f1": float(np.mean(f1_scores)) if f1_scores else 0.0,
        "attack_fpr": fpr,
        "attack_tpr": tpr,
        "threshold": float(threshold),
        "per_class": per_class,
        "confusion_matrix": confusion.tolist(),
    }


def generate_training_graphs(
    samples: Sequence[WAFSample],
    y_true: Sequence[int] | np.ndarray,
    y_prob: np.ndarray,
    id2label: Mapping[int, str],
    output_dir: Path,
    history: Sequence[Mapping[str, float]] | None = None,
    benign_indices: set[int] | frozenset[int] = frozenset({0}),
) -> list[Path]:
    """Render evaluation and dataset diagnostic PNG charts to output_dir without GUI backends."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    y_true_arr, y_prob_arr = _validate_eval_arrays(y_true, y_prob)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    ordered_ids = sorted(id2label.keys())
    class_names = [id2label[idx] for idx in ordered_ids]
    num_classes = max(y_prob_arr.shape[1], max(ordered_ids) + 1)

    # 1. Class distribution chart
    counts = Counter(sample.label for sample in samples)
    labels_dist = sorted(counts.keys())
    values_dist = [counts[lbl] for lbl in labels_dist]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(range(len(labels_dist)), values_dist, color="#2563eb")
    ax.set_xticks(range(len(labels_dist)))
    ax.set_xticklabels(labels_dist, rotation=25, ha="right")
    ax.set_ylabel("Sample Count")
    ax.set_title("WAF Dataset Class Distribution")
    fig.tight_layout()
    dist_path = output_dir / "class_distribution.png"
    fig.savefig(dist_path, dpi=150)
    plt.close(fig)
    generated.append(dist_path)

    # 2. Confusion matrix heatmap
    pred_idx = np.argmax(y_prob_arr, axis=1)
    confusion = np.zeros((num_classes, num_classes), dtype=np.int64)
    for t_idx, p_idx in zip(y_true_arr, pred_idx):
        if 0 <= t_idx < num_classes and 0 <= p_idx < num_classes:
            confusion[t_idx, p_idx] += 1

    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    im = ax.imshow(confusion, cmap="Blues")
    fig.colorbar(im, ax=ax)
    tick_labels = [id2label.get(i, str(i)) for i in range(num_classes)]
    ax.set_xticks(range(num_classes))
    ax.set_xticklabels(tick_labels, rotation=25, ha="right")
    ax.set_yticks(range(num_classes))
    ax.set_yticklabels(tick_labels)
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title("Confusion Matrix")
    for row in range(num_classes):
        for col in range(num_classes):
            ax.text(col, row, str(confusion[row, col]), ha="center", va="center", color="black")
    fig.tight_layout()
    cm_path = output_dir / "confusion_matrix.png"
    fig.savefig(cm_path, dpi=150)
    plt.close(fig)
    generated.append(cm_path)

    # 3. FPR / TPR vs Decision Threshold curve
    max_prob = np.max(y_prob_arr, axis=1)
    thresholds = np.linspace(0.50, 0.99, 50)
    fprs: list[float] = []
    tprs: list[float] = []
    for thresh in thresholds:
        fpr, tpr = _fpr_tpr_at_threshold(y_true_arr, pred_idx, max_prob, benign_indices, float(thresh))
        fprs.append(fpr)
        tprs.append(tpr)

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.plot(thresholds, tprs, label="Attack TPR (Block Rate)", color="#16a34a", linewidth=2)
    ax.plot(thresholds, fprs, label="Benign FPR (False Block Rate)", color="#dc2626", linewidth=2)
    ax.set_xlabel("Block Confidence Threshold")
    ax.set_ylabel("Rate")
    ax.set_ylim(-0.05, 1.05)
    ax.set_title("Attack TPR & Benign FPR vs Decision Threshold")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    thresh_path = output_dir / "fpr_tpr_threshold_curve.png"
    fig.savefig(thresh_path, dpi=150)
    plt.close(fig)
    generated.append(thresh_path)

    # 4. Attack score confidence histogram
    attack_cols = [idx for idx in range(y_prob_arr.shape[1]) if idx not in benign_indices]
    if attack_cols:
        attack_scores = np.sum(y_prob_arr[:, attack_cols], axis=1)
    else:
        attack_scores = 1.0 - y_prob_arr[:, 0]
    is_benign = np.isin(y_true_arr, list(benign_indices))

    fig, ax = plt.subplots(figsize=(7, 4.5))
    if np.any(is_benign):
        ax.hist(attack_scores[is_benign], bins=20, range=(0.0, 1.0), alpha=0.65, label="Benign", color="#2563eb")
    if np.any(~is_benign):
        ax.hist(attack_scores[~is_benign], bins=20, range=(0.0, 1.0), alpha=0.65, label="Attack", color="#dc2626")
    ax.set_xlabel("Predicted Attack Probability")
    ax.set_ylabel("Request Count")
    ax.set_title("Attack Probability Distribution (Benign vs Attack)")
    ax.legend()
    fig.tight_layout()
    hist_path = output_dir / "confidence_histogram.png"
    fig.savefig(hist_path, dpi=150)
    plt.close(fig)
    generated.append(hist_path)

    # 5. Optional training loss / metric curve
    if history:
        epochs = list(range(1, len(history) + 1))
        fig, ax = plt.subplots(figsize=(7, 4.5))
        if any("train_loss" in entry for entry in history):
            ax.plot(epochs, [entry.get("train_loss", np.nan) for entry in history], marker="o", label="Train Loss")
        if any("eval_loss" in entry for entry in history):
            ax.plot(epochs, [entry.get("eval_loss", np.nan) for entry in history], marker="s", label="Eval Loss")
        if any("eval_f1" in entry for entry in history):
            ax.plot(epochs, [entry.get("eval_f1", np.nan) for entry in history], marker="^", label="Eval Macro-F1")
        ax.set_xlabel("Epoch")
        ax.set_title("Training & Evaluation History")
        ax.grid(True, linestyle="--", alpha=0.4)
        ax.legend()
        fig.tight_layout()
        hist_curve_path = output_dir / "training_history.png"
        fig.savefig(hist_curve_path, dpi=150)
        plt.close(fig)
        generated.append(hist_curve_path)

    return generated
