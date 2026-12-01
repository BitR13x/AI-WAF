"""Lazy-torch training pipeline for sequence-classifier distillation and checkpoint souping."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import random
from typing import Any

import numpy as np

from ai_waf.inspectors.ai_classifier import DEFAULT_BENIGN_LABELS, InputFormat, ModelManifest
from ai_waf.training.datasets import (
    WAFSample,
    _cap_samples_per_class,
    build_label_mapping,
    canonicalize_sample_text,
    fetch_missing_datasets,
    load_attack_dir,
    load_jsonl_samples,
    load_legacy_fwaf_dir,
)
from ai_waf.training.evaluate import (
    calibrate_threshold_for_fpr,
    compute_classification_metrics,
    generate_training_graphs,
)
from ai_waf.training.export import export_waf_bundle
from ai_waf.training.soup import greedy_soup


def select_device() -> str:
    """Select the best available accelerator device without requiring torch at import time."""
    try:
        import torch
    except ImportError:
        return "cpu"

    if torch.cuda.is_available():
        return "cuda"
    if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return "mps"
    try:
        import torch_directml  # type: ignore[import-not-found]

        if torch_directml.is_available():
            return str(torch_directml.device())
    except ImportError:
        pass
    return "cpu"


@dataclass
class TrainingConfig:
    """Configuration for fine-tuning a sequence classifier on WAF datasets."""

    base_model: str = "distilbert-base-uncased"
    data_dir: Path = Path("data")
    output_dir: Path = Path("results/distilbert-waf")
    epochs: int = 3
    batch_size: int = 16
    learning_rate: float = 5e-5
    max_length: int = 512
    val_split: float = 0.2
    max_fpr: float = 0.01
    seed: int = 42
    export_type: str = "onnx"
    max_samples_per_class: int | None = 10000
    input_format: InputFormat = "unified"
    quantize_int8: bool = False


def _build_torch_dataset(encodings: dict[str, Any], labels: list[int]) -> Any:
    import torch
    from torch.utils.data import Dataset

    class _WAFTextDataset(Dataset):  # type: ignore[misc]
        def __init__(self) -> None:
            self._encodings = encodings
            self._labels = labels

        def __len__(self) -> int:
            return len(self._labels)

        def __getitem__(self, idx: int) -> dict[str, Any]:
            item = {key: torch.tensor(val[idx], dtype=torch.long) for key, val in self._encodings.items()}
            item["labels"] = torch.tensor(self._labels[idx], dtype=torch.long)
            return item

    return _WAFTextDataset()


def load_combined_samples(
    data_dir: Path,
    fetch_missing: bool = False,
    max_samples_per_class: int | None = None,
    seed: int = 42,
    input_format: InputFormat | None = None,
    prefer_curated: bool = True,
) -> list[WAFSample]:
    """Load curated multi-source JSONL when present, else fwaf-dataset and attack-datasets."""
    curated_path = data_dir / "curated_train.jsonl"
    if prefer_curated and curated_path.is_file() and curated_path.stat().st_size > 0:
        samples = load_jsonl_samples(curated_path)
    else:
        if fetch_missing:
            fetch_missing_datasets(data_dir=data_dir)
        samples = []
        samples.extend(load_legacy_fwaf_dir(data_dir / "fwaf-dataset"))
        samples.extend(load_attack_dir(data_dir / "attack-datasets"))
    if input_format is not None:
        samples = [
            WAFSample(
                text=canonicalize_sample_text(sample.text, input_format=input_format),
                label=sample.label,
                source=sample.source,
            )
            for sample in samples
        ]
    if max_samples_per_class is not None:
        samples = _cap_samples_per_class(
            samples,
            max_per_class=max_samples_per_class,
            seed=seed,
            shuffle=True,
        )
    return samples


def stratified_train_val_split(
    samples: Sequence[WAFSample],
    val_split: float = 0.2,
    seed: int = 42,
) -> tuple[list[WAFSample], list[WAFSample]]:
    """Split samples proportionally per class label into deterministic train and validation lists."""
    if not samples:
        raise ValueError("Cannot split empty samples")
    if not 0.0 <= val_split < 1.0:
        raise ValueError(f"val_split must be in [0.0, 1.0), got {val_split}")

    grouped: dict[str, list[WAFSample]] = defaultdict(list)
    for sample in samples:
        grouped[sample.label].append(sample)

    rng = random.Random(seed)
    train_samples: list[WAFSample] = []
    val_samples: list[WAFSample] = []

    for label in sorted(grouped.keys()):
        bucket = list(grouped[label])
        rng.shuffle(bucket)
        if val_split == 0.0 or len(bucket) == 1:
            train_samples.extend(bucket)
            continue
        val_count = max(1, int(round(len(bucket) * val_split)))
        val_count = min(val_count, len(bucket) - 1)
        val_samples.extend(bucket[:val_count])
        train_samples.extend(bucket[val_count:])

    if not val_samples:
        val_samples = list(train_samples)

    rng.shuffle(train_samples)
    rng.shuffle(val_samples)
    return train_samples, val_samples


def train_sequence_classifier(config: TrainingConfig) -> ModelManifest:
    """Fine-tune a transformer sequence classifier, apply greedy soup, calibrate threshold, and export."""
    if config.export_type not in {"onnx", "safetensors"}:
        raise ValueError(
            f"Unsupported export_type: {config.export_type!r}; expected 'onnx' or 'safetensors'"
        )

    import torch
    from torch.optim import AdamW
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, DataCollatorWithPadding

    torch.manual_seed(config.seed)
    device = select_device()

    samples = load_combined_samples(
        config.data_dir,
        fetch_missing=True,
        max_samples_per_class=config.max_samples_per_class,
        seed=config.seed,
        input_format=config.input_format,
    )
    if not samples:
        raise ValueError(f"No training samples found under {config.data_dir}")

    label2id, id2label = build_label_mapping(samples)
    train_samples, val_samples = stratified_train_val_split(
        samples,
        val_split=config.val_split,
        seed=config.seed,
    )

    tokenizer = AutoTokenizer.from_pretrained(config.base_model)
    train_enc = tokenizer(
        [s.text for s in train_samples],
        truncation=True,
        padding=False,
        max_length=config.max_length,
    )
    val_enc = tokenizer(
        [s.text for s in val_samples],
        truncation=True,
        padding=False,
        max_length=config.max_length,
    )

    collator = DataCollatorWithPadding(tokenizer=tokenizer)
    train_ds = _build_torch_dataset(train_enc, [label2id[s.label] for s in train_samples])
    val_ds = _build_torch_dataset(val_enc, [label2id[s.label] for s in val_samples])
    train_loader = DataLoader(train_ds, batch_size=config.batch_size, shuffle=True, collate_fn=collator)
    val_loader = DataLoader(val_ds, batch_size=config.batch_size * 2, collate_fn=collator)

    model = AutoModelForSequenceClassification.from_pretrained(
        config.base_model,
        num_labels=len(label2id),
        id2label=id2label,
        label2id=label2id,
    ).to(device)
    optimizer = AdamW(model.parameters(), lr=config.learning_rate)
    use_bf16 = device == "cuda" and torch.cuda.is_bf16_supported()

    checkpoints: list[dict[str, Any]] = []
    history: list[dict[str, float]] = []

    def _eval_probs(target_model: Any) -> tuple[np.ndarray, float]:
        target_model.eval()
        total_loss = 0.0
        probs_chunks: list[np.ndarray] = []
        with torch.no_grad():
            for batch in val_loader:
                moved = {k: v.to(device) for k, v in batch.items()}
                with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=use_bf16):
                    outputs = target_model(**moved)
                total_loss += float(outputs.loss.item())
                batch_probs = torch.softmax(outputs.logits.float(), dim=-1).cpu().numpy()
                probs_chunks.append(batch_probs)
        avg_loss = total_loss / max(1, len(val_loader))
        return np.vstack(probs_chunks), avg_loss

    y_val_true = np.asarray([label2id[s.label] for s in val_samples], dtype=np.int64)
    benign_indices = {idx for idx, lbl in id2label.items() if lbl.lower() in DEFAULT_BENIGN_LABELS}
    if not benign_indices:
        benign_indices = {0}

    for _epoch in range(config.epochs):
        model.train()
        total_train_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad()
            moved = {k: v.to(device) for k, v in batch.items()}
            with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=use_bf16):
                outputs = model(**moved)
                loss = outputs.loss
            loss.backward()
            optimizer.step()
            total_train_loss += float(loss.item())

        val_probs, val_loss = _eval_probs(model)
        metrics = compute_classification_metrics(y_val_true, val_probs, id2label)
        history.append(
            {
                "train_loss": total_train_loss / max(1, len(train_loader)),
                "eval_loss": val_loss,
                "eval_f1": float(metrics["macro_f1"]),
            }
        )
        checkpoints.append({k: v.detach().cpu().clone() for k, v in model.state_dict().items()})

    if len(checkpoints) > 1:
        def _score_state_dict(sd: dict[str, Any]) -> float:
            model.load_state_dict({k: v.to(device) for k, v in sd.items()})
            probs, _ = _eval_probs(model)
            return float(compute_classification_metrics(y_val_true, probs, id2label)["macro_f1"])

        merged_sd, _kept = greedy_soup(checkpoints, _score_state_dict)
        model.load_state_dict({k: v.to(device) for k, v in merged_sd.items()})

    final_probs, _ = _eval_probs(model)
    threshold = calibrate_threshold_for_fpr(
        y_val_true,
        final_probs,
        benign_indices=benign_indices,
        max_fpr=config.max_fpr,
    )
    final_metrics = compute_classification_metrics(
        y_val_true,
        final_probs,
        id2label,
        threshold=threshold,
    )
    generate_training_graphs(
        val_samples,
        y_val_true,
        final_probs,
        id2label,
        config.output_dir / "plots",
        history=history,
        benign_indices=benign_indices,
    )

    return export_waf_bundle(
        output_dir=config.output_dir,
        id2label=id2label,
        model_type=config.export_type,  # type: ignore[arg-type]
        threshold=threshold,
        max_length=config.max_length,
        input_format=config.input_format,
        base_model=config.base_model,
        model=model,
        tokenizer=tokenizer,
        metrics=final_metrics,
        quantize_int8=config.quantize_int8,
    )
