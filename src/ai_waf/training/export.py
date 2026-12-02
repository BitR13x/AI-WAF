"""Model bundle exporter producing ModelManifest, tokenizers, safetensors, and ONNX artifacts."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from ai_waf.inspectors.ai_classifier import (
    DEFAULT_BASE_MODEL,
    DEFAULT_BENIGN_LABELS,
    InputFormat,
    ModelManifest,
    ModelType,
)


def export_waf_bundle(
    output_dir: Path,
    id2label: Mapping[int, str],
    model_type: ModelType = "onnx",
    benign_labels: frozenset[str] = DEFAULT_BENIGN_LABELS,
    threshold: float = 0.9,
    max_length: int = 512,
    input_format: InputFormat = "unified",
    endpoint_url: str | None = None,
    base_model: str = DEFAULT_BASE_MODEL,
    model: Any = None,
    tokenizer: Any = None,
    metrics: Mapping[str, Any] | None = None,
    quantize_int8: bool = False,
) -> ModelManifest:
    """Persist a ModelManifest and optional tokenizer, safetensors, or ONNX model artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest = ModelManifest(
        model_type=model_type,
        id2label={int(k): str(v) for k, v in id2label.items()},
        benign_labels=benign_labels,
        threshold=float(threshold),
        max_length=int(max_length),
        input_format=input_format,
        endpoint_url=endpoint_url,
        base_model=base_model,
    )
    manifest.save(output_dir)

    if tokenizer is not None and hasattr(tokenizer, "save_pretrained"):
        tokenizer.save_pretrained(str(output_dir))

    onnx_path = output_dir / "model.onnx"
    if model is not None:
        if model_type == "safetensors":
            model.save_pretrained(str(output_dir), safe_serialization=True)
        elif model_type == "onnx":
            import torch

            model_cpu = model.to("cpu") if hasattr(model, "to") else model
            if hasattr(model_cpu, "eval"):
                model_cpu.eval()

            dummy_ids = torch.ones((1, min(16, max_length)), dtype=torch.long)
            dummy_mask = torch.ones((1, min(16, max_length)), dtype=torch.long)
            torch.onnx.export(
                model_cpu,
                (dummy_ids, dummy_mask),
                str(onnx_path),
                input_names=["input_ids", "attention_mask"],
                output_names=["logits"],
                dynamic_axes={
                    "input_ids": {0: "batch_size", 1: "seq_len"},
                    "attention_mask": {0: "batch_size", 1: "seq_len"},
                    "logits": {0: "batch_size"},
                },
                opset_version=17,
            )

    if model_type == "onnx" and quantize_int8 and onnx_path.is_file():
        from onnxruntime.quantization import QuantType, quantize_dynamic

        quant_path = output_dir / "model.quant.onnx"
        quantize_dynamic(
            str(onnx_path),
            str(quant_path),
            weight_type=QuantType.QInt8,
        )

    if metrics is not None:
        (output_dir / "metrics.json").write_text(
            json.dumps(dict(metrics), indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    return manifest
