"""Pluggable AI request classifier inspector with ONNX, Safetensors, and Soup backends."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import json
import logging
import math
from pathlib import Path
import re
import threading
import time
from typing import Any, Literal, Protocol

from cachetools import LRUCache
import httpx
import numpy as np

from ai_waf.core.context import Decision, RequestContext
from ai_waf.core.normalizer import format_classifier_input

logger = logging.getLogger(__name__)

ModelType = Literal["onnx", "safetensors", "soup_server"]
InputFormat = Literal["unified", "url_only"]

DEFAULT_BENIGN_LABELS: frozenset[str] = frozenset({"benign", "goodqueries"})
DEFAULT_BASE_MODEL = "heretic-org/Qwen3-4B-Instruct-2507-heretic"
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)
_EMBEDDED_JSON_RE = re.compile(r"\{[^{}]*\}")
_NEGATED_PREFIX_RE = re.compile(r"(?:^|\W)(?:not|no)\s+$")


def _softmax(logits: Sequence[float] | np.ndarray) -> list[float]:
    """Compute numerically stable softmax probabilities from 1D or 2D logits."""
    arr = np.asarray(logits, dtype=np.float64)
    if arr.ndim > 1:
        arr = arr[0]
    if arr.size == 0:
        raise ValueError("Logits array must not be empty")
    shifted = arr - np.max(arr)
    exp = np.exp(shifted)
    probs = exp / np.sum(exp)
    return [float(value) for value in probs]


@dataclass
class ModelManifest:
    """Serializable configuration and label schema for an AI classifier model."""

    model_type: ModelType
    id2label: dict[int, str]
    benign_labels: frozenset[str] = DEFAULT_BENIGN_LABELS
    threshold: float = 0.9
    max_length: int = 512
    input_format: InputFormat = "unified"
    endpoint_url: str | None = None
    base_model: str = DEFAULT_BASE_MODEL
    timeout: float = 5.0

    def __post_init__(self) -> None:
        if self.model_type not in {"onnx", "safetensors", "soup_server"}:
            raise ValueError(f"Unsupported model_type: {self.model_type!r}")
        if self.input_format not in {"unified", "url_only"}:
            raise ValueError(f"Unsupported input_format: {self.input_format!r}")
        if not self.id2label:
            raise ValueError("id2label must not be empty")
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError(f"threshold must be between 0.0 and 1.0, got {self.threshold}")
        if self.max_length <= 0:
            raise ValueError(f"max_length must be positive, got {self.max_length}")
        if self.timeout <= 0.0:
            raise ValueError(f"timeout must be positive, got {self.timeout}")
        self.id2label = {int(k): str(v) for k, v in self.id2label.items()}
        self.benign_labels = frozenset(str(label) for label in self.benign_labels)

    def save(self, model_dir: Path) -> Path:
        """Persist the manifest to waf_manifest.json inside model_dir."""
        model_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = model_dir / "waf_manifest.json"
        payload = {
            "model_type": self.model_type,
            "id2label": {str(k): v for k, v in sorted(self.id2label.items())},
            "benign_labels": sorted(self.benign_labels),
            "threshold": self.threshold,
            "max_length": self.max_length,
            "input_format": self.input_format,
            "endpoint_url": self.endpoint_url,
            "base_model": self.base_model,
            "timeout": self.timeout,
        }
        manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
        return manifest_path

    @classmethod
    def from_directory(cls, model_dir: Path) -> ModelManifest:
        """Load a ModelManifest from waf_manifest.json (falling back to manifest.json)."""
        manifest_path = model_dir / "waf_manifest.json"
        if not manifest_path.is_file():
            manifest_path = model_dir / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        id2label = {int(k): str(v) for k, v in data["id2label"].items()}
        benign_raw = data.get("benign_labels")
        benign_labels = (
            frozenset(str(item) for item in benign_raw)
            if benign_raw is not None
            else DEFAULT_BENIGN_LABELS
        )
        return cls(
            model_type=data["model_type"],
            id2label=id2label,
            benign_labels=benign_labels,
            threshold=float(data.get("threshold", 0.9)),
            max_length=int(data.get("max_length", 512)),
            input_format=data.get("input_format", "unified"),
            endpoint_url=data.get("endpoint_url"),
            base_model=str(data.get("base_model", DEFAULT_BASE_MODEL)),
            timeout=float(data.get("timeout", 5.0)),
        )


class ClassifierBackend(Protocol):
    """Protocol implemented by sequence classification inference backends."""

    def predict_proba(self, text: str, max_length: int) -> list[float]: ...


class ONNXClassifierBackend:
    """CPU ONNX Runtime sequence classifier backed by HuggingFace tokenizers."""

    def __init__(self, model_path: Path, tokenizer_path: Path) -> None:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        resolved_model = model_path
        if model_path.is_dir():
            quant_path = model_path / "model.quant.onnx"
            resolved_model = quant_path if quant_path.is_file() else (model_path / "model.onnx")
        resolved_tokenizer = tokenizer_path / "tokenizer.json" if tokenizer_path.is_dir() else tokenizer_path
        self._tokenizer = Tokenizer.from_file(str(resolved_tokenizer))
        self._tokenizer_lock = threading.Lock()
        self._session = ort.InferenceSession(str(resolved_model), providers=["CPUExecutionProvider"])
        self._input_names = {inp.name for inp in self._session.get_inputs()}

    def predict_proba(self, text: str, max_length: int) -> list[float]:
        """Tokenize text, run ONNX session, and return softmax class probabilities."""
        with self._tokenizer_lock:
            self._tokenizer.enable_truncation(max_length=max_length)
            encoding = self._tokenizer.encode(text)

        ids = encoding.ids or [0]
        attention_mask = encoding.attention_mask or [0]
        type_ids = encoding.type_ids or [0] * len(ids)

        feed: dict[str, np.ndarray] = {}
        if "input_ids" in self._input_names:
            feed["input_ids"] = np.asarray([ids], dtype=np.int64)
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = np.asarray([attention_mask], dtype=np.int64)
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.asarray([type_ids], dtype=np.int64)

        outputs = self._session.run(None, feed)
        return _softmax(outputs[0])


class SafetensorsClassifierBackend:
    """Safetensors PyTorch classifier with lazy torch/transformers imports."""

    def __init__(self, model_dir: Path, device: str = "cpu") -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.device = device
        self._torch = torch
        self._tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
        self._model = AutoModelForSequenceClassification.from_pretrained(
            str(model_dir),
            use_safetensors=True,
        )
        self._model.to(self.device)
        self._model.eval()

    def predict_proba(self, text: str, max_length: int) -> list[float]:
        """Run forward pass on safetensors model and return softmax probabilities."""
        inputs = self._tokenizer(
            text,
            truncation=True,
            padding=True,
            max_length=max_length,
            return_tensors="pt",
        )
        moved_inputs = {
            key: value.to(self.device) if hasattr(value, "to") else value
            for key, value in inputs.items()
        }
        with self._torch.no_grad():
            outputs = self._model(**moved_inputs)
        probs = self._torch.nn.functional.softmax(outputs.logits[0], dim=-1)
        return [float(value) for value in probs.cpu().tolist()]


class SoupServerBackend:
    """OpenAI-compatible HTTP backend for `soup serve` LLM classifiers."""

    def __init__(
        self,
        endpoint_url: str,
        label2id: Mapping[str, int],
        timeout: float = 5.0,
        client: httpx.Client | None = None,
        model: str = "default",
    ) -> None:
        if not endpoint_url or not endpoint_url.strip():
            raise RuntimeError("SoupServerBackend endpoint_url is not configured")
        if not label2id:
            raise ValueError("label2id must not be empty")

        self.endpoint_url = endpoint_url
        self.label2id = {str(label): int(idx) for label, idx in label2id.items()}
        self._lower_label2id = {label.lower(): idx for label, idx in self.label2id.items()}
        self._sorted_labels = sorted(self._lower_label2id.keys(), key=len, reverse=True)
        self._num_classes = max(self.label2id.values()) + 1
        self.timeout = timeout
        self.model = model
        self._owns_client = client is None
        self._client = client if client is not None else httpx.Client(timeout=timeout)

    def __del__(self) -> None:
        if getattr(self, "_owns_client", False):
            try:
                self._client.close()
            except Exception:
                pass

    def _parse_json_prediction(self, parsed: Any) -> tuple[int, float] | None:
        if not isinstance(parsed, dict) or "label" not in parsed:
            return None
        raw_label_val = parsed["label"]
        if not isinstance(raw_label_val, str):
            raise ValueError(f"Invalid label in soup server response: {raw_label_val!r}")
        raw_label = raw_label_val.strip().lower()
        if raw_label not in self._lower_label2id:
            return None
        raw_conf = parsed.get("confidence", 0.95)
        if raw_conf is None or isinstance(raw_conf, bool):
            raise ValueError(f"Invalid confidence in soup server response: {raw_conf!r}")
        try:
            conf_val = float(raw_conf)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid confidence in soup server response: {raw_conf!r}") from exc
        if not math.isfinite(conf_val):
            raise ValueError(f"Non-finite confidence in soup server response: {raw_conf!r}")
        confidence = min(1.0, max(0.0, conf_val))
        return self._lower_label2id[raw_label], confidence

    def _resolve_label_and_confidence(self, content: str) -> tuple[int, float]:
        cleaned = _CODE_FENCE_RE.sub("", content.strip()).strip()
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError:
            parsed = None

        resolved = self._parse_json_prediction(parsed)
        if resolved is not None:
            return resolved

        for json_match in _EMBEDDED_JSON_RE.finditer(cleaned):
            try:
                embedded = json.loads(json_match.group(0))
            except json.JSONDecodeError:
                continue
            resolved = self._parse_json_prediction(embedded)
            if resolved is not None:
                return resolved

        lowered = cleaned.lower()
        if lowered in self._lower_label2id:
            return self._lower_label2id[lowered], 0.95

        candidates: list[tuple[int, int, str]] = []
        for label in self._sorted_labels:
            for match in re.finditer(rf"(?<!\w){re.escape(label)}(?!\w)", lowered):
                if _NEGATED_PREFIX_RE.search(lowered[: match.start()]):
                    continue
                candidates.append((match.start(), -len(label), label))

        if candidates:
            candidates.sort()
            best_label = candidates[0][2]
            return self._lower_label2id[best_label], 0.95

        raise ValueError(f"Unrecognized soup server response: {content!r}")

    def _build_probability_vector(self, target_idx: int, confidence: float) -> list[float]:
        if self._num_classes == 1:
            return [1.0]
        remainder = (1.0 - confidence) / (self._num_classes - 1)
        probs = [remainder] * self._num_classes
        probs[target_idx] = confidence
        return probs

    @staticmethod
    def _extract_choice_content(data: Any) -> str:
        if not isinstance(data, Mapping):
            raise ValueError(f"Expected JSON object from soup server, got {type(data).__name__}")
        choices = data.get("choices")
        if not isinstance(choices, Sequence) or isinstance(choices, (str, bytes)) or not choices:
            raise ValueError("Soup server response missing non-empty 'choices' list")
        first = choices[0]
        if not isinstance(first, Mapping):
            raise ValueError("Soup server choice entry must be a JSON object")
        message = first.get("message")
        if not isinstance(message, Mapping) or "content" not in message:
            raise ValueError("Soup server choice entry missing 'message.content'")
        content = message["content"]
        if not isinstance(content, str):
            raise ValueError(f"Soup server 'message.content' must be a string, got {type(content).__name__}")
        return content

    def predict_proba(self, text: str, max_length: int) -> list[float]:
        """Query the OpenAI-compatible chat completions endpoint and map response to probabilities."""
        labels_list = ", ".join(self.label2id.keys())
        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a Web Application Firewall classifier. "
                        f"Classify the HTTP request into exactly one label from: {labels_list}. "
                        'Respond strictly with JSON: {"label": "<one of labels>", "confidence": <0.0-1.0>}.'
                    ),
                },
                {
                    "role": "user",
                    "content": text,
                },
            ],
        }
        response = self._client.post(self.endpoint_url, json=payload, timeout=self.timeout)
        response.raise_for_status()
        data = response.json()
        content = self._extract_choice_content(data)
        target_idx, confidence = self._resolve_label_and_confidence(content)
        return self._build_probability_vector(target_idx, confidence)


class AIClassifierInspector:
    """Request-stage AI sequence classifier inspector with LRU caching for bodyless GETs."""

    name = "ai_classifier"

    def __init__(
        self,
        manifest: ModelManifest,
        backend: ClassifierBackend,
        cache_size: int = 2048,
    ) -> None:
        self.manifest = manifest
        self.backend = backend
        self._benign_labels_lower = frozenset(label.lower() for label in manifest.benign_labels)
        self._cache: LRUCache[str, Decision] | None = (
            LRUCache(maxsize=cache_size) if cache_size > 0 else None
        )
        self._cache_lock = threading.Lock()

    @classmethod
    def from_directory(
        cls,
        model_dir: Path,
        cache_size: int = 2048,
        device: str = "cpu",
    ) -> AIClassifierInspector:
        """Instantiate an AIClassifierInspector and its backend from a model directory."""
        manifest = ModelManifest.from_directory(model_dir)
        backend: ClassifierBackend

        if manifest.model_type == "onnx":
            quant_path = model_dir / "model.quant.onnx"
            model_path = quant_path if quant_path.is_file() else (model_dir / "model.onnx")
            if not model_path.is_file():
                onnx_files = sorted(model_dir.glob("*.onnx"))
                if not onnx_files:
                    raise FileNotFoundError(f"No ONNX model file found in {model_dir}")
                model_path = onnx_files[0]
            tokenizer_path = model_dir / "tokenizer.json"
            backend = ONNXClassifierBackend(model_path=model_path, tokenizer_path=tokenizer_path)
        elif manifest.model_type == "safetensors":
            backend = SafetensorsClassifierBackend(model_dir=model_dir, device=device)
        elif manifest.model_type == "soup_server":
            if not manifest.endpoint_url or not manifest.endpoint_url.strip():
                raise RuntimeError("Soup server manifest requires a non-empty endpoint_url")
            label2id = {label: idx for idx, label in manifest.id2label.items()}
            backend = SoupServerBackend(
                endpoint_url=manifest.endpoint_url,
                label2id=label2id,
                model=manifest.base_model,
                timeout=manifest.timeout,
            )
        else:  # pragma: no cover - guarded by ModelManifest
            raise ValueError(f"Unsupported model_type: {manifest.model_type!r}")

        return cls(manifest=manifest, backend=backend, cache_size=cache_size)

    def _should_skip(self, ctx: RequestContext) -> bool:
        return ctx.method.upper() in {"GET", "HEAD"} and ctx.raw_path == "/" and not ctx.normalized_body

    def _format_input(self, ctx: RequestContext) -> str:
        if self.manifest.input_format == "url_only":
            return ctx.normalized_path
        return format_classifier_input(ctx)

    def inspect_request(self, ctx: RequestContext) -> Decision:
        """Classify a normalized RequestContext and return an allow or block Decision."""
        started = time.perf_counter()
        if self._should_skip(ctx):
            return Decision(
                allowed=True,
                action="allow",
                stage=self.name,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                reason="skipped_binary_or_root",
            )

        classifier_text = self._format_input(ctx)
        is_cacheable = ctx.method.upper() == "GET" and not ctx.raw_body
        if is_cacheable and self._cache is not None:
            with self._cache_lock:
                cached = self._cache.get(classifier_text)
            if cached is not None:
                return replace(cached, latency_ms=(time.perf_counter() - started) * 1000.0)

        try:
            probs = self.backend.predict_proba(classifier_text, self.manifest.max_length)
        except (httpx.HTTPError, ValueError, RuntimeError) as exc:
            logger.warning("AI classifier backend failed; failing open: %s", exc, exc_info=True)
            return Decision(
                allowed=True,
                action="allow",
                stage=self.name,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                reason=f"backend_error: {exc}",
            )

        if not probs:
            return Decision(
                allowed=True,
                action="allow",
                stage=self.name,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                reason="empty_probabilities",
            )

        best_idx = max(range(len(probs)), key=lambda idx: probs[idx])
        confidence = float(probs[best_idx])
        predicted_label = self.manifest.id2label.get(best_idx, str(best_idx))
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        if predicted_label.lower() in self._benign_labels_lower:
            decision = Decision(
                allowed=True,
                action="allow",
                stage=self.name,
                predicted_label=predicted_label,
                confidence=confidence,
                latency_ms=elapsed_ms,
                reason="benign_prediction",
            )
        elif confidence < self.manifest.threshold:
            decision = Decision(
                allowed=True,
                action="allow",
                stage=self.name,
                predicted_label=predicted_label,
                confidence=confidence,
                latency_ms=elapsed_ms,
                reason="below_threshold",
            )
        else:
            rule_suffix = re.sub(r"[^A-Z0-9]+", "_", predicted_label.upper()).strip("_") or "ATTACK"
            decision = Decision(
                allowed=False,
                action="block",
                stage=self.name,
                rule_id=f"AI-{rule_suffix}",
                predicted_label=predicted_label,
                confidence=confidence,
                latency_ms=elapsed_ms,
                reason=f"Predicted {predicted_label} ({confidence:.3f} >= {self.manifest.threshold:.3f})",
            )

        if is_cacheable and self._cache is not None:
            with self._cache_lock:
                self._cache[classifier_text] = decision

        return decision
