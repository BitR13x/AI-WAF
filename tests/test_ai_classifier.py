from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import types

import httpx
import numpy as np
import pytest
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace

from ai_waf.core.normalizer import build_request_context, format_classifier_input
from ai_waf.inspectors.ai_classifier import (
    AIClassifierInspector,
    ModelManifest,
    ONNXClassifierBackend,
    SafetensorsClassifierBackend,
    SoupServerBackend,
)


class StubBackend:
    def __init__(self, probs: list[float]):
        self.probs = probs
        self.calls = 0
        self.seen_inputs: list[tuple[str, int]] = []

    def predict_proba(self, text: str, max_length: int) -> list[float]:
        self.calls += 1
        self.seen_inputs.append((text, max_length))
        return self.probs


def test_confident_benign_post_body_is_allowed():
    manifest = ModelManifest(
        model_type="onnx",
        id2label={0: "goodqueries", 1: "sqli", 2: "xss"},
        benign_labels=frozenset({"goodqueries"}),
        threshold=0.9,
    )
    insp = AIClassifierInspector(manifest, StubBackend([0.98, 0.01, 0.01]))
    assert insp.name == "ai_classifier"
    ctx = build_request_context("POST", "/api/notes", {"User-Agent": "Mozilla"}, b'{"note":"hello world"}')
    dec = insp.inspect_request(ctx)
    assert dec.allowed is True and dec.predicted_label == "goodqueries"
    assert dec.stage == "ai_classifier"


def test_uncertain_attack_allowed_confident_attack_blocked_and_soup_server_backend(tmp_path: Path):
    manifest = ModelManifest(
        model_type="soup_server",
        id2label={0: "benign", 1: "sqli"},
        benign_labels=frozenset({"benign"}),
        threshold=0.9,
        endpoint_url="http://soup.local/v1/chat/completions",
    )
    manifest.save(tmp_path)
    loaded = ModelManifest.from_directory(tmp_path)
    assert loaded.id2label == {0: "benign", 1: "sqli"} and loaded.model_type == "soup_server"

    uncertain = AIClassifierInspector(loaded, StubBackend([0.35, 0.65]))
    assert uncertain.inspect_request(build_request_context("GET", "/items?id=2", {})).allowed is True

    def mock_soup(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"label": "sqli", "confidence": 0.97}'}}]})

    soup_client = httpx.Client(transport=httpx.MockTransport(mock_soup))
    soup_backend = SoupServerBackend("http://soup.local/v1/chat/completions", {"benign": 0, "sqli": 1}, client=soup_client)
    insp = AIClassifierInspector(loaded, soup_backend, cache_size=64)
    d1 = insp.inspect_request(build_request_context("GET", "/items?id=1' OR 1=1--", {}))
    assert d1.allowed is False and d1.rule_id == "AI-SQLI"


def test_skip_binary_body_and_root_get_head_and_input_formats():
    class UriAwareStubBackend:
        def __init__(self) -> None:
            self.calls = 0
            self.seen_inputs: list[tuple[str, int]] = []

        def predict_proba(self, text: str, max_length: int) -> list[float]:
            self.calls += 1
            self.seen_inputs.append((text, max_length))
            if "1' OR 1=1" in text or "%3Cscript%3E" in text or "<script>" in text:
                return [0.05, 0.95]
            return [0.95, 0.05]

    manifest_unified = ModelManifest(
        model_type="onnx",
        id2label={0: "benign", 1: "sqli"},
        input_format="unified",
        max_length=128,
    )
    backend = UriAwareStubBackend()
    insp = AIClassifierInspector(manifest_unified, backend)

    d_root_get = insp.inspect_request(build_request_context("GET", "/", {}))
    d_root_head = insp.inspect_request(build_request_context("HEAD", "/", {}))
    d_root_bin = insp.inspect_request(
        build_request_context("GET", "/", {"Content-Type": "image/png"}, raw_body=b"\x89PNG\r\n")
    )
    assert d_root_get.allowed is True and d_root_head.allowed is True and d_root_bin.allowed is True
    assert backend.calls == 0

    binary_ctx = build_request_context(
        "POST",
        "/upload",
        {"Content-Type": "application/octet-stream"},
        raw_body=b"\x00\x01\xff",
    )
    d_bin = insp.inspect_request(binary_ctx)
    assert d_bin.allowed is True and d_bin.stage == "ai_classifier"
    assert backend.calls == 1
    assert backend.seen_inputs[-1] == ("[METHOD] POST [URI] /upload [BODY] ", 128)

    spoofed_bin_sqli = build_request_context(
        "POST",
        "/items?id=1' OR 1=1--",
        {"Content-Type": "image/png"},
        raw_body=b"\x89PNG\r\n\x1a\n\x00\x00",
    )
    assert spoofed_bin_sqli.is_binary_body is True
    d_spoofed = insp.inspect_request(spoofed_bin_sqli)
    assert d_spoofed.allowed is False and d_spoofed.rule_id == "AI-SQLI"

    query_ctx = build_request_context("GET", "/search?q=%3Cscript%3E", {}, b"")
    insp.inspect_request(query_ctx)
    assert backend.seen_inputs[-1] == (format_classifier_input(query_ctx), 128)

    manifest_url_only = ModelManifest(
        model_type="onnx",
        id2label={0: "benign", 1: "sqli"},
        input_format="url_only",
        max_length=64,
    )
    url_backend = StubBackend([0.99, 0.01])
    url_insp = AIClassifierInspector(manifest_url_only, url_backend)
    url_insp.inspect_request(query_ctx)
    assert url_backend.seen_inputs[-1] == (query_ctx.normalized_path, 64)


def test_lru_cache_for_bodyless_get_and_not_post():
    manifest = ModelManifest(
        model_type="onnx",
        id2label={0: "benign", 1: "sqli"},
    )
    backend = StubBackend([0.99, 0.01])
    insp = AIClassifierInspector(manifest, backend, cache_size=16)

    ctx_get = build_request_context("GET", "/items?id=42", {})
    d1 = insp.inspect_request(ctx_get)
    d2 = insp.inspect_request(ctx_get)
    assert d1.allowed is True and d2.allowed is True
    assert backend.calls == 1

    ctx_post = build_request_context("POST", "/items?id=42", {}, b"name=alice")
    insp.inspect_request(ctx_post)
    insp.inspect_request(ctx_post)
    assert backend.calls == 3


def test_soup_server_markdown_fences_plain_text_and_from_directory(tmp_path: Path):
    seen_models: list[str] = []

    def handler_fenced(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_models.append(body["model"])
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"label": "xss", "confidence": 0.94}\n```'
                        }
                    }
                ]
            },
        )

    backend_fenced = SoupServerBackend(
        "http://soup.local/v1/chat/completions",
        {"benign": 0, "sqli": 1, "xss": 2},
        client=httpx.Client(transport=httpx.MockTransport(handler_fenced)),
    )
    probs = backend_fenced.predict_proba("[METHOD] GET [URI] /?q=<svg/onload=alert(1)> [BODY] ", 512)
    assert seen_models == ["default"]
    assert len(probs) == 3
    assert probs[2] == pytest.approx(0.94)
    assert probs[0] == pytest.approx(0.03)
    assert probs[1] == pytest.approx(0.03)
    assert sum(probs) == pytest.approx(1.0)

    def handler_plain(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "sqli"}}]})

    backend_plain = SoupServerBackend(
        "http://soup.local/v1/chat/completions",
        {"benign": 0, "sqli": 1, "xss": 2},
        client=httpx.Client(transport=httpx.MockTransport(handler_plain)),
        model="custom-soup-model",
    )
    plain_probs = backend_plain.predict_proba("GET /?id=1' OR 1=1", 512)
    assert plain_probs[1] > 0.9
    assert sum(plain_probs) == pytest.approx(1.0)
    assert plain_probs[0] == pytest.approx(plain_probs[2])

    manifest = ModelManifest(
        model_type="soup_server",
        id2label={0: "benign", 1: "sqli", 2: "xss"},
        endpoint_url="http://soup.local/v1/chat/completions",
        base_model="heretic-org/Qwen3-4B-Instruct-2507-heretic",
    )
    manifest.save(tmp_path)
    loaded_insp = AIClassifierInspector.from_directory(tmp_path)
    assert isinstance(loaded_insp.backend, SoupServerBackend)
    assert loaded_insp.backend.model == "heretic-org/Qwen3-4B-Instruct-2507-heretic"

    def handler_error(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "unavailable"})

    err_backend = SoupServerBackend(
        "http://soup.local/v1/chat/completions",
        {"benign": 0, "sqli": 1},
        client=httpx.Client(transport=httpx.MockTransport(handler_error)),
    )
    with pytest.raises(httpx.HTTPError):
        err_backend.predict_proba("GET /search?q=1", 512)

    err_insp = AIClassifierInspector(
        ModelManifest(model_type="soup_server", id2label={0: "benign", 1: "sqli"}, endpoint_url="http://soup.local/v1/chat/completions"),
        err_backend,
    )
    fail_open_dec = err_insp.inspect_request(build_request_context("GET", "/search?q=1", {}))
    assert fail_open_dec.allowed is True and fail_open_dec.stage == "ai_classifier"


def test_onnx_backend_and_from_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    tok = Tokenizer(WordLevel(vocab={"[UNK]": 0, "get": 1, "hello": 2, "select": 3}, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok_path = tmp_path / "tokenizer.json"
    tok.save(str(tok_path))

    model_path = tmp_path / "model.onnx"
    model_path.write_bytes(b"fake-onnx")

    manifest = ModelManifest(
        model_type="onnx",
        id2label={0: "benign", 1: "sqli"},
        max_length=4,
        input_format="url_only",
    )
    manifest.save(tmp_path)

    class FakeInput:
        def __init__(self, name: str):
            self.name = name

    recorded_feeds: list[dict[str, np.ndarray]] = []

    class FakeSession:
        def __init__(self, path: str, providers=None):
            self.path = path
            self.providers = providers

        def get_inputs(self):
            return [FakeInput("input_ids"), FakeInput("attention_mask")]

        def run(self, output_names, feed):
            recorded_feeds.append(feed)
            return [np.array([[0.1, 3.0]], dtype=np.float32)]

    import onnxruntime as ort

    monkeypatch.setattr(ort, "InferenceSession", FakeSession)

    insp = AIClassifierInspector.from_directory(tmp_path)
    assert isinstance(insp.backend, ONNXClassifierBackend)
    dec = insp.inspect_request(build_request_context("GET", "/hello select a b c d", {}))
    assert dec.allowed is False and dec.rule_id == "AI-SQLI"
    assert recorded_feeds[0]["input_ids"].shape[1] <= 4
    assert recorded_feeds[0]["attention_mask"].shape == recorded_feeds[0]["input_ids"].shape


def test_safetensors_backend_lazy_imports_and_exports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    assert "torch" not in sys.modules
    assert "transformers" not in sys.modules

    import ai_waf.inspectors as inspectors_pkg

    for name in (
        "AIClassifierInspector",
        "ModelManifest",
        "ONNXClassifierBackend",
        "SafetensorsClassifierBackend",
        "SoupServerBackend",
    ):
        assert hasattr(inspectors_pkg, name)

    manifest = ModelManifest(
        model_type="safetensors",
        id2label={0: "benign", 1: "sqli"},
        threshold=0.8,
    )
    manifest.save(tmp_path)

    fake_torch = types.ModuleType("torch")

    class _NoGrad:
        def __enter__(self):
            return None

        def __exit__(self, exc_type, exc, tb):
            return False

    class FakeTensor:
        def __init__(self, data):
            self.data = np.asarray(data, dtype=np.float64)

        def to(self, device):
            return self

        def __getitem__(self, idx):
            return FakeTensor(self.data[idx])

        def cpu(self):
            return self

        def tolist(self):
            return self.data.tolist()

    fake_torch.no_grad = _NoGrad
    fake_torch.nn = types.SimpleNamespace(
        functional=types.SimpleNamespace(
            softmax=lambda tensor, dim=-1: FakeTensor(
                np.exp(tensor.data - np.max(tensor.data)) / np.sum(np.exp(tensor.data - np.max(tensor.data)))
            )
        )
    )

    class FakeTokenizer:
        @classmethod
        def from_pretrained(cls, path: str):
            return cls()

        def __call__(self, text, truncation=True, padding=True, max_length=512, return_tensors="pt"):
            return {"input_ids": FakeTensor([[1, 2]]), "attention_mask": FakeTensor([[1, 1]])}

    seen_from_pretrained_kwargs: list[dict] = []

    class FakeModel:
        @classmethod
        def from_pretrained(cls, path: str, **kwargs):
            seen_from_pretrained_kwargs.append(kwargs)
            return cls()

        def to(self, device):
            return self

        def eval(self):
            return self

        def __call__(self, **inputs):
            return types.SimpleNamespace(logits=FakeTensor([[0.2, 2.5]]))

    fake_transformers = types.ModuleType("transformers")
    fake_transformers.AutoTokenizer = FakeTokenizer
    fake_transformers.AutoModelForSequenceClassification = FakeModel

    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)

    insp = AIClassifierInspector.from_directory(tmp_path)
    assert isinstance(insp.backend, SafetensorsClassifierBackend)
    assert seen_from_pretrained_kwargs[0].get("use_safetensors") is True
    dec = insp.inspect_request(build_request_context("POST", "/login", {}, b"user=admin' OR 1=1--"))
    assert dec.allowed is False and dec.rule_id == "AI-SQLI" and dec.confidence > 0.8


@pytest.mark.parametrize(
    "payload",
    [
        {"choices": []},
        ["not-a-dict"],
        {"choices": [{"message": {}}]},
        {"choices": [{"message": {"content": '{"label": "sqli", "confidence": null}'}}]},
    ],
)
def test_soup_server_malformed_200_payloads_fail_open(payload):
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    backend = SoupServerBackend(
        "http://soup.local/v1/chat/completions",
        {"benign": 0, "sqli": 1},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ValueError):
        backend.predict_proba("GET /search?q=1", 512)

    insp = AIClassifierInspector(
        ModelManifest(
            model_type="soup_server",
            id2label={0: "benign", 1: "sqli"},
            endpoint_url="http://soup.local/v1/chat/completions",
        ),
        backend,
    )
    decision = insp.inspect_request(build_request_context("GET", "/search?q=1", {}))
    assert decision.allowed is True
    assert decision.stage == "ai_classifier"
    assert decision.reason.startswith("backend_error:")


def test_concurrent_lru_cache_and_onnx_tokenizer_thread_safety(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    manifest = ModelManifest(model_type="onnx", id2label={0: "benign", 1: "sqli"})
    insp = AIClassifierInspector(manifest, StubBackend([0.05, 0.95]), cache_size=4)

    def run_cached(idx: int) -> bool:
        ctx = build_request_context("GET", f"/items?id={idx % 10}", {})
        return insp.inspect_request(ctx).allowed

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run_cached, range(200)))
    assert all(result is False for result in results)

    tok = Tokenizer(WordLevel(vocab={"[UNK]": 0, "a": 1, "b": 2, "c": 3, "d": 4, "e": 5}, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok_path = tmp_path / "tokenizer.json"
    tok.save(str(tok_path))
    model_path = tmp_path / "model.onnx"
    model_path.write_bytes(b"fake-onnx")

    class FakeInput:
        def __init__(self, name: str):
            self.name = name

    class FakeSession:
        def __init__(self, path: str, providers=None):
            pass

        def get_inputs(self):
            return [FakeInput("input_ids"), FakeInput("attention_mask")]

        def run(self, output_names, feed):
            seq_len = int(feed["input_ids"].shape[1])
            return [np.array([[0.0, float(np.log(seq_len))]], dtype=np.float32)]

    import onnxruntime as ort

    monkeypatch.setattr(ort, "InferenceSession", FakeSession)
    onnx_backend = ONNXClassifierBackend(model_path=model_path, tokenizer_path=tok_path)

    def run_onnx(idx: int) -> tuple[int, list[float]]:
        max_len = 2 if idx % 2 == 0 else 5
        probs = onnx_backend.predict_proba("a b c d e", max_len)
        return max_len, probs

    with ThreadPoolExecutor(max_workers=8) as pool:
        outputs = list(pool.map(run_onnx, range(120)))
    assert len(outputs) == 120
    assert all(abs(sum(probs) - 1.0) < 1e-6 for _, probs in outputs)
    assert all(pytest.approx(max_len, rel=1e-5) == probs[1] / probs[0] for max_len, probs in outputs)


def test_soup_server_embedded_json_and_non_negated_earliest_prose():
    responses: list[str] = [
        'Not benign:\n{"label": "sqli", "confidence": 0.96}',
        "Not benign; this request contains sqli.",
        "Detected xss payload (not benign).",
    ]
    idx = {"val": 0}

    def handler(_req: httpx.Request) -> httpx.Response:
        content = responses[idx["val"]]
        idx["val"] += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    backend = SoupServerBackend(
        "http://soup.local/v1/chat/completions",
        {"benign": 0, "sqli": 1, "xss": 2},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    p1 = backend.predict_proba("[METHOD] GET [URI] /?id=1' [BODY] ", 512)
    assert p1[1] == pytest.approx(0.96)

    p2 = backend.predict_proba("[METHOD] GET [URI] /?id=1' [BODY] ", 512)
    assert p2[1] > 0.9 and p2[1] > p2[0]

    p3 = backend.predict_proba("[METHOD] GET [URI] /?q=<svg> [BODY] ", 512)
    assert p3[2] > 0.9 and p3[2] > p3[0]


def test_onnx_from_directory_prefers_quantized_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    tok = Tokenizer(WordLevel(vocab={"[UNK]": 0, "hello": 1}, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok.save(str(tmp_path / "tokenizer.json"))
    (tmp_path / "model.onnx").write_bytes(b"fp32-onnx")
    (tmp_path / "model.quant.onnx").write_bytes(b"int8-quant-onnx")

    ModelManifest(model_type="onnx", id2label={0: "benign", 1: "sqli"}).save(tmp_path)

    loaded_paths: list[str] = []

    class FakeSession:
        def __init__(self, path: str, providers=None):
            loaded_paths.append(path)

        def get_inputs(self):
            return []

        def run(self, output_names, feed):
            return [np.array([[2.0, 0.1]], dtype=np.float32)]

    import onnxruntime as ort

    monkeypatch.setattr(ort, "InferenceSession", FakeSession)
    insp = AIClassifierInspector.from_directory(tmp_path)
    assert isinstance(insp.backend, ONNXClassifierBackend)
    assert loaded_paths == [str(tmp_path / "model.quant.onnx")]
