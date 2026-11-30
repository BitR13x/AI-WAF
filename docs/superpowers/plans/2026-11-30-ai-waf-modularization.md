# AI-WAF Modularization, Soup/Heretic Pipeline & Thesis Restructuring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor AI-WAF into an installable, tested Python package with a dual-mode ASGI proxy/ForwardAuth service, runtime request-blocking toggle (`--block/--no-block` + `/admin/blocking`), automated dataset fetching + `soup-cli` (`MakazhanAlpamys/Soup`) fine-tuning on Hugging Face `heretic-org/Qwen3-4B-Instruct-2507-heretic`, Prometheus/Grafana flow telemetry, and a restructured, technically accurate `paper.tex`.

**Architecture:** Request/response inspection is decoupled into a composable `WAFPipeline` (`IPReputationInspector` -> `SignatureInspector` -> `AIClassifierInspector` -> `ResponseLeakInspector`) with toggleable `block_requests: bool`, served by a FastAPI + `httpx` runtime supporting both `/inspect` ForwardAuth and full-method reverse proxying. Offline training (`ai_waf.training` + `config/soup.yaml` + Colab notebook) fetches real `fwaf` and `PayloadsAllTheThings` datasets, builds Alpaca SFT JSONL for `soup-cli` fine-tuning of Hugging Face Heretic models (plus `greedy_soup` checkpoint merging & ONNX/Safetensors export), and generates dataset/calibration graphs.

**Tech Stack:** Python `>=3.12` (local `/home/kali/.venv-py` Python 3.14), `fastapi`, `httpx`, `uvicorn`, `pydantic`, `PyYAML`, `typer`, `onnxruntime`, `tokenizers`, `numpy`, `matplotlib`, `pytest` (Colab/`[train]` extras: `soup-cli[train]`, `torch`, `transformers`, `safetensors`, `datasets`).

**Spec:** `docs/superpowers/specs/2026-11-30-ai-waf-modular-design.md`

## Global Constraints

- Run all Python/pytest commands with `/home/kali/.venv-py/bin/pytest` and `/home/kali/.venv-py/bin/python` (`PYTHONPATH=src` until editable install completes in Task 1).
- Core runtime and test suite MUST pass without `torch`, `transformers`, `soup-cli`, or `pyahocorasick` installed locally (lazy-import `torch`/`transformers` only inside `SafetensorsClassifierBackend` and `ai_waf.training.train`).
- Never call `torch.load(..., weights_only=False)`, `ssl.wrap_socket`, or `os.listdir("data/...")` at runtime.
- Normalize all modified/created text files to UTF-8 with LF (`\n`) line endings.
- `paper.tex` MUST use consistent Czech academic plural / impersonal voice (*autorský plurál* / trpný rod), non-breaking spaces (`~`) after single-letter Czech prepositions (`v`, `s`, `z`, `k`, `o`, `u`, `i`, `a`), and proper `\chapter` -> `\section` -> `\subsection` nesting.

## Review Focus

- Double-URL-encoded, HTML-escaped, mixed-case, and null-byte payloads (`/%252e%252e%252fetc%252fpasswd%00`, `<ScRiPt>`) must decode cleanly in `normalize_text` before signature or AI inspection, and `block_requests=False` must allow flagged requests/responses through while recording `action="log_only"` in trace (tested in Task 1).
- Signature `.data` files lacking a trailing newline, using CRLF (`\r\n`), or containing `##!` OWASP comments must match full final tokens without truncating the last character or retaining `\r` (tested in Task 2).
- High-confidence benign POST bodies (`p(goodqueries)=0.99`) and low-confidence attack predictions (`p(sqli)=0.60 < threshold`) must both be allowed by `AIClassifierInspector`, while `SoupServerBackend` must parse `soup serve` OpenAI-compatible JSON verdicts safely (tested in Task 3).
- Blocked requests containing `</script><script>alert(1)</script>` must never break out of `<script>` on the 403 page, binary/chunked POST uploads must not crash or bypass checks, and `POST /admin/blocking` (`{"block_requests": false}`) must dynamically disable/re-enable 403 blocking at runtime (tested in Task 4).
- `config/soup.yaml` must strictly obey `soup-cli` schema keys (`base`, `task`, `data`, `training`, `lora`, `quantization`, `output` — no unknown root keys), dataset loaders must preserve lines lacking trailing `\n`, and `greedy_soup` must skip degraded checkpoints (tested in Task 5).

---

### Task 1: Package Scaffolding, Core Contracts, Normalizer & Toggleable Pipeline

**Files:**
- Modify: `.gitignore` (ensure `.worktrees` and `.superpowers` are ignored)
- Create: `pyproject.toml`
- Create: `src/ai_waf/__init__.py`
- Create: `src/ai_waf/core/__init__.py`
- Create: `src/ai_waf/core/context.py`
- Create: `src/ai_waf/core/normalizer.py`
- Create: `src/ai_waf/core/pipeline.py`
- Test: `tests/test_core.py`

**Interfaces:**
- Produces:
  - `Action = Literal["allow", "block", "log_only"]` and `PipelineMode = Literal["block", "detect_only"]`
  - `RequestContext(request_id: str, client_ip: str, method: str, raw_path: str, normalized_path: str, headers: dict[str, str], raw_body: bytes, normalized_body: str, is_binary_body: bool)`
  - `ResponseContext(request_id: str, status_code: int, headers: dict[str, str], body_text: str)`
  - `Decision(allowed: bool, action: Action, stage: str, rule_id: str | None = None, predicted_label: str | None = None, confidence: float | None = None, latency_ms: float = 0.0, reason: str = "")`
  - `normalize_text(value: str, max_url_passes: int = 2) -> str`
  - `build_request_context(method: str, raw_path: str, headers: Mapping[str, str], raw_body: bytes = b"", client_ip: str = "127.0.0.1", request_id: str | None = None) -> RequestContext`
  - `format_classifier_input(ctx: RequestContext) -> str` -> `f"[METHOD] {ctx.method.upper()} [URI] {ctx.normalized_path} [BODY] {ctx.normalized_body}"`
  - `WAFPipeline(request_inspectors: Sequence[RequestInspector], response_inspectors: Sequence[ResponseInspector] = (), block_requests: bool = True, mode: PipelineMode | None = None)` with mutable `block_requests: bool` attribute, `evaluate_request(ctx) -> tuple[Decision, list[Decision]]`, and `evaluate_response(ctx) -> tuple[Decision, list[Decision]]`

- [ ] **Step 1: Write the failing test in `tests/test_core.py`**

```python
from ai_waf.core.context import Decision, RequestContext, ResponseContext
from ai_waf.core.normalizer import build_request_context, format_classifier_input, normalize_text
from ai_waf.core.pipeline import WAFPipeline


def test_normalize_double_encoded_and_null_bytes():
    raw = "/%252e%252e%252fetc%252fpasswd%00?q=%26lt%3BScRiPt%26gt%3B"
    norm = normalize_text(raw)
    assert "../etc/passwd" in norm
    assert "\x00" not in norm
    assert "<script>" in norm.lower()


def test_binary_body_detection_does_not_raise():
    ctx = build_request_context(
        method="POST",
        raw_path="/upload",
        headers={"Content-Type": "multipart/form-data; boundary=abc"},
        raw_body=b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\xff\xfe",
    )
    assert ctx.is_binary_body is True
    assert format_classifier_input(ctx).startswith("[METHOD] POST [URI] /upload [BODY] ")


def test_pipeline_enable_and_disable_blocking_requests():
    class DenyInspector:
        name = "sig"
        def inspect_request(self, ctx: RequestContext) -> Decision:
            return Decision(allowed=False, action="block", stage="sig", rule_id="SIG-URL")
        def inspect_response(self, ctx: ResponseContext) -> Decision:
            return Decision(allowed=False, action="block", stage="leak", rule_id="SIG-RESPONSE-LEAK")

    insp = DenyInspector()
    pipe = WAFPipeline([insp], [insp], block_requests=True)
    ctx = build_request_context("GET", "/.env", {"User-Agent": "Mozilla/5.0"})

    d_block, trace = pipe.evaluate_request(ctx)
    assert d_block.allowed is False and d_block.action == "block" and len(trace) == 1

    pipe.block_requests = False
    d_pass, shadow_trace = pipe.evaluate_request(ctx)
    assert d_pass.allowed is True and d_pass.action == "log_only"
    assert shadow_trace[0].rule_id == "SIG-URL" and shadow_trace[0].action == "log_only"

    r_pass, r_trace = pipe.evaluate_response(ResponseContext("r1", 500, {"content-type": "text/html"}, "SQL error"))
    assert r_pass.allowed is True and r_pass.action == "log_only" and r_trace[0].rule_id == "SIG-RESPONSE-LEAK"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=src /home/kali/.venv-py/bin/pytest tests/test_core.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'ai_waf'`

- [ ] **Step 3: Create `pyproject.toml`, update `.gitignore`, and implement `context.py`, `normalizer.py`, and `pipeline.py`**

Configure `pyproject.toml` (`setuptools` `src` layout, `[project.scripts] ai-waf = "ai_waf.cli:app"`, optional `[onnx]`, `[train]` including `soup-cli[train]`, `[dev]` extras). If `mode == "detect_only"` is passed to `WAFPipeline`, set `self.block_requests = False`. When `self.block_requests` is `False`, convert any inspector `allowed=False` decision in trace to `action="log_only"`, continue running remaining inspectors, and return `Decision(allowed=True, action="log_only", stage=first_hit.stage, rule_id=first_hit.rule_id, ...)`.

- [ ] **Step 4: Install package in editable mode (`--no-build-isolation --no-deps`) and verify tests pass**

Run: `/home/kali/.venv-py/bin/pip install --no-build-isolation --no-deps -e . && /home/kali/.venv-py/bin/pytest tests/test_core.py -v`
Expected: PASS (`3 passed`)

- [ ] **Step 5: Commit**

```bash
git add .gitignore pyproject.toml src/ai_waf/__init__.py src/ai_waf/core/ tests/test_core.py
git commit -m "feat(core): scaffold ai_waf package, normalizer, and toggleable inspection pipeline"
```

---

### Task 2: Rule Cleanup, IP Reputation, Signature & Response Leak Inspectors

**Files:**
- Modify: `rules/` (delete duplicate `rules/response/errors/iis-errors copy.data`, normalize CRLF to LF across `rules/`)
- Create: `src/ai_waf/inspectors/__init__.py`
- Create: `src/ai_waf/inspectors/ip_reputation.py`
- Create: `src/ai_waf/inspectors/signatures.py`
- Create: `src/ai_waf/inspectors/response_leak.py`
- Test: `tests/test_inspectors.py`

**Interfaces:**
- Consumes: `RequestContext`, `ResponseContext`, `Decision` from `ai_waf.core.context`
- Produces:
  - `IPReputationInspector(blacklist_path: Path | None = None, whitelist_path: Path | None = None, enforce_whitelist: bool = False)` with `reload() -> None` and `inspect_request(ctx: RequestContext) -> Decision` (`rule_id` in `{"IP-BLACKLIST", "IP-NOT-WHITELISTED"}`)
  - `SignatureRuleSet.load_directory(dir_path: Path) -> SignatureRuleSet` and `match(text: str) -> str | None`
  - `SignatureInspector(url_dir: Path, agents_dir: Path, body_dir: Path, require_user_agent: bool = True)` with `reload() -> None` and `inspect_request(ctx: RequestContext) -> Decision` (`rule_id` in `{"SIG-AGENT-MISSING", "SIG-AGENT", "SIG-URL", "SIG-BODY"}`)
  - `ResponseLeakInspector(errors_dir: Path)` with `reload() -> None` and `inspect_response(ctx: ResponseContext) -> Decision` (`rule_id="SIG-RESPONSE-LEAK"`)

- [ ] **Step 1: Write the failing tests in `tests/test_inspectors.py`**

```python
from pathlib import Path
from ai_waf.core.context import ResponseContext
from ai_waf.core.normalizer import build_request_context
from ai_waf.inspectors.ip_reputation import IPReputationInspector
from ai_waf.inspectors.response_leak import ResponseLeakInspector
from ai_waf.inspectors.signatures import SignatureInspector


def test_ip_reputation_whitelist_and_cidr_blacklist(tmp_path: Path):
    bl = tmp_path / "bl.txt"
    wl = tmp_path / "wl.txt"
    bl.write_text("# comment\r\n203.0.113.0/24\r\n198.51.100.9", encoding="utf-8")
    wl.write_text("203.0.113.5", encoding="utf-8")  # no trailing newline

    insp = IPReputationInspector(blacklist_path=bl, whitelist_path=wl, enforce_whitelist=False)
    assert insp.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.5")).allowed is True
    blocked = insp.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.42"))
    assert blocked.allowed is False and blocked.rule_id == "IP-BLACKLIST"

    strict_wl = IPReputationInspector(whitelist_path=wl, enforce_whitelist=True)
    assert strict_wl.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.5")).allowed is True
    assert strict_wl.inspect_request(build_request_context("GET", "/", {}, client_ip="1.1.1.1")).rule_id == "IP-NOT-WHITELISTED"


def test_signatures_crlf_missing_newline_and_case_insensitive(tmp_path: Path):
    for sub in ("url", "agents", "body", "errors"):
        (tmp_path / sub).mkdir()
    (tmp_path / "url" / "restricted.data").write_bytes(b"##! header\r\n.env")  # CRLF + no final newline
    (tmp_path / "agents" / "bots.data").write_text("sqlmap\n", encoding="utf-8")
    (tmp_path / "body" / "php.data").write_text("shell_exec\n", encoding="utf-8")
    (tmp_path / "errors" / "sql.data").write_text("You have an error in your SQL syntax", encoding="utf-8")

    sig = SignatureInspector(tmp_path / "url", tmp_path / "agents", tmp_path / "body")
    assert sig.inspect_request(build_request_context("GET", "/%2eENV", {"User-Agent": "Mozilla"})).rule_id == "SIG-URL"
    assert sig.inspect_request(build_request_context("GET", "/ok", {"User-Agent": "SqlMap/1.8"})).rule_id == "SIG-AGENT"
    assert sig.inspect_request(build_request_context("GET", "/ok", {})).rule_id == "SIG-AGENT-MISSING"
    assert sig.inspect_request(build_request_context("POST", "/api", {"User-Agent": "Mozilla"}, b"x=SHELL_EXEC('id')")).rule_id == "SIG-BODY"

    leak = ResponseLeakInspector(tmp_path / "errors")
    assert leak.inspect_response(ResponseContext("r1", 500, {"Content-Type": "text/html"}, "You have an error in your SQL syntax")).rule_id == "SIG-RESPONSE-LEAK"
    assert leak.inspect_response(ResponseContext("r2", 200, {"Content-Type": "image/png"}, "You have an error in your SQL syntax")).allowed is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `/home/kali/.venv-py/bin/pytest tests/test_inspectors.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Clean `rules/` and implement `ip_reputation.py`, `signatures.py`, and `response_leak.py`**

Delete `rules/response/errors/iis-errors copy.data` and normalize CRLF -> LF across `rules/`. In `ip_reputation.py`, parse single IPs into `set` ($O(1)$) and CIDR prefixes into networks. In `signatures.py`, preload all rule files once during `__init__`/`reload` using `.rstrip("\r\n")`, skipping empty or `#`-prefixed lines, and compile chunked case-insensitive regexes (using `ahocorasick` automatically if installed); skip body matching when `ctx.is_binary_body` is `True`.

- [ ] **Step 4: Run tests to verify pass**

Run: `/home/kali/.venv-py/bin/pytest tests/test_core.py tests/test_inspectors.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A rules/ src/ai_waf/inspectors/ tests/test_inspectors.py
git commit -m "feat(inspectors): add preloaded signature, response-leak, and IP reputation inspectors"
```

---

### Task 3: Pluggable AI Classifier Inspector (`ONNX`, `Safetensors` & `SoupServerBackend`)

**Files:**
- Create: `src/ai_waf/inspectors/ai_classifier.py`
- Test: `tests/test_ai_classifier.py`

**Interfaces:**
- Consumes: `RequestContext`, `Decision` from `ai_waf.core.context`; `format_classifier_input` from `ai_waf.core.normalizer`
- Produces:
  - `ModelManifest(model_type: Literal["onnx", "safetensors", "soup_server"], id2label: dict[int, str], benign_labels: frozenset[str] = frozenset({"benign", "goodqueries"}), threshold: float = 0.9, max_length: int = 512, input_format: Literal["unified", "url_only"] = "unified", endpoint_url: str | None = None, base_model: str = "heretic-org/Qwen3-4B-Instruct-2507-heretic")` with `from_directory(model_dir: Path) -> ModelManifest` and `save(model_dir: Path) -> Path`
  - `ClassifierBackend(Protocol)` with `predict_proba(text: str, max_length: int) -> list[float]`
  - `ONNXClassifierBackend(model_path: Path, tokenizer_path: Path)`
  - `SafetensorsClassifierBackend(model_dir: Path, device: str = "cpu")`
  - `SoupServerBackend(endpoint_url: str, label2id: Mapping[str, int], timeout: float = 5.0, client: httpx.Client | None = None)` querying `soup serve` (`/v1/chat/completions`) and mapping JSON/label response (`{"label": "sqli", "confidence": 0.96}` or plain class token) into class probability vector
  - `AIClassifierInspector(manifest: ModelManifest, backend: ClassifierBackend, cache_size: int = 2048)` with `from_directory(model_dir: Path, cache_size: int = 2048) -> AIClassifierInspector` and `inspect_request(ctx: RequestContext) -> Decision`

- [ ] **Step 1: Write the failing tests in `tests/test_ai_classifier.py`**

```python
import httpx
from pathlib import Path
from ai_waf.core.normalizer import build_request_context
from ai_waf.inspectors.ai_classifier import AIClassifierInspector, ModelManifest, SoupServerBackend


class StubBackend:
    def __init__(self, probs: list[float]):
        self.probs = probs
        self.calls = 0

    def predict_proba(self, text: str, max_length: int) -> list[float]:
        self.calls += 1
        return self.probs


def test_confident_benign_post_body_is_allowed():
    manifest = ModelManifest(
        model_type="onnx",
        id2label={0: "goodqueries", 1: "sqli", 2: "xss"},
        benign_labels=frozenset({"goodqueries"}),
        threshold=0.9,
    )
    insp = AIClassifierInspector(manifest, StubBackend([0.98, 0.01, 0.01]))
    ctx = build_request_context("POST", "/api/notes", {"User-Agent": "Mozilla"}, b'{"note":"hello world"}')
    dec = insp.inspect_request(ctx)
    assert dec.allowed is True and dec.predicted_label == "goodqueries"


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `/home/kali/.venv-py/bin/pytest tests/test_ai_classifier.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/ai_waf/inspectors/ai_classifier.py`**

Implement `ModelManifest`, `ONNXClassifierBackend`, `SafetensorsClassifierBackend`, `SoupServerBackend` (handling both JSON `{"label": ..., "confidence": ...}` and plain-text class output from `soup serve` Alpaca SFT models), and `AIClassifierInspector` with `cachetools.LRUCache` for bodyless GET requests.

- [ ] **Step 4: Run test to verify it passes**

Run: `/home/kali/.venv-py/bin/pytest tests/test_ai_classifier.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/ai_waf/inspectors/ai_classifier.py tests/test_ai_classifier.py
git commit -m "feat(ai): add ONNX, Safetensors, and Soup server backends fixing benign POST bug"
```

---

### Task 4: Telemetry, XSS-Safe Block Page, Dual-Mode ASGI Service, Blocking Toggle API & CLI

**Files:**
- Create: `config/waf.yaml`
- Modify: `page/error.html`
- Create: `src/ai_waf/runtime/__init__.py`
- Create: `src/ai_waf/runtime/config.py`
- Create: `src/ai_waf/runtime/telemetry.py`
- Create: `src/ai_waf/runtime/proxy_app.py`
- Create: `src/ai_waf/runtime/updater.py`
- Create: `src/ai_waf/cli.py`
- Modify: `proxy.py` (thin legacy CLI wrapper supporting `--block / --no-block`)
- Modify: `custom_waf.py` (thin compatibility shim)
- Modify: `download_rule.py` (thin wrapper around `atomic_download_rule`)
- Test: `tests/test_runtime_proxy.py`

**Interfaces:**
- Consumes: `WAFPipeline`, `RequestContext`, `ResponseContext`, `Decision`, and inspectors from Tasks 1–3
- Produces:
  - `WAFConfig` (`block_requests: bool = True`, `upstream_url: str = "http://127.0.0.1:8000"`, `upstream_verify_tls: bool = True`, `upstream_timeout_s: float = 15.0`, `enable_ip_reputation: bool = True`, `enable_signatures: bool = True`, `enable_ai: bool = False`, `enable_response_leak: bool = True`, `model_dir: Path | None = None`, `rules_dir: Path = Path("rules")`, `block_template_path: Path = Path("page/error.html")`) + `load_config(path: Path | None = None) -> WAFConfig`
  - `WAFMetrics`, `StructuredAuditLogger`, `render_block_page(template_path: Path, details: Mapping[str, Any]) -> str`
  - `create_app(config: WAFConfig, pipeline: WAFPipeline | None = None, http_client: httpx.AsyncClient | None = None) -> FastAPI` exposing `/healthz`, `/readyz`, `/metrics`, `/stats`, `GET|POST /admin/blocking` (`{"block_requests": bool}`), `POST /admin/reload`, `ANY /inspect` (ForwardAuth), and catch-all `/{full_path:path}` reverse proxy
  - `atomic_download_rule(url: str, dest_path: Path, timeout: float = 15.0, client: httpx.Client | None = None) -> bool`
  - `app: typer.Typer` (`serve --block/--no-block`, `check-payload`, `sync-rules`)

- [ ] **Step 1: Write the failing integration tests in `tests/test_runtime_proxy.py`**

```python
import httpx
import pytest
from pathlib import Path
from ai_waf.runtime.config import WAFConfig
from ai_waf.runtime.proxy_app import create_app


@pytest.mark.anyio
async def test_xss_safe_block_page_forward_auth_methods_and_blocking_toggle():
    async def mock_upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/leak":
            return httpx.Response(500, headers={"content-type": "text/html"}, text="PDOException: SQLSTATE[42000]")
        return httpx.Response(200, headers={"content-type": "application/json"}, json={"method": request.method, "path": request.url.path})

    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream), base_url="http://upstream.local")
    cfg = WAFConfig(block_requests=True, upstream_url="http://upstream.local", enable_ai=False, rules_dir=Path("rules"), block_template_path=Path("page/error.html"))
    app = create_app(cfg, http_client=upstream_client)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://waf.local") as client:
        # 1. XSS breakout attempt on 403 block page
        r_xss = await client.get("/.env?x=</script><script>alert(1)</script>", headers={"User-Agent": "Mozilla/5.0"})
        assert r_xss.status_code == 403
        assert "</script><script>alert(1)" not in r_xss.text
        assert r"<\/script>" in r_xss.text

        # 2. ForwardAuth (/inspect) sidecar endpoint
        r_auth_bad = await client.get("/inspect", headers={"User-Agent": "sqlmap/1.8", "X-Forwarded-Uri": "/login", "X-Forwarded-Method": "GET"})
        assert r_auth_bad.status_code == 403 and r_auth_bad.headers["X-WAF-Rule-ID"] == "SIG-AGENT"

        # 3. Runtime toggle: disable blocking requests -> /.env and /inspect now pass through while logging
        r_toggle_off = await client.post("/admin/blocking", json={"block_requests": False})
        assert r_toggle_off.status_code == 200 and r_toggle_off.json() == {"block_requests": False}

        r_pass_proxy = await client.get("/.env", headers={"User-Agent": "Mozilla/5.0"})
        assert r_pass_proxy.status_code == 200 and r_pass_proxy.json()["path"] == "/.env"

        r_pass_auth = await client.get("/inspect", headers={"User-Agent": "sqlmap/1.8", "X-Forwarded-Uri": "/login", "X-Forwarded-Method": "GET"})
        assert r_pass_auth.status_code == 200 and r_pass_auth.headers["X-WAF-Logged-Rule-ID"] == "SIG-AGENT"

        # 4. Re-enable blocking -> response leak blocked with 403
        await client.post("/admin/blocking", json={"block_requests": True})
        r_leak = await client.get("/leak", headers={"User-Agent": "Mozilla/5.0"})
        assert r_leak.status_code == 403

        # 5. Binary upload & PUT method + Prometheus metrics
        r_put = await client.put("/upload", content=b"\xff\xd8\xff\xe0\x00binary", headers={"User-Agent": "Mozilla/5.0", "Content-Type": "application/octet-stream"})
        assert r_put.status_code == 200 and r_put.json()["method"] == "PUT"
        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200 and "waf_requests_total" in r_metrics.text

    await upstream_client.aclose()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `/home/kali/.venv-py/bin/pytest tests/test_runtime_proxy.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `config.py`, `telemetry.py`, `proxy_app.py`, `updater.py`, `cli.py`, `config/waf.yaml`, and fix `page/error.html`**

Support `AI_WAF_BLOCK_REQUESTS` (`true`/`false`/`1`/`0`) in `load_config` and `--block/--no-block` in `cli.py` `serve` and `proxy.py`. Expose `GET /admin/blocking` and `POST /admin/blocking` updating `pipeline.block_requests` (protected by optional `admin_token` header `X-Admin-Token` when `config.admin_token` is set). Escape `</` -> `<\/` and `<` -> `\u003c` in `render_block_page` and replace `innerHTML` with `textContent` in `page/error.html`.

- [ ] **Step 4: Run tests to verify pass**

Run: `/home/kali/.venv-py/bin/pytest tests/test_core.py tests/test_inspectors.py tests/test_ai_classifier.py tests/test_runtime_proxy.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add config/waf.yaml page/error.html src/ai_waf/runtime/ src/ai_waf/cli.py proxy.py custom_waf.py download_rule.py tests/test_runtime_proxy.py
git commit -m "feat(runtime): add async proxy, ForwardAuth, blocking toggle API/CLI, and XSS-safe error page"
```

---

### Task 5: Dataset Fetcher, Hugging Face Heretic + `soup-cli` Config, Greedy Soup, Graphs & Colab Notebook

**Files:**
- Create: `config/soup.yaml`
- Create: `src/ai_waf/training/__init__.py`
- Create: `src/ai_waf/training/datasets.py`
- Create: `src/ai_waf/training/soup.py`
- Create: `src/ai_waf/training/evaluate.py`
- Create: `src/ai_waf/training/train.py`
- Create: `src/ai_waf/training/export.py`
- Modify: `src/ai_waf/cli.py` (add `fetch-datasets` and `prepare-soup-data` subcommands)
- Create: `notebooks/colab_heretic_soup_pipeline.ipynb`
- Modify: `models/model.py` (delegate to `ai_waf.training.train`)
- Delete: `models/validate_model.py` and `models/torch_dataset.py`
- Test: `tests/test_training_soup.py`

**Interfaces:**
- Consumes: `ModelManifest` from `ai_waf.inspectors.ai_classifier`; `atomic_download_rule` from `ai_waf.runtime.updater`
- Produces:
  - `WAFSample(text: str, label: str, source: str = "curated")`
  - `PUBLIC_DATASET_URLS: dict[str, str]` (`fwaf` `goodqueries.txt`/`badqueries.txt` + `PayloadsAllTheThings` `sqli`, `xss`, `lfi`, `cmdi`)
  - `fetch_missing_datasets(data_dir: Path = Path("data"), ssrf_seed_path: Path = Path("rules/request/url/ssrf.data"), client: httpx.Client | None = None) -> dict[str, Path]`
  - `export_soup_alpaca_jsonl(samples: Sequence[WAFSample], output_path: Path) -> Path` (writes `{"instruction": ..., "input": ..., "output": ...}` records for `soup-cli`)
  - `validate_soup_config(config_path: Path) -> dict[str, Any]` (enforces strict `soup-cli` schema keys: `{"base", "task", "backend", "data", "training", "lora", "quantization", "output"}`)
  - `load_legacy_fwaf_dir(path: Path) -> list[WAFSample]`, `load_jsonl_samples(path: Path) -> list[WAFSample]`, `build_label_mapping(...)`
  - `uniform_soup(...)`, `greedy_soup(...)`, `calibrate_threshold_for_fpr(...)`, `generate_training_graphs(...)`, `select_device()`, `export_waf_bundle(...)`

- [ ] **Step 1: Write the failing tests in `tests/test_training_soup.py`**

```python
import httpx
import json
import numpy as np
import pytest
from pathlib import Path
from ai_waf.training.datasets import (
    WAFSample,
    build_label_mapping,
    export_soup_alpaca_jsonl,
    fetch_missing_datasets,
    load_legacy_fwaf_dir,
)
from ai_waf.training.evaluate import calibrate_threshold_for_fpr, generate_training_graphs
from ai_waf.training.soup import greedy_soup, uniform_soup, validate_soup_config


def test_soup_yaml_schema_and_alpaca_export_and_dataset_fetcher(tmp_path: Path):
    cfg = validate_soup_config(Path("config/soup.yaml"))
    assert "heretic" in cfg["base"].lower()
    assert cfg["task"] == "sft" and cfg["data"]["format"] == "alpaca" and cfg["quantization"] == "4bit"

    def mock_dl(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="/index.html\n/login?user=admin")

    dl_client = httpx.Client(transport=httpx.MockTransport(mock_dl))
    fetched = fetch_missing_datasets(tmp_path / "data", client=dl_client)
    assert "fwaf_good" in fetched and fetched["fwaf_good"].is_file()

    fwaf = load_legacy_fwaf_dir(fetched["fwaf_good"].parent)
    alpaca_path = export_soup_alpaca_jsonl(fwaf, tmp_path / "soup_train.jsonl")
    first = json.loads(alpaca_path.read_text(encoding="utf-8").splitlines()[0])
    assert {"instruction", "input", "output"}.issubset(first.keys())

    label2id, id2label = build_label_mapping(fwaf)
    assert label2id["goodqueries"] == 0 and id2label[0] == "goodqueries"


def test_greedy_soup_skips_degraded_checkpoint_and_checks_keys():
    target = np.array([1.0, 2.0], dtype=np.float32)
    c_good1 = {"w": np.array([0.9, 2.1], dtype=np.float32)}
    c_good2 = {"w": np.array([1.1, 1.9], dtype=np.float32)}
    c_bad = {"w": np.array([10.0, -8.0], dtype=np.float32)}

    score_fn = lambda sd: -float(np.linalg.norm(sd["w"] - target))
    souped, kept_indices = greedy_soup([c_bad, c_good1, c_good2], score_fn)
    assert set(kept_indices) == {1, 2} and np.allclose(souped["w"], target)

    with pytest.raises(ValueError):
        uniform_soup([{"w": np.zeros(2)}, {"other": np.zeros(2)}])


def test_threshold_calibration_and_training_graphs(tmp_path: Path):
    samples = [WAFSample("/home", "benign"), WAFSample("/?q=1' OR 1=1", "sqli")] * 10
    y_true = [0, 1] * 10
    y_prob = np.array([[0.95, 0.05], [0.04, 0.96]] * 10, dtype=np.float32)
    thresh = calibrate_threshold_for_fpr(y_true, y_prob, benign_indices={0}, max_fpr=0.01)
    assert 0.5 <= thresh <= 0.99

    plots = generate_training_graphs(samples, y_true, y_prob, {0: "benign", 1: "sqli"}, tmp_path / "plots")
    assert len(plots) >= 4 and all(p.is_file() and p.stat().st_size > 0 for p in plots)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `/home/kali/.venv-py/bin/pytest tests/test_training_soup.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Create `config/soup.yaml`, implement `ai_waf/training/*`, wire `fetch-datasets` CLI, fetch real datasets into gitignored `data/`, and build `notebooks/colab_heretic_soup_pipeline.ipynb`**

Author `config/soup.yaml` targeting `base: heretic-org/Qwen3-4B-Instruct-2507-heretic`, `task: sft`, `data: { train: ./data/soup_train.jsonl, format: alpaca, val_split: 0.1, max_length: 512 }`, `training: { epochs: 3, lr: 2e-5, batch_size: auto }`, `lora: { r: 64, alpha: 16, target_modules: all-linear }`, `quantization: 4bit`, `output: ./results/heretic-waf-soup`. Implement `fetch_missing_datasets` using the verified GitHub raw URLs (`faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall` `goodqueries.txt`/`badqueries.txt` and `swisskyrepo/PayloadsAllTheThings` `Auth_Bypass.txt`, `IntrudersXSS.txt`, `directory_traversal.txt`, `command-execution-unix.txt`, plus SSRF payloads from `rules/request/url/ssrf.data` and optional HF `datasets.load_dataset("truongp/web-attack-detection")` helper for Colab). Run `ai-waf fetch-datasets` + `ai-waf prepare-soup-data` once to verify real dataset download into gitignored `data/`! Author `notebooks/colab_heretic_soup_pipeline.ipynb` executing `pip install -q "soup-cli[train]"`, `ai-waf fetch-datasets`, `soup train --config config/soup.yaml`, evaluation/calibration graphs, and `soup serve` / ONNX distillation export.

- [ ] **Step 4: Run tests, validate notebook JSON, and verify `data/soup_train.jsonl` was generated**

Run: `/home/kali/.venv-py/bin/pytest tests/test_training_soup.py -v && /home/kali/.venv-py/bin/python -c "import nbformat; nbformat.read('notebooks/colab_heretic_soup_pipeline.ipynb', as_version=4)"`
Expected: PASS and exit code 0

- [ ] **Step 5: Commit**

```bash
git add -A config/soup.yaml src/ai_waf/training/ src/ai_waf/cli.py notebooks/colab_heretic_soup_pipeline.ipynb models/ tests/test_training_soup.py
git commit -m "feat(training): add HF Heretic + soup-cli pipeline, dataset fetcher, graphs, and Colab notebook"
```

---

### Task 6: Workflow Deployment Stack (Docker, Grafana Flow Graphs, Host `nftables`, CI & Docs)

**Files:**
- Create: `deploy/Dockerfile`
- Create: `deploy/docker-compose.yml`
- Create: `deploy/prometheus.yml`
- Create: `deploy/grafana/dashboards/waf_internet_flow.json`
- Create: `deploy/sync_nftables.sh`
- Modify: `start.sh` (add `--queue-bypass` and idempotent `-C` rule check)
- Delete: `iptables-blacklist.py` and `iptables-whitelist.py`
- Create: `.github/workflows/ci.yml`
- Create: `README.md`
- Modify: `TODO.txt`
- Test: `tests/test_deployment_artifacts.py`

**Interfaces:**
- Consumes: `ai-waf` CLI (`serve --block/--no-block`, `fetch-datasets`, `prepare-soup-data`, `sync-rules`) and `/metrics` metric names (`waf_requests_total`, `waf_stage_latency_seconds`, `waf_ai_confidence`) from Tasks 4–5
- Produces: Validated Docker Compose stack, Grafana Internet Flow dashboard JSON, idempotent `deploy/sync_nftables.sh`, GitHub Actions CI workflow, and end-to-end documentation in `README.md`

- [ ] **Step 1: Write the failing test in `tests/test_deployment_artifacts.py`**

```python
import json
import subprocess
import yaml
from pathlib import Path


def test_compose_ci_grafana_and_shell_scripts_are_valid():
    compose = yaml.safe_load(Path("deploy/docker-compose.yml").read_text(encoding="utf-8"))
    assert {"ai-waf", "prometheus", "grafana"}.issubset(compose["services"].keys())

    ci = yaml.safe_load(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert "jobs" in ci and "test" in ci["jobs"]

    dash = json.loads(Path("deploy/grafana/dashboards/waf_internet_flow.json").read_text(encoding="utf-8"))
    raw_dash = json.dumps(dash)
    assert "waf_requests_total" in raw_dash and "waf_stage_latency_seconds" in raw_dash

    for script in ("deploy/sync_nftables.sh", "start.sh"):
        res = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
    assert "--queue-bypass" in Path("start.sh").read_text(encoding="utf-8")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `/home/kali/.venv-py/bin/pytest tests/test_deployment_artifacts.py -v`
Expected: FAIL with `FileNotFoundError`

- [ ] **Step 3: Create `deploy/*`, `.github/workflows/ci.yml`, `README.md`, update `start.sh` & `TODO.txt`, and remove broken `iptables-*.py`**

Include `AI_WAF_BLOCK_REQUESTS=true` in `deploy/docker-compose.yml`, Traefik/Nginx ForwardAuth integration examples, `soup-cli` + Hugging Face Heretic Colab workflow instructions, and dynamic `/admin/blocking` usage in `README.md`.

- [ ] **Step 4: Run test to verify it passes**

Run: `/home/kali/.venv-py/bin/pytest tests/test_deployment_artifacts.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A deploy/ .github/workflows/ci.yml start.sh iptables-blacklist.py iptables-whitelist.py README.md TODO.txt tests/test_deployment_artifacts.py
git commit -m "feat(deploy): add Docker/Grafana workflow stack, nftables sync, CI pipeline, and docs"
```

---

### Task 7: Restructure & Fix `paper.tex`

**Files:**
- Modify: `paper.tex`
- Test: `tests/test_paper_tex.py`

**Interfaces:**
- Consumes: `docs/superpowers/specs/2026-11-30-ai-waf-modular-design.md` and completed architecture (`WAFPipeline`, `block_requests` shadow/block modes, `heretic-org/Qwen3-4B-Instruct-2507-heretic` + `soup-cli` fine-tuning, ONNX/Soup deployment, structured logging & Grafana flow telemetry)
- Produces: Restructured, LaTeX-clean, technically accurate `paper.tex` verified by `tests/test_paper_tex.py`

- [ ] **Step 1: Write the failing structural & factual checks in `tests/test_paper_tex.py`**

```python
import re
from pathlib import Path


def test_paper_tex_hierarchy_floats_listings_and_academic_voice():
    tex = Path("paper.tex").read_text(encoding="utf-8")

    # 1. Section comes before first subsection under \chapter
    first_chap = tex.index(r"\chapter{")
    first_sec = tex.index(r"\section{", first_chap)
    first_sub = tex.index(r"\subsection{", first_chap)
    assert first_sec < first_sub

    # 2. Balanced \begin{...} / \end{...}
    begins = re.findall(r"\\begin\{([^}]+)\}", tex)
    ends = re.findall(r"\\end\{([^}]+)\}", tex)
    assert len(begins) == len(ends) and sorted(begins) == sorted(ends)

    # 3. Fixed mintedbox, labels, figure references, and factual bugs
    assert r"\begin{mintedbox}{xml}" not in tex
    assert r"\${{" not in tex and r"\$ANY_IP" not in tex
    assert "fig:enter-label" not in tex
    assert "Výsledek trénování neuronové sítě (MultinomialNB)" not in tex
    labels = set(re.findall(r"\\label\{(fig:[^}]+)\}", tex))
    refs = set(re.findall(r"\\ref\{(fig:[^}]+)\}", tex))
    assert len(labels) >= 3 and labels.issubset(refs)

    # 4. Consistent Czech academic plural / impersonal voice (no 2nd-person or 1st-person singular)
    for forbidden in ("abyste", "Vytvořil jsem", "rozhodl jsem", "využil jsem", "dosáhl jsem"):
        assert forbidden not in tex
```

- [ ] **Step 2: Run test to verify it fails on current `paper.tex`**

Run: `/home/kali/.venv-py/bin/pytest tests/test_paper_tex.py -v`
Expected: FAIL

- [ ] **Step 3: Rewrite and restructure `paper.tex`**

Reorganize `paper.tex` into the 4-section practical chapter + `\chapter{Závěr}`. Fix `{yaml}` and `$` in GitHub Actions `mintedbox`, fix `nftables`/`iptables` & in-memory IP set listings, reframe `CountVectorizer + MultinomialNB` (`img/PhishingPerformence.png`) accurately as a classical probabilistic baseline compared against Transformer/LLM classification fine-tuned with **Soup (`soup-cli`)** on Hugging Face Heretic models (`heretic-org/Qwen3-4B-Instruct-2507-heretic`) and ONNX runtime export, document the `block_requests` shadow (`detect_only`) vs. active blocking workflow, fix `\mathrm{...}` multi-class weighted metric equations, put `[htbp]` + numbered `\caption{...}` + `\label{fig:...}` + `\ref{fig:...}` on all figures, remove stray `\newpage` hacks, and apply Czech *autorský plurál* / trpný rod with non-breaking spaces (`~`).

- [ ] **Step 4: Run the entire repository test suite**

Run: `/home/kali/.venv-py/bin/pytest -v`
Expected: PASS (all test modules green)

- [ ] **Step 5: Commit**

```bash
git add paper.tex tests/test_paper_tex.py
git commit -m "docs(thesis): restructure paper.tex, fix LaTeX/factual errors, and align with Soup/Heretic AI-WAF"
```
