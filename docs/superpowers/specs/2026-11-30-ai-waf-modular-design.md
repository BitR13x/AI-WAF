# AI-WAF: Approved Modular Architecture & Thesis Restructuring Spec

**Status:** Approved (`2026-11-30`, including user refinements on Hugging Face Heretic model, `soup-cli` fine-tuning, dataset fetching, and enable/disable request blocking)

## Approved Architectural Decisions

1. **Colab ML Pipeline — Hugging Face Heretic Model + `soup-cli` (`MakazhanAlpamys/Soup`) + Dataset Fetching:**
   - Pull a pre-abliterated Heretic model directly from Hugging Face Hub (`heretic-org/Qwen3-4B-Instruct-2507-heretic`, configurable in `config/soup.yaml`) rather than running abliteration from scratch.
   - Fine-tune on Google Colab using **`soup-cli`** (`pip install "soup-cli[train]"`, `soup train --config config/soup.yaml`) with 4-bit NF4 quantization, LoRA (`r: 64, alpha: 16`), and Alpaca-formatted SFT dataset (`data/soup_train.jsonl`), while also providing `greedy_soup` / `uniform_soup` checkpoint weight averaging and optional ONNX/Safetensors encoder distillation for ultra-low-latency CPU inference.
   - Provide `fetch_missing_datasets()` and `ai-waf fetch-datasets` to download missing public datasets (`fwaf-dataset` `goodqueries.txt`/`badqueries.txt` from `faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall` + OWASP `PayloadsAllTheThings` SQLi, XSS, LFI, Command Injection + SSRF rules + optional Hugging Face dataset ingestion) directly into `data/` and build `data/soup_train.jsonl`.

2. **Pluggable AI Backends & Self-Contained Model Contract:**
   - `AIClassifierInspector` reads `waf_manifest.json` (never `os.listdir("data/...")` or `torch.load(..., weights_only=False)`) and supports three backends:
     - `onnx` (`ONNXClassifierBackend` via `onnxruntime` + `tokenizers`)
     - `safetensors` (`SafetensorsClassifierBackend` via lazy-imported `torch` + `transformers`)
     - `soup_server` (`SoupServerBackend` querying `soup serve` / OpenAI-compatible `/v1/chat/completions` endpoint over HTTP)

3. **Runtime, Workflow Deployment & Request Blocking Toggle (`block_requests`):**
   - Dual-mode FastAPI + `httpx` ASGI service supporting **ForwardAuth (`/inspect`) sidecar mode** and **standalone async reverse-proxy mode** across all HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`).
   - **Enable/Disable Blocking Requests**: First-class `block_requests: bool = True` toggle across `WAFPipeline`, `WAFConfig` (`config/waf.yaml` + `AI_WAF_BLOCK_REQUESTS` env var), CLI (`ai-waf serve --block / --no-block` and `proxy.py --no-block`), and live runtime admin endpoints (`GET /admin/blocking` and `POST /admin/blocking` with `{"block_requests": true|false}`). When `block_requests=False`, all inspectors still run, log structured detections (`action="log_only"`), and record Prometheus metrics, while allowing requests/responses to pass through.

4. **IP Reputation Layer & Rule Optimization:**
   - Preloaded in-memory `IPReputationInspector` (host + CIDR) and preloaded `SignatureInspector` / `ResponseLeakInspector` (zero per-request file I/O, CRLF/no-newline safe, case-insensitive) plus host `deploy/sync_nftables.sh` and `--queue-bypass` fix in `start.sh`.

5. **Thesis Chapter `paper.tex`:**
   - Restructured `\chapter` -> `\section` -> `\subsection` hierarchy, fixed `mintedbox` lexers/escaping, fixed figure floats/labels/references, `MultinomialNB` accurately framed as a classical probabilistic baseline vs. Transformer/Heretic + `soup-cli` fine-tuning, fixed multi-class metric math, and consistent Czech *autorský plurál* / trpný rod with non-breaking spaces (`~`).
