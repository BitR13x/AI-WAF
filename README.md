# AI-WAF: Modular Hybrid Signature + AI Web Application Firewall

AI-WAF is a modular HTTP/L7 Web Application Firewall written in Python (`src/ai_waf`) combining:
1. **IP Reputation Filtering** (`rules/whitelist.txt` and `rules/blacklist/compromised-ips.txt`)
2. **Signature Inspection** (`rules/request/url`, `rules/request/agents`, `rules/request/body`) with multi-layer URL/HTML/Unicode canonicalization
3. **Optional AI Payload Classification** (`soup-cli` OpenAI-compatible server for `heretic-org/Qwen3-4B-Instruct-2507-heretic` or distilled CPU ONNX INT8 models)
4. **Response Leak Guard** (`rules/response/errors`)

It runs as an async FastAPI reverse proxy (`/{full_path:path}`) **and** as a ForwardAuth inspection endpoint (`/inspect`) for Traefik and Nginx, with Prometheus `/metrics`, pre-provisioned Grafana Internet Flow dashboards, dynamic blocking controls, and host-level `nftables` synchronization.

---

## Quick Start (Docker + Prometheus + Grafana)

From the repository root:

```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

Services started:
- **AI-WAF Proxy & ForwardAuth:** `http://127.0.0.1:9999` (`AI_WAF_BLOCK_REQUESTS=true` enabled by default)
- **Prometheus:** `http://127.0.0.1:9090` (scrapes `ai-waf:9999/metrics` every 5s via [deploy/prometheus.yml](deploy/prometheus.yml))
- **Grafana:** `http://127.0.0.1:3000` (default login `admin` / `admin`; auto-loads [waf_internet_flow.json](deploy/grafana/dashboards/waf_internet_flow.json) via Grafana provisioning)

Verify health and telemetry:

```bash
curl -s http://127.0.0.1:9999/healthz
curl -s http://127.0.0.1:9999/metrics | grep waf_
```

---

## Local CLI Usage

Install in editable mode (Python >= 3.11):

```bash
pip install -e ".[dev,onnx]"
```

Run the proxy with `config/waf.yaml` or CLI flags:

```bash
# Active blocking mode (returns HTTP 403 on malicious requests)
ai-waf serve --config config/waf.yaml --upstream http://127.0.0.1:8000 --block

# Detect-only mode (forwards requests, sets X-WAF-Logged-Rule-ID, logs & records metrics)
ai-waf serve --config config/waf.yaml --upstream http://127.0.0.1:8000 --no-block
```

Evaluate a single payload offline:

```bash
ai-waf check-payload "/search?q=' OR 1=1--" --method GET
```

Atomically synchronize threat feeds (Emerging Threats compromised IPs):

```bash
ai-waf sync-rules --rules-dir rules
```

---

## Configuration & Dynamic `/admin/blocking` Toggle

Runtime configuration is loaded from `config/waf.yaml` (or `AI_WAF_CONFIG`) and overridden by `AI_WAF_*` environment variables:

| Environment Variable | Default | Description |
| --- | --- | --- |
| `AI_WAF_BLOCK_REQUESTS` | `true` | `true` for active HTTP 403 blocking; `false` for detect-only (`log_only`) |
| `AI_WAF_UPSTREAM_URL` | `http://127.0.0.1:8000` | Backend upstream URL for reverse-proxy mode |
| `AI_WAF_ENABLE_AI` | `false` | Enable AI classifier stage (requires `AI_WAF_MODEL_DIR`) |
| `AI_WAF_MODEL_DIR` | `null` | Directory containing `waf_manifest.json` (`soup_server` or `onnx`) |
| `AI_WAF_RULES_DIR` | `rules` | Directory containing IP, request signature, and response leak rules |
| `AI_WAF_ADMIN_TOKEN` | `null` | Shared secret checked via `X-Admin-Token` (required for non-loopback `/admin/*` & `/stats`; Compose defaults to `change-me-in-prod`) |
| `AI_WAF_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` / `X-Real-IP` in reverse-proxy mode |
| `AI_WAF_ENABLE_FORWARD_AUTH` | `true` | Expose the `/inspect` ForwardAuth endpoint |
| `AI_WAF_MAX_BODY_BYTES` | `10485760` | Maximum request body bytes buffered before returning `413 Content Too Large` |
| `AI_WAF_MAX_RESPONSE_BYTES` | `52428800` | Maximum text upstream response bytes buffered for leak inspection |

> **Admin Access Control:** When `AI_WAF_ADMIN_TOKEN` is unset, `/admin/blocking`, `/admin/reload`, and `/stats` are restricted to direct loopback peers (`127.0.0.1` / `::1`) and return `403` otherwise. Set `AI_WAF_ADMIN_TOKEN` (and override `change-me-in-prod` in `deploy/docker-compose.yml`) before allowing remote admin access via `X-Admin-Token`.

Switch between **blocking** and **detect-only** mode at runtime without restarting:

```bash
# Query current blocking mode
curl -s -H "X-Admin-Token: $AI_WAF_ADMIN_TOKEN" http://127.0.0.1:9999/admin/blocking

# Switch to detect-only mode
curl -s -X POST http://127.0.0.1:9999/admin/blocking \
  -H "Content-Type: application/json" \
  -H "X-Admin-Token: $AI_WAF_ADMIN_TOKEN" \
  -d '{"block_requests": false}'

# Re-enable active 403 blocking
curl -s -X POST http://127.0.0.1:9999/admin/blocking \
  -H "Content-Type: application/json" \
  -H "X-Admin-Token: $AI_WAF_ADMIN_TOKEN" \
  -d '{"block_requests": true}'

# Reload rules from disk after running `ai-waf sync-rules`
curl -s -X POST -H "X-Admin-Token: $AI_WAF_ADMIN_TOKEN" http://127.0.0.1:9999/admin/reload
```

---

## Reverse Proxy ForwardAuth Integration (`/inspect`)

AI-WAF exposes `POST`/`GET` `/inspect`, reading `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-For`, and the forwarded request body.

### Traefik (`forwardAuth` middleware)

```yaml
http:
  middlewares:
    ai-waf-auth:
      forwardAuth:
        address: "http://ai-waf:9999/inspect"
        trustForwardHeader: true
        authResponseHeaders:
          - "X-Request-ID"
          - "X-WAF-Logged-Rule-ID"
```

### Nginx (`ngx_http_auth_request_module`)

```nginx
location / {
    auth_request /_ai_waf_inspect;
    auth_request_set $waf_req_id $upstream_http_x_request_id;
    proxy_set_header X-Request-ID $waf_req_id;
    proxy_pass http://app_upstream;
}

location = /_ai_waf_inspect {
    internal;
    proxy_pass http://127.0.0.1:9999/inspect;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

> **Note:** Nginx `auth_request` subrequests do not forward request bodies and therefore inspect URI and headers only; use Traefik/Envoy `ForwardAuth` or AI-WAF standalone reverse-proxy mode when request body inspection is required.

---

## Training Pipeline: `soup-cli` + Hugging Face Heretic Colab Workflow

AI-WAF includes a complete training and evaluation pipeline in `src/ai_waf/training/` and [notebooks/colab_heretic_soup_pipeline.ipynb](notebooks/colab_heretic_soup_pipeline.ipynb) built around `heretic-org/Qwen3-4B-Instruct-2507-heretic` and [`soup-cli`](config/soup.yaml).

1. **Download and build the enriched multi-source HTTP dataset** (`16,200` training requests + `1,050` strictly held-out benchmark requests combining `fwaf-dataset`, `HttpParamsDataset`, Hugging Face `shengqin/web-attacks`, `CSIC 2010` `GET`/`POST` HTTP traffic, `SecLists`, and `PayloadsAllTheThings` across `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` JSON/GraphQL/form envelopes):
   ```bash
   ai-waf build-dataset --data-dir data
   ```
   *(For lightweight base-only downloads, `ai-waf fetch-datasets` and `ai-waf prepare-soup-data` remain available.)*
2. **Train with `soup-cli` on Colab GPU** (or locally with `pip install -e ".[train]"`):
   ```bash
   soup train --config config/soup.yaml --yes
   ```
3. **Serve & calibrate threshold** (see [notebooks/colab_heretic_soup_pipeline.ipynb](notebooks/colab_heretic_soup_pipeline.ipynb)):
   - Synthesize adversarial evasion payloads via `HERETIC_GENERATION_PROMPTS`.
   - Merge checkpoints via `greedy_soup` and calibrate the FPR-constrained decision threshold (`calibrate_threshold_for_fpr`).
   - Serve the fine-tuned adapter via `soup serve --model ./results/heretic-waf-soup --port 8000` and point `AI_WAF_MODEL_DIR` at the exported `soup_server` bundle (or export a CPU-only DistilBERT ONNX INT8 bundle).

---

## Host Firewall (`nftables`) & NFQUEUE Rules

L7 HTTP/HTTPS inspection should run via AI-WAF reverse proxy or ForwardAuth. For L3/L4 host-level IP enforcement from `rules/whitelist.txt` and `rules/blacklist/compromised-ips.txt`:

```bash
# Preview generated nftables sets & chain without applying
./deploy/sync_nftables.sh --dry-run

# Atomically sync whitelist_v4 and blacklist_v4 into `table inet ai_waf`
sudo ./deploy/sync_nftables.sh

# Remove the nftables table
sudo ./deploy/sync_nftables.sh --delete
```

If using legacy NFQUEUE hooks on ports 80/443, `start.sh` applies idempotent `iptables -C` checks with `--queue-bypass` so host connectivity is never dropped when a queue consumer is stopped:

```bash
./start.sh        # add NFQUEUE rules safely
./start.sh -d     # remove NFQUEUE rules
```

---

## Testing

```bash
pytest -v -W error
```
