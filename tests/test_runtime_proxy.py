import io
import json
from pathlib import Path
import sys

import httpx
import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from ai_waf.core.context import Decision
from ai_waf.core.normalizer import build_request_context
from ai_waf.runtime.config import WAFConfig, load_config
from ai_waf.runtime.proxy_app import create_app
from ai_waf.runtime.telemetry import StructuredAuditLogger, WAFMetrics, render_block_page
from ai_waf.runtime.updater import atomic_download_rule


REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.anyio
async def test_xss_safe_block_page_forward_auth_methods_and_blocking_toggle():
    async def mock_upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/leak":
            return httpx.Response(500, headers={"content-type": "text/html"}, text="PDOException: SQLSTATE[42000]")
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"method": request.method, "path": request.url.path},
        )

    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream), base_url="http://upstream.local")
    cfg = WAFConfig(
        block_requests=True,
        upstream_url="http://upstream.local",
        enable_ai=False,
        rules_dir=REPO_ROOT / "rules",
        block_template_path=REPO_ROOT / "page" / "error.html",
    )
    app = create_app(cfg, http_client=upstream_client)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://waf.local") as client:
        # 1. XSS breakout attempt on 403 block page
        r_xss = await client.get(
            "/.env?x=</script><script>alert(1)</script>",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        assert r_xss.status_code == 403
        assert "</script><script>alert(1)" not in r_xss.text
        assert r"<\/script>" in r_xss.text
        assert "innerHTML" not in r_xss.text

        # 2. ForwardAuth (/inspect) sidecar endpoint
        r_auth_bad = await client.get(
            "/inspect",
            headers={"User-Agent": "sqlmap/1.8", "X-Forwarded-Uri": "/login", "X-Forwarded-Method": "GET"},
        )
        assert r_auth_bad.status_code == 403 and r_auth_bad.headers["X-WAF-Rule-ID"] == "SIG-AGENT"

        # 3. Runtime toggle: disable blocking requests -> /.env, /leak, and /inspect pass through while logging
        r_get_state = await client.get("/admin/blocking")
        assert r_get_state.status_code == 200 and r_get_state.json() == {"block_requests": True}

        r_toggle_off = await client.post("/admin/blocking", json={"block_requests": False})
        assert r_toggle_off.status_code == 200 and r_toggle_off.json() == {"block_requests": False}

        r_pass_proxy = await client.get("/.env", headers={"User-Agent": "Mozilla/5.0"})
        assert r_pass_proxy.status_code == 200 and r_pass_proxy.json()["path"] == "/.env"
        assert r_pass_proxy.headers["X-WAF-Logged-Rule-ID"] == "SIG-URL"

        r_pass_leak = await client.get("/leak", headers={"User-Agent": "Mozilla/5.0"})
        assert r_pass_leak.status_code == 500
        assert r_pass_leak.headers["X-WAF-Logged-Rule-ID"] == "SIG-RESPONSE-LEAK"

        r_pass_auth = await client.get(
            "/inspect",
            headers={"User-Agent": "sqlmap/1.8", "X-Forwarded-Uri": "/login", "X-Forwarded-Method": "GET"},
        )
        assert r_pass_auth.status_code == 200 and r_pass_auth.headers["X-WAF-Logged-Rule-ID"] == "SIG-AGENT"
        assert r_pass_auth.json() == {"allowed": True, "action": "log_only"}

        # 4. Re-enable blocking -> response leak blocked with 403
        await client.post("/admin/blocking", json={"block_requests": True})
        r_leak = await client.get("/leak", headers={"User-Agent": "Mozilla/5.0"})
        assert r_leak.status_code == 403
        assert r_leak.headers["X-WAF-Rule-ID"] == "SIG-RESPONSE-LEAK"

        # 5. All HTTP methods & binary upload + Prometheus metrics + stats + health
        for method in ("POST", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            r_method = await client.request(
                method,
                "/api/resource",
                headers={"User-Agent": "Mozilla/5.0"},
                content=b'{"ok":true}' if method in {"POST", "PATCH"} else None,
            )
            assert r_method.status_code == 200
            if method != "HEAD":
                assert r_method.json()["method"] == method

        r_put = await client.put(
            "/upload",
            content=b"\xff\xd8\xff\xe0\x00binary",
            headers={"User-Agent": "Mozilla/5.0", "Content-Type": "application/octet-stream"},
        )
        assert r_put.status_code == 200 and r_put.json()["method"] == "PUT"

        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200
        assert "waf_requests_total" in r_metrics.text
        assert "waf_stage_latency_seconds" in r_metrics.text
        assert "waf_ai_confidence" in r_metrics.text
        assert 'verdict="log_only"' in r_metrics.text

        r_stats = await client.get("/stats")
        assert r_stats.status_code == 200 and r_stats.json()["total_requests"] >= 10

        r_health = await client.get("/healthz")
        r_ready = await client.get("/readyz")
        assert r_health.status_code == 200 and r_health.json()["status"] == "ok"
        assert r_ready.status_code == 200 and r_ready.json()["status"] == "ready"

    assert upstream_client.is_closed is False
    await upstream_client.aclose()


def test_load_config_yaml_and_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg_file = tmp_path / "waf.yaml"
    cfg_file.write_text(
        "block_requests: true\nupstream_url: http://app.internal:9000\nenable_ai: false\n",
        encoding="utf-8",
    )

    monkeypatch.delenv("AI_WAF_BLOCK_REQUESTS", raising=False)
    cfg = load_config(cfg_file)
    assert cfg.block_requests is True
    assert cfg.upstream_url == "http://app.internal:9000"

    monkeypatch.setenv("AI_WAF_BLOCK_REQUESTS", "false")
    cfg_env_false = load_config(cfg_file)
    assert cfg_env_false.block_requests is False

    monkeypatch.setenv("AI_WAF_BLOCK_REQUESTS", "1")
    assert load_config(cfg_file).block_requests is True

    monkeypatch.setenv("AI_WAF_BLOCK_REQUESTS", "0")
    assert load_config(cfg_file).block_requests is False

    monkeypatch.delenv("AI_WAF_BLOCK_REQUESTS", raising=False)
    default_cfg = load_config(REPO_ROOT / "config" / "waf.yaml")
    assert default_cfg.block_requests is True


@pytest.mark.anyio
async def test_admin_token_protection_hot_reload_and_upstream_502(tmp_path: Path):
    for sub in ("blacklist", "request/url", "request/agents", "request/body", "response/errors"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    (tmp_path / "whitelist.txt").write_text("", encoding="utf-8")
    (tmp_path / "blacklist" / "compromised-ips.txt").write_text("203.0.113.99\n", encoding="utf-8")
    (tmp_path / "request" / "url" / "u.data").write_text("/initial-bad\n", encoding="utf-8")

    async def upstream_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/down":
            raise httpx.ConnectError("upstream down", request=request)
        return httpx.Response(200, json={"path": request.url.path})

    upstream_client = httpx.AsyncClient(
        transport=httpx.MockTransport(upstream_handler),
        base_url="http://upstream.local",
    )
    cfg = WAFConfig(
        block_requests=True,
        upstream_url="http://upstream.local",
        rules_dir=tmp_path,
        block_template_path=REPO_ROOT / "page" / "error.html",
        admin_token="secret-admin-token",
    )
    app = create_app(cfg, http_client=upstream_client)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://waf.local") as client:
        assert (await client.get("/admin/blocking")).status_code == 401
        assert (await client.post("/admin/blocking", json={"block_requests": False})).status_code == 401
        assert (await client.post("/admin/reload")).status_code == 401
        assert (await client.get("/stats")).status_code == 401
        assert (await client.get("/admin/blocking", headers={"X-Admin-Token": "wrong"})).status_code == 401

        auth_headers = {"X-Admin-Token": "secret-admin-token"}
        r_get = await client.get("/admin/blocking", headers=auth_headers)
        assert r_get.status_code == 200 and r_get.json() == {"block_requests": True}
        assert (await client.get("/stats", headers=auth_headers)).status_code == 200

        r_ok = await client.get("/newly-added", headers={"User-Agent": "Mozilla/5.0"})
        assert r_ok.status_code == 200

        (tmp_path / "request" / "url" / "u.data").write_text("/initial-bad\n/newly-added\n", encoding="utf-8")
        r_reload = await client.post("/admin/reload", headers=auth_headers)
        assert r_reload.status_code == 200

        r_blocked_after_reload = await client.get("/newly-added", headers={"User-Agent": "Mozilla/5.0"})
        assert r_blocked_after_reload.status_code == 403

        r_inspect_json = await client.post(
            "/inspect",
            headers={
                "User-Agent": "Mozilla/5.0",
                "X-Forwarded-Method": "GET",
                "X-Forwarded-Uri": "/newly-added",
                "X-Forwarded-For": "203.0.113.99, 10.0.0.1",
                "Accept": "application/json",
            },
        )
        assert r_inspect_json.status_code == 403
        assert r_inspect_json.headers["X-WAF-Rule-ID"] == "IP-BLACKLIST"
        assert r_inspect_json.json()["allowed"] is False

        r_bad_gw = await client.get("/down", headers={"User-Agent": "Mozilla/5.0"})
        assert r_bad_gw.status_code == 502

    await upstream_client.aclose()


def test_lifespan_closes_only_internal_http_client():
    cfg = WAFConfig(rules_dir=REPO_ROOT / "rules", block_template_path=REPO_ROOT / "page" / "error.html")

    external_client = httpx.AsyncClient(base_url="http://upstream.local")
    app_ext = create_app(cfg, http_client=external_client)
    with TestClient(app_ext) as tc:
        assert tc.get("/healthz").status_code == 200
    assert external_client.is_closed is False

    app_int = create_app(cfg)
    with TestClient(app_int) as tc:
        assert tc.get("/healthz").status_code == 200


def test_atomic_download_rule_and_legacy_wrapper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(REPO_ROOT))
    dest = tmp_path / "rules" / "compromised-ips.txt"

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if "fail" in str(request.url):
            return httpx.Response(500, text="server error")
        return httpx.Response(200, text="198.51.100.1\n198.51.100.2\n")

    client = httpx.Client(transport=httpx.MockTransport(mock_handler))
    assert atomic_download_rule("https://example.local/compromised-ips.txt", dest, client=client) is True
    assert dest.read_text(encoding="utf-8") == "198.51.100.1\n198.51.100.2\n"
    assert list(dest.parent.glob("*.tmp")) == []

    # Repeat download with identical content succeeds cleanly
    assert atomic_download_rule("https://example.local/compromised-ips.txt", dest, client=client) is True

    # Failed download leaves existing file intact
    assert atomic_download_rule("https://example.local/fail.txt", dest, client=client) is False
    assert dest.read_text(encoding="utf-8") == "198.51.100.1\n198.51.100.2\n"

    # Legacy download_rule.download_file delegates to atomic_download_rule
    import download_rule

    called: list[tuple[str, Path]] = []

    def fake_atomic(url: str, dest_path: Path, timeout: float = 15.0, client=None) -> bool:
        called.append((url, dest_path))
        return True

    monkeypatch.setattr(download_rule, "atomic_download_rule", fake_atomic)
    assert download_rule.download_file(str(tmp_path), "https://example.local/ips.txt") is True
    assert called == [("https://example.local/ips.txt", tmp_path / "ips.txt")]


def test_structured_audit_logger_redacts_sensitive_headers_and_metrics_ai_confidence():
    stream = io.StringIO()
    audit = StructuredAuditLogger(stream=stream)
    ctx = build_request_context(
        "POST",
        "/login",
        {
            "User-Agent": "Mozilla/5.0",
            "Authorization": "Bearer super-secret-jwt",
            "Cookie": "session=secret-cookie",
            "X-Custom": "safe-value",
        },
        b"user=admin",
        client_ip="198.51.100.7",
    )
    dec = Decision(
        allowed=False,
        action="block",
        stage="ai_classifier",
        rule_id="AI-SQLI",
        predicted_label="sqli",
        confidence=0.97,
        latency_ms=12.5,
        reason="Predicted sqli",
    )
    audit.log_decision(ctx, dec, trace=[dec])

    record = json.loads(stream.getvalue().strip())
    assert record["headers"]["Authorization"] == "[REDACTED]"
    assert record["headers"]["Cookie"] == "[REDACTED]"
    assert record["headers"]["X-Custom"] == "safe-value"
    assert "super-secret-jwt" not in stream.getvalue()
    assert "secret-cookie" not in stream.getvalue()

    metrics = WAFMetrics()
    metrics.record("POST", dec, trace=[dec])
    prom = metrics.render_prometheus()
    assert "waf_requests_total" in prom
    assert 'method="POST",verdict="block",stage="ai_classifier",rule_id="AI-SQLI"' in prom
    assert 'waf_stage_latency_seconds_count{stage="ai_classifier"} 1' in prom
    assert "waf_ai_confidence_count 1" in prom

    rendered = render_block_page(
        REPO_ROOT / "page" / "error.html",
        {"request_uri": "/test?x=<img src=x onerror=alert(1)>", "headers": audit.redact_headers(ctx.headers)},
    )
    assert "super-secret-jwt" not in rendered
    assert "secret-cookie" not in rendered
    assert "\\u003cimg" in rendered
    assert "textContent" in rendered
    assert "innerHTML" not in rendered


def test_cli_check_payload_serve_sync_and_legacy_shims(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(REPO_ROOT))
    import ai_waf.cli as cli_mod
    import custom_waf
    import proxy

    runner = CliRunner()
    blocked_res = runner.invoke(
        cli_mod.app,
        ["check-payload", "--method", "GET", "--path", "/.env", "--rules-dir", str(REPO_ROOT / "rules")],
    )
    assert blocked_res.exit_code == 1
    assert "SIG-URL" in blocked_res.stdout

    shadow_res = runner.invoke(
        cli_mod.app,
        [
            "check-payload",
            "--method",
            "GET",
            "--path",
            "/.env",
            "--rules-dir",
            str(REPO_ROOT / "rules"),
            "--no-block",
        ],
    )
    assert shadow_res.exit_code == 0
    assert "log_only" in shadow_res.stdout

    ok_res = runner.invoke(
        cli_mod.app,
        ["check-payload", "--method", "GET", "--path", "/home", "--rules-dir", str(REPO_ROOT / "rules")],
    )
    assert ok_res.exit_code == 0
    assert "allow" in ok_res.stdout

    # CLI serve --no-block delegates to uvicorn.run with block_requests=False
    uvicorn_calls: list[tuple[object, dict]] = []
    monkeypatch.setattr(cli_mod.uvicorn, "run", lambda app_obj, **kwargs: uvicorn_calls.append((app_obj, kwargs)))
    serve_res = runner.invoke(
        cli_mod.app,
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "9090",
            "--no-block",
            "--rules-dir",
            str(REPO_ROOT / "rules"),
            "--disable-ai",
        ],
    )
    assert serve_res.exit_code == 0
    assert len(uvicorn_calls) == 1
    served_app, served_kwargs = uvicorn_calls[0]
    assert served_kwargs == {"host": "127.0.0.1", "port": 9090}
    assert served_app.state.pipeline.block_requests is False

    # CLI sync-rules reports status and exit codes
    monkeypatch.setattr(
        cli_mod,
        "run_sync_rules",
        lambda rules_dir, timeout=15.0: {tmp_path / "ips.txt": True},
    )
    sync_ok = runner.invoke(cli_mod.app, ["sync-rules", "--rules-dir", str(tmp_path)])
    assert sync_ok.exit_code == 0 and "OK:" in sync_ok.stdout

    monkeypatch.setattr(
        cli_mod,
        "run_sync_rules",
        lambda rules_dir, timeout=15.0: {tmp_path / "ips.txt": False},
    )
    sync_fail = runner.invoke(cli_mod.app, ["sync-rules", "--rules-dir", str(tmp_path)])
    assert sync_fail.exit_code == 1 and "FAILED:" in sync_fail.stdout

    # Verify legacy proxy CLI parser and run() support legacy flags + --block / --no-block + TLS
    parsed_no_block = proxy.parse_args(["--port", "8888", "--hostname", "127.0.0.1:8000", "--no-block"])
    assert parsed_no_block.port == 8888 and parsed_no_block.block is False

    parsed_block = proxy.parse_args(["--proxy_hostname", "127.0.0.1", "--block"])
    assert parsed_block.proxy_hostname == "127.0.0.1" and parsed_block.block is True

    proxy_calls: list[dict] = []
    monkeypatch.setattr(proxy.uvicorn, "run", lambda app_obj, **kwargs: proxy_calls.append({"app": app_obj, **kwargs}))
    proxy.run(
        USE_HTTPS=True,
        argv=[
            "--port",
            "8443",
            "--hostname",
            "127.0.0.1:8000",
            "--no-block",
            "--certfile",
            "cert.pem",
            "--keyfile",
            "key.pem",
        ],
    )
    assert len(proxy_calls) == 1
    assert proxy_calls[0]["port"] == 8443
    assert proxy_calls[0]["ssl_certfile"] == "cert.pem"
    assert proxy_calls[0]["ssl_keyfile"] == "key.pem"
    assert proxy_calls[0]["app"].state.pipeline.block_requests is False

    # USE_HTTPS=True without certfile/keyfile fails fast
    with pytest.raises(ValueError):
        proxy.run(USE_HTTPS=True, argv=["--port", "8443"])

    # Unpaired --certfile without --keyfile fails fast
    with pytest.raises(ValueError):
        proxy.run(argv=["--certfile", "cert.pem"])

    # Config-provided TLS (waf.yaml / AI_WAF_TLS_*) is honored even when USE_HTTPS=False
    tls_cfg = tmp_path / "tls_waf.yaml"
    tls_cfg.write_text(
        f"rules_dir: {REPO_ROOT / 'rules'}\ntls_certfile: {tmp_path / 'srv.crt'}\ntls_keyfile: {tmp_path / 'srv.key'}\n",
        encoding="utf-8",
    )
    proxy_calls.clear()
    proxy.run(USE_HTTPS=False, argv=["--config", str(tls_cfg)])
    assert len(proxy_calls) == 1
    assert proxy_calls[0]["ssl_certfile"] == str(tmp_path / "srv.crt")
    assert proxy_calls[0]["ssl_keyfile"] == str(tmp_path / "srv.key")

    # Verify custom_waf compatibility shim does not import torch
    assert hasattr(custom_waf, "SignatureInspector")
    assert hasattr(custom_waf, "ResponseLeakInspector")
    assert hasattr(custom_waf, "AIClassifierInspector")
    assert hasattr(custom_waf, "ModelManifest")
    assert "torch" not in sys.modules


@pytest.mark.anyio
async def test_reverse_proxy_deduplicates_case_variant_forwarded_headers():
    seen_headers: list[list[tuple[str, str]]] = []

    async def mock_upstream(request: httpx.Request) -> httpx.Response:
        seen_headers.append([(k.lower(), v) for k, v in request.headers.multi_items()])
        return httpx.Response(200, json={"ok": True})

    upstream_client = httpx.AsyncClient(
        transport=httpx.MockTransport(mock_upstream), base_url="http://upstream.local"
    )
    cfg = WAFConfig(
        block_requests=True,
        trust_proxy_headers=True,
        upstream_url="http://upstream.local",
        rules_dir=REPO_ROOT / "rules",
        block_template_path=REPO_ROOT / "page" / "error.html",
    )
    app = create_app(cfg, http_client=upstream_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("198.51.100.42", 43210)),
        base_url="http://waf.local",
    ) as client:
        r1 = await client.get(
            "/api/items",
            headers={
                "User-Agent": "Mozilla/5.0",
                "x-forwarded-for": "10.0.0.1, 10.0.0.2",
                "x-request-id": "req-abc-123",
            },
        )
        assert r1.status_code == 200

        r2 = await client.get(
            "/api/items",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        assert r2.status_code == 200

    assert len(seen_headers) == 2
    first_pairs = seen_headers[0]
    assert [v for k, v in first_pairs if k == "x-forwarded-for"] == ["10.0.0.1, 10.0.0.2, 198.51.100.42"]
    assert [v for k, v in first_pairs if k == "x-request-id"] == ["req-abc-123"]

    second_pairs = seen_headers[1]
    assert [v for k, v in second_pairs if k == "x-forwarded-for"] == ["198.51.100.42"]
    assert len([v for k, v in second_pairs if k == "x-request-id"]) == 1

    await upstream_client.aclose()


@pytest.mark.anyio
async def test_reverse_proxy_trust_proxy_headers_spoofing_and_forward_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    for sub in ("blacklist", "request/url", "request/agents", "request/body", "response/errors"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    (tmp_path / "whitelist.txt").write_text("", encoding="utf-8")
    (tmp_path / "blacklist" / "compromised-ips.txt").write_text("203.0.113.99\n", encoding="utf-8")

    monkeypatch.delenv("AI_WAF_TRUST_PROXY_HEADERS", raising=False)
    assert load_config(REPO_ROOT / "config" / "waf.yaml").trust_proxy_headers is False
    monkeypatch.setenv("AI_WAF_TRUST_PROXY_HEADERS", "true")
    assert load_config(REPO_ROOT / "config" / "waf.yaml").trust_proxy_headers is True
    monkeypatch.delenv("AI_WAF_TRUST_PROXY_HEADERS", raising=False)

    async def ok_upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    upstream_client = httpx.AsyncClient(
        transport=httpx.MockTransport(ok_upstream), base_url="http://upstream.local"
    )

    # 1. Direct reverse proxy (trust_proxy_headers=False): spoofed X-Forwarded-For / X-Real-IP cannot evade blacklist
    cfg_untrusted = WAFConfig(
        block_requests=True,
        trust_proxy_headers=False,
        upstream_url="http://upstream.local",
        rules_dir=tmp_path,
        block_template_path=REPO_ROOT / "page" / "error.html",
    )
    app_untrusted = create_app(cfg_untrusted, http_client=upstream_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_untrusted, client=("203.0.113.99", 50000)),
        base_url="http://waf.local",
    ) as bad_peer_client:
        spoofed = await bad_peer_client.get(
            "/ok",
            headers={
                "User-Agent": "Mozilla/5.0",
                "X-Forwarded-For": "127.0.0.1",
                "X-Real-IP": "127.0.0.1",
            },
        )
        assert spoofed.status_code == 403
        assert spoofed.headers["X-WAF-Rule-ID"] == "IP-BLACKLIST"

        # ForwardAuth (/inspect) still reads X-Forwarded-For even when trust_proxy_headers=False
        auth_clean = await bad_peer_client.get(
            "/inspect",
            headers={
                "User-Agent": "Mozilla/5.0",
                "X-Forwarded-Uri": "/ok",
                "X-Forwarded-For": "198.51.100.10",
            },
        )
        assert auth_clean.status_code == 200

    # 2. Behind trusted proxy (trust_proxy_headers=True): X-Forwarded-For / X-Real-IP determine client IP
    cfg_trusted = WAFConfig(
        block_requests=True,
        trust_proxy_headers=True,
        upstream_url="http://upstream.local",
        rules_dir=tmp_path,
        block_template_path=REPO_ROOT / "page" / "error.html",
    )
    app_trusted = create_app(cfg_trusted, http_client=upstream_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_trusted, client=("10.0.0.2", 50000)),
        base_url="http://waf.local",
    ) as trusted_proxy_client:
        blocked = await trusted_proxy_client.get(
            "/ok",
            headers={"User-Agent": "Mozilla/5.0", "X-Forwarded-For": "203.0.113.99, 10.0.0.2"},
        )
        assert blocked.status_code == 403
        assert blocked.headers["X-WAF-Rule-ID"] == "IP-BLACKLIST"

        allowed = await trusted_proxy_client.get(
            "/ok",
            headers={"User-Agent": "Mozilla/5.0", "X-Forwarded-For": "198.51.100.10"},
        )
        assert allowed.status_code == 200

    await upstream_client.aclose()


@pytest.mark.anyio
async def test_admin_loopback_vs_non_loopback_access_control():
    cfg_no_token = WAFConfig(
        block_requests=True,
        upstream_url="http://upstream.local",
        rules_dir=REPO_ROOT / "rules",
        block_template_path=REPO_ROOT / "page" / "error.html",
        admin_token=None,
    )
    app_no_token = create_app(cfg_no_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_no_token, client=("203.0.113.42", 12345)),
        base_url="http://waf.local",
    ) as remote_client:
        for method, path, kwargs in (
            ("GET", "/admin/blocking", {}),
            ("POST", "/admin/blocking", {"json": {"block_requests": False}}),
            ("POST", "/admin/reload", {}),
            ("GET", "/stats", {}),
        ):
            res = await remote_client.request(
                method,
                path,
                headers={"X-Forwarded-For": "127.0.0.1"},
                **kwargs,
            )
            assert res.status_code == 403, f"Expected 403 for {method} {path}, got {res.status_code}"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_no_token, client=("127.0.0.1", 12345)),
        base_url="http://waf.local",
    ) as local_client:
        assert (await local_client.get("/admin/blocking")).status_code == 200
        assert (await local_client.get("/stats")).status_code == 200
        assert (await local_client.post("/admin/reload")).status_code == 200

    cfg_with_token = WAFConfig(
        block_requests=True,
        upstream_url="http://upstream.local",
        rules_dir=REPO_ROOT / "rules",
        block_template_path=REPO_ROOT / "page" / "error.html",
        admin_token="remote-secret",
    )
    app_with_token = create_app(cfg_with_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_with_token, client=("203.0.113.42", 12345)),
        base_url="http://waf.local",
    ) as authed_remote:
        assert (await authed_remote.get("/admin/blocking")).status_code == 401
        assert (
            await authed_remote.get("/admin/blocking", headers={"X-Admin-Token": "remote-secret"})
        ).status_code == 200
        assert (
            await authed_remote.get("/stats", headers={"X-Admin-Token": "remote-secret"})
        ).status_code == 200
        assert (
            await authed_remote.post("/admin/reload", headers={"X-Admin-Token": "remote-secret"})
        ).status_code == 200


@pytest.mark.anyio
async def test_reverse_proxy_raw_path_xff_overwrite_body_bounds_and_disable_forward_auth(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("AI_WAF_ENABLE_FORWARD_AUTH", "false")
    monkeypatch.setenv("AI_WAF_MAX_BODY_BYTES", "64")
    monkeypatch.setenv("AI_WAF_MAX_RESPONSE_BYTES", "128")
    loaded = load_config(REPO_ROOT / "config" / "waf.yaml")
    assert loaded.enable_forward_auth is False
    assert loaded.max_body_bytes == 64
    assert loaded.max_response_bytes == 128
    monkeypatch.delenv("AI_WAF_ENABLE_FORWARD_AUTH", raising=False)
    monkeypatch.delenv("AI_WAF_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AI_WAF_MAX_RESPONSE_BYTES", raising=False)

    seen_requests: list[tuple[bytes, list[tuple[str, str]]]] = []

    async def mock_upstream(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.url.raw_path, [(k.lower(), v) for k, v in request.headers.multi_items()]))
        if request.url.path == "/huge-text":
            return httpx.Response(200, headers={"content-type": "text/plain"}, content=b"A" * 256)
        if request.url.path == "/binary-stream":
            return httpx.Response(200, headers={"content-type": "application/octet-stream"}, content=b"\x00\x01" * 200)
        return httpx.Response(200, json={"raw_path": request.url.raw_path.decode("latin-1")})

    upstream_client = httpx.AsyncClient(
        transport=httpx.MockTransport(mock_upstream), base_url="http://upstream.local"
    )
    cfg = WAFConfig(
        block_requests=True,
        trust_proxy_headers=False,
        enable_forward_auth=False,
        max_body_bytes=32,
        max_response_bytes=128,
        upstream_url="http://upstream.local",
        rules_dir=REPO_ROOT / "rules",
        block_template_path=REPO_ROOT / "page" / "error.html",
    )
    app = create_app(cfg, http_client=upstream_client)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("198.51.100.77", 54321)),
        base_url="http://waf.local",
    ) as client:
        # 1. Raw path %2F preserved to upstream + spoofed XFF overwritten when trust_proxy_headers=False
        r_raw = await client.get(
            "/items/a%2Fb?k=1%262",
            headers={
                "User-Agent": "Mozilla/5.0",
                "X-Forwarded-For": "10.0.0.1, 10.0.0.2",
                "X-Real-IP": "10.0.0.1",
            },
        )
        assert r_raw.status_code == 200
        assert r_raw.json()["raw_path"] == "/items/a%2Fb?k=1%262"
        assert seen_requests[0][0] == b"/items/a%2Fb?k=1%262"
        hdrs = seen_requests[0][1]
        assert [v for k, v in hdrs if k == "x-forwarded-for"] == ["198.51.100.77"]
        assert [v for k, v in hdrs if k == "x-real-ip"] == []

        # 2. enable_forward_auth=False disables /inspect oracle (proxies /inspect normally instead of reading X-Forwarded-Uri)
        r_inspect = await client.get(
            "/inspect",
            headers={"User-Agent": "Mozilla/5.0", "X-Forwarded-Uri": "/.env"},
        )
        assert r_inspect.status_code == 200
        assert r_inspect.json()["raw_path"] == "/inspect"

        # 3. max_body_bytes returns 413 Content Too Large (both declared Content-Length and chunked stream)
        r_too_big = await client.post(
            "/submit",
            content=b"x" * 64,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        assert r_too_big.status_code == 413

        async def _chunked_payload():
            yield b"x" * 20
            yield b"y" * 20

        r_chunked_big = await client.post(
            "/submit",
            content=_chunked_payload(),
            headers={"User-Agent": "Mozilla/5.0"},
        )
        assert r_chunked_big.status_code == 413

        # 4. max_response_bytes rejects oversized text response with 502 while streaming binary response through
        r_huge_text = await client.get("/huge-text", headers={"User-Agent": "Mozilla/5.0"})
        assert r_huge_text.status_code == 502

        r_bin_stream = await client.get("/binary-stream", headers={"User-Agent": "Mozilla/5.0"})
        assert r_bin_stream.status_code == 200
        assert len(r_bin_stream.content) == 400

    await upstream_client.aclose()
