"""Dual-mode FastAPI ASGI service supporting ForwardAuth and async reverse proxying."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hmac
import logging
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
import httpx
from pydantic import BaseModel, StrictBool

from ai_waf.core.context import Decision, RequestContext, ResponseContext
from ai_waf.core.normalizer import build_request_context
from ai_waf.core.pipeline import WAFPipeline
from ai_waf.inspectors.ai_classifier import AIClassifierInspector
from ai_waf.inspectors.ip_reputation import IPReputationInspector
from ai_waf.inspectors.response_leak import ResponseLeakInspector
from ai_waf.inspectors.signatures import SignatureInspector
from ai_waf.runtime.config import WAFConfig
from ai_waf.runtime.telemetry import (
    StructuredAuditLogger,
    WAFMetrics,
    render_block_page,
)

logger = logging.getLogger(__name__)

_PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_REQUEST_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_RESPONSE_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }
)
_TEXT_MEDIA_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/xhtml+xml",
    }
)


class BlockingTogglePayload(BaseModel):
    """JSON body payload for POST /admin/blocking."""

    block_requests: StrictBool


def build_pipeline(config: WAFConfig) -> WAFPipeline:
    """Construct the request and response inspection pipeline from WAFConfig."""
    request_inspectors = []
    response_inspectors = []

    if config.enable_ip_reputation:
        request_inspectors.append(
            IPReputationInspector(
                blacklist_path=config.rules_dir / "blacklist" / "compromised-ips.txt",
                whitelist_path=config.rules_dir / "whitelist.txt",
                enforce_whitelist=config.enforce_whitelist,
            )
        )

    if config.enable_signatures:
        request_inspectors.append(
            SignatureInspector(
                url_dir=config.rules_dir / "request" / "url",
                agents_dir=config.rules_dir / "request" / "agents",
                body_dir=config.rules_dir / "request" / "body",
                require_user_agent=config.require_user_agent,
            )
        )

    if config.enable_ai:
        if config.model_dir is None:
            raise ValueError("enable_ai=True requires model_dir to be configured")
        request_inspectors.append(
            AIClassifierInspector.from_directory(
                config.model_dir,
                cache_size=config.ai_cache_size,
            )
        )

    if config.enable_response_leak:
        response_inspectors.append(
            ResponseLeakInspector(errors_dir=config.rules_dir / "response" / "errors")
        )

    return WAFPipeline(
        request_inspectors=request_inspectors,
        response_inspectors=response_inspectors,
        block_requests=config.block_requests,
    )


def _extract_client_ip(request: Request, trust_proxy_headers: bool = False) -> str:
    if trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                return first
        real_ip = request.headers.get("x-real-ip")
        if real_ip and real_ip.strip():
            return real_ip.strip()
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def _require_admin_token(request: Request, config: WAFConfig) -> None:
    if not config.admin_token:
        return
    provided = request.headers.get("x-admin-token", "")
    if not provided or not hmac.compare_digest(provided, config.admin_token):
        raise HTTPException(status_code=401, detail="Unauthorized")


def _wants_json_response(request: Request) -> bool:
    accept = request.headers.get("accept", "").lower()
    return "application/json" in accept and "text/html" not in accept


def _is_text_like_response(headers: Mapping[str, str]) -> bool:
    content_type = headers.get("content-type", "")
    if not content_type.strip():
        return True
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type:
        return True
    return (
        media_type.startswith("text/")
        or media_type in _TEXT_MEDIA_TYPES
        or media_type.endswith(("+json", "+xml"))
    )


def _first_logged_rule_id(decision: Decision, trace: list[Decision]) -> str | None:
    if decision.rule_id:
        return decision.rule_id
    for item in trace:
        if item.action == "log_only" and item.rule_id:
            return item.rule_id
    return None


def _build_block_response(
    request: Request,
    config: WAFConfig,
    ctx: RequestContext,
    decision: Decision,
    audit_logger: StructuredAuditLogger,
) -> Response:
    rule_id = decision.rule_id or "BLOCKED"
    headers = {
        "X-WAF-Rule-ID": rule_id,
        "X-Request-ID": ctx.request_id,
    }
    if _wants_json_response(request):
        return JSONResponse(
            status_code=403,
            content={
                "allowed": False,
                "action": decision.action,
                "stage": decision.stage,
                "rule_id": rule_id,
                "reason": decision.reason,
                "request_id": ctx.request_id,
            },
            headers=headers,
        )

    details = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": ctx.request_id,
        "client_ip": ctx.client_ip,
        "method": ctx.method,
        "request_uri": ctx.normalized_path,
        "rule_id": rule_id,
        "stage": decision.stage,
        "reason": decision.reason,
        "waf_version": "AI-WAF/0.1.0",
        "request_headers": audit_logger.redact_headers(ctx.headers),
    }
    html_body = render_block_page(config.block_template_path, details)
    return HTMLResponse(content=html_body, status_code=403, headers=headers)


def create_app(
    config: WAFConfig,
    pipeline: WAFPipeline | None = None,
    http_client: httpx.AsyncClient | None = None,
    metrics: WAFMetrics | None = None,
    audit_logger: StructuredAuditLogger | None = None,
) -> FastAPI:
    """Create the FastAPI ASGI service exposing ForwardAuth, proxy, admin, and telemetry routes."""
    active_pipeline = pipeline if pipeline is not None else build_pipeline(config)
    active_metrics = metrics if metrics is not None else WAFMetrics()
    active_audit = audit_logger if audit_logger is not None else StructuredAuditLogger()
    owns_client = http_client is None
    active_client = (
        http_client
        if http_client is not None
        else httpx.AsyncClient(
            base_url=config.upstream_url,
            verify=config.upstream_verify_tls,
            timeout=config.upstream_timeout_s,
            follow_redirects=False,
        )
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if owns_client:
                await active_client.aclose()

    app = FastAPI(title="AI-WAF Runtime", version="0.1.0", lifespan=lifespan)
    app.state.config = config
    app.state.pipeline = active_pipeline
    app.state.metrics = active_metrics
    app.state.audit_logger = active_audit

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "block_requests": active_pipeline.block_requests}

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        return {
            "status": "ready",
            "block_requests": active_pipeline.block_requests,
            "inspectors": [insp.name for insp in active_pipeline.request_inspectors],
        }

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        return Response(
            content=active_metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/stats")
    async def stats() -> JSONResponse:
        return JSONResponse(content=active_metrics.snapshot())

    @app.get("/admin/blocking")
    async def get_blocking(request: Request) -> dict[str, bool]:
        _require_admin_token(request, config)
        return {"block_requests": active_pipeline.block_requests}

    @app.post("/admin/blocking")
    async def set_blocking(request: Request, payload: BlockingTogglePayload) -> dict[str, bool]:
        _require_admin_token(request, config)
        active_pipeline.block_requests = bool(payload.block_requests)
        config.block_requests = active_pipeline.block_requests
        logger.info("Updated block_requests=%s via /admin/blocking", active_pipeline.block_requests)
        return {"block_requests": active_pipeline.block_requests}

    @app.post("/admin/reload")
    async def reload_rules(request: Request) -> dict[str, Any]:
        _require_admin_token(request, config)
        reloaded: list[str] = []
        for inspector in (*active_pipeline.request_inspectors, *active_pipeline.response_inspectors):
            reload_fn = getattr(inspector, "reload", None)
            if callable(reload_fn):
                reload_fn()
                reloaded.append(inspector.name)
        return {
            "status": "reloaded",
            "inspectors": reloaded,
            "block_requests": active_pipeline.block_requests,
        }

    async def inspect_forward_auth(request: Request) -> Response:
        raw_body = await request.body()
        forwarded_method = request.headers.get("x-forwarded-method") or request.method
        forwarded_uri = request.headers.get("x-forwarded-uri") or "/"
        ctx = build_request_context(
            method=forwarded_method,
            raw_path=forwarded_uri,
            headers=dict(request.headers),
            raw_body=raw_body,
            client_ip=_extract_client_ip(request, trust_proxy_headers=True),
            request_id=request.headers.get("x-request-id"),
        )
        started = time.perf_counter()
        decision, trace = active_pipeline.evaluate_request(ctx)
        elapsed_s = time.perf_counter() - started
        active_metrics.record(ctx.method, decision, trace=trace, total_latency_s=elapsed_s)
        active_audit.log_decision(ctx, decision, trace=trace, target="forward_auth")

        if not decision.allowed:
            return _build_block_response(request, config, ctx, decision, active_audit)

        headers = {"X-Request-ID": ctx.request_id}
        if decision.action == "log_only":
            logged_rule = _first_logged_rule_id(decision, trace)
            if logged_rule:
                headers["X-WAF-Logged-Rule-ID"] = logged_rule

        return JSONResponse(
            status_code=200,
            content={"allowed": True, "action": decision.action},
            headers=headers,
        )

    app.add_api_route("/inspect", inspect_forward_auth, methods=_PROXY_METHODS)

    async def reverse_proxy(request: Request, full_path: str = "") -> Response:
        raw_body = await request.body()
        raw_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        client_ip = _extract_client_ip(
            request, trust_proxy_headers=config.trust_proxy_headers
        )
        ctx = build_request_context(
            method=request.method,
            raw_path=raw_path,
            headers=dict(request.headers),
            raw_body=raw_body,
            client_ip=client_ip,
            request_id=request.headers.get("x-request-id"),
        )

        t_req = time.perf_counter()
        req_decision, req_trace = active_pipeline.evaluate_request(ctx)
        req_elapsed_s = time.perf_counter() - t_req
        active_audit.log_decision(ctx, req_decision, trace=req_trace, target="request")

        if not req_decision.allowed:
            active_metrics.record(
                ctx.method, req_decision, trace=req_trace, total_latency_s=req_elapsed_s
            )
            return _build_block_response(request, config, ctx, req_decision, active_audit)

        target_path = request.url.path or ("/" + full_path.lstrip("/"))
        query_suffix = f"?{request.url.query}" if request.url.query else ""
        upstream_target = f"{config.upstream_url.rstrip('/')}{target_path}{query_suffix}"
        forward_headers = httpx.Headers(
            [
                (k_str, v_bytes.decode("latin-1"))
                for k_bytes, v_bytes in request.headers.raw
                if (k_str := k_bytes.decode("latin-1")).lower() not in _REQUEST_HOP_HEADERS
            ]
        )
        forward_headers["X-Request-ID"] = ctx.request_id
        if "x-forwarded-for" not in forward_headers:
            forward_headers["X-Forwarded-For"] = client_ip

        try:
            body_arg = (
                raw_body
                if (raw_body or request.method.upper() not in {"GET", "HEAD"})
                else None
            )
            upstream_resp = await active_client.request(
                method=request.method,
                url=upstream_target,
                headers=forward_headers,
                content=body_arg,
            )
        except httpx.HTTPError as exc:
            logger.warning("Upstream request failed for %s: %s", upstream_target, exc)
            active_metrics.record(
                ctx.method, req_decision, trace=req_trace, total_latency_s=req_elapsed_s
            )
            return JSONResponse(
                status_code=502,
                content={"detail": "Bad Gateway", "request_id": ctx.request_id},
                headers={"X-Request-ID": ctx.request_id},
            )

        resp_headers_dict = dict(upstream_resp.headers)
        body_text = (
            upstream_resp.content.decode("utf-8", errors="replace")
            if upstream_resp.content and _is_text_like_response(resp_headers_dict)
            else ""
        )
        resp_ctx = ResponseContext(
            request_id=ctx.request_id,
            status_code=upstream_resp.status_code,
            headers=resp_headers_dict,
            body_text=body_text,
        )
        t_resp = time.perf_counter()
        resp_decision, resp_trace = active_pipeline.evaluate_response(resp_ctx)
        resp_elapsed_s = time.perf_counter() - t_resp

        if resp_decision.action != "allow":
            active_audit.log_decision(
                ctx,
                resp_decision,
                trace=resp_trace,
                status_code=upstream_resp.status_code,
                target="response",
            )

        combined_trace = [*req_trace, *resp_trace]
        final_decision = (
            resp_decision
            if (not resp_decision.allowed or req_decision.action == "allow")
            else req_decision
        )
        active_metrics.record(
            ctx.method,
            final_decision,
            trace=combined_trace,
            total_latency_s=req_elapsed_s + resp_elapsed_s,
        )

        if not resp_decision.allowed:
            return _build_block_response(request, config, ctx, resp_decision, active_audit)

        response = Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
        )
        for key, value in upstream_resp.headers.multi_items():
            if key.lower() not in _RESPONSE_HOP_HEADERS:
                response.headers.append(key, value)
        response.headers["X-Request-ID"] = ctx.request_id
        logged_rule = _first_logged_rule_id(final_decision, combined_trace)
        if final_decision.action == "log_only" and logged_rule:
            response.headers["X-WAF-Logged-Rule-ID"] = logged_rule

        return response

    app.add_api_route("/{full_path:path}", reverse_proxy, methods=_PROXY_METHODS)
    return app
