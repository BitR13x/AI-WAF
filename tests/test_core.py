from ai_waf.core.context import Decision, RequestContext, ResponseContext
from ai_waf.core.normalizer import build_request_context, format_classifier_input, normalize_text
from ai_waf.core.pipeline import WAFPipeline


def test_normalize_double_encoded_and_null_bytes():
    raw = "/%252e%252e%252fetc%252fpasswd%00?q=%26lt%3BScRiPt%26gt%3B"
    norm = normalize_text(raw)
    assert "../etc/passwd" in norm
    assert "\x00" not in norm
    assert "<script>" in norm.lower()


def test_normalize_empty_and_multipass_url_decoding():
    assert normalize_text("") == ""
    triple_encoded = "/%25252e%25252e/secret"
    assert normalize_text(triple_encoded, max_url_passes=1) == "/%252e%252e/secret"
    assert normalize_text(triple_encoded, max_url_passes=2) == "/%2e%2e/secret"
    assert normalize_text(triple_encoded, max_url_passes=3) == "/../secret"


def test_binary_body_detection_does_not_raise():
    ctx = build_request_context(
        method="POST",
        raw_path="/upload",
        headers={"Content-Type": "multipart/form-data; boundary=abc"},
        raw_body=b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\xff\xfe",
    )
    assert ctx.is_binary_body is True
    assert format_classifier_input(ctx).startswith("[METHOD] POST [URI] /upload [BODY] ")


def test_null_bytes_and_invalid_utf8_in_text_or_form_body_are_normalized():
    for headers in (
        {"Content-Type": "application/x-www-form-urlencoded"},
        {"Content-Type": "application/json"},
        {},
    ):
        ctx = build_request_context(
            method="POST",
            raw_path="/submit",
            headers=headers,
            raw_body=b"cmd=shell_exec('id')\x00\xff",
        )
        assert ctx.is_binary_body is False, headers
        assert "\x00" not in ctx.normalized_body
        assert "shell_exec('id')" in ctx.normalized_body

    image_ctx = build_request_context(
        method="POST",
        raw_path="/upload",
        headers={"Content-Type": "image/png"},
        raw_body=b"cmd=shell_exec('id')",
    )
    assert image_ctx.is_binary_body is True
    assert image_ctx.normalized_body == ""


def test_pipeline_populates_nonzero_stage_latency_when_unset():
    class ZeroLatencyAllow:
        name = "zero_allow"

        def inspect_request(self, ctx: RequestContext) -> Decision:
            return Decision(allowed=True, action="allow", stage=self.name)

    class ExplicitLatencyAllow:
        name = "explicit_allow"

        def inspect_request(self, ctx: RequestContext) -> Decision:
            return Decision(allowed=True, action="allow", stage=self.name, latency_ms=12.5)

    pipe = WAFPipeline([ZeroLatencyAllow(), ExplicitLatencyAllow()])
    decision, trace = pipe.evaluate_request(build_request_context("GET", "/test", {}))
    assert decision.allowed is True
    assert trace[0].latency_ms > 0.0
    assert trace[1].latency_ms == 12.5


def test_empty_path_and_body_context():
    ctx = build_request_context(
        method="get",
        raw_path="",
        headers={},
        raw_body=b"",
    )
    assert ctx.normalized_path == ""
    assert ctx.normalized_body == ""
    assert ctx.is_binary_body is False
    assert format_classifier_input(ctx) == "[METHOD] GET [URI]  [BODY] "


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

    r_block, r_block_trace = pipe.evaluate_response(
        ResponseContext("r1", 500, {"content-type": "text/html"}, "SQL error")
    )
    assert r_block.allowed is False and r_block.action == "block" and len(r_block_trace) == 1

    pipe.block_requests = False
    d_pass, shadow_trace = pipe.evaluate_request(ctx)
    assert d_pass.allowed is True and d_pass.action == "log_only"
    assert shadow_trace[0].rule_id == "SIG-URL" and shadow_trace[0].action == "log_only"

    r_pass, r_trace = pipe.evaluate_response(
        ResponseContext("r1", 500, {"content-type": "text/html"}, "SQL error")
    )
    assert r_pass.allowed is True and r_pass.action == "log_only" and r_trace[0].rule_id == "SIG-RESPONSE-LEAK"


def test_pipeline_detect_only_mode_runs_all_inspectors():
    calls: list[str] = []

    class FirstDeny:
        name = "first"

        def inspect_request(self, ctx: RequestContext) -> Decision:
            calls.append("first")
            return Decision(allowed=False, action="block", stage="sig", rule_id="RULE-1", reason="first hit")

    class SecondDeny:
        name = "second"

        def inspect_request(self, ctx: RequestContext) -> Decision:
            calls.append("second")
            return Decision(allowed=False, action="block", stage="ai", predicted_label="sqli", confidence=0.98)

    pipe = WAFPipeline([FirstDeny(), SecondDeny()], mode="detect_only")
    assert pipe.block_requests is False

    ctx = build_request_context("GET", "/?id=1", {"User-Agent": "Mozilla/5.0"})
    decision, trace = pipe.evaluate_request(ctx)
    assert calls == ["first", "second"]
    assert decision.allowed is True
    assert decision.action == "log_only"
    assert decision.stage == "sig"
    assert decision.rule_id == "RULE-1"
    assert len(trace) == 2
    assert all(item.action == "log_only" for item in trace)


def test_pipeline_allow_when_all_inspectors_pass():
    class AllowInspector:
        name = "allow"

        def inspect_request(self, ctx: RequestContext) -> Decision:
            return Decision(allowed=True, action="allow", stage="allow")

        def inspect_response(self, ctx: ResponseContext) -> Decision:
            return Decision(allowed=True, action="allow", stage="allow")

    pipe = WAFPipeline([AllowInspector()], [AllowInspector()], mode="detect_only")
    ctx = build_request_context("GET", "/health", {})
    req_decision, req_trace = pipe.evaluate_request(ctx)
    resp_decision, resp_trace = pipe.evaluate_response(ResponseContext(ctx.request_id, 200, {}, "ok"))

    assert req_decision.allowed is True and req_decision.action == "allow" and len(req_trace) == 1
    assert resp_decision.allowed is True and resp_decision.action == "allow" and len(resp_trace) == 1
