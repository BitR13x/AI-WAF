from pathlib import Path

from ai_waf.core.context import ResponseContext
from ai_waf.core.normalizer import build_request_context
from ai_waf.core.pipeline import WAFPipeline
from ai_waf.inspectors.ip_reputation import IPReputationInspector
from ai_waf.inspectors.response_leak import ResponseLeakInspector
from ai_waf.inspectors.signatures import SignatureInspector, SignatureRuleSet


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_ip_reputation_whitelist_and_cidr_blacklist(tmp_path: Path):
    bl = tmp_path / "bl.txt"
    wl = tmp_path / "wl.txt"
    bl.write_text("# comment\r\n203.0.113.0/24\r\n198.51.100.9", encoding="utf-8")
    wl.write_text("203.0.113.5", encoding="utf-8")  # no trailing newline

    insp = IPReputationInspector(blacklist_path=bl, whitelist_path=wl, enforce_whitelist=False)
    assert insp.name == "ip_reputation"

    allowed = insp.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.5"))
    assert allowed.allowed is True and allowed.stage == "ip_reputation"

    blocked = insp.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.42"))
    assert blocked.allowed is False and blocked.rule_id == "IP-BLACKLIST" and blocked.stage == "ip_reputation"

    exact_blocked = insp.inspect_request(build_request_context("GET", "/", {}, client_ip="198.51.100.9"))
    assert exact_blocked.allowed is False and exact_blocked.rule_id == "IP-BLACKLIST"

    strict_wl = IPReputationInspector(whitelist_path=wl, enforce_whitelist=True)
    assert strict_wl.inspect_request(build_request_context("GET", "/", {}, client_ip="203.0.113.5")).allowed is True
    not_wl = strict_wl.inspect_request(build_request_context("GET", "/", {}, client_ip="1.1.1.1"))
    assert not_wl.allowed is False and not_wl.rule_id == "IP-NOT-WHITELISTED" and not_wl.stage == "ip_reputation"


def test_ip_reputation_reload_ipv6_and_invalid_ip(tmp_path: Path):
    bl = tmp_path / "bl.txt"
    wl = tmp_path / "wl.txt"
    bl.write_text("2001:db8::/32\n", encoding="utf-8")
    wl.write_text("", encoding="utf-8")

    insp = IPReputationInspector(blacklist_path=bl, whitelist_path=wl, enforce_whitelist=False)
    assert insp.inspect_request(build_request_context("GET", "/", {}, client_ip="2001:db8::1")).rule_id == "IP-BLACKLIST"
    assert insp.inspect_request(build_request_context("GET", "/", {}, client_ip="not-an-ip")).allowed is True

    wl.write_text("2001:db8::1\n", encoding="utf-8")
    insp.reload()
    assert insp.inspect_request(build_request_context("GET", "/", {}, client_ip="2001:db8::1")).allowed is True

    strict = IPReputationInspector(whitelist_path=wl, enforce_whitelist=True)
    assert strict.inspect_request(build_request_context("GET", "/", {}, client_ip="not-an-ip")).rule_id == "IP-NOT-WHITELISTED"


def test_ip_reputation_ipv4_mapped_ipv6_matches_ipv4_blacklist_and_whitelist(tmp_path: Path):
    bl = tmp_path / "bl.txt"
    wl = tmp_path / "wl.txt"
    bl.write_text("203.0.113.0/24\n198.51.100.9\n", encoding="utf-8")
    wl.write_text("203.0.113.5\n", encoding="utf-8")

    insp = IPReputationInspector(blacklist_path=bl, whitelist_path=wl, enforce_whitelist=False)
    blocked_cidr = insp.inspect_request(
        build_request_context("GET", "/", {}, client_ip="::ffff:203.0.113.42")
    )
    assert blocked_cidr.allowed is False and blocked_cidr.rule_id == "IP-BLACKLIST"

    blocked_exact = insp.inspect_request(
        build_request_context("GET", "/", {}, client_ip="::ffff:198.51.100.9")
    )
    assert blocked_exact.allowed is False and blocked_exact.rule_id == "IP-BLACKLIST"

    allowed_wl = insp.inspect_request(
        build_request_context("GET", "/", {}, client_ip="::ffff:203.0.113.5")
    )
    assert allowed_wl.allowed is True

    strict_wl = IPReputationInspector(whitelist_path=wl, enforce_whitelist=True)
    assert (
        strict_wl.inspect_request(
            build_request_context("GET", "/", {}, client_ip="::ffff:203.0.113.5")
        ).allowed
        is True
    )
    assert (
        strict_wl.inspect_request(
            build_request_context("GET", "/", {}, client_ip="::ffff:203.0.113.42")
        ).rule_id
        == "IP-NOT-WHITELISTED"
    )


def test_signatures_block_null_byte_and_invalid_utf8_post_body(tmp_path: Path):
    for sub in ("url", "agents", "body"):
        (tmp_path / sub).mkdir()
    (tmp_path / "body" / "php.data").write_text("shell_exec\n", encoding="utf-8")

    sig = SignatureInspector(tmp_path / "url", tmp_path / "agents", tmp_path / "body")
    for ct in ("application/x-www-form-urlencoded", "application/json", ""):
        headers = {"User-Agent": "Mozilla/5.0"}
        if ct:
            headers["Content-Type"] = ct
        ctx = build_request_context(
            "POST",
            "/submit",
            headers,
            raw_body=b"cmd=shell_exec('id')\x00\xff",
        )
        assert ctx.is_binary_body is False
        res = sig.inspect_request(ctx)
        assert res.allowed is False and res.rule_id == "SIG-BODY"


def test_signatures_crlf_missing_newline_and_case_insensitive(tmp_path: Path):
    for sub in ("url", "agents", "body", "errors"):
        (tmp_path / sub).mkdir()
    (tmp_path / "url" / "restricted.data").write_bytes(b"##! header\r\n.env")  # CRLF + no final newline
    (tmp_path / "agents" / "bots.data").write_text("sqlmap\n", encoding="utf-8")
    (tmp_path / "body" / "php.data").write_text("shell_exec\n", encoding="utf-8")
    (tmp_path / "errors" / "sql.data").write_text("You have an error in your SQL syntax", encoding="utf-8")

    sig = SignatureInspector(tmp_path / "url", tmp_path / "agents", tmp_path / "body")
    assert sig.name == "signatures"
    url_hit = sig.inspect_request(build_request_context("GET", "/%2eENV", {"User-Agent": "Mozilla"}))
    assert url_hit.rule_id == "SIG-URL" and url_hit.stage == "signatures"

    agent_hit = sig.inspect_request(build_request_context("GET", "/ok", {"User-Agent": "SqlMap/1.8"}))
    assert agent_hit.rule_id == "SIG-AGENT" and agent_hit.stage == "signatures"

    missing_ua = sig.inspect_request(build_request_context("GET", "/ok", {}))
    assert missing_ua.rule_id == "SIG-AGENT-MISSING" and missing_ua.stage == "signatures"

    body_hit = sig.inspect_request(build_request_context("POST", "/api", {"User-Agent": "Mozilla"}, b"x=SHELL_EXEC('id')"))
    assert body_hit.rule_id == "SIG-BODY" and body_hit.stage == "signatures"

    leak = ResponseLeakInspector(tmp_path / "errors")
    assert leak.name == "response_leak"
    leak_hit = leak.inspect_response(ResponseContext("r1", 500, {"Content-Type": "text/html"}, "You have an error in your SQL syntax"))
    assert leak_hit.rule_id == "SIG-RESPONSE-LEAK" and leak_hit.stage == "response_leak"
    assert leak.inspect_response(ResponseContext("r2", 200, {"Content-Type": "image/png"}, "You have an error in your SQL syntax")).allowed is True


def test_signature_header_case_binary_body_skip_and_reload(tmp_path: Path):
    for sub in ("url", "agents", "body"):
        (tmp_path / sub).mkdir()
    (tmp_path / "url" / "u.data").write_text("/admin-secret\n", encoding="utf-8")
    (tmp_path / "agents" / "a.data").write_text("nikto\n", encoding="utf-8")
    (tmp_path / "body" / "b.data").write_text("system(\n", encoding="utf-8")

    sig = SignatureInspector(tmp_path / "url", tmp_path / "agents", tmp_path / "body")
    assert sig.inspect_request(build_request_context("GET", "/ok", {"user-agent": "Nikto/2.1"})).rule_id == "SIG-AGENT"
    assert sig.inspect_request(build_request_context("GET", "/ok", {"USER-AGENT": "   "})).rule_id == "SIG-AGENT-MISSING"

    optional_ua = SignatureInspector(tmp_path / "url", tmp_path / "agents", tmp_path / "body", require_user_agent=False)
    assert optional_ua.inspect_request(build_request_context("GET", "/ok", {})).allowed is True

    binary_ctx = build_request_context(
        "POST",
        "/upload",
        {"user-agent": "Mozilla/5.0", "content-type": "application/octet-stream"},
        raw_body=b"system('id')\x00\xff",
    )
    assert binary_ctx.is_binary_body is True
    assert sig.inspect_request(binary_ctx).allowed is True

    (tmp_path / "url" / "u2.data").write_text("/newly-added", encoding="utf-8")
    sig.reload()
    assert sig.inspect_request(build_request_context("GET", "/newly-added", {"user-agent": "Mozilla/5.0"})).rule_id == "SIG-URL"

    empty_ruleset = SignatureRuleSet.load_directory(tmp_path / "missing")
    assert empty_ruleset.match("anything") is None


def test_response_leak_content_type_filtering(tmp_path: Path):
    errors = tmp_path / "errors"
    errors.mkdir()
    (errors / "err.data").write_text("SQLiteException", encoding="utf-8")

    leak = ResponseLeakInspector(errors)

    for ct in (
        "text/plain",
        "text/html; charset=utf-8",
        "application/json",
        "application/json; charset=utf-8",
        "application/xml",
        "application/javascript",
    ):
        res = leak.inspect_response(ResponseContext("r", 500, {"content-type": ct}, "Crash: SQLiteException"))
        assert res.allowed is False and res.rule_id == "SIG-RESPONSE-LEAK", ct

    missing_ct = leak.inspect_response(ResponseContext("r", 500, {}, "Crash: SQLiteException"))
    assert missing_ct.allowed is False and missing_ct.rule_id == "SIG-RESPONSE-LEAK"

    for ct in (
        "image/png",
        "audio/mpeg",
        "video/mp4",
        "application/octet-stream",
        "application/pdf",
    ):
        res = leak.inspect_response(ResponseContext("r", 200, {"CONTENT-TYPE": ct}, "Crash: SQLiteException"))
        assert res.allowed is True, ct


def test_real_rules_directory_end_to_end():
    rules_dir = REPO_ROOT / "rules"
    assert not (rules_dir / "response" / "errors" / "iis-errors copy.data").exists()

    for rule_file in sorted(rules_dir.rglob("*")):
        if rule_file.is_file():
            raw = rule_file.read_bytes()
            assert b"\r\n" not in raw, f"CRLF found in {rule_file}"
            raw.decode("utf-8")

    ip_insp = IPReputationInspector(
        blacklist_path=rules_dir / "blacklist" / "compromised-ips.txt",
        whitelist_path=rules_dir / "whitelist.txt",
        enforce_whitelist=False,
    )
    sig_insp = SignatureInspector(
        url_dir=rules_dir / "request" / "url",
        agents_dir=rules_dir / "request" / "agents",
        body_dir=rules_dir / "request" / "body",
    )
    leak_insp = ResponseLeakInspector(errors_dir=rules_dir / "response" / "errors")
    pipeline = WAFPipeline([ip_insp, sig_insp], [leak_insp])

    assert ip_insp.inspect_request(build_request_context("GET", "/", {}, client_ip="101.36.109.45")).rule_id == "IP-BLACKLIST"
    assert ip_insp.inspect_request(build_request_context("GET", "/", {}, client_ip="192.168.0.110")).allowed is True

    d_ok, _ = pipeline.evaluate_request(
        build_request_context("GET", "/index.html", {"User-Agent": "Mozilla/5.0"}, client_ip="192.168.0.110")
    )
    assert d_ok.allowed is True

    d_url, _ = pipeline.evaluate_request(
        build_request_context("GET", "/.env", {"User-Agent": "Mozilla/5.0"}, client_ip="127.0.0.1")
    )
    assert d_url.allowed is False and d_url.rule_id == "SIG-URL"

    d_agent, _ = pipeline.evaluate_request(
        build_request_context("GET", "/index.html", {"user-agent": "DirBuster-1.0"}, client_ip="127.0.0.1")
    )
    assert d_agent.allowed is False and d_agent.rule_id == "SIG-AGENT"

    d_body, _ = pipeline.evaluate_request(
        build_request_context("POST", "/submit", {"User-Agent": "Mozilla/5.0"}, b"cmd=shell_exec('ls')", client_ip="127.0.0.1")
    )
    assert d_body.allowed is False and d_body.rule_id == "SIG-BODY"

    r_ok, _ = pipeline.evaluate_response(ResponseContext("r1", 200, {"Content-Type": "text/html"}, "<h1>Hello</h1>"))
    assert r_ok.allowed is True

    r_leak, _ = pipeline.evaluate_response(
        ResponseContext("r2", 500, {"content-type": "application/json"}, '{"error": "SQLiteException at line 1"}')
    )
    assert r_leak.allowed is False and r_leak.rule_id == "SIG-RESPONSE-LEAK"
