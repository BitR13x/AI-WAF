"""Tests for ai_waf.runtime.logging_config."""

from __future__ import annotations

import importlib
import io
import json
import logging
import sys
from pathlib import Path

import pytest

import ai_waf.runtime.logging_config as lc


def _fresh_module():
    """Reload the module so _configured resets between tests."""
    importlib.reload(lc)
    return lc


# ---------------------------------------------------------------------------
# _JSONFormatter
# ---------------------------------------------------------------------------

def test_json_formatter_basic_fields():
    mod = _fresh_module()
    formatter = mod._JSONFormatter()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.WARNING,
        pathname="", lineno=0, msg="hello %s", args=("world",),
        exc_info=None,
    )
    record.request_id = ""  # filter normally sets this
    output = formatter.format(record)
    data = json.loads(output)
    assert data["level"] == "WARNING"
    assert data["logger"] == "ai_waf.test"
    assert data["msg"] == "hello world"
    assert "ts" in data
    assert "request_id" not in data  # omitted when empty


def test_json_formatter_includes_request_id():
    mod = _fresh_module()
    formatter = mod._JSONFormatter()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.INFO,
        pathname="", lineno=0, msg="req", args=(),
        exc_info=None,
    )
    record.request_id = "abc-123"
    output = formatter.format(record)
    data = json.loads(output)
    assert data["request_id"] == "abc-123"


def test_json_formatter_extra_fields():
    mod = _fresh_module()
    formatter = mod._JSONFormatter()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.INFO,
        pathname="", lineno=0, msg="startup", args=(),
        exc_info=None,
    )
    record.request_id = ""
    record.block_requests = True  # type: ignore[attr-defined]
    record.port = 9999             # type: ignore[attr-defined]
    output = formatter.format(record)
    data = json.loads(output)
    assert data["block_requests"] is True
    assert data["port"] == 9999


def test_json_formatter_exc_info():
    mod = _fresh_module()
    formatter = mod._JSONFormatter()
    try:
        raise ValueError("boom")
    except ValueError:
        exc_info = sys.exc_info()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.ERROR,
        pathname="", lineno=0, msg="error", args=(),
        exc_info=exc_info,
    )
    record.request_id = ""
    output = formatter.format(record)
    data = json.loads(output)
    assert "exc" in data
    assert "ValueError" in data["exc"]


# ---------------------------------------------------------------------------
# _TextFormatter
# ---------------------------------------------------------------------------

def test_text_formatter_no_request_id():
    mod = _fresh_module()
    formatter = mod._TextFormatter()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.INFO,
        pathname="", lineno=0, msg="plain message", args=(),
        exc_info=None,
    )
    record.request_id = ""
    output = formatter.format(record)
    assert "plain message" in output
    assert "INFO" in output
    # No bracket-enclosed empty string
    assert "[ai_waf.test]  " not in output


def test_text_formatter_with_request_id():
    mod = _fresh_module()
    formatter = mod._TextFormatter()
    record = logging.LogRecord(
        name="ai_waf.test", level=logging.INFO,
        pathname="", lineno=0, msg="traced", args=(),
        exc_info=None,
    )
    record.request_id = "req-xyz"
    output = formatter.format(record)
    assert "req-xyz" in output
    assert "traced" in output


# ---------------------------------------------------------------------------
# _RequestIdFilter
# ---------------------------------------------------------------------------

def test_request_id_filter_injects_context():
    mod = _fresh_module()
    token = mod.set_request_id("test-id-999")
    try:
        f = mod._RequestIdFilter()
        record = logging.LogRecord(
            name="x", level=logging.INFO,
            pathname="", lineno=0, msg="m", args=(), exc_info=None,
        )
        f.filter(record)
        assert record.request_id == "test-id-999"  # type: ignore[attr-defined]
    finally:
        mod.reset_request_id(token)


def test_request_id_filter_empty_when_unset():
    mod = _fresh_module()
    f = mod._RequestIdFilter()
    record = logging.LogRecord(
        name="x", level=logging.INFO,
        pathname="", lineno=0, msg="m", args=(), exc_info=None,
    )
    f.filter(record)
    assert record.request_id == ""  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# set / get / reset request_id
# ---------------------------------------------------------------------------

def test_request_id_context_isolation():
    mod = _fresh_module()
    assert mod.get_request_id() == ""
    token = mod.set_request_id("isolated")
    assert mod.get_request_id() == "isolated"
    mod.reset_request_id(token)
    assert mod.get_request_id() == ""


# ---------------------------------------------------------------------------
# configure_logging
# ---------------------------------------------------------------------------

def test_configure_logging_text_to_stdout():
    mod = _fresh_module()
    mod.configure_logging(level="DEBUG", fmt="text")
    root = logging.getLogger("ai_waf")
    assert root.level == logging.DEBUG
    assert any(isinstance(h, logging.StreamHandler) for h in root.handlers)
    assert not root.propagate


def test_configure_logging_json_formatter():
    mod = _fresh_module()
    stream = io.StringIO()
    mod.configure_logging(level="INFO", fmt="json")
    root = logging.getLogger("ai_waf")
    # Replace stdout handler with our StringIO one for assertion
    root.handlers.clear()
    h = logging.StreamHandler(stream)
    h.setFormatter(mod._JSONFormatter())
    h.addFilter(mod._RequestIdFilter())
    root.addHandler(h)

    logging.getLogger("ai_waf.test_json").info("test json output")
    stream.seek(0)
    line = stream.read().strip()
    data = json.loads(line)
    assert data["msg"] == "test json output"
    assert data["level"] == "INFO"


def test_configure_logging_file_handler(tmp_path: Path):
    mod = _fresh_module()
    log_file = tmp_path / "waf.log"
    mod.configure_logging(level="INFO", fmt="json", log_file=log_file)
    root = logging.getLogger("ai_waf")
    file_handlers = [h for h in root.handlers if isinstance(h, logging.handlers.RotatingFileHandler)]
    assert len(file_handlers) == 1
    assert file_handlers[0].baseFilename == str(log_file)

    logging.getLogger("ai_waf.file_test").info("written to file")
    for h in root.handlers:
        h.flush()

    content = log_file.read_text()
    data = json.loads(content.strip())
    assert data["msg"] == "written to file"


# ---------------------------------------------------------------------------
# log_startup_banner
# ---------------------------------------------------------------------------

def test_log_startup_banner_emits_structured_event():
    mod = _fresh_module()
    stream = io.StringIO()
    mod.configure_logging(level="INFO", fmt="json")
    root = logging.getLogger("ai_waf")
    root.handlers.clear()
    h = logging.StreamHandler(stream)
    h.setFormatter(mod._JSONFormatter())
    h.addFilter(mod._RequestIdFilter())
    root.addHandler(h)

    class FakeCfg:
        block_requests = True
        enable_ip_reputation = True
        enable_signatures = True
        enable_ai = True
        enable_response_leak = True
        enable_forward_auth = True
        rules_dir = Path("rules")
        model_dir = Path("models/test")
        upstream_url = "http://localhost:8000"
        listen_host = "127.0.0.1"
        listen_port = 9999
        admin_token = "secret"
        trust_proxy_headers = False

    mod.log_startup_banner(FakeCfg(), version="0.1.0")
    stream.seek(0)
    data = json.loads(stream.read().strip())
    assert data["event"] == "startup"
    assert data["version"] == "0.1.0"
    assert data["block_requests"] is True
    assert data["admin_token_set"] is True  # value redacted, only presence noted
    assert "secret" not in stream.getvalue()  # actual token never logged
