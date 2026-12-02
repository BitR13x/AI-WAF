"""Centralized structured logging configuration for AI-WAF.

Provides:
- JSON or text formatter selectable at runtime
- Request-scoped correlation via contextvars (request_id injected into every log line)
- Optional rotating file handler
- Single configure_logging() entry point called once at startup
"""

from __future__ import annotations

import contextvars
import json
import logging
import logging.handlers
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Request-scoped context — set at the top of each request handler so every
# log line emitted during that request automatically carries the request_id.
# ---------------------------------------------------------------------------
_request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "ai_waf_request_id", default=""
)


def set_request_id(request_id: str) -> contextvars.Token[str]:
    """Bind a request_id to the current async context. Returns a token for reset."""
    return _request_id_var.set(request_id)


def get_request_id() -> str:
    """Return the request_id bound to the current async context, or empty string."""
    return _request_id_var.get()


def reset_request_id(token: contextvars.Token[str]) -> None:
    """Clear the request_id binding after a request completes."""
    _request_id_var.reset(token)


# ---------------------------------------------------------------------------
# Log filters
# ---------------------------------------------------------------------------

class _RequestIdFilter(logging.Filter):
    """Inject the current request_id into every LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = get_request_id()  # type: ignore[attr-defined]
        return True


# ---------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------

class _JSONFormatter(logging.Formatter):
    """Single-line JSON log formatter suitable for SIEM / log aggregation."""

    # Fields that are already serialized separately — skip from extras
    _SKIP = frozenset({
        "msg", "args", "levelname", "levelno", "name", "pathname",
        "filename", "module", "exc_info", "exc_text", "stack_info",
        "lineno", "funcName", "created", "msecs", "relativeCreated",
        "thread", "threadName", "processName", "process", "message",
        "taskName", "request_id",
    })

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        event: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.message,
        }

        req_id = getattr(record, "request_id", "") or ""
        if req_id:
            event["request_id"] = req_id

        if record.exc_info:
            event["exc"] = self.formatException(record.exc_info)
        if record.stack_info:
            event["stack"] = self.formatStack(record.stack_info)

        # Attach any extra fields passed via logger.info("...", extra={...})
        for key, value in record.__dict__.items():
            if key not in self._SKIP and not key.startswith("_"):
                try:
                    json.dumps(value)
                    event[key] = value
                except (TypeError, ValueError):
                    event[key] = repr(value)

        return json.dumps(event, default=str)


class _TextFormatter(logging.Formatter):
    """Human-readable log formatter for development / stdout."""

    _FMT = "%(asctime)s %(levelname)-8s [%(name)s] %(message)s"
    _FMT_WITH_REQ = "%(asctime)s %(levelname)-8s [%(name)s] [%(request_id)s] %(message)s"
    _DATEFMT = "%Y-%m-%dT%H:%M:%S"

    def format(self, record: logging.LogRecord) -> str:
        req_id = getattr(record, "request_id", "")
        fmt = self._FMT_WITH_REQ if req_id else self._FMT
        formatter = logging.Formatter(fmt, datefmt=self._DATEFMT)
        return formatter.format(record)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

_configured = False


def configure_logging(
    level: str = "INFO",
    fmt: str = "text",
    log_file: Path | str | None = None,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> None:
    """Configure the ai_waf root logger. Safe to call multiple times (idempotent after first call).

    Args:
        level:        Log level string: DEBUG, INFO, WARNING, ERROR, CRITICAL.
        fmt:          Formatter: "json" for structured JSON lines, "text" for human-readable.
        log_file:     Optional path for a rotating file handler. None = stdout only.
        max_bytes:    Max bytes per log file before rotation (default 10 MB).
        backup_count: Number of rotated files to keep (default 5).
    """
    global _configured

    numeric_level = getattr(logging, level.upper(), logging.INFO)
    formatter: logging.Formatter = _JSONFormatter() if fmt.lower() == "json" else _TextFormatter()
    req_filter = _RequestIdFilter()

    root_logger = logging.getLogger("ai_waf")
    root_logger.setLevel(numeric_level)
    for _h in root_logger.handlers:
        _h.close()
    root_logger.handlers.clear()

    # Stdout handler (always present)
    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setLevel(numeric_level)
    stdout_handler.setFormatter(formatter)
    stdout_handler.addFilter(req_filter)
    root_logger.addHandler(stdout_handler)

    # Optional rotating file handler
    if log_file is not None:
        file_path = Path(log_file)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            file_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(req_filter)
        root_logger.addHandler(file_handler)

    # Prevent log records from bubbling to the root stdlib logger
    root_logger.propagate = False
    _configured = True


def log_startup_banner(config: Any, version: str = "0.1.0") -> None:
    """Emit a structured startup log line summarising the active WAFConfig."""
    logger = logging.getLogger("ai_waf.runtime")
    summary: dict[str, Any] = {
        "event": "startup",
        "version": version,
        "block_requests": config.block_requests,
        "enable_ip_reputation": config.enable_ip_reputation,
        "enable_signatures": config.enable_signatures,
        "enable_ai": config.enable_ai,
        "enable_response_leak": config.enable_response_leak,
        "enable_forward_auth": config.enable_forward_auth,
        "rules_dir": str(config.rules_dir),
        "model_dir": str(config.model_dir) if config.model_dir else None,
        "upstream_url": config.upstream_url,
        "listen": f"{config.listen_host}:{config.listen_port}",
        "admin_token_set": config.admin_token is not None,
        "trust_proxy_headers": config.trust_proxy_headers,
    }
    logger.info("AI-WAF starting", extra=summary)
