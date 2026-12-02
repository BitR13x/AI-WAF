"""Prometheus metrics, structured JSON audit logging, and XSS-safe block page rendering."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
import threading
from typing import Any, TextIO

from ai_waf.core.context import Decision, RequestContext

DEFAULT_REDACTED_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-admin-token",
        "x-api-key",
        "proxy-authorization",
    }
)

_LATENCY_BUCKETS: tuple[float, ...] = (
    0.0005,
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    5.0,
)
_CONFIDENCE_BUCKETS: tuple[float, ...] = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0)
_UNESCAPED_LT_RE = re.compile(r"<(?!\\/)")
_FALLBACK_BLOCK_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Access Denied</title></head>
<body>
  <h1>Access Denied</h1>
  <div id="error-details"></div>
  REPLACE_ME
  <script>
    const div = document.getElementById("error-details");
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(window.errorDetails || {}, null, 2);
    div.appendChild(pre);
  </script>
</body>
</html>
"""


def redact_headers(
    headers: Mapping[str, str],
    sensitive_headers: Collection[str] = DEFAULT_REDACTED_HEADERS,
) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive credentials replaced by [REDACTED]."""
    sensitive_lower = {item.lower() for item in sensitive_headers}
    return {
        key: "[REDACTED]" if key.lower() in sensitive_lower else value
        for key, value in headers.items()
    }


def _escape_script_json(payload: Any) -> str:
    serialized = json.dumps(payload, default=str)
    escaped_close = serialized.replace("</", r"<\/")
    escaped_lt = _UNESCAPED_LT_RE.sub(lambda _: r"\u003c", escaped_close)
    return escaped_lt.replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")


def render_block_page(template_path: Path, details: Mapping[str, Any]) -> str:
    """Render the 403 block HTML page while safely escaping embedded JSON for <script>."""
    safe_details: dict[str, Any] = {}
    for key, value in details.items():
        if key in {"headers", "request_headers"} and isinstance(value, Mapping):
            safe_details[key] = redact_headers(value)
        else:
            safe_details[key] = value

    template = (
        template_path.read_text(encoding="utf-8")
        if template_path.is_file()
        else _FALLBACK_BLOCK_HTML
    )
    script_tag = f"<script>window.errorDetails = {_escape_script_json(safe_details)};</script>"
    if "REPLACE_ME" in template:
        return template.replace("REPLACE_ME", script_tag)
    return template + "\n" + script_tag


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: Mapping[str, str]) -> str:
    if not labels:
        return ""
    parts = [f'{key}="{_escape_prom_label(val)}"' for key, val in labels.items()]
    return "{" + ",".join(parts) + "}"


class _HistogramBucketState:
    """Thread-external helper tracking counts, sum, and bucket counts for a histogram."""

    def __init__(self, buckets: tuple[float, ...]) -> None:
        self.buckets = buckets
        self.bucket_counts = [0] * len(buckets)
        self.count = 0
        self.total = 0.0

    def observe(self, value: float) -> None:
        self.count += 1
        self.total += value
        for idx, upper in enumerate(self.buckets):
            if value <= upper:
                self.bucket_counts[idx] += 1


class WAFMetrics:
    """Thread-safe Prometheus and JSON snapshot metrics collector for AI-WAF."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._request_counts: dict[tuple[str, str, str, str], int] = {}
        self._stage_latencies: dict[str, _HistogramBucketState] = {}
        self._ai_confidence = _HistogramBucketState(_CONFIDENCE_BUCKETS)

    def record(
        self,
        method: str,
        decision: Decision,
        trace: Sequence[Decision] = (),
        total_latency_s: float | None = None,
    ) -> None:
        """Record a transaction verdict, stage latencies, and optional AI confidence."""
        key = (
            method.upper(),
            decision.action,
            decision.stage,
            decision.rule_id or "none",
        )
        with self._lock:
            self._request_counts[key] = self._request_counts.get(key, 0) + 1

            recorded_confidence = False
            for item in trace:
                self._observe_stage_latency(item.stage, max(0.0, item.latency_ms / 1000.0))
                if item.confidence is not None:
                    self._ai_confidence.observe(float(item.confidence))
                    recorded_confidence = True

            if decision.confidence is not None and not recorded_confidence:
                self._ai_confidence.observe(float(decision.confidence))

            if total_latency_s is not None:
                stage_name = "pipeline" if trace else decision.stage
                self._observe_stage_latency(stage_name, max(0.0, total_latency_s))

    def _observe_stage_latency(self, stage: str, seconds: float) -> None:
        state = self._stage_latencies.get(stage)
        if state is None:
            state = _HistogramBucketState(_LATENCY_BUCKETS)
            self._stage_latencies[stage] = state
        state.observe(seconds)

    def render_prometheus(self) -> str:
        """Render all WAF metrics in Prometheus 0.0.4 text exposition format."""
        lines: list[str] = [
            "# HELP waf_requests_total Total HTTP requests and responses inspected by AI-WAF.",
            "# TYPE waf_requests_total counter",
        ]
        with self._lock:
            for (method, verdict, stage, rule_id), count in sorted(self._request_counts.items()):
                lbl = _format_labels(
                    {"method": method, "verdict": verdict, "stage": stage, "rule_id": rule_id}
                )
                lines.append(f"waf_requests_total{lbl} {count}")

            lines.extend(
                [
                    "# HELP waf_stage_latency_seconds Inspection stage latency in seconds.",
                    "# TYPE waf_stage_latency_seconds histogram",
                ]
            )
            for stage, state in sorted(self._stage_latencies.items()):
                for upper, bucket_count in zip(state.buckets, state.bucket_counts):
                    lbl = _format_labels({"stage": stage, "le": f"{upper:g}"})
                    lines.append(f"waf_stage_latency_seconds_bucket{lbl} {bucket_count}")
                inf_lbl = _format_labels({"stage": stage, "le": "+Inf"})
                stage_lbl = _format_labels({"stage": stage})
                lines.append(f"waf_stage_latency_seconds_bucket{inf_lbl} {state.count}")
                lines.append(f"waf_stage_latency_seconds_sum{stage_lbl} {state.total:.9f}")
                lines.append(f"waf_stage_latency_seconds_count{stage_lbl} {state.count}")

            lines.extend(
                [
                    "# HELP waf_ai_confidence Predicted confidence distribution from AI classifier.",
                    "# TYPE waf_ai_confidence histogram",
                ]
            )
            if self._ai_confidence.count > 0:
                for upper, bucket_count in zip(
                    self._ai_confidence.buckets, self._ai_confidence.bucket_counts
                ):
                    lbl = _format_labels({"le": f"{upper:g}"})
                    lines.append(f"waf_ai_confidence_bucket{lbl} {bucket_count}")
                lines.append(f'waf_ai_confidence_bucket{{le="+Inf"}} {self._ai_confidence.count}')
                lines.append(f"waf_ai_confidence_sum {self._ai_confidence.total:.6f}")
                lines.append(f"waf_ai_confidence_count {self._ai_confidence.count}")

        return "\n".join(lines) + "\n"

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of recorded WAF telemetry."""
        with self._lock:
            total = 0
            by_verdict: dict[str, int] = {}
            by_stage: dict[str, int] = {}
            by_rule_id: dict[str, int] = {}
            for (_method, verdict, stage, rule_id), count in self._request_counts.items():
                total += count
                by_verdict[verdict] = by_verdict.get(verdict, 0) + count
                by_stage[stage] = by_stage.get(stage, 0) + count
                if rule_id != "none":
                    by_rule_id[rule_id] = by_rule_id.get(rule_id, 0) + count

            latencies = {
                stage: {
                    "count": state.count,
                    "sum": round(state.total, 9),
                    "avg": round(state.total / state.count, 9) if state.count else 0.0,
                }
                for stage, state in sorted(self._stage_latencies.items())
            }
            ai_summary = {
                "count": self._ai_confidence.count,
                "sum": round(self._ai_confidence.total, 6),
                "avg": (
                    round(self._ai_confidence.total / self._ai_confidence.count, 6)
                    if self._ai_confidence.count
                    else None
                ),
            }

        return {
            "total_requests": total,
            "by_verdict": by_verdict,
            "by_stage": by_stage,
            "by_rule_id": by_rule_id,
            "stage_latency_seconds": latencies,
            "ai_confidence": ai_summary,
        }


class StructuredAuditLogger:
    """Structured JSON-lines audit logger with sensitive header redaction."""

    def __init__(
        self,
        logger: logging.Logger | None = None,
        stream: TextIO | None = None,
        sensitive_headers: Collection[str] = DEFAULT_REDACTED_HEADERS,
    ) -> None:
        self._logger = logger or logging.getLogger("ai_waf.audit")
        self._stream = stream
        self._sensitive_headers = frozenset(item.lower() for item in sensitive_headers)
        self._lock = threading.Lock()

    def redact_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        """Redact sensitive header values while preserving non-sensitive metadata."""
        return redact_headers(headers, self._sensitive_headers)

    def log_decision(
        self,
        ctx: RequestContext,
        decision: Decision,
        trace: Sequence[Decision] = (),
        status_code: int | None = None,
        target: str = "request",
    ) -> dict[str, Any]:
        """Emit a structured JSON audit record for an inspection decision."""
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": ctx.request_id,
            "client_ip": ctx.client_ip,
            "method": ctx.method,
            "path": ctx.raw_path,
            "normalized_path": ctx.normalized_path,
            "headers": self.redact_headers(ctx.headers),
            "target": target,
            "allowed": decision.allowed,
            "action": decision.action,
            "stage": decision.stage,
            "rule_id": decision.rule_id,
            "predicted_label": decision.predicted_label,
            "confidence": decision.confidence,
            "latency_ms": decision.latency_ms,
            "reason": decision.reason,
            "status_code": status_code,
            "trace": [
                {
                    "stage": item.stage,
                    "allowed": item.allowed,
                    "action": item.action,
                    "rule_id": item.rule_id,
                    "predicted_label": item.predicted_label,
                    "confidence": item.confidence,
                    "latency_ms": item.latency_ms,
                }
                for item in trace
            ],
        }
        line = json.dumps(event, default=str)
        with self._lock:
            if self._stream is not None:
                self._stream.write(line + "\n")
                self._stream.flush()
        level = logging.INFO if decision.action == "allow" else logging.WARNING
        self._logger.log(level, line)
        return event
