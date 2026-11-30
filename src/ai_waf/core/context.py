"""Core request, response, and decision data contracts."""

from dataclasses import dataclass
from typing import Literal

Action = Literal["allow", "block", "log_only"]
PipelineMode = Literal["block", "detect_only"]


@dataclass
class RequestContext:
    """Normalized representation of an incoming HTTP request."""

    request_id: str
    client_ip: str
    method: str
    raw_path: str
    normalized_path: str
    headers: dict[str, str]
    raw_body: bytes
    normalized_body: str
    is_binary_body: bool


@dataclass
class ResponseContext:
    """Representation of an upstream HTTP response prior to forwarding."""

    request_id: str
    status_code: int
    headers: dict[str, str]
    body_text: str


@dataclass
class Decision:
    """Inspection outcome returned by an inspector or the overall pipeline."""

    allowed: bool
    action: Action
    stage: str
    rule_id: str | None = None
    predicted_label: str | None = None
    confidence: float | None = None
    latency_ms: float = 0.0
    reason: str = ""
