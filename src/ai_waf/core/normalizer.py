"""Request text canonicalization and RequestContext construction."""

from collections.abc import Mapping
import html
import unicodedata
from urllib.parse import unquote
import uuid

from ai_waf.core.context import RequestContext

_BINARY_CONTENT_TYPE_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
)
_BINARY_CONTENT_TYPES = {
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
}


def normalize_text(value: str, max_url_passes: int = 2) -> str:
    """Canonicalize URL-encoded, HTML-escaped, and compatibility-Unicode input."""
    if not value:
        return ""

    text = value
    for _ in range(max(0, max_url_passes)):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded

    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    return text.replace("\x00", "")


def _is_binary_content_type(headers: Mapping[str, str]) -> bool:
    for key, val in headers.items():
        if key.lower() == "content-type":
            media_type = val.split(";", 1)[0].strip().lower()
            return media_type in _BINARY_CONTENT_TYPES or media_type.startswith(_BINARY_CONTENT_TYPE_PREFIXES)
    return False


def _decode_body(raw_body: bytes, headers: Mapping[str, str]) -> tuple[str, bool]:
    if not raw_body:
        return "", False

    if _is_binary_content_type(headers) or b"\x00" in raw_body:
        return "", True

    try:
        decoded = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return "", True

    return normalize_text(decoded), False


def build_request_context(
    method: str,
    raw_path: str,
    headers: Mapping[str, str],
    raw_body: bytes = b"",
    client_ip: str = "127.0.0.1",
    request_id: str | None = None,
) -> RequestContext:
    """Build a normalized RequestContext from raw HTTP request components."""
    normalized_headers = {str(k): str(v) for k, v in headers.items()}
    normalized_body, is_binary_body = _decode_body(raw_body, normalized_headers)

    return RequestContext(
        request_id=request_id or uuid.uuid4().hex,
        client_ip=client_ip,
        method=method.upper(),
        raw_path=raw_path,
        normalized_path=normalize_text(raw_path),
        headers=normalized_headers,
        raw_body=raw_body,
        normalized_body=normalized_body,
        is_binary_body=is_binary_body,
    )


def format_classifier_input(ctx: RequestContext) -> str:
    """Format a RequestContext into the canonical sequence-classifier prompt."""
    return f"[METHOD] {ctx.method.upper()} [URI] {ctx.normalized_path} [BODY] {ctx.normalized_body}"
