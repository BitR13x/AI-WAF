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
_BINARY_CONTENT_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
    }
)
_TEXT_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/x-www-form-urlencoded",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/xhtml+xml",
        "application/graphql",
    }
)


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


def _extract_media_type(headers: Mapping[str, str]) -> str:
    for key, val in headers.items():
        if key.lower() == "content-type":
            return val.split(";", 1)[0].strip().lower()
    return ""


def _is_binary_media_type(media_type: str) -> bool:
    return media_type in _BINARY_CONTENT_TYPES or media_type.startswith(_BINARY_CONTENT_TYPE_PREFIXES)


def _is_text_media_type(media_type: str) -> bool:
    return (
        media_type.startswith("text/")
        or media_type in _TEXT_CONTENT_TYPES
        or media_type.endswith(("+json", "+xml"))
    )


def _is_binary_content_type(headers: Mapping[str, str]) -> bool:
    return _is_binary_media_type(_extract_media_type(headers))


def _decode_body(raw_body: bytes, headers: Mapping[str, str]) -> tuple[str, bool]:
    if not raw_body:
        return "", False

    media_type = _extract_media_type(headers)
    if media_type and _is_binary_media_type(media_type):
        return "", True

    if media_type and _is_text_media_type(media_type):
        decoded = raw_body.decode("utf-8", errors="replace")
        return normalize_text(decoded), False

    non_null = raw_body.replace(b"\x00", b"")
    if not non_null:
        return "", True

    is_text = False
    try:
        non_null.decode("utf-8")
        is_text = True
    except UnicodeDecodeError:
        printable_count = sum(
            1 for byte in non_null if 0x20 <= byte <= 0x7E or byte in (9, 10, 13)
        )
        is_text = (printable_count / len(non_null)) >= 0.85

    if not is_text:
        return "", True

    decoded = raw_body.decode("utf-8", errors="replace")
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
