"""Response leak inspector for upstream error signature detection."""

from collections.abc import Mapping
from pathlib import Path

from ai_waf.core.context import Decision, ResponseContext
from ai_waf.inspectors.signatures import SignatureRuleSet, get_header_ci

_TEXT_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/xhtml+xml",
    }
)


def _is_text_response(headers: Mapping[str, str]) -> bool:
    content_type = get_header_ci(headers, "content-type")
    if content_type is None or not content_type.strip():
        return True

    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type:
        return True

    return (
        media_type.startswith("text/")
        or media_type in _TEXT_CONTENT_TYPES
        or media_type.endswith(("+json", "+xml"))
    )


class ResponseLeakInspector:
    """Inspect text-like HTTP responses for leaked server error signatures."""

    name = "response_leak"

    def __init__(self, errors_dir: Path) -> None:
        self.errors_dir = errors_dir
        self._error_rules = SignatureRuleSet()
        self.reload()

    def reload(self) -> None:
        """Reload response error signatures from disk."""
        self._error_rules = SignatureRuleSet.load_directory(self.errors_dir)

    def inspect_response(self, ctx: ResponseContext) -> Decision:
        """Detect leaked error signatures in text-like upstream responses."""
        if not ctx.body_text or not _is_text_response(ctx.headers):
            return Decision(allowed=True, action="allow", stage=self.name)

        matched = self._error_rules.match(ctx.body_text)
        if matched is not None:
            return Decision(
                allowed=False,
                action="block",
                stage=self.name,
                rule_id="SIG-RESPONSE-LEAK",
                reason=f"Matched response error signature: {matched}",
            )

        return Decision(allowed=True, action="allow", stage=self.name)
