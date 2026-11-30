"""Preloaded signature matching ruleset and request signature inspector."""

from collections.abc import Mapping, Sequence
from pathlib import Path
import re

from ai_waf.core.context import Decision, RequestContext

try:
    import ahocorasick  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional acceleration dependency
    ahocorasick = None


def get_header_ci(headers: Mapping[str, str], target_name: str) -> str | None:
    """Return the first header matching target_name case-insensitively."""
    lowered = target_name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


class SignatureRuleSet:
    """Case-insensitive substring ruleset preloaded from signature data files."""

    def __init__(self, patterns: Sequence[str] = (), chunk_size: int = 250) -> None:
        deduped: list[str] = []
        seen: set[str] = set()
        for raw in patterns:
            if not raw:
                continue
            key = raw.lower()
            if key in seen:
                continue
            seen.add(key)
            deduped.append(raw)

        self.patterns = tuple(deduped)
        self._automaton = None
        self._compiled_chunks: tuple[re.Pattern[str], ...] = ()

        if not self.patterns:
            return

        if ahocorasick is not None:
            automaton = ahocorasick.Automaton()
            for pattern in self.patterns:
                automaton.add_word(pattern.lower(), pattern)
            automaton.make_automaton()
            self._automaton = automaton
            return

        chunks: list[re.Pattern[str]] = []
        for idx in range(0, len(self.patterns), max(1, chunk_size)):
            chunk = self.patterns[idx : idx + max(1, chunk_size)]
            joined = "|".join(re.escape(item) for item in chunk)
            chunks.append(re.compile(joined, re.IGNORECASE))
        self._compiled_chunks = tuple(chunks)

    @classmethod
    def load_directory(cls, dir_path: Path) -> "SignatureRuleSet":
        """Load all signature files from dir_path once into memory."""
        if not dir_path.is_dir():
            return cls(())

        patterns: list[str] = []
        for file_path in sorted(dir_path.iterdir()):
            if not file_path.is_file():
                continue
            with file_path.open("r", encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.rstrip("\r\n")
                    if not line or line.startswith("#"):
                        continue
                    patterns.append(line)

        return cls(patterns)

    def match(self, text: str) -> str | None:
        """Return the first matching signature substring in text, or None."""
        if not text or not self.patterns:
            return None

        if self._automaton is not None:
            for _, matched_pattern in self._automaton.iter(text.lower()):
                return str(matched_pattern)
            return None

        for compiled in self._compiled_chunks:
            hit = compiled.search(text)
            if hit is not None:
                return hit.group(0)
        return None


class SignatureInspector:
    """Inspect request User-Agent, normalized path, and text body against signatures."""

    name = "signatures"

    def __init__(
        self,
        url_dir: Path,
        agents_dir: Path,
        body_dir: Path,
        require_user_agent: bool = True,
    ) -> None:
        self.url_dir = url_dir
        self.agents_dir = agents_dir
        self.body_dir = body_dir
        self.require_user_agent = require_user_agent
        self._url_rules = SignatureRuleSet()
        self._agent_rules = SignatureRuleSet()
        self._body_rules = SignatureRuleSet()
        self.reload()

    def reload(self) -> None:
        """Reload URL, User-Agent, and body signature rulesets from disk."""
        self._url_rules = SignatureRuleSet.load_directory(self.url_dir)
        self._agent_rules = SignatureRuleSet.load_directory(self.agents_dir)
        self._body_rules = SignatureRuleSet.load_directory(self.body_dir)

    def inspect_request(self, ctx: RequestContext) -> Decision:
        """Evaluate request headers, normalized URI, and non-binary body."""
        user_agent = get_header_ci(ctx.headers, "user-agent")
        if self.require_user_agent and (user_agent is None or not user_agent.strip()):
            return Decision(
                allowed=False,
                action="block",
                stage=self.name,
                rule_id="SIG-AGENT-MISSING",
                reason="Missing User-Agent header",
            )

        if user_agent:
            matched_agent = self._agent_rules.match(user_agent)
            if matched_agent is not None:
                return Decision(
                    allowed=False,
                    action="block",
                    stage=self.name,
                    rule_id="SIG-AGENT",
                    reason=f"Matched User-Agent signature: {matched_agent}",
                )

        if ctx.normalized_path:
            matched_url = self._url_rules.match(ctx.normalized_path)
            if matched_url is not None:
                return Decision(
                    allowed=False,
                    action="block",
                    stage=self.name,
                    rule_id="SIG-URL",
                    reason=f"Matched URL signature: {matched_url}",
                )

        if not ctx.is_binary_body and ctx.normalized_body:
            matched_body = self._body_rules.match(ctx.normalized_body)
            if matched_body is not None:
                return Decision(
                    allowed=False,
                    action="block",
                    stage=self.name,
                    rule_id="SIG-BODY",
                    reason=f"Matched body signature: {matched_body}",
                )

        return Decision(allowed=True, action="allow", stage=self.name)
