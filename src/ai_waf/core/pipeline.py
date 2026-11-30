"""Toggleable request and response inspection pipeline."""

from collections.abc import Callable, Sequence
from dataclasses import replace
import time
from typing import Protocol, TypeVar

from ai_waf.core.context import Decision, PipelineMode, RequestContext, ResponseContext

_ContextT = TypeVar("_ContextT")
_InspectorT = TypeVar("_InspectorT")


class RequestInspector(Protocol):
    """Protocol implemented by request-stage WAF inspectors."""

    name: str

    def inspect_request(self, ctx: RequestContext) -> Decision: ...


class ResponseInspector(Protocol):
    """Protocol implemented by response-stage WAF inspectors."""

    name: str

    def inspect_response(self, ctx: ResponseContext) -> Decision: ...


class WAFPipeline:
    """Sequential inspector pipeline supporting runtime blocking/detect-only toggling."""

    def __init__(
        self,
        request_inspectors: Sequence[RequestInspector],
        response_inspectors: Sequence[ResponseInspector] = (),
        block_requests: bool = True,
        mode: PipelineMode | None = None,
    ) -> None:
        self.request_inspectors = list(request_inspectors)
        self.response_inspectors = list(response_inspectors)

        if mode == "detect_only":
            self.block_requests = False
        elif mode == "block":
            self.block_requests = True
        elif mode is None:
            self.block_requests = bool(block_requests)
        else:
            raise ValueError(f"Unsupported pipeline mode: {mode!r}")

    def evaluate_request(self, ctx: RequestContext) -> tuple[Decision, list[Decision]]:
        """Evaluate all configured request inspectors against a RequestContext."""
        return self._evaluate(
            ctx,
            self.request_inspectors,
            lambda inspector, item: inspector.inspect_request(item),
        )

    def evaluate_response(self, ctx: ResponseContext) -> tuple[Decision, list[Decision]]:
        """Evaluate all configured response inspectors against a ResponseContext."""
        return self._evaluate(
            ctx,
            self.response_inspectors,
            lambda inspector, item: inspector.inspect_response(item),
        )

    def _evaluate(
        self,
        ctx: _ContextT,
        inspectors: Sequence[_InspectorT],
        invoke: Callable[[_InspectorT, _ContextT], Decision],
    ) -> tuple[Decision, list[Decision]]:
        trace: list[Decision] = []
        first_hit: Decision | None = None

        for inspector in inspectors:
            started = time.perf_counter()
            decision = invoke(inspector, ctx)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if decision.latency_ms == 0.0:
                decision = replace(decision, latency_ms=elapsed_ms)
            if not decision.allowed:
                if self.block_requests:
                    trace.append(decision)
                    return decision, trace

                shadow_decision = replace(decision, action="log_only")
                trace.append(shadow_decision)
                if first_hit is None:
                    first_hit = shadow_decision
                continue

            trace.append(decision)

        if first_hit is not None:
            return (
                Decision(
                    allowed=True,
                    action="log_only",
                    stage=first_hit.stage,
                    rule_id=first_hit.rule_id,
                    predicted_label=first_hit.predicted_label,
                    confidence=first_hit.confidence,
                    latency_ms=first_hit.latency_ms,
                    reason=first_hit.reason,
                ),
                trace,
            )

        return Decision(allowed=True, action="allow", stage="pipeline"), trace
