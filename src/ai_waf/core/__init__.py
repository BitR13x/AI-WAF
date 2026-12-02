"""Core contracts, canonicalization, and toggleable inspection pipeline."""

from ai_waf.core.context import Action, Decision, PipelineMode, RequestContext, ResponseContext
from ai_waf.core.normalizer import build_request_context, format_classifier_input, normalize_text
from ai_waf.core.pipeline import RequestInspector, ResponseInspector, WAFPipeline

__all__ = [
    "Action",
    "Decision",
    "PipelineMode",
    "RequestContext",
    "RequestInspector",
    "ResponseContext",
    "ResponseInspector",
    "WAFPipeline",
    "build_request_context",
    "format_classifier_input",
    "normalize_text",
]
