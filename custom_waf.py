"""Compatibility shim re-exporting modular AI-WAF inspector components."""

from ai_waf.core.pipeline import WAFPipeline
from ai_waf.inspectors.ai_classifier import AIClassifierInspector, ModelManifest
from ai_waf.inspectors.ip_reputation import IPReputationInspector
from ai_waf.inspectors.response_leak import ResponseLeakInspector
from ai_waf.inspectors.signatures import SignatureInspector

__all__ = [
    "AIClassifierInspector",
    "IPReputationInspector",
    "ModelManifest",
    "ResponseLeakInspector",
    "SignatureInspector",
    "WAFPipeline",
]
