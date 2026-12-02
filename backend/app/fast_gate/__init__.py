"""
Layer 2 Fast-Gate Package: Lexical Feature Extraction & High-Speed Triage.
"""

from backend.app.fast_gate.url_features import extract_url_features, FEATURE_NAMES
from backend.app.fast_gate.gatekeeper import FastGatekeeper

__all__ = ["extract_url_features", "FEATURE_NAMES", "FastGatekeeper"]
