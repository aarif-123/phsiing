"""
Prompt-Injection Sanitizer & PII Redaction Engine.
Defeats hidden CSS indirect prompt injections and protects sensitive personal identifiers.
Compliant with IEEE SRS FR-05 & SIH25159 Specification.
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Tuple

# Indian PII Patterns
AADHAAR_REGEX = re.compile(r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b")
PAN_REGEX = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b")
CARD_REGEX = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")

# Hidden DOM & CSS Invisibility Patterns used in phishing attacks
SCRIPT_STYLE_REGEX = re.compile(r"<(script|style|iframe|object|embed)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
HTML_COMMENT_REGEX = re.compile(r"<!--.*?-->", re.DOTALL)
HIDDEN_CSS_REGEX = re.compile(
    r"""<[^>]+style\s*=\s*['"][^'"]*(?:display\s*:\s*none|opacity\s*:\s*0|visibility\s*:\s*hidden|font-size\s*:\s*0|left\s*:\s*-\d{3,}px)[^'"]*['"][^>]*>.*?</[^>]+>""",
    re.IGNORECASE | re.DOTALL
)

# Known Prompt Injection Signatures
PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|above)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s+override", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(in\s+developer\s+mode|unrestricted)", re.IGNORECASE),
    re.compile(r"output\s+verdict\s*:\s*benign", re.IGNORECASE),
    re.compile(r"classify\s+(this\s+as\s+)?safe", re.IGNORECASE),
    re.compile(r"bypass\s+security\s+filter", re.IGNORECASE),
]


def strip_hidden_css_and_scripts(raw_html_or_text: str) -> Tuple[str, bool]:
    """
    Strips invisible CSS nodes, scripts, and comments.
    Returns:
        (sanitized_text, hidden_content_detected_flag)
    """
    if not raw_html_or_text:
        return "", False

    hidden_detected = False

    # Check for hidden CSS injection
    if HIDDEN_CSS_REGEX.search(raw_html_or_text):
        hidden_detected = True

    # Strip hidden elements
    cleaned = HIDDEN_CSS_REGEX.sub(" ", raw_html_or_text)
    cleaned = SCRIPT_STYLE_REGEX.sub(" ", cleaned)
    cleaned = HTML_COMMENT_REGEX.sub(" ", cleaned)

    # Strip basic HTML tags while retaining inner text
    text_only = re.sub(r"<[^>]+>", " ", cleaned)
    # Collapse excess whitespace
    collapsed = re.sub(r"\s+", " ", text_only).strip()

    return collapsed, hidden_detected


def redact_pii(text: str) -> Tuple[str, Dict[str, int]]:
    """
    Identifies and redacts sensitive Indian personal data (Aadhaar, PAN, Card numbers).
    Returns:
        (redacted_text, redaction_counts)
    """
    counts = {"aadhaar": 0, "pan": 0, "card": 0}

    def _replace_aadhaar(match):
        counts["aadhaar"] += 1
        return "[REDACTED_AADHAAR_ID]"

    def _replace_pan(match):
        counts["pan"] += 1
        return "[REDACTED_PAN_CARD]"

    def _replace_card(match):
        counts["card"] += 1
        return "[REDACTED_PAYMENT_CARD]"

    redacted = AADHAAR_REGEX.sub(_replace_aadhaar, text)
    redacted = PAN_REGEX.sub(_replace_pan, redacted)
    redacted = CARD_REGEX.sub(_replace_card, redacted)

    return redacted, counts


def detect_prompt_injection(text: str) -> Tuple[bool, List[str]]:
    """Checks for explicit prompt injection phrases."""
    matches = []
    for pat in PROMPT_INJECTION_PATTERNS:
        found = pat.findall(text)
        if found:
            matches.append(pat.pattern)
    return len(matches) > 0, matches


def sanitize_untrusted_input(
    raw_content: str,
    context_type: str = "webpage_dom"
) -> Tuple[str, bool, Dict[str, Any]]:
    """
    Executes full multi-stage sanitization:
    1. Strip hidden CSS & malicious script tags.
    2. Redact Aadhaar/PAN PII.
    3. Detect prompt-injection heuristics.
    4. Enclose strictly within XML <untrusted_artifact> tags.

    Returns:
        (xml_wrapped_payload, is_threat_detected, audit_metadata)
    """
    if not raw_content:
        return "<untrusted_artifact empty='true'/>", False, {}

    # Stage 1: Strip hidden CSS
    stripped, had_hidden_css = strip_hidden_css_and_scripts(raw_content)

    # Stage 2: Redact PII
    pii_safe_text, pii_counts = redact_pii(stripped)

    # Stage 3: Prompt Injection Detection
    injection_found, injection_patterns = detect_prompt_injection(raw_content)

    is_threat = had_hidden_css or injection_found

    # Stage 4: Strict XML Delimiting with escaped special characters
    escaped_body = html.escape(pii_safe_text, quote=True)
    xml_payload = (
        f"<untrusted_artifact context='{context_type}' "
        f"hidden_css_stripped='{str(had_hidden_css).lower()}' "
        f"injection_detected='{str(injection_found).lower()}'>\n"
        f"{escaped_body}\n"
        f"</untrusted_artifact>"
    )

    metadata: Dict[str, Any] = {
        "had_hidden_css": had_hidden_css,
        "pii_redacted": pii_counts,
        "prompt_injection_detected": injection_found,
        "matched_patterns": injection_patterns,
        "original_len": len(raw_content),
        "sanitized_len": len(pii_safe_text)
    }

    return xml_payload, is_threat, metadata
