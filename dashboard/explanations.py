from typing import Any, Dict, Mapping


LAYER_DESCRIPTIONS = {
    "L1_CACHE": "A previously stored verdict for this URL was returned without rerunning the analysis.",
    "L2_FAST_GATE": "The fast screening stage evaluated URL structure and, when supplied, urgency or credential-seeking language.",
    "L3_GRAPH": "The graph stage evaluated DNS infrastructure and relationships with previously observed domains.",
    "L4_AGENT": (
        "The deeper workflow combined content sanitization, DNS graph signals, campaign-memory lookup, "
        "isolated page inspection, and deterministic brand-policy checks."
    ),
}


def build_scan_explanation(result: Mapping[str, Any]) -> Dict[str, str]:
    """Summarizes the recorded scan evidence without inventing model reasoning."""
    verdict = str(result.get("verdict", "UNKNOWN")).upper()
    evidence = result.get("evidence") or {}
    reasons = evidence.get("reasons") or []
    brand = evidence.get("brand_impersonated")
    score = float(result.get("risk_score", 0.0))

    if result.get("cached"):
        summary = (
            "This is a cached verdict for the URL. The current request was not rescored, "
            "so any newly entered email subject or message was not evaluated."
        )
    elif evidence.get("hard_policy_triggered"):
        brand_text = f"the {brand} brand" if brand else "an institutional brand"
        summary = (
            f"Classified as phishing because {brand_text} was detected on a domain not listed "
            "as authorized. A deterministic brand-protection rule set the verdict."
        )
    elif evidence.get("prompt_injection_detected"):
        summary = (
            "Classified as phishing because the supplied or inspected content contained "
            "prompt-injection instructions. This security rule treats that content as untrusted."
        )
    elif verdict == "PHISHING" and evidence.get("campaign_id"):
        summary = (
            "Classified as phishing because the scan matched a previously recorded campaign, "
            "alongside the other evidence shown below."
        )
    elif verdict == "PHISHING":
        summary = (
            f"Classified as phishing with a risk score of {score:.0%}. Review the specific "
            "signals below to see what contributed to the result."
        )
    elif verdict == "SUSPICIOUS":
        summary = (
            f"The result is suspicious (risk score {score:.0%}), but the available signals "
            "did not establish a definitive phishing verdict. Treat the URL cautiously."
        )
    elif verdict == "BENIGN":
        summary = (
            f"No strong phishing indicators were found in this scan (risk score {score:.0%}). "
            "This is not a guarantee that the site is safe."
        )
    else:
        summary = "The scanner returned an unrecognized verdict. Review the raw scan response."

    layer = str(result.get("layer_reached", ""))
    original_method = LAYER_DESCRIPTIONS.get(
        layer,
        f"The scan reported reaching {layer or 'an unknown stage'}.",
    )
    method = (
        f"Original verdict: {original_method} The current request was served from cache "
        "and was not analyzed again."
        if result.get("cached")
        else original_method
    )
    return {"summary": summary, "method": method}
