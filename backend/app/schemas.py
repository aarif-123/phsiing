"""
Strict Pydantic v2 Schemas for Phishing Detection & Prevention System.
Compliant with IEEE SRS & 4-Layer Hybrid Defense Specification (SIH25159).
"""

from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator


class VerdictType(str, enum.Enum):
    """Enumeration of possible classification verdicts."""
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    PHISHING = "PHISHING"


class ScanSource(str, enum.Enum):
    """Origin of the scan request."""
    CHROME_EXTENSION = "CHROME_EXTENSION"
    EMAIL_GATEWAY = "EMAIL_GATEWAY"
    SOC_DASHBOARD = "SOC_DASHBOARD"
    API_DIRECT = "API_DIRECT"


class ScanRequest(BaseModel):
    """Inbound request payload for scanning a URL or associated email content."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str = Field(
        ...,
        description="The target URL to analyze for phishing/fraud indicators.",
        min_length=3,
        max_length=2048,
        examples=["https://aicte-scholarship-kyc-verify.com/login"]
    )
    email_content: Optional[str] = Field(
        default=None,
        description="Optional associated raw email body or text context.",
        max_length=50000
    )
    email_subject: Optional[str] = Field(
        default=None,
        description="Optional email subject line.",
        max_length=500
    )
    source: ScanSource = Field(
        default=ScanSource.CHROME_EXTENSION,
        description="Client system initiating the scan request."
    )
    is_prefetch: bool = Field(
        default=False,
        description="Whether this is a pre-click hover prefetch request (150ms)."
    )
    client_ip: Optional[str] = Field(
        default=None,
        description="Anonymized client IP for rate limiting and geofencing context."
    )

    @field_validator("url")
    @classmethod
    def validate_url_syntax(cls, v: str) -> str:
        v_stripped = v.strip()
        if not (v_stripped.startswith("http://") or v_stripped.startswith("https://")):
            # Allow raw domain input by prefixing https://
            v_stripped = f"https://{v_stripped}"
        return v_stripped


class LatencyBreakdown(BaseModel):
    """Granular execution latency metrics across pipeline stages in milliseconds."""
    model_config = ConfigDict(extra="forbid")

    cache_ms: float = Field(default=0.0, ge=0.0, description="Layer 1 SQLite WAL cache lookup time (ms).")
    fast_gate_ms: float = Field(default=0.0, ge=0.0, description="Layer 2 LightGBM + ONNX latency (ms).")
    graph_recon_ms: float = Field(default=0.0, ge=0.0, description="Layer 3 DNS/WHOIS & GraphSAGE latency (ms).")
    agent_core_ms: float = Field(default=0.0, ge=0.0, description="Layer 4 Multimodal Agentic analysis latency (ms).")
    total_ms: float = Field(default=0.0, ge=0.0, description="End-to-end processing latency (ms).")


class ForensicEvidence(BaseModel):
    """Explainable evidence payload supporting the security verdict."""
    model_config = ConfigDict(extra="forbid")

    reasons: List[str] = Field(
        default_factory=list,
        description="Human-readable forensic findings explaining the risk evaluation."
    )
    brand_impersonated: Optional[str] = Field(
        default=None,
        description="Identified target institution or brand (e.g. AICTE, SBI, DigiLocker)."
    )
    hard_policy_triggered: bool = Field(
        default=False,
        description="True if deterministic institutional impersonation override triggered."
    )
    prompt_injection_detected: bool = Field(
        default=False,
        description="True if hidden CSS or adversarial prompt-injection tags were found."
    )
    graph_evidence: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sub-graph metrics: neighbor count, shared infrastructure flags, GraphSAGE score."
    )
    campaign_id: Optional[str] = Field(
        default=None,
        description="Vector-matched polymorphic phishing campaign identifier from Qdrant."
    )
    visual_similarity: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="VLM/perceptual visual similarity score against authentic portal."
    )


class ComponentResult(BaseModel):
    """Independent prediction and explanation from a single pipeline component/model."""
    model_config = ConfigDict(extra="forbid")

    component_id: str = Field(..., description="Unique identifier: L1_CACHE, L2_LIGHTGBM, L2_DISTILBERT, L3_GRAPH, L4_AGENT, L4_SANDBOX, L4_POLICY")
    component_name: str = Field(..., description="Human-readable component name.")
    layer: str = Field(..., description="Pipeline layer: L1, L2, L3, L4")
    prediction: VerdictType = Field(..., description="This component's independent verdict.")
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Component's risk score [0-1].")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Component's confidence in its prediction [0-1].")
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Component-specific evidence: features, indicators, metrics.")
    indicators: List[str] = Field(default_factory=list, description="Detected threat indicators specific to this component.")
    explanation: str = Field(default="", description="Natural-language explanation of why this component made its decision.")
    latency_ms: float = Field(default=0.0, ge=0.0, description="Time taken by this component (ms).")
    executed: bool = Field(default=True, description="Whether this component was executed (False if skipped/cached).")
    skipped_reason: Optional[str] = Field(default=None, description="Why this component was skipped, if applicable.")


class FinalVerdictExplanation(BaseModel):
    """System-level aggregated verdict with full reasoning."""
    model_config = ConfigDict(extra="forbid")

    verdict: VerdictType = Field(..., description="Final system verdict.")
    risk_score: float = Field(..., ge=0.0, le=1.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    decision_rationale: str = Field(..., description="Explanation of how component results were aggregated into the final verdict.")
    contributing_components: List[str] = Field(default_factory=list, description="Which components most influenced the final decision.")
    agreement_level: str = Field(default="consensus", description="consensus | majority | split | override (hard policy)")
    override_reason: Optional[str] = Field(default=None, description="If hard policy override occurred, the reason.")


class PhishingVerdict(BaseModel):
    """Standardized response schema returned by the detection engine."""
    model_config = ConfigDict(extra="allow")  # Allow extra fields for component_results

    scan_id: str = Field(..., description="Unique UUID identifier for this scan transaction.")
    url: str = Field(..., description="The normalized target URL scanned.")
    verdict: VerdictType = Field(..., description="Categorical threat verdict (final system verdict).")
    risk_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Continuous threat probability score from 0.00 (Safe) to 1.00 (Critical Malicious)."
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Model confidence level in the emitted verdict."
    )
    cached: bool = Field(default=False, description="Whether this response was served directly from L1 Cache.")
    layer_reached: str = Field(
        default="L1_CACHE",
        description="The deepest architectural layer reached (L1_CACHE, L2_FAST_GATE, L3_GRAPH, L4_AGENT)."
    )
    evidence: ForensicEvidence = Field(default_factory=ForensicEvidence, description="Explainable threat forensics.")
    latency: LatencyBreakdown = Field(default_factory=LatencyBreakdown, description="Execution timing breakdown.")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the verdict generation."
    )
    # NEW: Per-component independent results
    component_results: List[ComponentResult] = Field(
        default_factory=list,
        description="Independent prediction, confidence, evidence, and explanation from each pipeline component."
    )
    final_explanation: Optional[FinalVerdictExplanation] = Field(
        default=None,
        description="System-level verdict explanation aggregating all component findings."
    )


class IncidentRecord(BaseModel):
    """Security Operations Center (SOC) incident log schema."""
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., description="Unique incident identifier.")
    scan_id: str = Field(..., description="Correlated scan ID.")
    url: str = Field(..., description="Target URL.")
    verdict: VerdictType = Field(..., description="Final emitted verdict.")
    risk_score: float = Field(..., ge=0.0, le=1.0)
    brand_impersonated: Optional[str] = None
    client_ip: Optional[str] = None
    source: ScanSource = ScanSource.CHROME_EXTENSION
    forensic_summary: str = Field(..., description="Condensed explanation for SOC analyst.")
    resolved: bool = Field(default=False, description="Whether the incident has been reviewed.")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class WhitelistRequest(BaseModel):
    """Request payload to whitelist a falsely flagged domain."""
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(..., min_length=3, max_length=255, description="Apex domain or FQDN to whitelist.")
    analyst_note: str = Field(..., min_length=5, max_length=1000, description="Justification for whitelisting.")
    analyst_id: str = Field(..., min_length=2, max_length=100, description="Identifier of the SOC analyst.")
