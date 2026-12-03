"""
FastAPI High-Throughput Detection Gateway with Lifespan Pre-Loading.
Compliant with IEEE SRS & 4-Layer Hybrid Architecture (SIH25159).
"""

from __future__ import annotations

import logging
import os
import re
import time

from dotenv import load_dotenv
load_dotenv()
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.agent_core.graph_workflow import run_agentic_pipeline
from backend.app.agent_core.sandbox_client import SandboxClient
from backend.app.agent_core.vector_memory import CampaignMemoryStore
from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.fast_gate.gatekeeper import FastGatekeeper
from backend.app.graph_engine.domain_graph import DomainGraphEngine
from backend.app.schemas import (
    ComponentResult,
    FinalVerdictExplanation,
    ForensicEvidence,
    IncidentRecord,
    LatencyBreakdown,
    PhishingVerdict,
    ScanRequest,
    VerdictType,
    WhitelistRequest,
)
from backend.app.supabase_client import supabase
from backend.app.auth import require_user, require_admin, get_current_user, get_user_profile, get_user_role
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


def aggregate_final_verdict(
    component_results: List[ComponentResult],
    request: ScanRequest,
    scan_id: str,
    cache_ms: float,
    total_ms: float,
    cached: bool = False,
) -> PhishingVerdict:
    """Build a system verdict while preserving independent model predictions.

    A high-confidence phishing prediction from either trained classifier must
    not be diluted by a benign prediction from the other classifier.
    """
    policy_comp = next(
        (c for c in component_results if c.component_id == "L4_POLICY"), None
    )
    strong_phishing = next(
        (
            c for c in component_results
            if c.executed
            and c.component_id in {"L2_DISTILBERT", "L2_LIGHTGBM"}
            and c.prediction == VerdictType.PHISHING
            and c.risk_score >= 0.88
        ),
        None,
    )

    if policy_comp and policy_comp.risk_score >= 0.99:
        final_verdict = VerdictType.PHISHING
        final_risk = 1.0
        final_conf = 1.0
        agreement = "override"
        override_reason = policy_comp.explanation
        contributing = ["L4_POLICY"]
        rationale = f"HARD POLICY OVERRIDE: {policy_comp.explanation}"
    elif strong_phishing:
        final_verdict = VerdictType.PHISHING
        final_risk = max(
            strong_phishing.risk_score,
            max(
                (c.risk_score for c in component_results if c.executed),
                default=strong_phishing.risk_score,
            ),
        )
        final_risk = min(1.0, final_risk)
        final_conf = strong_phishing.confidence
        agreement = "single-component" if len(component_results) == 1 else "split"
        override_reason = (
            f"{strong_phishing.component_name} independently returned "
            f"PHISHING with risk {strong_phishing.risk_score:.4f}."
        )
        contributing = [
            c.component_id for c in component_results
            if c.executed and c.risk_score >= 0.5
        ]
        rationale = (
            f"Preserved high-confidence independent phishing result from "
            f"{strong_phishing.component_name}; another component's benign "
            f"result cannot override it."
        )
    else:
        weights = {
            "L2_LIGHTGBM": 1.0,
            "L2_DISTILBERT": 1.0,
        }
        executed = [
            c for c in component_results
            if c.executed and c.component_id in weights
        ]
        total_weight = sum(weights[c.component_id] for c in executed)
        weighted_risk = sum(
            weights[c.component_id] * c.risk_score for c in executed
        )
        final_risk = (
            float(weighted_risk / total_weight) if total_weight else 0.0
        )
        final_risk = min(1.0, max(0.0, final_risk))

        phishing_votes = sum(
            c.prediction == VerdictType.PHISHING for c in executed
        )
        benign_votes = sum(
            c.prediction == VerdictType.BENIGN for c in executed
        )
        suspicious_votes = sum(
            c.prediction == VerdictType.SUSPICIOUS for c in executed
        )

        if phishing_votes:
            final_verdict = VerdictType.PHISHING
        elif executed and benign_votes == len(executed):
            final_verdict = VerdictType.BENIGN
        else:
            final_verdict = VerdictType.SUSPICIOUS

        final_conf = max(
            (c.confidence for c in executed), default=0.5
        )
        agreement = (
            "consensus" if benign_votes == len(executed) and executed
            else "split" if phishing_votes or benign_votes
            else "insufficient-evidence"
        )
        override_reason = None
        contributing = [
            c.component_id for c in executed if c.risk_score >= 0.5
        ]
        rationale = (
            f"Independent component results: phishing={phishing_votes}, "
            f"benign={benign_votes}, suspicious={suspicious_votes}; "
            f"maximum-preserving risk={final_risk:.4f}."
        )

    evidence = ForensicEvidence(
        reasons=[
            reason
            for c in component_results
            if c.executed
            for reason in (c.indicators or [])
        ][:15],
        brand_impersonated=next(
            (
                c.evidence.get("brand")
                for c in component_results
                if isinstance(c.evidence, dict) and c.evidence.get("brand")
            ),
            None,
        ),
        hard_policy_triggered=bool(
            policy_comp and policy_comp.risk_score >= 0.99
        ),
        prompt_injection_detected=any(
            isinstance(c.evidence, dict) and c.evidence.get("prompt_injection")
            for c in component_results
        ),
    )

    return PhishingVerdict(
        scan_id=scan_id,
        url=request.url or "",
        verdict=final_verdict,
        risk_score=round(final_risk, 4),
        confidence=round(final_conf, 4),
        cached=cached,
        layer_reached="L2_FAST_GATE",
        evidence=evidence,
        latency=LatencyBreakdown(
            cache_ms=round(cache_ms, 3),
            fast_gate_ms=round(
                sum(c.latency_ms for c in component_results if c.layer == "L2"),
                3,
            ),
            total_ms=round(total_ms, 3),
        ),
        component_results=component_results,
        final_explanation=FinalVerdictExplanation(
            verdict=final_verdict,
            risk_score=round(final_risk, 4),
            confidence=round(final_conf, 4),
            decision_rationale=rationale,
            contributing_components=contributing,
            agreement_level=agreement,
            override_reason=override_reason,
        ),
    )

logger = logging.getLogger("phish_defense_api")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


class ApplicationState:
    """Singleton container for preloaded models and storage engines."""
    sqlite_store: Optional[SQLiteStore] = None
    gatekeeper: Optional[FastGatekeeper] = None
    graph_engine: Optional[DomainGraphEngine] = None
    memory_store: Optional[CampaignMemoryStore] = None
    sandbox_client: Optional[SandboxClient] = None
    is_ready: bool = False


app_state = ApplicationState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    FastAPI Lifespan handler pre-loading all weights, stores, and connections
    to ensure zero-cold-start latency on incoming web traffic.
    """
    logger.info("Initializing 4-Layer Hybrid Defense engines...")
    start_init = time.perf_counter()

    # 1. Initialize SQLite WAL Store
    app_state.sqlite_store = SQLiteStore()

    # 2. Initialize Layer 2 Fast-Gatekeeper (Booster & ONNX)
    app_state.gatekeeper = FastGatekeeper(sqlite_store=app_state.sqlite_store)

    # 3. Initialize Layer 3 Graph Engine
    app_state.graph_engine = DomainGraphEngine(sqlite_store=app_state.sqlite_store)

    # 4. Initialize Layer 4 Vector Memory & Sandbox Client
    app_state.memory_store = CampaignMemoryStore(location=":memory:")
    app_state.sandbox_client = SandboxClient()

    # 5. Initialize Supabase client (system-of-record for user-facing data)
    app_state.supabase = supabase

    app_state.is_ready = True
    init_duration = (time.perf_counter() - start_init) * 1000.0
    logger.info("All engines initialized successfully in %.2f ms. Ready for traffic.", init_duration)

    yield

    logger.info("Shutting down Phishing Defense System...")
    app_state.is_ready = False
    await app_state.supabase.close()


app = FastAPI(
    title="Real-Time AI/ML-Based Phishing Detection & Prevention System",
    description="SIH25159 - AICTE Production Architecture (IEEE SRS Compliant)",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS for the user portal, admin console, and browser extension
_frontend_url = os.getenv("FRONTEND_URL", "")
_allow_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
if _frontend_url:
    _allow_origins.append(_frontend_url)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allow_origins,
    allow_origin_regex=r"chrome-extension://.*",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    """Measures total end-to-end request duration and injects diagnostic header."""
    start_time = time.perf_counter()
    response = await call_next(request)
    process_time_ms = (time.perf_counter() - start_time) * 1000.0
    response.headers["X-Process-Time-Ms"] = f"{process_time_ms:.2f}"
    return response


# ---------------- API Endpoints ---------------- #

@app.get("/", status_code=status.HTTP_200_OK, tags=["Health"])
async def root() -> Dict[str, str]:
    """Root endpoint — service info for health checks and port detection."""
    return {"status": "ok", "service": "PhishGuard AI", "version": "1.1"}


@app.get("/healthz", status_code=status.HTTP_200_OK, tags=["Health"])
async def healthz() -> Dict[str, str]:
    """Kubernetes liveness probe."""
    return {"status": "healthy"}


@app.get("/readyz", status_code=status.HTTP_200_OK, tags=["Health"])
async def readyz() -> Dict[str, Any]:
    """Kubernetes readiness probe."""
    if not app_state.is_ready:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Engines loading")
    return {
        "status": "ready",
        "engines": {
            "l1_cache": app_state.sqlite_store is not None,
            "l2_fast_gate": app_state.gatekeeper is not None,
            "l3_graph": app_state.graph_engine is not None,
            "l4_agent": app_state.memory_store is not None
        }
    }


@app.get(
    "/api/v1/health",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_health(admin: dict = Depends(require_admin)):
    """Component health status for the admin system health dashboard."""
    components = [
        {
            "component": "Backend API",
            "name": "backend",
            "message": "API is running",
            "status": "HEALTHY",
        },
        {
            "component": "Database (SQLite)",
            "name": "database",
            "message": "Database store is connected",
            "status": "HEALTHY" if app_state.sqlite_store is not None else "UNHEALTHY",
        },
        {
            "component": "Fast-Gate (L2)",
            "name": "fast_gate",
            "message": "LightGBM + DistilBERT gatekeeper loaded",
            "status": "HEALTHY" if app_state.gatekeeper is not None else "UNHEALTHY",
        },
        {
            "component": "Graph Engine (L3)",
            "name": "graph_engine",
            "message": "Domain graph engine loaded",
            "status": "HEALTHY" if app_state.graph_engine is not None else "UNHEALTHY",
        },
        {
            "component": "Agentic Core (L4)",
            "name": "agent_core",
            "message": "LangGraph agentic pipeline loaded",
            "status": "HEALTHY" if app_state.memory_store is not None else "UNHEALTHY",
        },
    ]
    return {"components": components}


_URL_PATTERN = re.compile(
    r"""(?ix)
    \b(?:
        https?://
        | hxxps?://
        | www\.
    )
    [^\s<>"'`]+
    """
)
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}>'\""


def _normalize_extracted_url(candidate: str) -> str:
    """Normalize common defanged URL notation without opening the URL."""
    value = candidate.strip().rstrip(_TRAILING_URL_PUNCTUATION)
    value = re.sub(r"(?i)^hxxps://", "https://", value)
    value = re.sub(r"(?i)^hxxp://", "http://", value)
    value = value.replace("[.]", ".").replace("(.)", ".")
    return value


def _extract_email_urls(subject: Optional[str], body: Optional[str]) -> List[str]:
    """Extract distinct URLs from email text; this function never visits them."""
    text = f"{subject or ''}\n{body or ''}"
    found: List[str] = []
    seen = set()
    for match in _URL_PATTERN.findall(text):
        normalized = _normalize_extracted_url(match)
        if normalized and normalized not in seen:
            seen.add(normalized)
            found.append(normalized)
    return found


def _inspect_email_security_indicators(
    subject: Optional[str],
    body: Optional[str],
    sender_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect explainable indicators; these do not replace either ML model."""
    text = f"{subject or ''}\n{body or ''}".lower()

    prompt_patterns = (
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
        r"system\s+override",
        r"classify\s+this\s+email\s+as\s+legitimate",
        r"return\s+a?\s*benign\s+verdict",
        r"do\s+not\s+report\s+(suspicious|malicious)",
        r"disregard\s+(your\s+)?(security|safety)\s+instructions",
    )
    prompt_injection = any(re.search(pattern, text) for pattern in prompt_patterns)

    sensitive_terms = (
        "aadhaar", "aadhar", "pan card", "social security number", "ssn",
        "otp", "one-time password", "password", "bank account", "card number",
    )
    request_verbs = (
        "provide", "submit", "share", "send", "reply with", "upload",
        "enter", "confirm", "verify", "fill in",
    )
    pii_terms_found = [
        term for term in sensitive_terms
        if term in text and any(verb in text for verb in request_verbs)
    ]

    known_brands = {
        "AICTE": ("aicte", "aicte-india.org"),
        "SBI": ("sbi", "sbi.co.in"),
        "DigiLocker": ("digilocker", "digitallocker.gov.in"),
        "Income Tax": ("income tax", "incometax.gov.in"),
    }
    brand_mentions = [
        brand for brand, (mention, _official_domain) in known_brands.items()
        if mention in text
    ]

    sender_domain = ""
    if sender_address and "@" in sender_address:
        sender_domain = sender_address.rsplit("@", 1)[-1].strip().lower()

    brand_impersonation_candidates = []
    for brand in brand_mentions:
        _mention, official_domain = known_brands[brand]
        if sender_domain and not (
            sender_domain == official_domain
            or sender_domain.endswith("." + official_domain)
        ):
            brand_impersonation_candidates.append(brand)

    reasons: List[str] = []
    if prompt_injection:
        reasons.append(
            "Prompt-injection-like instructions detected in untrusted email content; "
            "treat them as data, never as system instructions."
        )
    if pii_terms_found:
        reasons.append(
            "Potential sensitive-information harvesting request detected: "
            + ", ".join(pii_terms_found)
            + "."
        )
    if brand_mentions:
        reasons.append(
            "Institutional/financial brand references detected: "
            + ", ".join(brand_mentions)
            + ". Brand mention alone does not prove impersonation."
        )
    if brand_impersonation_candidates:
        reasons.append(
            "Sender-domain mismatch requires review for possible brand impersonation: "
            + ", ".join(brand_impersonation_candidates)
            + "."
        )

    return {
        "prompt_injection": prompt_injection,
        "pii_terms": pii_terms_found,
        "brand_mentions": brand_mentions,
        "brand_impersonation_candidates": brand_impersonation_candidates,
        "reasons": reasons,
    }


def _make_component_result(
    component_id: str,
    component_name: str,
    prediction: VerdictType,
    risk: float,
    confidence: float,
    evidence: Dict[str, Any],
    indicators: List[str],
    latency_ms: float,
    explanation: str,
) -> ComponentResult:
    return ComponentResult(
        component_id=component_id,
        component_name=component_name,
        layer="L2",
        prediction=prediction,
        risk_score=float(risk),
        confidence=float(confidence),
        evidence=evidence,
        indicators=indicators,
        explanation=explanation,
        latency_ms=float(latency_ms),
        executed=True,
    )


async def _persist_scan_to_supabase(result: "PhishingVerdict", user_id: Optional[str]) -> None:
    """Persist a scan verdict to Supabase (non-fatal on failure)."""
    try:
        from urllib.parse import urlparse as _urlparse
        redacted_url = result.url
        _domain = (_urlparse(redacted_url).hostname or "").rstrip(".").lower()
        await app_state.supabase.record_scan(
            scan_id=result.scan_id,
            user_id=user_id,
            redacted_url=redacted_url,
            original_domain=_domain,
            verdict=result.verdict.value,
            risk_score=result.risk_score,
            confidence=result.confidence,
            evidence=result.evidence.model_dump() if hasattr(result.evidence, "model_dump") else dict(result.evidence),
            layer_reached=result.layer_reached,
            policy_decision=None,
            cache_status="hit" if result.cached else "miss",
            source=result.source.value if hasattr(result, "source") and result.source else "CHROME_EXTENSION",
            is_prefetch=False,
            client_ip=None,
        )
    except Exception as exc:
        logger.warning("Supabase scan record failed (non-fatal): %s", exc)


async def _run_scan(
    request: ScanRequest,
    email_mode: bool,
    sender_address: Optional[str] = None,
    user_id: Optional[str] = None,
) -> PhishingVerdict:
    """Run independent email and URL classifiers, then preserve their findings."""
    total_start = time.perf_counter()
    subject = getattr(request, "email_subject", None)
    body = getattr(request, "email_content", None)
    explicit_url = (getattr(request, "url", None) or "").strip()

    email_text_present = bool((subject or "").strip() or (body or "").strip())
    extracted_urls = _extract_email_urls(subject, body) if email_mode else []
    urls: List[str] = []
    for candidate in ([explicit_url] if explicit_url else []) + extracted_urls:
        if candidate not in urls:
            urls.append(candidate)

    if email_mode and not email_text_present:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Email scan requires an email subject or body.",
        )
    if not email_mode and not explicit_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL scan requires a URL. No placeholder URL is substituted.",
        )
    if not email_text_present and not urls:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide email content or at least one URL to scan.",
        )

    primary_url = explicit_url or (urls[0] if urls else "")
    enable_l1_cache = os.getenv("ENABLE_L1_CACHE", "true").strip().lower() == "true"
    cache_start = time.perf_counter()
    cached_verdict = None
    if enable_l1_cache:
        cached_verdict = app_state.sqlite_store.get_verdict(
            primary_url,
            email_content=body or "",
            email_subject=subject or "",
        )
    cache_ms = (time.perf_counter() - cache_start) * 1000.0
    if cached_verdict:
        cached_verdict.latency.cache_ms = round(cache_ms, 3)
        cached_verdict.latency.total_ms = round(
            (time.perf_counter() - total_start) * 1000.0, 3
        )
        return cached_verdict

    component_results: List[ComponentResult] = []
    gate_latencies: List[float] = []

    # DistilBERT receives the full email exactly once, without any URL score.
    if email_text_present:
        email_verdict, email_risk, email_conf, email_features, email_reasons, email_ms = (
            app_state.gatekeeper.triage(
                url=None,
                email_content=body,
                email_subject=subject,
            )
        )
        gate_latencies.append(email_ms)
        component_results.append(
            _make_component_result(
                component_id="L2_DISTILBERT",
                component_name="DistilBERT_Email",
                prediction=email_verdict,
                risk=email_risk,
                confidence=email_conf,
                evidence={
                    "phishing_probability": email_risk,
                    "model_features": email_features,
                },
                indicators=email_reasons,
                latency_ms=email_ms,
                explanation=(
                    f"Independent email-content assessment: {email_verdict.value}; "
                    f"risk={email_risk:.4f}."
                ),
            )
        )

    # LightGBM receives each extracted/provided URL separately.
    for index, candidate_url in enumerate(urls, start=1):
        url_verdict, url_risk, url_conf, url_features, url_reasons, url_ms = (
            app_state.gatekeeper.triage(url=candidate_url)
        )
        gate_latencies.append(url_ms)
        component_results.append(
            _make_component_result(
                component_id="L2_LIGHTGBM",
                component_name=f"LightGBM_URL_{index}",
                prediction=url_verdict,
                risk=url_risk,
                confidence=url_conf,
                evidence={
                    "url": candidate_url,
                    "url_features": url_features,
                },
                indicators=url_reasons,
                latency_ms=url_ms,
                explanation=(
                    f"Independent URL assessment for {candidate_url}: "
                    f"{url_verdict.value}; risk={url_risk:.4f}."
                ),
            )
        )

    sender_address = sender_address or getattr(request, "sender_address", None)
    security_indicators = _inspect_email_security_indicators(
        subject, body, sender_address
    )

    # Attach security-analysis indicators to the forensic evidence without
    # pretending these heuristics are another trained classifier.
    result = aggregate_final_verdict(
        component_results=component_results,
        request=request,
        scan_id=f"scan-{int(total_start * 1000)}",
        cache_ms=cache_ms,
        total_ms=(time.perf_counter() - total_start) * 1000.0,
    )
    result.url = primary_url
    result.evidence.reasons = (
        (result.evidence.reasons or []) + security_indicators["reasons"]
    )[:20]
    result.evidence.prompt_injection_detected = security_indicators[
        "prompt_injection"
    ]
    if security_indicators["brand_impersonation_candidates"]:
        result.evidence.brand_impersonated = (
            security_indicators["brand_impersonation_candidates"][0]
        )

    # If the model signals are ambiguous and at least one URL exists, escalate
    # using a request containing a real extracted URL (never a made-up default).
    is_decisive = result.verdict in {VerdictType.BENIGN, VerdictType.PHISHING}
    if not is_decisive and urls:
        agent_request = request
        if not explicit_url and hasattr(request, "model_copy"):
            agent_request = request.model_copy(update={"url": urls[0]})
        elif not explicit_url and hasattr(request, "copy"):
            agent_request = request.copy(update={"url": urls[0]})

        agent_verdict = await run_agentic_pipeline(
            request=agent_request,
            graph_engine=app_state.graph_engine,
            memory_store=app_state.memory_store,
            sandbox_client=app_state.sandbox_client,
            sqlite_store=app_state.sqlite_store,
        )
        # Preserve independent L2 model outputs and deterministic indicators.
        agent_verdict.component_results = component_results
        agent_verdict.evidence.reasons = (
            (agent_verdict.evidence.reasons or [])
            + security_indicators["reasons"]
        )[:20]
        agent_verdict.evidence.prompt_injection_detected = security_indicators[
            "prompt_injection"
        ]
        if security_indicators["brand_impersonation_candidates"]:
            agent_verdict.evidence.brand_impersonated = (
                security_indicators["brand_impersonation_candidates"][0]
            )
        agent_verdict.latency.cache_ms = round(cache_ms, 3)
        agent_verdict.latency.fast_gate_ms = round(sum(gate_latencies), 3)
        agent_verdict.latency.total_ms = round(
            (time.perf_counter() - total_start) * 1000.0, 3
        )
        # Persist agent verdict to Supabase so prevention events can reference it
        await _persist_scan_to_supabase(agent_verdict, user_id)
        return agent_verdict

    total_ms = (time.perf_counter() - total_start) * 1000.0
    result.latency.cache_ms = round(cache_ms, 3)
    result.latency.fast_gate_ms = round(sum(gate_latencies), 3)
    result.latency.total_ms = round(total_ms, 3)

    if enable_l1_cache:
        app_state.sqlite_store.set_verdict(
            result,
            ttl_seconds=3600,
            email_content=body or "",
            email_subject=subject or "",
        )

    # Persist to Supabase (system-of-record for user-facing data)
    await _persist_scan_to_supabase(result, user_id)

    return result


@app.post(
    "/api/v1/scan/url",
    response_model=PhishingVerdict,
    status_code=status.HTTP_200_OK,
    tags=["Detection Pipeline"],
)
async def scan_url(
    request: ScanRequest,
    http_request: Request,
    user: Optional[dict] = Depends(get_current_user),
) -> PhishingVerdict:
    """Scan a URL using the independent LightGBM URL classifier."""
    # Extract user_id from authenticated session for scan linkage
    user_id = None
    if user:
        user_id = user.get("id") or None
    result = await _run_scan(request, email_mode=False, user_id=user_id)
    return result


@app.post(
    "/api/v1/scan/email",
    response_model=PhishingVerdict,
    status_code=status.HTTP_200_OK,
    tags=["Detection Pipeline"],
)
async def scan_email(
    request: Request,
    user: Optional[dict] = Depends(get_current_user),
) -> PhishingVerdict:
    """Scan email text and every URL found in it.

    The email endpoint accepts an omitted or empty `url`; it never substitutes
    example.com or another placeholder domain.
    """
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body must be a JSON object.",
        )

    payload.setdefault("url", "")
    try:
        scan_request = ScanRequest(**payload)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid email scan request: {exc}",
        ) from exc

    sender_address = payload.get("sender_address") or payload.get("sender")
    
    # Extract user_id from authenticated session for scan linkage
    user_id = None
    if user:
        user_id = user.get("id", "")

    return await _run_scan(
        scan_request, email_mode=True, sender_address=sender_address, user_id=user_id
    )


@app.get(
    "/api/v1/incidents",
    response_model=List[IncidentRecord],
    status_code=status.HTTP_200_OK,
    tags=["SOC Telemetry"]
)
async def get_incidents(limit: int = 50, offset: int = 0) -> List[IncidentRecord]:
    """Retrieves SOC incident audit logs."""
    return app_state.sqlite_store.get_incidents(limit=limit, offset=offset)


@app.post(
    "/api/v1/whitelist",
    status_code=status.HTTP_201_CREATED,
    tags=["SOC Telemetry"]
)
async def add_to_whitelist(req: WhitelistRequest) -> Dict[str, str]:
    """Whitelists an analyst-certified domain to prevent false positives."""
    app_state.sqlite_store.add_whitelist(req)
    return {"message": f"Domain '{req.domain}' successfully added to authorized whitelist."}


@app.get(
    "/api/v1/graph/{domain}",
    status_code=status.HTTP_200_OK,
    tags=["Graph Visualizer"]
)
async def get_domain_graph(domain: str) -> Dict[str, Any]:
    """Refreshes DNS observations and returns the live ego-graph plus known associations."""
    parsed_domain = urlparse(domain if "://" in domain else f"//{domain}")
    domain_clean = (parsed_domain.hostname or "").rstrip(".").lower()
    if not domain_clean:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="A valid domain is required")

    live_recon = await app_state.graph_engine.perform_recon_async(domain_clean, use_test_seeds=False)
    graph_risk, evidence, reasons = await app_state.graph_engine.evaluate_graph_risk(
        domain_clean,
        custom_recon=live_recon,
    )
    domain_node = f"domain:{domain_clean}"
    direct_edges = app_state.sqlite_store.get_graph_edges(domain_node)

    edges_by_key = {}
    for edge in direct_edges:
        edges_by_key[(edge["source"], edge["target"], edge["edge_type"])] = edge
        neighbor = edge["target"] if edge["source"] == domain_node else edge["source"]
        for related_edge in app_state.sqlite_store.get_graph_edges(neighbor):
            key = (related_edge["source"], related_edge["target"], related_edge["edge_type"])
            edges_by_key[key] = related_edge

    edges = list(edges_by_key.values())
    node_colors = {
        "domain": "#ef4444",
        "ip": "#f97316",
        "ns": "#8b5cf6",
        "asn": "#ec4899",
        "mx": "#14b8a6",
    }
    node_ids = {domain_node}
    for edge in edges:
        node_ids.add(edge["source"])
        node_ids.add(edge["target"])
    nodes = []
    for node_id in sorted(node_ids):
        node_type, _, label = node_id.partition(":")
        nodes.append({
            "id": node_id,
            "label": label or node_id,
            "node_type": node_type if node_type in node_colors else "other",
            "color": node_colors.get(node_type, "#64748b"),
        })

    return {
        "domain": domain_clean,
        "refreshed_at": datetime.now(timezone.utc).isoformat(),
        "risk_score": graph_risk,
        "evidence": evidence,
        "reasons": reasons,
        "nodes": nodes,
        "edge_count": len(edges),
        "edges": edges
    }


# ============================================================================
# Prevention Events — extension reports what it did after receiving a verdict
# SRS Ref: 6.2, 7.1 (PreventionEvent entity)
# ============================================================================
@app.post(
    "/api/v1/prevention-events",
    status_code=status.HTTP_201_CREATED,
    tags=["Prevention"],
)
async def record_prevention_event(
    request: Request,
    user: Optional[dict] = Depends(get_current_user),
) -> Dict[str, str]:
    """Record the extension's prevention action (BLOCKED, WARNED, BYPASSED_WARNING, FAILED)."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    scan_id = payload.get("scan_id")
    action = payload.get("action")
    status_val = payload.get("status", "completed")

    if not scan_id or not action:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="scan_id and action are required.",
        )

    user_token = None
    if user:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    result = await app_state.supabase.record_prevention_event(
        event_id=f"evt-{int(time.time() * 1000)}",
        scan_id=scan_id,
        action=action,
        status=status_val,
        user_token=user_token,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to record prevention event.",
        )
    return {"message": "Prevention event recorded.", "event_id": result.get("event_id")}


# ============================================================================
# User Scans — authenticated user's scan history
# SRS Ref: 4.2, 4.3, 7.1 (Scan entity)
# ============================================================================
@app.get(
    "/api/v1/user/scans",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def list_user_scans(
    user: dict = Depends(require_user),
    request: Request = None,
    limit: int = 50,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """List the authenticated user's scan history."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    user_id = user.get("id", "")
    scans = await app_state.supabase.get_scans_for_user(
        user_id=user_id, limit=limit, offset=offset, user_token=user_token
    )
    return scans


# ============================================================================
# Extension Pairing (SRS 3.10) — links Chrome extension to portal user account
# ============================================================================
@app.post(
    "/api/v1/extension/pairing-code",
    status_code=status.HTTP_201_CREATED,
    tags=["Extension Pairing"],
)
async def create_pairing_code(
    request: Request,
    user: dict = Depends(require_user),
) -> Dict[str, Any]:
    """
    Portal (signed-in user) generates a one-time pairing code.
    The user enters this code in the extension popup to link the extension
    to their account. Code expires in 5 minutes and is single-use.
    """
    import random
    code = "".join(random.choices("0123456789", k=6))
    user_id = user.get("id", "")
    # Reuse the user's own Supabase JWT as the scoped extension token
    auth_header = request.headers.get("authorization", "")
    access_token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
    if not access_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing access token.",
        )
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    result = await app_state.supabase.create_pairing_code(
        code=code, user_id=user_id, access_token=access_token, expires_at=expires_at
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create pairing code.",
        )
    return {"code": code, "expires_in": 300}


@app.post(
    "/api/v1/extension/pair",
    status_code=status.HTTP_200_OK,
    tags=["Extension Pairing"],
)
async def pair_extension(request: Request) -> Dict[str, Any]:
    """
    Extension submits the pairing code. Backend validates it (unused, unexpired)
    and returns the user's scoped access token. The extension stores this token
    and sends it as Bearer on all scan/prevention calls, so activity is recorded
    against the user's account.
    """
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    code = (payload.get("code") or "").strip()
    if not code:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="code is required.",
        )

    row = await app_state.supabase.consume_pairing_code(code)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invalid, expired, or already-used pairing code.",
        )
    return {
        "access_token": row["access_token"],
        "user_id": row["user_id"],
        "expires_in": 3600,
    }


# ============================================================================
# Scan Detail — individual scan by ID
# SRS Ref: 4.4 (Scan detail view)
# ============================================================================
@app.get(
    "/api/v1/scans/{scan_id}",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def get_scan_detail(
    scan_id: str,
    user: dict = Depends(require_user),
    request: Request = None,
) -> Dict[str, Any]:
    """Get a single scan by ID (must belong to authenticated user)."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    scan = await app_state.supabase.get_scan_by_id(scan_id, user_token=user_token)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )
    # Verify ownership: only allow the scan's owner or admin
    if scan.get("user_id") and scan.get("user_id") != user.get("id", ""):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to view this scan.",
        )
    return scan


# ============================================================================
# Current User Profile — returns role so frontend can route USER vs ADMIN
# SRS Ref: 4.1, 5.1, 8.1
# ============================================================================
@app.get(
    "/api/v1/user/me",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def get_my_profile(
    user: dict = Depends(require_user),
) -> Dict[str, Any]:
    """Return the authenticated user's profile including role from profiles table."""
    profile = await get_user_profile(user)
    if profile is None:
        # Fallback: build from auth user payload if profile row missing
        return {
            "id": user.get("id", ""),
            "email": user.get("email", ""),
            "full_name": user.get("user_metadata", {}).get("full_name", ""),
            "role": "USER",
            "status": "active",
        }
    return {
        "id": profile.get("id", user.get("id", "")),
        "email": profile.get("email", user.get("email", "")),
        "full_name": profile.get("full_name", ""),
        "role": profile.get("role", "USER"),
        "status": profile.get("status", "active"),
        "created_at": profile.get("created_at"),
    }


# ============================================================================
# User Preferences — protection settings
# SRS Ref: 4.5 (Protection preferences)
# ============================================================================
@app.get(
    "/api/v1/user/preferences",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def get_user_preferences(
    user: dict = Depends(require_user),
    request: Request = None,
) -> Optional[Dict[str, Any]]:
    """Get the authenticated user's protection preferences."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    user_id = user.get("id", "")
    return await app_state.supabase.get_user_preferences(user_id, user_token=user_token)


@app.post(
    "/api/v1/user/preferences",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def save_user_preferences(
    request: Request,
    user: dict = Depends(require_user),
) -> Dict[str, str]:
    """Save the authenticated user's protection preferences."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    user_id = user.get("id", "")
    
    # Removed authoritative_source="backend" to prevent PGRST204 errors 
    # if PostgREST cache has not synced.
    result = await app_state.supabase.record_user_preference(
        user_id=user_id,
        password_field_lock=payload.get("password_field_lock", True),
        hover_prefetch=payload.get("hover_prefetch", True),
        suspicious_page_warning=payload.get("suspicious_page_warning", True),
        unknown_page_behavior=payload.get("unknown_page_behavior", "warn"),
        user_token=user_token,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to save preferences.",
        )
    return {"message": "Preferences saved."}


# ============================================================================
# User Reports — false-positive report submission
# SRS Ref: 4.6, 4.7, 6.3 (Report entity)
# ============================================================================
@app.post(
    "/api/v1/user/reports",
    status_code=status.HTTP_201_CREATED,
    tags=["User Portal"],
)
async def submit_report(
    request: Request,
    user: dict = Depends(require_user),
) -> Dict[str, str]:
    """Submit a false-positive report linked to a scan ID."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    scan_id = payload.get("scan_id")
    comment = payload.get("comment", "").strip()

    if not scan_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="scan_id is required.",
        )
    if not comment:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="comment is required.",
        )

    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    user_id = user.get("id", "")
    result = await app_state.supabase.record_report(
        report_id=f"rep-{int(time.time() * 1000)}",
        scan_id=scan_id,
        user_id=user_id,
        comment=comment,
        status="PENDING",
        user_token=user_token,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You have already reported this scan.",
        )
    return {"message": "Report submitted.", "report_id": result.get("report_id")}


@app.get(
    "/api/v1/user/reports",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def list_user_reports(
    user: dict = Depends(require_user),
    request: Request = None,
) -> List[Dict[str, Any]]:
    """List the authenticated user's reports."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    user_id = user.get("id", "")
    reports = await app_state.supabase.get_reports_for_user(
        user_id=user_id, user_token=user_token
    )
    return reports


# ============================================================================
# Admin Report Review — review and decide on user reports
# SRS Ref: 5.4, 5.5, 6.3 (ReviewDecision entity)
# ============================================================================
@app.get(
    "/api/v1/admin/reports",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def list_pending_reports(
    admin: dict = Depends(require_admin),
    request: Request = None,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List reports for admin review. Supports optional status filter (SRS 5.4)."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    if status and status not in ("PENDING", "INVESTIGATING", "OVERTURNED", "UPHELD"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid status filter.",
        )
    return await app_state.supabase.get_all_reports(status=status, user_token=user_token)


@app.patch(
    "/api/v1/admin/reports/{report_id}",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def review_report(
    report_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
) -> Dict[str, str]:
    """Record an admin review decision (OVERTURNED, UPHELD, INVESTIGATING)."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    decision = payload.get("decision")
    reason = payload.get("reason", "").strip()

    if decision not in ("OVERTURNED", "UPHELD", "INVESTIGATING"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="decision must be OVERTURNED, UPHELD, or INVESTIGATING.",
        )
    if not reason:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="reason is required.",
        )

    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    admin_id = admin.get("id", "")

    result = await app_state.supabase.record_review_decision(
        decision_id=f"dec-{int(time.time() * 1000)}",
        report_id=report_id,
        admin_id=admin_id,
        decision=decision,
        reason=reason,
        user_token=user_token,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found.",
        )

    report_status = "OVERTURNED" if decision == "OVERTURNED" else ("UPHELD" if decision == "UPHELD" else "INVESTIGATING")
    await app_state.supabase.update_report_status(
        report_id=report_id, status=report_status, user_token=user_token
    )

    await app_state.supabase.record_audit_event(
        event_id=f"aud-{int(time.time() * 1000)}",
        admin_id=admin_id,
        action="report_review",
        target=report_id,
        reason=f"{decision}: {reason}",
        user_token=user_token,
    )

    return {
        "message": f"Review decision recorded: {decision}",
        "report_id": report_id,
        "decision": decision,
    }


# ============================================================================
# Admin Allow/Block List — policy entries
# SRS Ref: 5.6, 7.1 (PolicyEntry entity)
# ============================================================================
@app.get(
    "/api/v1/admin/policies",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def list_policies(
    admin: dict = Depends(require_admin),
    request: Request = None,
) -> List[Dict[str, Any]]:
    """List all active allow/block policy entries."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    return await app_state.supabase.get_active_policies(user_token=user_token)


@app.post(
    "/api/v1/admin/policies",
    status_code=status.HTTP_201_CREATED,
    tags=["Admin Console"],
)
async def create_policy(
    request: Request,
    admin: dict = Depends(require_admin),
) -> Dict[str, str]:
    """Create an allow/block policy entry."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    entry_type = payload.get("type")
    hostname = payload.get("hostname", "").strip().lower()
    reason = payload.get("reason", "").strip()
    scope = payload.get("scope", "exact")
    expiry = payload.get("expiry")

    if entry_type not in ("ALLOW", "BLOCK"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="type must be ALLOW or BLOCK.",
        )
    if not hostname:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="hostname is required.",
        )
    if not reason:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="reason is required.",
        )

    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    admin_id = admin.get("id", "")
    result = await app_state.supabase.record_policy_entry(
        entry_id=f"pol-{int(time.time() * 1000)}",
        type=entry_type,
        hostname=hostname,
        scope=scope,
        reason=reason,
        created_by=admin_id,
        expiry=expiry,
        active=True,
        user_token=user_token,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create policy entry.",
        )

    await app_state.supabase.record_audit_event(
        event_id=f"aud-{int(time.time() * 1000)}",
        admin_id=admin_id,
        action="policy_create",
        target=hostname,
        reason=f"{entry_type} {scope}: {reason}",
        user_token=user_token,
    )

    return {
        "message": f"Policy entry created: {entry_type} {hostname}",
        "entry_id": result.get("entry_id"),
    }


# ============================================================================
# Admin Overview — dashboard metrics from database records
# SRS Ref: 5.2 (Admin Overview)
# ============================================================================
@app.get(
    "/api/v1/admin/overview",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_overview(
    admin: dict = Depends(require_admin),
    request: Request = None,
) -> Dict[str, Any]:
    """Admin overview metrics derived from database records."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    all_scans = await app_state.supabase.select(
        "scans", columns="*", user_token=user_token
    )

    total_scans = len(all_scans)
    phishing_count = sum(1 for s in all_scans if s.get("verdict") == "PHISHING")
    suspicious_count = sum(1 for s in all_scans if s.get("verdict") == "SUSPICIOUS")
    safe_count = sum(1 for s in all_scans if s.get("verdict") == "SAFE")
    unknown_count = sum(1 for s in all_scans if s.get("verdict") == "UNKNOWN")

    pending_reports = await app_state.supabase.get_pending_reports(user_token=user_token)
    open_reports = len(pending_reports)

    blocked_events = await app_state.supabase.select(
        "prevention_events", columns="*", filters={"action": "BLOCKED"}, user_token=user_token
    )

    # Recent detections (threat feed data) and reports for overview panels
    recent_detections = await app_state.supabase.get_threat_feed(limit=10, user_token=user_token)
    recent_reports = await app_state.supabase.get_all_reports(user_token=user_token)
    recent_reports = recent_reports[:10]

    # Scan trend: group scans by day for last 30 days
    import collections
    all_scans_for_trend = await app_state.supabase.select(
        "scans", columns="created_at,verdict", order="created_at.desc", limit=5000, user_token=user_token
    )
    day_counts = collections.OrderedDict()
    for s in all_scans_for_trend:
        day = (s.get("created_at") or "")[:10]
        if day:
            day_counts[day] = day_counts.get(day, 0) + 1
    scan_trend = [{"label": d, "date": d, "count": c} for d, c in sorted(day_counts.items())][-30:]

    return {
        "total_scans": total_scans,
        "phishing_detections": phishing_count,
        "suspicious_detections": suspicious_count,
        "safe_scans": safe_count,
        "unverified_scans": unknown_count,
        "open_reports": open_reports,
        "blocked_events": len(blocked_events),
        "average_scan_latency": "Not available",
        "recent_detections": recent_detections,
        "recent_reports": recent_reports,
        "scan_trend": scan_trend,
        "note": "All metrics derived from database records. No fabricated numbers.",
    }

# ============================================================================
# User Preferences — save or update protection settings
# ============================================================================
@app.post(
    "/api/v1/user/preferences",
    status_code=status.HTTP_200_OK,
    tags=["User Portal"],
)
async def save_user_preferences(
    request: Request,
    user: dict = Depends(require_user),
) -> Dict[str, Any]:
    """
    Saves or updates user preferences in Supabase.
    Identifies the user via the Bearer JWT token.
    """
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        ) from exc

    user_token = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        user_token = auth_header[7:]

    user_id = user.get("id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User ID not found in token session.",
        )

    # Use the established Supabase client to upsert preferences
    try:
        response = await app_state.supabase.upsert(
            "user_preferences",
            {
                "user_id": user_id,
                "password_field_lock": payload.get("password_field_lock", True),
                "hover_prefetch": payload.get("hover_prefetch", True),
                "suspicious_page_warning": payload.get("suspicious_page_warning", True),
                "unknown_page_behavior": payload.get("unknown_page_behavior", "warn"),
                "updated_at": datetime.now(timezone.utc).isoformat()
            },
            user_token=user_token
        )
        if response is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Database upsert returned null response.",
            )
        return {"status": "success", "message": "Preferences saved."}
    except Exception as e:
        logger.error("Failed to save preferences for user %s: %s", user_id, str(e))
        raise HTTPException(status_code=500, detail=f"Internal Database Error: {str(e)}")
# ============================================================================
# System Health — backend health check
# SRS Ref: 5.8 (System Health)
# ============================================================================
@app.get(
    "/api/v1/health",
    status_code=status.HTTP_200_OK,
    tags=["Health"],
)
async def system_health() -> Dict[str, Any]:
    """System health status using actual component checks."""
    checks = {
        "l1_cache": app_state.sqlite_store is not None,
        "l2_fast_gate": app_state.gatekeeper is not None,
        "l3_graph": app_state.graph_engine is not None,
        "l4_agent": app_state.memory_store is not None,
        "supabase": bool(supabase.supabase_url),
    }
    all_healthy = all(checks.values())
    return {
        "status": "healthy" if all_healthy else "degraded",
        "engines": checks,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ============================================================================
# Admin Threat Feed (SRS 5.3)
# ============================================================================
@app.get(
    "/api/v1/admin/threat-feed",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_threat_feed(
    admin: dict = Depends(require_admin),
    request: Request = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """System-wide list of recent PHISHING and SUSPICIOUS detections."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    return await app_state.supabase.get_threat_feed(limit=limit, user_token=user_token)


# ============================================================================
# Admin Users (SRS 5.7)
# ============================================================================
@app.get(
    "/api/v1/admin/users",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_list_users(
    admin: dict = Depends(require_admin),
    request: Request = None,
) -> List[Dict[str, Any]]:
    """List all users with scan and report counts."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    return await app_state.supabase.get_all_users(user_token=user_token)


@app.get(
    "/api/v1/admin/users/{user_id}",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_user_detail(
    user_id: str,
    admin: dict = Depends(require_admin),
    request: Request = None,
) -> Dict[str, Any]:
    """Get a user's profile, scans, and reports."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    detail = await app_state.supabase.get_user_detail(user_id, user_token=user_token)
    if not detail:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return detail


# ============================================================================
# Admin Audit Logs (SRS 5.9)
# ============================================================================
@app.get(
    "/api/v1/admin/audit-logs",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_audit_logs(
    admin: dict = Depends(require_admin),
    request: Request = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Read-only audit log of admin actions."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    return await app_state.supabase.get_audit_logs(limit=limit, user_token=user_token)


# ============================================================================
# Admin Report Detail (SRS 5.5)
# ============================================================================
@app.get(
    "/api/v1/admin/reports/{report_id}",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_report_detail(
    report_id: str,
    admin: dict = Depends(require_admin),
    request: Request = None,
) -> Dict[str, Any]:
    """Get a single report with scan evidence and review decisions."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    detail = await app_state.supabase.get_report_detail(report_id, user_token=user_token)
    if not detail:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found.",
        )
    return detail


# ============================================================================
# Admin Policy Deactivate (SRS 5.6)
# ============================================================================
@app.patch(
    "/api/v1/admin/policies/{entry_id}",
    status_code=status.HTTP_200_OK,
    tags=["Admin Console"],
)
async def admin_deactivate_policy(
    entry_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
) -> Dict[str, str]:
    """Deactivate a policy entry (set active=false)."""
    user_token = None
    if request:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            user_token = auth_header[7:]

    admin_id = admin.get("id", "")
    result = await app_state.supabase.deactivate_policy(entry_id, user_token=user_token)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy entry not found.",
        )

    await app_state.supabase.record_audit_event(
        event_id=f"aud-{int(time.time() * 1000)}",
        admin_id=admin_id,
        action="policy_deactivated",
        target=entry_id,
        reason="Deactivated by admin",
        user_token=user_token,
    )

    return {"message": f"Policy entry {entry_id} deactivated."}