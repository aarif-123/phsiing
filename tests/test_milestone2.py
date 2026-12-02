"""
Milestone 2 Test Suite: Layer 2 Fast-Gate (26 Features + LightGBM + Sub-50ms SLA).
Compliant with IEEE SRS & SIH25159 Verification Standards.
"""

import tempfile
import time
import pytest
import numpy as np

from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.fast_gate.url_features import (
    FEATURE_NAMES,
    compute_shannon_entropy,
    extract_url_features,
    is_ip_host,
)
from backend.app.fast_gate.gatekeeper import FastGatekeeper
from backend.app.schemas import VerdictType, WhitelistRequest


@pytest.fixture(scope="module")
def gatekeeper():
    """Initializes gatekeeper with an isolated temporary model directory."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        gk = FastGatekeeper(model_dir=tmp_dir)
        yield gk


class TestURLFeatures:
    """Verifies precision and boundary handling of the 26 lexical features."""

    def test_feature_count_and_names(self):
        assert len(FEATURE_NAMES) == 26
        _, vector = extract_url_features("https://example.com")
        assert vector.shape == (1, 26)

    def test_shannon_entropy_calculation(self):
        # Monotonous string has zero entropy
        assert compute_shannon_entropy("aaaaaaa") == 0.0
        # Highly random hex string has high entropy
        rand_entropy = compute_shannon_entropy("7f9a8b1c4e2d0f3a")
        assert rand_entropy > 3.0

    def test_ip_host_detection(self):
        assert is_ip_host("192.168.1.1") is True
        assert is_ip_host("192.168.1.1:8080") is True
        assert is_ip_host("2001:db8::1") is True
        assert is_ip_host("example.com") is False

    def test_punycode_detection(self):
        feat, _ = extract_url_features("https://xn--sbi-8ka.com/login")
        assert feat["is_punycode"] == 1.0

    def test_brand_in_subdomain(self):
        # Attacker putting trusted brand in subdomain
        feat, _ = extract_url_features("https://aicte.scholarship-grant-portal.xyz/login")
        assert feat["brand_in_subdomain"] == 1.0
        assert feat["suspicious_tld"] == 1.0

        # Legitimate apex brand domain should not flag brand_in_subdomain
        legit_feat, _ = extract_url_features("https://www.aicte-india.org")
        assert legit_feat["brand_in_subdomain"] == 0.0

    def test_suspicious_tld_and_keywords(self):
        feat, _ = extract_url_features("http://free-scholarship-kyc.top/verify")
        assert feat["suspicious_tld"] == 1.0
        assert feat["has_suspicious_keywords"] >= 2.0


class TestGatekeeperTriage:
    """Verifies fast-gate scoring, text urgency, and sub-50ms SLA."""

    def test_benign_domain_triage(self, gatekeeper: FastGatekeeper):
        url = "https://www.aicte-india.org"
        verdict, risk, conf, feats, reasons, latency_ms = gatekeeper.triage(url)
        assert verdict == VerdictType.BENIGN
        assert risk <= 0.15
        assert latency_ms < 50.0

    def test_obvious_phishing_triage(self, gatekeeper: FastGatekeeper):
        url = "http://aicte-kyc-verify-login.xyz/update-aadhaar"
        verdict, risk, conf, feats, reasons, latency_ms = gatekeeper.triage(
            url=url,
            email_content="URGENT: Your AICTE scholarship KYC has expired! Click here to update your Aadhaar and PAN immediately.",
            email_subject="Action Required: AICTE Scholarship Blocked"
        )
        assert verdict == VerdictType.PHISHING
        assert risk >= 0.88
        assert conf >= 0.90
        assert len(reasons) > 0
        assert latency_ms < 50.0

    def test_text_urgency_scorer(self, gatekeeper: FastGatekeeper):
        calm_text = "Here are the minutes of the curriculum review meeting held on Monday."
        calm_score = gatekeeper.score_text_urgency(calm_text)
        assert calm_score < 0.20

        urgent_text = "URGENT: Bank account suspended! KYC verification required within 24 hours. Enter OTP immediately."
        urgent_score = gatekeeper.score_text_urgency(urgent_text)
        assert urgent_score > 0.80

    def test_sub_50ms_latency_sla(self, gatekeeper: FastGatekeeper):
        """Verifies 100 consecutive fast-gate triage executions run within 50ms (typically < 5ms)."""
        test_url = "https://subdomain.portal-candidate.com/page?ref=check"
        latencies_ms = []
        iterations = 100

        for _ in range(iterations):
            start = time.perf_counter()
            _ = gatekeeper.triage(test_url)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)

        avg_latency = sum(latencies_ms) / len(latencies_ms)
        p95_latency = sorted(latencies_ms)[int(iterations * 0.95)]

        print(f"\n[Milestone 2 Benchmark] Fast-Gate Avg: {avg_latency:.3f} ms | P95: {p95_latency:.3f} ms")
        assert avg_latency < 20.0, f"Average latency {avg_latency:.3f}ms exceeds 20ms threshold"
        assert p95_latency < 50.0, f"P95 latency {p95_latency:.3f}ms exceeds 50ms SLA"
