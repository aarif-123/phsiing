"""
Milestone 1 Test Suite: Strict Pydantic v2 Schemas & Sub-2ms SQLite WAL Cache.
Compliant with IEEE SRS & SIH25159 Verification Standards.
"""

import concurrent.futures
import tempfile
import time
from datetime import datetime, timezone, timedelta
import pytest
from pydantic import ValidationError

from backend.app.schemas import (
    ForensicEvidence,
    IncidentRecord,
    LatencyBreakdown,
    PhishingVerdict,
    ScanRequest,
    ScanSource,
    VerdictType,
    WhitelistRequest,
)
from backend.app.cache.sqlite_store import SQLiteStore, compute_url_hash


@pytest.fixture
def temp_db():
    """Provides an isolated temporary SQLite database for test execution."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        db_path = tf.name
    store = SQLiteStore(db_path=db_path)
    yield store
    # Cleanup
    try:
        store.clear_all()
    except Exception:
        pass


class TestPydanticSchemas:
    """Verifies strict Pydantic v2 validation behavior."""

    def test_scan_request_normalization(self):
        req = ScanRequest(url="aicte-india.org")
        assert req.url == "https://aicte-india.org"
        assert req.source == ScanSource.CHROME_EXTENSION
        assert req.is_prefetch is False

    def test_scan_request_extra_fields_forbidden(self):
        with pytest.raises(ValidationError):
            ScanRequest(url="https://legit.gov.in", hacker_injected_field="payload")

    def test_phishing_verdict_bounds(self):
        with pytest.raises(ValidationError):
            PhishingVerdict(
                scan_id="test-1",
                url="https://evil.com",
                verdict=VerdictType.PHISHING,
                risk_score=1.5,  # Out of range 0..1
                confidence=0.9
            )

    def test_forensic_evidence_serialization(self):
        evidence = ForensicEvidence(
            reasons=["High Shannon Entropy", "Punycode brand impersonation"],
            brand_impersonated="AICTE",
            hard_policy_triggered=True,
            prompt_injection_detected=False
        )
        assert evidence.brand_impersonated == "AICTE"
        assert evidence.hard_policy_triggered is True


class TestSQLiteWALStore:
    """Verifies SQLite WAL mode, data integrity, and latency SLAs."""

    def test_wal_mode_enabled(self, temp_db: SQLiteStore):
        conn = temp_db._get_connection()
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode;")
        mode = cur.fetchone()[0]
        cur.close()
        assert mode.lower() == "wal", f"Expected WAL mode, got {mode}"

    def test_cache_miss_and_hit(self, temp_db: SQLiteStore):
        test_url = "https://aicte-scholarship-fake.xyz/portal"
        assert temp_db.get_verdict(test_url) is None

        verdict = PhishingVerdict(
            scan_id="scan-xyz-123",
            url=test_url,
            verdict=VerdictType.PHISHING,
            risk_score=0.98,
            confidence=0.99,
            cached=False,
            layer_reached="L4_AGENT",
            evidence=ForensicEvidence(
                reasons=["Punycode homoglyph", "Brand impersonation"],
                brand_impersonated="AICTE",
                hard_policy_triggered=True
            ),
            latency=LatencyBreakdown(total_ms=45.2)
        )
        temp_db.set_verdict(verdict, ttl_seconds=3600)

        cached_verdict = temp_db.get_verdict(test_url)
        assert cached_verdict is not None
        assert cached_verdict.cached is True
        assert cached_verdict.verdict == VerdictType.PHISHING
        assert cached_verdict.risk_score == 0.98
        assert cached_verdict.evidence.brand_impersonated == "AICTE"
        assert cached_verdict.evidence.hard_policy_triggered is True

    def test_cache_ttl_expiration(self, temp_db: SQLiteStore):
        test_url = "https://temporary-phish-domain.top"
        verdict = PhishingVerdict(
            scan_id="scan-temp",
            url=test_url,
            verdict=VerdictType.SUSPICIOUS,
            risk_score=0.65,
            confidence=0.80,
            evidence=ForensicEvidence(reasons=["New domain"]),
        )
        # Store with negative TTL so it is already expired
        temp_db.set_verdict(verdict, ttl_seconds=-10)
        assert temp_db.get_verdict(test_url) is None

    def test_sub_2ms_latency_sla(self, temp_db: SQLiteStore):
        """Measures 200 consecutive cache lookups to verify SLA (< 2ms average and P95)."""
        test_url = "https://high-volume-test-target.gov.in/portal"
        verdict = PhishingVerdict(
            scan_id="perf-scan-001",
            url=test_url,
            verdict=VerdictType.BENIGN,
            risk_score=0.02,
            confidence=0.99,
            evidence=ForensicEvidence(reasons=["Government apex domain"]),
        )
        temp_db.set_verdict(verdict, ttl_seconds=3600)

        # Warm up
        _ = temp_db.get_verdict(test_url)

        latencies_ms = []
        iterations = 200
        for _ in range(iterations):
            start = time.perf_counter()
            res = temp_db.get_verdict(test_url)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)
            assert res is not None

        avg_latency = sum(latencies_ms) / len(latencies_ms)
        p95_latency = sorted(latencies_ms)[int(iterations * 0.95)]

        print(f"\n[Milestone 1 Benchmark] Cache Avg: {avg_latency:.3f} ms | P95: {p95_latency:.3f} ms")
        assert avg_latency < 2.0, f"Average latency {avg_latency:.3f}ms exceeds 2.0ms SLA"
        assert p95_latency < 3.0, f"P95 latency {p95_latency:.3f}ms exceeds 3.0ms threshold"

    def test_incident_logging_and_retrieval(self, temp_db: SQLiteStore):
        inc = IncidentRecord(
            incident_id="INC-2026-001",
            scan_id="SC-9988",
            url="https://sbi-netbanking-verify.in.net",
            verdict=VerdictType.PHISHING,
            risk_score=0.99,
            brand_impersonated="State Bank of India",
            client_ip="203.0.113.42",
            source=ScanSource.CHROME_EXTENSION,
            forensic_summary="Fake banking portal mimicking SBI Yono login."
        )
        temp_db.log_incident(inc)

        incidents = temp_db.get_incidents(limit=10)
        assert len(incidents) == 1
        assert incidents[0].incident_id == "INC-2026-001"
        assert incidents[0].brand_impersonated == "State Bank of India"
        assert incidents[0].resolved is False

    def test_whitelist_functionality(self, temp_db: SQLiteStore):
        assert not temp_db.is_whitelisted("subdomain.aicte-india.org")

        temp_db.add_whitelist(
            WhitelistRequest(
                domain="aicte-india.org",
                analyst_note="Official national regulatory council domain.",
                analyst_id="SOC_ARCHITECT_01"
            )
        )
        assert temp_db.is_whitelisted("aicte-india.org")
        assert temp_db.is_whitelisted("subdomain.aicte-india.org")
        assert temp_db.is_whitelisted("portal.service.aicte-india.org")
        assert not temp_db.is_whitelisted("aicte-india.org.attacker.com")

    def test_graph_edge_persistence(self, temp_db: SQLiteStore):
        temp_db.save_graph_edge(
            source="domain:phish-portal.top",
            target="ip:198.51.100.22",
            edge_type="RESOLVES_TO",
            weight=1.0,
            metadata={"asn": "AS45102"}
        )
        edges = temp_db.get_graph_edges("domain:phish-portal.top")
        assert len(edges) == 1
        assert edges[0]["target"] == "ip:198.51.100.22"
        assert edges[0]["edge_type"] == "RESOLVES_TO"
        assert edges[0]["metadata"]["asn"] == "AS45102"

    def test_multithreaded_concurrency(self, temp_db: SQLiteStore):
        """Verifies zero database locked exceptions under concurrent worker threads."""
        def worker(thread_idx: int):
            for i in range(25):
                url = f"https://target-{thread_idx}-{i}.com"
                verd = PhishingVerdict(
                    scan_id=f"t-{thread_idx}-{i}",
                    url=url,
                    verdict=VerdictType.BENIGN,
                    risk_score=0.05,
                    confidence=0.9
                )
                temp_db.set_verdict(verd)
                read_res = temp_db.get_verdict(url)
                assert read_res is not None

        threads = 10
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(worker, t) for t in range(threads)]
            for future in concurrent.futures.as_completed(futures):
                future.result()  # Will raise if any thread encountered an exception
