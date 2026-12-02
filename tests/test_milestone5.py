"""
Milestone 5 Test Suite: FastAPI Gateway, Chrome Extension MV3 & Dashboard Integration.
Compliant with IEEE SRS & SIH25159 Verification Standards.
"""

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from backend.app.main import app, app_state
from backend.app.graph_engine.domain_graph import DNSReconData
from backend.app.schemas import VerdictType
from dashboard.explanations import build_scan_explanation


@pytest.fixture(scope="module")
def api_client():
    """Initializes FastAPI test client executing through application lifespan."""
    with TestClient(app) as client:
        yield client


class TestFastAPIGateway:
    """Verifies REST API endpoints, lifespan model pre-loading, and latency."""

    def test_healthz_and_readyz(self, api_client: TestClient):
        r_health = api_client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "healthy"

        r_ready = api_client.get("/readyz")
        assert r_ready.status_code == 200
        data = r_ready.json()
        assert data["status"] == "ready"
        assert data["engines"]["l1_cache"] is True
        assert data["engines"]["l2_fast_gate"] is True
        assert data["engines"]["l3_graph"] is True

    def test_scan_url_pipeline_and_cache(self, api_client: TestClient):
        # Clear database to guarantee test independence
        app_state.sqlite_store.clear_all()
        target_url = "https://www.aicte-india.org"
        
        # First scan (Cache Miss -> Evaluates through Fast Gate)
        resp1 = api_client.post("/api/v1/scan/url", json={"url": target_url})
        assert resp1.status_code == 200
        v1 = resp1.json()
        assert v1["verdict"] == "BENIGN"
        assert v1["cached"] is False
        assert "X-Process-Time-Ms" in resp1.headers

        # Second scan (Cache Hit -> Served directly from L1 WAL Cache in < 2ms)
        resp2 = api_client.post("/api/v1/scan/url", json={"url": target_url})
        assert resp2.status_code == 200
        v2 = resp2.json()
        assert v2["cached"] is True
        assert v2["verdict"] == "BENIGN"
        assert v2["latency"]["cache_ms"] < 2.0

    def test_phishing_url_scan_and_incident_logging(self, api_client: TestClient):
        phish_url = "http://aicte-scholarship-kyc-verify.xyz/update-pan"
        resp = api_client.post(
            "/api/v1/scan/url",
            json={
                "url": phish_url,
                "email_content": "URGENT: Verify your scholarship KYC or your funds will be cancelled within 24 hours.",
                "email_subject": "AICTE KYC Expiration Warning"
            }
        )
        assert resp.status_code == 200
        v = resp.json()
        assert v["verdict"] == "PHISHING"
        assert v["risk_score"] >= 0.85

        # Check incidents endpoint
        inc_resp = api_client.get("/api/v1/incidents?limit=10")
        assert inc_resp.status_code == 200
        incidents = inc_resp.json()
        assert len(incidents) >= 1

    def test_whitelist_endpoint(self, api_client: TestClient):
        wl_resp = api_client.post(
            "/api/v1/whitelist",
            json={
                "domain": "verified-partner.ac.in",
                "analyst_note": "Accredited university partner domain",
                "analyst_id": "SOC_ANALYST_99"
            }
        )
        assert wl_resp.status_code == 201

        # Scanning whitelisted domain returns BENIGN immediately
        scan_wl = api_client.post("/api/v1/scan/url", json={"url": "https://verified-partner.ac.in/portal"})
        assert scan_wl.status_code == 200
        assert scan_wl.json()["verdict"] == "BENIGN"

    def test_graph_endpoint_refreshes_live_dns_and_shared_infrastructure(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ):
        app_state.sqlite_store.clear_all()
        app_state.sqlite_store.save_graph_edge(
            source="domain:previous-observation.test",
            target="ns:shared-live.test",
            edge_type="MANAGED_BY",
            metadata={"recon_domain": "previous-observation.test"},
        )
        current_records = {
            "a_records": ["203.0.113.20"],
            "ns_records": ["shared-live.test"],
        }

        async def fake_recon(domain: str, use_test_seeds: bool = True) -> DNSReconData:
            assert use_test_seeds is False
            return DNSReconData(
                domain=domain,
                a_records=current_records["a_records"],
                ns_records=current_records["ns_records"],
                asn="AS64500",
            )

        monkeypatch.setattr(app_state.graph_engine, "perform_recon_async", fake_recon)

        first = api_client.get("/api/v1/graph/current-observation.test")
        assert first.status_code == 200
        first_data = first.json()
        first_nodes = {node["id"] for node in first_data["nodes"]}
        assert "ip:203.0.113.20" in first_nodes
        assert "domain:previous-observation.test" in first_nodes
        assert first_data["evidence"]["a_records"] == ["203.0.113.20"]

        current_records["a_records"] = ["203.0.113.21"]
        current_records["ns_records"] = ["ns2.current-observation.test"]
        second = api_client.get("/api/v1/graph/current-observation.test")
        assert second.status_code == 200
        second_nodes = {node["id"] for node in second.json()["nodes"]}
        assert "ip:203.0.113.21" in second_nodes
        assert "ip:203.0.113.20" not in second_nodes
        assert "domain:previous-observation.test" not in second_nodes


class TestChromeExtensionManifest:
    """Verifies Manifest V3 structure and asset validity."""

    def test_manifest_v3_structure(self):
        manifest_path = Path(__file__).resolve().parent.parent / "extension" / "manifest.json"
        assert manifest_path.exists()

        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        assert manifest["manifest_version"] == 3
        assert "background" in manifest
        assert manifest["background"]["service_worker"] == "background.js"
        assert len(manifest["content_scripts"]) >= 1
        assert "content.js" in manifest["content_scripts"][0]["js"]

    def test_extension_scripts_exist(self):
        ext_dir = Path(__file__).resolve().parent.parent / "extension"
        assert (ext_dir / "background.js").exists()
        assert (ext_dir / "content.js").exists()
        assert (ext_dir / "popup" / "popup.html").exists()
        assert (ext_dir / "popup" / "popup.js").exists()
        assert (ext_dir / "popup" / "popup.css").exists()


class TestFrontendDecisionExplanation:
    def test_brand_policy_override_is_explained(self):
        explanation = build_scan_explanation({
            "verdict": "PHISHING",
            "risk_score": 1.0,
            "layer_reached": "L4_AGENT",
            "cached": False,
            "evidence": {
                "brand_impersonated": "AICTE",
                "hard_policy_triggered": True,
                "reasons": ["Unauthorized domain impersonating AICTE."],
            },
        })

        assert "AICTE" in explanation["summary"]
        assert "deterministic brand-protection rule" in explanation["summary"]
        assert "isolated page inspection" in explanation["method"]

    def test_cached_result_warns_that_new_context_was_not_reanalyzed(self):
        explanation = build_scan_explanation({
            "verdict": "BENIGN",
            "risk_score": 0.02,
            "layer_reached": "L2_FAST_GATE",
            "cached": True,
            "evidence": {"reasons": []},
        })

        assert "newly entered email subject or message was not evaluated" in explanation["summary"]
        assert "was not analyzed again" in explanation["method"]

    def test_benign_explanation_does_not_promise_safety(self):
        explanation = build_scan_explanation({
            "verdict": "BENIGN",
            "risk_score": 0.03,
            "layer_reached": "L2_FAST_GATE",
            "cached": False,
            "evidence": {"reasons": []},
        })

        assert "not a guarantee" in explanation["summary"]
