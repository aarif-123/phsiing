"""
Milestone 3 Test Suite: Layer 3 Graph Engine (Heterogeneous Graph, CDN Attenuation, GraphSAGE).
Compliant with IEEE SRS & SIH25159 Verification Standards.
"""

import asyncio
import tempfile
import time
import pytest
import networkx as nx

from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.graph_engine.domain_graph import (
    CDN_ASNS,
    CDN_ATTENUATION_WEIGHT,
    DEDICATED_EDGE_WEIGHT,
    DNSReconData,
    DomainGraphEngine,
    build_ego_graph,
    is_cdn_nameserver,
)


@pytest.fixture
def graph_engine():
    """Initializes graph engine with an isolated temporary SQLite database."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        store = SQLiteStore(db_path=tf.name)
    engine = DomainGraphEngine(sqlite_store=store)
    yield engine


class TestGraphEngineTopology:
    """Verifies heterogeneous graph construction and CDN attenuation rules."""

    def test_cdn_nameserver_detection(self):
        assert is_cdn_nameserver("cloe.ns.cloudflare.com") is True
        assert is_cdn_nameserver("ns-123.awsdns-45.com") is True
        assert is_cdn_nameserver("ns1.my-own-dedicated-server.com") is False

    def test_cdn_edge_attenuation(self):
        # Case A: Domain behind Cloudflare CDN
        cdn_recon = DNSReconData(
            domain="safe-startup-site.com",
            a_records=["104.21.45.10"],
            ns_records=["cloe.ns.cloudflare.com", "dave.ns.cloudflare.com"],
            asn="AS13335",
            is_cdn_hosted=True
        )
        G_cdn, _ = build_ego_graph("safe-startup-site.com", cdn_recon, lexical_prior=0.05)
        edge_data = G_cdn.get_edge_data("domain:safe-startup-site.com", "ip:104.21.45.10")
        assert edge_data["weight"] == CDN_ATTENUATION_WEIGHT

        # Case B: Domain on dedicated hosting infrastructure
        dedicated_recon = DNSReconData(
            domain="custom-bulletproof-host.xyz",
            a_records=["198.51.100.88"],
            ns_records=["ns1.bulletproof-dns.ru"],
            asn="AS99999",
            is_cdn_hosted=False
        )
        G_ded, _ = build_ego_graph("custom-bulletproof-host.xyz", dedicated_recon, lexical_prior=0.6)
        edge_data_ded = G_ded.get_edge_data("domain:custom-bulletproof-host.xyz", "ip:198.51.100.88")
        assert edge_data_ded["weight"] == DEDICATED_EDGE_WEIGHT


@pytest.mark.asyncio
class TestGraphSAGEInference:
    """Verifies Inductive GraphSAGE forward pass and multi-hop guilt-by-association."""

    async def test_benign_domain_graph_evaluation(self, graph_engine: DomainGraphEngine):
        score, evidence, reasons = await graph_engine.evaluate_graph_risk(
            domain="aicte-india.org",
            lexical_prior=0.02
        )
        assert score <= 0.20
        assert evidence["node_count"] >= 3
        assert len(reasons) == 0

    async def test_multihop_malicious_infrastructure_propagation(self, graph_engine: DomainGraphEngine):
        """
        Zero-day domain with a deceptively clean name, but sharing a malicious nameserver
        cluster (ns1.bulletproof-dns.ru). GraphSAGE must propagate threat and output high risk.
        """
        zero_day_recon = DNSReconData(
            domain="aicte-national-kyc-verify-portal.top",
            a_records=["198.51.100.88"],
            ns_records=["ns1.bulletproof-dns.ru"],
            asn="AS99999",
            age_days=2,
            is_cdn_hosted=False
        )
        score, evidence, reasons = await graph_engine.evaluate_graph_risk(
            domain="aicte-national-kyc-verify-portal.top",
            lexical_prior=0.75,
            custom_recon=zero_day_recon
        )
        assert score >= 0.88
        assert len(reasons) >= 1
        assert any("malicious Nameserver" in r or "bulletproof IP" in r for r in reasons)

    async def test_edge_persistence_in_sqlite(self, graph_engine: DomainGraphEngine):
        recon = DNSReconData(
            domain="test-persist-graph.net",
            a_records=["203.0.113.55"],
            ns_records=["ns1.test-persist-graph.net"]
        )
        await graph_engine.evaluate_graph_risk(
            domain="test-persist-graph.net",
            custom_recon=recon
        )
        edges = graph_engine.sqlite_store.get_graph_edges("domain:test-persist-graph.net")
        assert len(edges) >= 2

    async def test_sub_200ms_latency_sla(self, graph_engine: DomainGraphEngine):
        """Verifies GraphSAGE forward pass and ego-graph construction meets < 200ms SLA."""
        recon = DNSReconData(
            domain="benchmark-latency-check.org",
            a_records=["192.0.2.1", "192.0.2.2"],
            ns_records=["ns1.benchmark-latency-check.org", "ns2.benchmark-latency-check.org"],
            asn="AS12345",
            age_days=60
        )
        latencies_ms = []
        iterations = 50

        for _ in range(iterations):
            start = time.perf_counter()
            _ = await graph_engine.evaluate_graph_risk(
                domain="benchmark-latency-check.org",
                custom_recon=recon
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)

        avg_latency = sum(latencies_ms) / len(latencies_ms)
        p95_latency = sorted(latencies_ms)[int(iterations * 0.95)]

        print(f"\n[Milestone 3 Benchmark] Graph Recon & GraphSAGE Avg: {avg_latency:.3f} ms | P95: {p95_latency:.3f} ms")
        assert avg_latency < 50.0, f"Average graph latency {avg_latency:.3f}ms exceeds 50ms"
        assert p95_latency < 200.0, f"P95 graph latency {p95_latency:.3f}ms exceeds 200ms SLA"
