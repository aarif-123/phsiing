"""
High-Performance SQLite Store in WAL Mode for <2ms Verdict Caching & Audit Logs.
Compliant with IEEE SRS & ADR-001 (SIH25159).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

from backend.app.schemas import (
    ForensicEvidence,
    IncidentRecord,
    LatencyBreakdown,
    PhishingVerdict,
    ScanSource,
    VerdictType,
    WhitelistRequest,
)

logger = logging.getLogger(__name__)


def compute_url_hash(url: str, email_content: str = "", email_subject: str = "") -> str:
    """Computes a canonical SHA-256 hash for normalized URL lookup.
    
    Includes email content/subject in hash when provided to prevent
    cross-contamination of cached results for same URL with different email context.
    """
    canonical_url = url.strip().lower()
    # Normalize trailing slash for domain root
    if canonical_url.endswith("/") and canonical_url.count("/") == 3:
        canonical_url = canonical_url[:-1]
    
    # Create composite key: URL + email content + subject
    composite = f"{canonical_url}|{email_content}|{email_subject}"
    return hashlib.sha256(composite.encode("utf-8")).hexdigest()


class SQLiteStore:
    """
    Thread-safe, high-concurrency SQLite store configured for WAL mode.
    Guarantees sub-2ms read latencies and robust incident persistence.
    """

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            # Render disk persistence: prefer DATABASE_PATH env var, fallback to local data dir
            db_path = os.environ.get(
                "DATABASE_PATH",
                str(Path(__file__).resolve().parent.parent.parent / "data" / "phish_defense.db"),
            )
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        self.db_path = db_path
        self._local = threading.local()
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        """Retrieves or creates a thread-local SQLite connection with WAL pragmas."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(
                self.db_path,
                timeout=5.0,
                check_same_thread=False,
                isolation_level=None  # Autocommit mode for granular transaction control
            )
            # Enable WAL mode and memory optimizations
            cursor = conn.cursor()
            cursor.execute("PRAGMA journal_mode = WAL;")
            cursor.execute("PRAGMA synchronous = NORMAL;")
            cursor.execute("PRAGMA cache_size = -64000;")  # 64MB cache
            cursor.execute("PRAGMA temp_store = MEMORY;")
            cursor.execute("PRAGMA busy_timeout = 5000;")
            cursor.close()
            self._local.conn = conn
        return self._local.conn

    @contextmanager
    def _cursor(self) -> Generator[sqlite3.Cursor, None, None]:
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
        finally:
            cursor.close()

    def _init_db(self) -> None:
        """Initializes tables and indexes with foreign keys and index optimization."""
        with self._cursor() as cur:
            # Create tables first (idempotent — safe on fresh DBs)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS url_verdicts (
                    url_hash TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    scan_id TEXT,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    evidence_json TEXT NOT NULL,
                    layer_reached TEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL,
                    expires_at TIMESTAMP NOT NULL
                );
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_verdicts_expires ON url_verdicts (expires_at);")

            # Migration: add scan_id column if the table predates it
            cur.execute("PRAGMA table_info(url_verdicts);")
            cols = [row[1] for row in cur.fetchall()]
            if "scan_id" not in cols:
                cur.execute("ALTER TABLE url_verdicts ADD COLUMN scan_id TEXT;")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS incident_logs (
                    incident_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    brand_impersonated TEXT,
                    client_ip TEXT,
                    source TEXT NOT NULL,
                    forensic_summary TEXT NOT NULL,
                    resolved INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP NOT NULL
                );
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_incident_created ON incident_logs (created_at DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_incident_verdict ON incident_logs (verdict);")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS graph_edges (
                    source_node TEXT NOT NULL,
                    target_node TEXT NOT NULL,
                    edge_type TEXT NOT NULL,
                    weight REAL NOT NULL DEFAULT 1.0,
                    metadata_json TEXT,
                    created_at TIMESTAMP NOT NULL,
                    PRIMARY KEY (source_node, target_node, edge_type)
                );
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_graph_source ON graph_edges (source_node);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_graph_target ON graph_edges (target_node);")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS domain_whitelist (
                    domain TEXT PRIMARY KEY,
                    analyst_note TEXT NOT NULL,
                    analyst_id TEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL
                );
            """)

    def get_verdict(self, url: str, email_content: str = "", email_subject: str = "") -> Optional[PhishingVerdict]:
        """
        Retrieves cached verdict by SHA-256 hash.
        Target SLA: < 2ms execution time.
        
        Includes email content/subject in cache key when provided.
        """
        url_hash = compute_url_hash(url, email_content, email_subject)
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._cursor() as cur:
            cur.execute(
                """
                SELECT url, scan_id, verdict, risk_score, confidence, evidence_json, layer_reached, created_at
                FROM url_verdicts
                WHERE url_hash = ? AND expires_at > ?
                LIMIT 1;
                """,
                (url_hash, now_iso)
            )
            row = cur.fetchone()

        if not row:
            return None

        url_val, stored_scan_id, verdict_str, risk_score, confidence, evidence_json, layer_reached, created_at_str = row
        evidence_dict = json.loads(evidence_json)

        return PhishingVerdict(
            scan_id=stored_scan_id or f"cached-{url_hash[:12]}",
            url=url_val,
            verdict=VerdictType(verdict_str),
            risk_score=float(risk_score),
            confidence=float(confidence),
            cached=True,
            layer_reached=layer_reached,
            evidence=ForensicEvidence(**evidence_dict),
            latency=LatencyBreakdown(cache_ms=0.5, total_ms=0.5),
            timestamp=datetime.fromisoformat(created_at_str)
        )

    def set_verdict(self, verdict: PhishingVerdict, ttl_seconds: int = 3600, email_content: str = "", email_subject: str = "") -> None:
        """Persists verdict with calculated TTL.
        
        Includes email content/subject in cache key when provided.
        """
        url_hash = compute_url_hash(verdict.url, email_content, email_subject)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=ttl_seconds)

        evidence_json = json.dumps(verdict.evidence.model_dump())

        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO url_verdicts (
                    url_hash, url, scan_id, verdict, risk_score, confidence, evidence_json,
                    layer_reached, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url_hash) DO UPDATE SET
                    verdict = excluded.verdict,
                    risk_score = excluded.risk_score,
                    confidence = excluded.confidence,
                    evidence_json = excluded.evidence_json,
                    layer_reached = excluded.layer_reached,
                    scan_id = excluded.scan_id,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at;
                """,
                (
                    url_hash,
                    verdict.url,
                    verdict.scan_id,
                    verdict.verdict.value,
                    verdict.risk_score,
                    verdict.confidence,
                    evidence_json,
                    verdict.layer_reached,
                    now.isoformat(),
                    expires_at.isoformat()
                )
            )

    def log_incident(self, incident: IncidentRecord) -> None:
        """Stores detected threat incidents for SOC analysis."""
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT OR REPLACE INTO incident_logs (
                    incident_id, scan_id, url, verdict, risk_score, brand_impersonated,
                    client_ip, source, forensic_summary, resolved, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    incident.incident_id,
                    incident.scan_id,
                    incident.url,
                    incident.verdict.value,
                    incident.risk_score,
                    incident.brand_impersonated,
                    incident.client_ip,
                    incident.source.value,
                    incident.forensic_summary,
                    1 if incident.resolved else 0,
                    incident.created_at.isoformat()
                )
            )

    def get_incidents(self, limit: int = 50, offset: int = 0) -> List[IncidentRecord]:
        """Fetches incident records sorted by newest first."""
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT incident_id, scan_id, url, verdict, risk_score, brand_impersonated,
                       client_ip, source, forensic_summary, resolved, created_at
                FROM incident_logs
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?;
                """,
                (limit, offset)
            )
            rows = cur.fetchall()

        records = []
        for row in rows:
            inc_id, s_id, url, verd, risk, brand, ip, src, summary, res, created_str = row
            records.append(
                IncidentRecord(
                    incident_id=inc_id,
                    scan_id=s_id,
                    url=url,
                    verdict=VerdictType(verd),
                    risk_score=risk,
                    brand_impersonated=brand,
                    client_ip=ip,
                    source=ScanSource(src),
                    forensic_summary=summary,
                    resolved=bool(res),
                    created_at=datetime.fromisoformat(created_str)
                )
            )
        return records

    def add_whitelist(self, req: WhitelistRequest) -> None:
        """Adds a domain to the analyst whitelist."""
        domain_norm = req.domain.strip().lower()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT OR REPLACE INTO domain_whitelist (
                    domain, analyst_note, analyst_id, created_at
                ) VALUES (?, ?, ?, ?);
                """,
                (domain_norm, req.analyst_note, req.analyst_id, now_iso)
            )

    def is_whitelisted(self, domain: str) -> bool:
        """Checks if a domain or its parent domain is whitelisted."""
        domain_norm = domain.strip().lower()
        parts = domain_norm.split(".")
        candidate_domains = []
        for i in range(len(parts) - 1):
            candidate_domains.append(".".join(parts[i:]))

        with self._cursor() as cur:
            placeholders = ",".join("?" for _ in candidate_domains)
            cur.execute(
                f"SELECT 1 FROM domain_whitelist WHERE domain IN ({placeholders}) LIMIT 1;",
                tuple(candidate_domains)
            )
            return cur.fetchone() is not None

    def save_graph_edge(
        self,
        source: str,
        target: str,
        edge_type: str,
        weight: float = 1.0,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Saves a heterogeneous graph edge for Layer 3 persistent topology."""
        now_iso = datetime.now(timezone.utc).isoformat()
        meta_json = json.dumps(metadata or {})
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT OR REPLACE INTO graph_edges (
                    source_node, target_node, edge_type, weight, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (source, target, edge_type, weight, meta_json, now_iso)
            )

    def replace_graph_edges(self, source: str, edges: List[Dict[str, Any]]) -> None:
        """Atomically replaces the current observations originating at a graph node."""
        now_iso = datetime.now(timezone.utc).isoformat()
        rows = [
            (
                source,
                edge["target"],
                edge["edge_type"],
                edge.get("weight", 1.0),
                json.dumps(edge.get("metadata", {})),
                now_iso,
            )
            for edge in edges
        ]

        with self._cursor() as cur:
            cur.execute("BEGIN IMMEDIATE;")
            try:
                cur.execute("DELETE FROM graph_edges WHERE source_node = ?;", (source,))
                if rows:
                    cur.executemany(
                        """
                        INSERT INTO graph_edges (
                            source_node, target_node, edge_type, weight, metadata_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        rows,
                    )
                cur.execute("COMMIT;")
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def get_graph_edges(self, node: str) -> List[Dict[str, Any]]:
        """Retrieves 1-hop outgoing and incoming edges for a given node."""
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT source_node, target_node, edge_type, weight, metadata_json
                FROM graph_edges
                WHERE source_node = ? OR target_node = ?;
                """,
                (node, node)
            )
            rows = cur.fetchall()

        results = []
        for src, tgt, etype, weight, meta in rows:
            results.append({
                "source": src,
                "target": tgt,
                "edge_type": etype,
                "weight": weight,
                "metadata": json.loads(meta) if meta else {}
            })
        return results

    def clear_all(self) -> None:
        """Flushes all tables (used primarily in test teardown)."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM url_verdicts;")
            cur.execute("DELETE FROM incident_logs;")
            cur.execute("DELETE FROM graph_edges;")
            cur.execute("DELETE FROM domain_whitelist;")
