"""Async Supabase REST client wrapper."""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger("phishguard.supabase")

class SupabaseClient:
    """Thin async wrapper around Supabase REST API."""

    def __init__(self) -> None:
        self.supabase_url = os.getenv("SUPABASE_URL", "").rstrip("/")
        self.service_role_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
        self.jwt_secret = os.getenv("SUPABASE_JWT_SECRET", "")
        self._client: Optional[httpx.AsyncClient] = None
        if not self.supabase_url or not self.service_role_key:
            logger.warning("Supabase URL or SERVICE_ROLE_KEY not set.")

    @property
    def base_url(self) -> str:
        return f"{self.supabase_url}/rest/v1"

    @property
    def service_headers(self) -> Dict[str, str]:
        return {
            "apikey": self.service_role_key,
            "Authorization": f"Bearer {self.service_role_key}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=10.0)
        return self._client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    # ------------------------------------------------------------------
    # Generic CRUD
    # ------------------------------------------------------------------
    async def insert(self, table: str, payload: Dict[str, Any], user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not self.supabase_url:
            return None
        client = await self._get_client()
        headers = self.service_headers.copy()
        if user_token:
            headers["Authorization"] = f"Bearer {user_token}"
        try:
            resp = await client.post(f"{self.base_url}/{table}", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data[0] if isinstance(data, list) and data else data
        except httpx.HTTPStatusError as exc:
            logger.error("Supabase insert failed on %s: %s - %s", table, exc.response.status_code, exc.response.text)
            return None
        except Exception as exc:
            logger.error("Supabase insert error on %s: %s", table, exc)
            return None

    async def select(self, table: str, columns: str = "*", filters: Optional[Dict[str, Any]] = None, order: Optional[str] = None, limit: Optional[int] = None, offset: Optional[int] = None, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.supabase_url:
            return []
        client = await self._get_client()
        headers = self.service_headers.copy()
        if user_token:
            headers["Authorization"] = f"Bearer {user_token}"

        params: Dict[str, Any] = {"select": columns}
        if filters:
            for key, val in filters.items():
                params[key] = f"eq.{val}"
        if order:
            params["order"] = order
        if limit is not None:
            params["limit"] = limit
        if offset is not None:
            params["offset"] = offset

        try:
            resp = await client.get(f"{self.base_url}/{table}", headers=headers, params=params)
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPStatusError as exc:
            logger.error("Supabase select failed on %s: %s - %s", table, exc.response.status_code, exc.response.text)
            return []
        except Exception as exc:
            logger.error("Supabase select error on %s: %s", table, exc)
            return []

    async def update(self, table: str, filter_col: str, filter_val: Any, payload: Dict[str, Any], user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not self.supabase_url:
            return None
        client = await self._get_client()
        headers = self.service_headers.copy()
        if user_token:
            headers["Authorization"] = f"Bearer {user_token}"

        try:
            resp = await client.patch(f"{self.base_url}/{table}?{filter_col}=eq.{filter_val}", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data[0] if isinstance(data, list) and data else data
        except httpx.HTTPStatusError as exc:
            logger.error("Supabase update failed on %s: %s - %s", table, exc.response.status_code, exc.response.text)
            return None
        except Exception as exc:
            logger.error("Supabase update error on %s: %s", table, exc)
            return None

    async def upsert(self, table: str, payload: Dict[str, Any], user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not self.supabase_url:
            return None
        client = await self._get_client()
        headers = self.service_headers.copy()
        headers["Prefer"] = "resolution=merge-duplicates,return=representation"
        if user_token:
            headers["Authorization"] = f"Bearer {user_token}"

        try:
            resp = await client.post(f"{self.base_url}/{table}?on_conflict=user_id", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data[0] if isinstance(data, list) and data else data
        except httpx.HTTPStatusError as exc:
            logger.error("Supabase upsert failed on %s: %s - %s", table, exc.response.status_code, exc.response.text)
            return None
        except Exception as exc:
            logger.error("Supabase upsert error on %s: %s", table, exc)
            return None

    # ------------------------------------------------------------------
    # Domain-specific helpers
    # ------------------------------------------------------------------
    async def record_scan(self, scan_id: str, user_id: Optional[str], redacted_url: str, original_domain: str, verdict: str, risk_score: float, confidence: float, evidence: Dict[str, Any], layer_reached: str, policy_decision: Optional[str], cache_status: str, source: str, is_prefetch: bool, client_ip: Optional[str], user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        # NOTE: client_ip is NOT a column in the scans table - do not include in payload
        payload = {
            "scan_id": scan_id,
            "user_id": user_id,
            "redacted_url": redacted_url,
            "original_domain": original_domain or "unknown",
            "verdict": verdict,
            "risk_score": risk_score,
            "confidence": confidence,
            "evidence": evidence,
            "layer_reached": layer_reached,
            "policy_decision": policy_decision,
            "cache_status": cache_status,
            "source": source,
            "is_prefetch": is_prefetch,
        }
        return await self.insert("scans", payload, user_token=user_token)

    async def record_prevention_event(self, event_id: str, scan_id: str, action: str, status: str = "completed", user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        # Map frontend action values to DB CHECK constraint: ['BLOCKED', 'WARNED', 'BYPASSED_WARNING', 'FAILED']
        action_map = {
            "block": "BLOCKED",
            "blocked": "BLOCKED",
            "warn": "WARNED",
            "warned": "WARNED",
            "unlock": "BYPASSED_WARNING",
            "bypass": "BYPASSED_WARNING",
            "prefetch": "WARNED",
            "scan": "WARNED",
            "failed": "FAILED",
        }
        db_action = action_map.get(action.lower() if action else "", action)
        if db_action not in ("BLOCKED", "WARNED", "BYPASSED_WARNING", "FAILED"):
            db_action = "WARNED"

        # scan_id is the TEXT scan_id (e.g. "scan-abc123"), matching the TEXT FK column.
        # If the scan row isn't in Supabase yet (race), store with scan_id=None (nullable FK)
        # so the prevention event is still recorded instead of failing with a 409/500.
        scans = await self.select("scans", columns="scan_id", filters={"scan_id": scan_id}, user_token=user_token)
        resolved_scan_id = scans[0]["scan_id"] if scans else None
        if not scans:
            logger.warning("Prevention event for unknown scan_id recording with NULL scan_id", scan_id)
        payload = {
            "event_id": event_id,
            "scan_id": resolved_scan_id,
            "action": db_action,
            "status": status,
            "details": {},
        }
        return await self.insert("prevention_events", payload, user_token=user_token)
    async def get_scan_by_id(self, scan_id: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        rows = await self.select("scans", columns="*", filters={"scan_id": scan_id}, user_token=user_token)
        return rows[0] if rows else None

    async def get_scans_for_user(self, user_id: str, limit: int = 50, offset: int = 0, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        return await self.select("scans", columns="*", filters={"user_id": user_id}, order="created_at.desc", limit=limit, offset=offset, user_token=user_token)

    async def record_report(self, report_id: str, scan_id: str, user_id: str, comment: str, status: str = "PENDING", user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"report_id": report_id, "scan_id": scan_id, "user_id": user_id, "comment": comment, "status": status}
        return await self.insert("reports", payload, user_token=user_token)

    async def get_reports_for_user(self, user_id: str, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        return await self.select("reports", columns="*", filters={"user_id": user_id}, order="submitted_at.desc", user_token=user_token)

    async def get_pending_reports(self, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        return await self.select("reports", columns="*", filters={"status": "PENDING"}, order="submitted_at.asc", user_token=user_token)

    async def record_review_decision(self, decision_id: str, report_id: str, admin_id: str, decision: str, reason: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"decision_id": decision_id, "report_id": report_id, "admin_id": admin_id, "decision": decision, "reason": reason}
        return await self.insert("review_decisions", payload, user_token=user_token)

    async def update_report_status(self, report_id: str, status: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return await self.update("reports", "report_id", report_id, {"status": status}, user_token=user_token)

    async def record_policy_entry(self, entry_id: str, type: str, hostname: str, scope: str, reason: str, created_by: str, expiry: Optional[str] = None, active: bool = True, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"entry_id": entry_id, "type": type, "hostname": hostname, "scope": scope, "reason": reason, "created_by": created_by, "expiry": expiry, "active": active}
        return await self.insert("policy_entries", payload, user_token=user_token)

    async def get_active_policies(self, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        return await self.select("policy_entries", columns="*", filters={"active": True}, order="created_at.desc", user_token=user_token)

    async def record_audit_event(self, event_id: str, admin_id: str, action: str, target: str, reason: Optional[str] = None, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"event_id": event_id, "admin_id": admin_id, "action": action, "target": target, "reason": reason}
        return await self.insert("audit_events", payload, user_token=user_token)

    async def record_user_preference(self, user_id: str, password_field_lock: bool = True, hover_prefetch: bool = True, suspicious_page_warning: bool = True, unknown_page_behavior: str = "warn", authoritative_source: str = "backend", user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"user_id": user_id, "password_field_lock": password_field_lock, "hover_prefetch": hover_prefetch, "suspicious_page_warning": suspicious_page_warning, "unknown_page_behavior": unknown_page_behavior, "authoritative_source": authoritative_source}
        return await self.upsert("user_preferences", payload, user_token=user_token)

    async def get_user_preferences(self, user_id: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        rows = await self.select("user_preferences", columns="*", filters={"user_id": user_id}, user_token=user_token)
        return rows[0] if rows else None

    # ------------------------------------------------------------------
    # Admin helpers (SRS Section 5)
    # ------------------------------------------------------------------
    async def get_threat_feed(self, limit: int = 100, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """Recent PHISHING and SUSPICIOUS scans with prevention info (SRS 5.3)."""
        rows = await self.select(
            "scans", columns="*", order="created_at.desc", limit=limit * 3, user_token=user_token
        )
        threats = [r for r in rows if r.get("verdict") in ("PHISHING", "SUSPICIOUS")][:limit]
        for t in threats:
            events = await self.select(
                "prevention_events", columns="action",
                filters={"scan_id": t.get("scan_id")}, user_token=user_token
            )
            t["prevention_action"] = events[0]["action"] if events else "Not recorded"
            ev = t.get("evidence") or {}
            if isinstance(ev, str):
                try:
                    import json as _json
                    ev = _json.loads(ev)
                except Exception:
                    ev = {}
            t["impersonated_brand"] = ev.get("brand_impersonated") if isinstance(ev, dict) else None
        return threats

    async def get_all_users(self, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """All profiles with scan/report counts (SRS 5.7)."""
        profiles = await self.select("profiles", columns="*", order="created_at.desc", user_token=user_token)
        scans = await self.select("scans", columns="user_id", user_token=user_token)
        reports = await self.select("reports", columns="user_id", user_token=user_token)
        scan_counts = {}
        for s in scans:
            uid = s.get("user_id")
            if uid:
                scan_counts[uid] = scan_counts.get(uid, 0) + 1
        report_counts = {}
        for r in reports:
            uid = r.get("user_id")
            if uid:
                report_counts[uid] = report_counts.get(uid, 0) + 1
        for p in profiles:
            uid = p.get("id")
            p["scan_count"] = scan_counts.get(uid, 0)
            p["report_count"] = report_counts.get(uid, 0)
            p["user_id"] = uid
            p["name"] = p.get("full_name") or p.get("email", "")
        return profiles

    async def get_user_detail(self, user_id: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """User profile + their scans + their reports (SRS 5.7)."""
        profiles = await self.select("profiles", columns="*", filters={"id": user_id}, user_token=user_token)
        if not profiles:
            return None
        profile = profiles[0]
        scans = await self.get_scans_for_user(user_id, limit=100, user_token=user_token)
        reports = await self.get_reports_for_user(user_id, user_token=user_token)
        profile["user_id"] = profile.get("id")
        profile["name"] = profile.get("full_name") or profile.get("email", "")
        profile["scan_count"] = len(scans)
        profile["report_count"] = len(reports)
        profile["scans"] = scans
        profile["reports"] = reports
        return profile

    async def get_audit_logs(self, limit: int = 100, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """Audit events (SRS 5.9)."""
        return await self.select("audit_events", columns="*", order="timestamp.desc", limit=limit, user_token=user_token)

    async def get_report_detail(self, report_id: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Single report with linked scan and review decisions (SRS 5.5)."""
        reports = await self.select("reports", columns="*", filters={"report_id": report_id}, user_token=user_token)
        if not reports:
            return None
        report = reports[0]
        scan = await self.get_scan_by_id(report.get("scan_id"), user_token=user_token)
        if scan:
            report["domain"] = scan.get("original_domain")
            report["original_verdict"] = scan.get("verdict")
            report["risk_score"] = scan.get("risk_score")
            report["evidence"] = scan.get("evidence")
        decisions = await self.select("review_decisions", columns="*", filters={"report_id": report.get("report_id")}, user_token=user_token)
        report["review_decisions"] = decisions
        all_reports = await self.select("reports", columns="user_id", filters={"scan_id": report.get("scan_id")}, user_token=user_token)
        report["independent_reporters"] = len(set(r.get("user_id") for r in all_reports if r.get("user_id")))
        return report

    async def deactivate_policy(self, entry_id: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Deactivate a policy entry (SRS 5.6)."""
        return await self.update("policy_entries", "entry_id", entry_id, {"active": False}, user_token=user_token)

    async def get_all_reports(self, status: Optional[str] = None, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """All reports with optional status filter, joined with scan info (SRS 5.4)."""
        filters = {}
        if status:
            filters["status"] = status
        reports = await self.select("reports", columns="*", filters=filters or None, order="submitted_at.desc", user_token=user_token)
        for r in reports:
            scan = await self.get_scan_by_id(r.get("scan_id"), user_token=user_token)
            if scan:
                r["domain"] = scan.get("original_domain")
                r["original_verdict"] = scan.get("verdict")
                r["risk_score"] = scan.get("risk_score")
            all_for_scan = await self.select("reports", columns="user_id", filters={"scan_id": r.get("scan_id")}, user_token=user_token)
            r["independent_reporters"] = len(set(x.get("user_id") for x in all_for_scan if x.get("user_id")))
        return reports

    # ------------------------------------------------------------------
    # Extension pairing (SRS 3.10)
    # ------------------------------------------------------------------
    async def create_pairing_code(self, code: str, user_id: str, access_token: str, expires_at: str, user_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        payload = {"code": code, "user_id": user_id, "access_token": access_token, "expires_at": expires_at, "used": False}
        return await self.insert("extension_pairing_codes", payload, user_token=user_token)

    async def consume_pairing_code(self, code: str) -> Optional[Dict[str, Any]]:
        """Look up an unused, unexpired pairing code. Marks it used. Service role only."""
        rows = await self.select(
            "extension_pairing_codes",
            columns="*",
            filters={"code": code},
        )
        if not rows:
            return None
        row = rows[0]
        from datetime import datetime, timezone
        if row.get("used"):
            return None
        if row.get("expires_at") and datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc):
            return None
        # Mark as used
        await self.update("extension_pairing_codes", "code", code, {"used": True})
        return row


supabase = SupabaseClient()
