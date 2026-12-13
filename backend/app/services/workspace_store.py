"""Persistent Workspace Store for Spot the Fake direct-entry dashboard, extension heartbeat, notifications, and threat cache."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import tempfile
import threading
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.services.authentication import AuthStoreUnavailable, get_auth_store


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _safe_hostname(url: str | None) -> str:
    if not url:
        return "text-submission"
    try:
        parsed = urlsplit(url)
        return (parsed.hostname or "unknown").rstrip(".").lower()[:253]
    except Exception:
        return "unknown"


class WorkspaceStore:
    """Stores workspace scans, threat cache, notifications, and extension heartbeat in MongoDB or local JSON."""

    def __init__(self, path: Path | None = None):
        self._lock = threading.Lock()
        default_path = (
            Path(tempfile.gettempdir()) / "spot_the_fake_workspace_store.json"
            if os.getenv("VERCEL")
            else Path(__file__).resolve().parents[2] / ".local_workspace_store.json"
        )
        self._path = path or default_path
        self._scans: list[dict[str, Any]] = []
        self._threat_cache: dict[str, dict[str, Any]] = {}
        self._notifications: list[dict[str, Any]] = []
        self._extension_state: dict[str, Any] = {}
        self._loaded = False

    def _mongo_db(self):
        try:
            store = get_auth_store()
            return getattr(store, "db", None)
        except AuthStoreUnavailable:
            return None

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            if self._path.is_file():
                try:
                    raw = json.loads(self._path.read_text(encoding="utf-8"))
                    self._scans = list(raw.get("scans", []))[:1000]
                    self._threat_cache = dict(raw.get("threat_cache", {}))
                    self._notifications = list(raw.get("notifications", []))[:300]
                    self._extension_state = dict(raw.get("extension_state", {}))
                except Exception:
                    pass
            self._loaded = True

    def _save_local(self) -> None:
        try:
            payload = {
                "scans": self._scans[:1000],
                "threat_cache": self._threat_cache,
                "notifications": self._notifications[:300],
                "extension_state": self._extension_state,
            }
            self._path.write_text(json.dumps(payload, default=str), encoding="utf-8")
        except OSError:
            pass

    def record_scan(self, scan_data: dict[str, Any], source: str = "dashboard", event_type: str | None = None) -> dict[str, Any]:
        self._ensure_loaded()
        now = _utc_now()
        now_iso = now.isoformat()
        target_url = scan_data.get("target_url") or scan_data.get("url")
        hostname = _safe_hostname(target_url)
        risk_level = str(scan_data.get("risk_level", "UNKNOWN")).upper()
        if risk_level not in {"LOW", "MEDIUM", "HIGH", "UNKNOWN"}:
            risk_level = "UNKNOWN"

        risk_score = scan_data.get("risk_score")
        if risk_score is not None and float(risk_score) <= 1.0 and "composite_risk_score" not in scan_data and "classification" not in scan_data:
            # Normalize legacy 0..1 precheck score to 0..100 for consistent analytics
            risk_score_100 = round(float(risk_score) * 100.0, 1)
        elif risk_score is not None:
            risk_score_100 = round(float(risk_score), 1)
        else:
            risk_score_100 = 0.0

        allowed = scan_data.get("allowed") is True
        resolved_event_type = event_type or ("block" if not allowed else "warning" if risk_level == "MEDIUM" else "scan")
        action_taken = "Blocked" if resolved_event_type == "block" or not allowed else "Warned" if resolved_event_type == "warning" else "Allowed"
        classification = scan_data.get("classification") or (
            "Phishing" if risk_level == "HIGH" else "Suspicious" if risk_level == "MEDIUM" else "Safe" if risk_level == "LOW" else "Unknown"
        )
        scan_id = str(scan_data.get("scan_id") or f"scan-{uuid.uuid4().hex[:12]}")
        prob = float(scan_data.get("phishing_probability", 0.0))
        confidence = float(scan_data.get("model_confidence", max(0.5, abs(prob - 0.5) * 2.0)))

        doc = {
            "scan_id": scan_id,
            "timestamp": str(scan_data.get("timestamp") or now_iso),
            "hostname": hostname,
            "scheme": (urlsplit(target_url).scheme if target_url and "://" in target_url else "https"),
            "target_url": target_url,
            "event_type": resolved_event_type,
            "classification": classification,
            "risk_score": risk_score_100,
            "risk_level": risk_level,
            "risk_points": int(scan_data.get("risk_points", 0)),
            "phishing_probability": round(prob, 4),
            "model_confidence": round(confidence, 3),
            "allowed": allowed,
            "action_taken": action_taken,
            "source": source,
            "reasons": list(scan_data.get("reasons", []))[:15],
            "domain_intelligence": scan_data.get("domain_intelligence") or {},
            "individual_models": scan_data.get("individual_models") or {},
            "feature_attributions": scan_data.get("feature_attributions") or [],
            "pipeline_stages": scan_data.get("pipeline_stages") or [],
        }

        db = self._mongo_db()
        if db is not None:
            try:
                db["workspace_scans"].insert_one({"_id": scan_id, **doc})
            except Exception:
                pass

        with self._lock:
            self._scans.insert(0, doc)
            if len(self._scans) > 1000:
                self._scans = self._scans[:1000]

            # Update threat cache for URL scans (avoid recording generic text-only submissions as domains)
            if hostname not in {"text-submission", "unknown", "localhost", "127.0.0.1"}:
                cache_id = hashlib.sha256(hostname.encode("utf-8")).hexdigest()
                if risk_level in {"HIGH", "MEDIUM"}:
                    existing = self._threat_cache.get(cache_id)
                    category = "phishing" if classification == "Phishing" else "suspicious"
                    verification = "confirmed" if (risk_level == "HIGH" and prob >= 0.85) else "unverified"
                    entry = {
                        "cache_id": cache_id,
                        "hostname": hostname,
                        "category": category,
                        "risk_level": risk_level,
                        "source": source,
                        "first_detected": existing["first_detected"] if existing else now_iso,
                        "last_updated": now_iso,
                        "expires_at": (now + timedelta(days=7 if risk_level == "HIGH" else 2)).isoformat(),
                        "verification_status": verification,
                        "reasons": doc["reasons"][:5],
                        "risk_score": risk_score_100,
                    }
                    self._threat_cache[cache_id] = entry
                    if db is not None:
                        try:
                            db["workspace_threat_cache"].update_one({"cache_id": cache_id}, {"$set": entry}, upsert=True)
                        except Exception:
                            pass
                elif risk_level == "LOW" and cache_id not in self._threat_cache:
                    entry = {
                        "cache_id": cache_id,
                        "hostname": hostname,
                        "category": "trusted",
                        "risk_level": "LOW",
                        "source": source,
                        "first_detected": now_iso,
                        "last_updated": now_iso,
                        "expires_at": (now + timedelta(days=3)).isoformat(),
                        "verification_status": "trusted",
                        "reasons": doc["reasons"][:3],
                        "risk_score": risk_score_100,
                    }
                    self._threat_cache[cache_id] = entry

            # Create Security Notifications for Medium/High detections
            if risk_level == "HIGH":
                self._add_notification_locked(
                    notif_type="confirmed_phishing" if not allowed else "high_risk",
                    title=f"High-Risk Threat Detected: {hostname}",
                    message=f"{classification} ({risk_score_100}/100) detected via {source}. Action: {action_taken}.",
                    severity="HIGH",
                    scan_id=scan_id,
                )
            elif risk_level == "MEDIUM":
                self._add_notification_locked(
                    notif_type="high_risk",
                    title=f"Suspicious Website Flagged: {hostname}",
                    message=f"Medium risk ({risk_score_100}/100) detected via {source}. Review recommended.",
                    severity="MEDIUM",
                    scan_id=scan_id,
                )
            self._save_local()

        return doc

    def _add_notification_locked(
        self,
        notif_type: str,
        title: str,
        message: str,
        severity: str,
        scan_id: str | None = None,
    ) -> dict[str, Any]:
        notif = {
            "notification_id": f"notif-{uuid.uuid4().hex[:10]}",
            "type": notif_type,
            "title": title,
            "message": message,
            "severity": severity,
            "read": False,
            "scan_id": scan_id,
            "timestamp": _utc_now().isoformat(),
        }
        self._notifications.insert(0, notif)
        if len(self._notifications) > 300:
            self._notifications = self._notifications[:300]
        return notif

    def record_extension_heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._ensure_loaded()
        now_iso = _utc_now().isoformat()
        with self._lock:
            state = {
                "extension_version": str(payload.get("extension_version", "2.1.0"))[:32],
                "browser_info": str(payload.get("browser_info", "Chrome"))[:120],
                "protection_enabled": bool(payload.get("protection_enabled", True)),
                "auto_scan": bool(payload.get("auto_scan", True)),
                "policy_mode": str(payload.get("policy_mode", "strict_block"))[:32],
                "active_rules_count": int(payload.get("active_rules_count", 0)),
                "last_heartbeat": now_iso,
                "last_sync": str(payload.get("last_sync") or self._extension_state.get("last_sync") or now_iso),
            }
            self._extension_state = state
            self._save_local()
        return self.get_extension_status()

    def get_extension_status(self) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            state = dict(self._extension_state)
        last_hb = _parse_dt(state.get("last_heartbeat"))
        connected = bool(last_hb and (_utc_now() - last_hb) <= timedelta(minutes=5))
        return {
            "connected": connected,
            "extension_version": state.get("extension_version"),
            "browser_info": state.get("browser_info"),
            "protection_enabled": state.get("protection_enabled", False) if connected else False,
            "auto_scan": state.get("auto_scan", False) if connected else False,
            "policy_mode": state.get("policy_mode", "unknown") if connected else "disconnected",
            "active_rules_count": state.get("active_rules_count", 0),
            "last_heartbeat": state.get("last_heartbeat"),
            "last_sync": state.get("last_sync"),
        }

    def sync_threat_cache(self, entries: list[dict[str, Any]], source: str = "extension") -> dict[str, Any]:
        self._ensure_loaded()
        now = _utc_now()
        now_iso = now.isoformat()
        accepted = 0
        with self._lock:
            for item in entries[:500]:
                hostname = _safe_hostname(item.get("hostname") or item.get("url"))
                if not hostname or hostname in {"unknown", "localhost", "127.0.0.1"}:
                    continue
                cache_id = str(item.get("cache_id") or hashlib.sha256(hostname.encode("utf-8")).hexdigest())
                existing = self._threat_cache.get(cache_id)
                risk_level = str(item.get("risk_level", "HIGH")).upper()
                if risk_level not in {"LOW", "MEDIUM", "HIGH"}:
                    risk_level = "HIGH"
                entry = {
                    "cache_id": cache_id,
                    "hostname": hostname,
                    "category": str(item.get("category") or ("phishing" if risk_level == "HIGH" else "suspicious")),
                    "risk_level": risk_level,
                    "source": source,
                    "first_detected": existing["first_detected"] if existing else now_iso,
                    "last_updated": now_iso,
                    "expires_at": str(item.get("expires_at") or (now + timedelta(days=7)).isoformat()),
                    "verification_status": str(item.get("verification_status") or ("confirmed" if risk_level == "HIGH" else "unverified")),
                    "reasons": list(item.get("reasons", []))[:5],
                    "risk_score": float(item.get("risk_score", 85.0 if risk_level == "HIGH" else 50.0)),
                }
                self._threat_cache[cache_id] = entry
                accepted += 1
            self._extension_state["last_sync"] = now_iso
            self._add_notification_locked(
                notif_type="cache_synced",
                title="Threat Cache Synchronized",
                message=f"Synchronized {accepted} verified threat metadata record(s) from {source}.",
                severity="LOW",
            )
            self._save_local()
        return {"accepted": accepted, "synced_at": now_iso}

    def list_threat_cache(
        self,
        search: str = "",
        risk_level: str = "",
        category: str = "",
        status: str = "",
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        now = _utc_now()
        with self._lock:
            all_entries = list(self._threat_cache.values())

        enriched: list[dict[str, Any]] = []
        counts = {"total": len(all_entries), "confirmed_malicious": 0, "suspicious": 0, "trusted": 0, "fresh": 0}
        for raw in all_entries:
            exp = _parse_dt(raw.get("expires_at"))
            is_active = bool(exp and exp > now)
            item_status = "active" if is_active else "expired"
            if is_active:
                counts["fresh"] += 1
            if raw.get("category") in {"phishing", "malware"} or raw.get("risk_level") == "HIGH":
                counts["confirmed_malicious"] += 1
            elif raw.get("category") == "trusted" or raw.get("risk_level") == "LOW":
                counts["trusted"] += 1
            else:
                counts["suspicious"] += 1

            enriched.append({**raw, "status": item_status})

        enriched.sort(key=lambda x: str(x.get("last_updated", "")), reverse=True)
        q = search.strip().lower()
        filtered = [
            e for e in enriched
            if (not q or q in str(e.get("hostname", "")).lower())
            and (not risk_level or str(e.get("risk_level", "")).upper() == risk_level.upper())
            and (not category or str(e.get("category", "")).lower() == category.lower())
            and (not status or e.get("status") == status.lower())
        ]
        offset = (page - 1) * page_size
        return {
            "items": filtered[offset:offset + page_size],
            "total": len(filtered),
            "page": page,
            "page_size": page_size,
            "summary": {
                **counts,
                "last_sync": self._extension_state.get("last_sync"),
                "freshness_percent": round((counts["fresh"] / counts["total"]) * 100, 1) if counts["total"] else 100.0,
            },
        }

    def delete_threat_cache_entry(self, cache_id: str) -> bool:
        self._ensure_loaded()
        with self._lock:
            removed = self._threat_cache.pop(cache_id, None) is not None
            if removed:
                self._save_local()
            return removed

    def clear_threat_cache(self) -> int:
        self._ensure_loaded()
        with self._lock:
            count = len(self._threat_cache)
            self._threat_cache.clear()
            self._save_local()
            return count

    def get_overview(self) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            scans = list(self._scans)
        ext = self.get_extension_status()
        now = _utc_now()
        cutoff_30 = now - timedelta(days=30)

        recent_30 = [s for s in scans if (_parse_dt(s.get("timestamp")) or now) >= cutoff_30]
        by_risk = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "UNKNOWN": 0}
        by_type = {"scan": 0, "warning": 0, "block": 0}
        daily_map: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "threats": 0})
        confirmed_threats = 0
        allowed_urls = 0
        blocked_urls = 0
        warnings = 0

        for s in recent_30:
            rl = s.get("risk_level", "UNKNOWN")
            by_risk[rl] = by_risk.get(rl, 0) + 1
            et = s.get("event_type", "scan")
            by_type[et] = by_type.get(et, 0) + 1
            if rl == "HIGH" or not s.get("allowed", True):
                confirmed_threats += 1
            if s.get("allowed", True):
                allowed_urls += 1
            else:
                blocked_urls += 1
            if et == "warning" or rl == "MEDIUM":
                warnings += 1
            day = str(s.get("timestamp", ""))[:10]
            if day:
                daily_map[day]["total"] += 1
                if rl in {"HIGH", "MEDIUM"}:
                    daily_map[day]["threats"] += 1

        daily_series = [
            {"date": d, "count": daily_map[d]["total"], "threats": daily_map[d]["threats"]}
            for d in sorted(daily_map.keys())[-14:]
        ]

        return {
            "protection_status": {
                "backend_online": True,
                "extension_connected": ext["connected"],
                "protection_mode": ext["policy_mode"] if ext["connected"] else "backend_api_only",
                "overall_status": "Protected" if ext["connected"] and ext["protection_enabled"] else "Backend Ready (Extension Disconnected)",
                "last_successful_scan": scans[0]["timestamp"] if scans else None,
                "last_synchronization": ext.get("last_sync"),
            },
            "stats": {
                "total_events": len(recent_30),
                "total_scans": len(recent_30),
                "confirmed_threats": confirmed_threats,
                "warnings": warnings,
                "allowed_urls": allowed_urls,
                "blocked_urls": blocked_urls,
            },
            "by_risk": by_risk,
            "by_type": by_type,
            "daily": daily_series,
            "recent_events": scans[:8],
        }

    def list_activity(
        self,
        start: str | None = None,
        end: str | None = None,
        days: int | None = None,
        event_type: str = "",
        risk_level: str = "",
        classification: str = "",
        domain: str = "",
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            scans = list(self._scans)

        now = _utc_now()
        start_dt = _parse_dt(start)
        end_dt = _parse_dt(end)
        if not start_dt and days:
            start_dt = now - timedelta(days=days)

        q = domain.strip().lower()
        filtered = []
        for s in scans:
            ts = _parse_dt(s.get("timestamp"))
            if start_dt and ts and ts < start_dt:
                continue
            if end_dt and ts and ts > end_dt:
                continue
            if event_type and s.get("event_type") != event_type:
                continue
            if risk_level and s.get("risk_level") != risk_level.upper():
                continue
            if classification and str(s.get("classification", "")).lower() != classification.lower():
                continue
            if q and q not in str(s.get("hostname", "")).lower():
                continue
            filtered.append(s)

        by_risk = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "UNKNOWN": 0}
        daily_counts: Counter[str] = Counter()
        confirmed = allowed = blocked = warnings = 0
        for s in filtered:
            rl = s.get("risk_level", "UNKNOWN")
            by_risk[rl] = by_risk.get(rl, 0) + 1
            if rl == "HIGH" or not s.get("allowed", True):
                confirmed += 1
            if s.get("allowed", True):
                allowed += 1
            else:
                blocked += 1
            if s.get("event_type") == "warning" or rl == "MEDIUM":
                warnings += 1
            day = str(s.get("timestamp", ""))[:10]
            if day:
                daily_counts[day] += 1

        offset = (page - 1) * page_size
        return {
            "items": filtered[offset:offset + page_size],
            "total": len(filtered),
            "page": page,
            "page_size": page_size,
            "summary": {
                "total_scans": len(filtered),
                "confirmed_threats": confirmed,
                "warnings": warnings,
                "allowed_urls": allowed,
                "blocked_urls": blocked,
            },
            "by_risk": by_risk,
            "daily": [{"date": d, "count": daily_counts[d]} for d in sorted(daily_counts.keys())[-30:]],
        }

    def export_activity_csv(self, **filters) -> str:
        data = self.list_activity(**filters, page=1, page_size=1000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["scan_id", "timestamp", "hostname", "classification", "risk_score", "risk_level", "model_confidence", "source", "action_taken"])
        for row in data["items"]:
            writer.writerow([
                row.get("scan_id"),
                row.get("timestamp"),
                row.get("hostname"),
                row.get("classification"),
                row.get("risk_score"),
                row.get("risk_level"),
                row.get("model_confidence"),
                row.get("source"),
                row.get("action_taken"),
            ])
        return buf.getvalue()

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        self._ensure_loaded()
        with self._lock:
            return next((dict(s) for s in self._scans if s.get("scan_id") == scan_id), None)

    def list_notifications(self, limit: int = 40) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            items = list(self._notifications[:limit])
            unread = sum(1 for n in self._notifications if not n.get("read"))
        return {"items": items, "unread_count": unread, "total": len(items)}

    def mark_notification_read(self, notification_id: str) -> bool:
        self._ensure_loaded()
        with self._lock:
            for item in self._notifications:
                if item.get("notification_id") == notification_id:
                    item["read"] = True
                    self._save_local()
                    return True
        return False

    def mark_all_notifications_read(self) -> int:
        self._ensure_loaded()
        with self._lock:
            changed = 0
            for item in self._notifications:
                if not item.get("read"):
                    item["read"] = True
                    changed += 1
            if changed:
                self._save_local()
            return changed


workspace_store = WorkspaceStore()
