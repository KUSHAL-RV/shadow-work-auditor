"""
Employee risk profile generator.

Calculates rolling 30-day risk profiles and behavioral anomalies.
Designed to be run as a background task to populate an in-memory cache.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from sqlmodel import select, col
from vault.database import get_session, AuditLog, Employee
from gateway.config import settings

log = logging.getLogger("analytics.profiles")

# ── Module-level cache for fast dashboard serving ──
_precomputed_profiles: Dict[str, Dict[str, Any]] = {}


def _get_audit_logs_for_window(employee_id: str, days: int) -> List[AuditLog]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    with get_session() as s:
        return s.exec(
            select(AuditLog).where(
                AuditLog.employee_id == employee_id,
                col(AuditLog.timestamp) >= cutoff
            )
        ).all()


def _calculate_trend(recent_avg: float, prior_avg: float) -> str:
    if prior_avg == 0:
        return "neutral"
    increase = (recent_avg - prior_avg) / prior_avg
    if increase > 0.5:
        return "increasing_rapidly"
    elif increase > 0.1:
        return "increasing"
    elif increase < -0.1:
        return "decreasing"
    return "neutral"


def build_employee_profile(employee_id: str, days: int = 30) -> Dict[str, Any]:
    """Calculate the 30-day risk profile for a single employee."""
    logs_30d = _get_audit_logs_for_window(employee_id, days)
    
    total_requests = len(logs_30d)
    if total_requests == 0:
        return {
            "employee_id": employee_id,
            "total_requests": 0,
            "block_count": 0,
            "block_rate": 0.0,
            "avg_risk_score": 0.0,
            "max_risk_score": 0.0,
            "top_intents": {},
            "risk_trend": "neutral",
            "anomaly_flags": [],
        }

    block_count = sum(1 for l in logs_30d if l.policy_decision == "BLOCK")
    block_rate = block_count / total_requests
    avg_risk = sum(l.risk_score for l in logs_30d) / total_requests
    max_risk = max((l.risk_score for l in logs_30d), default=0.0)
    intents = Counter(l.intent_category for l in logs_30d)

    # Calculate trend (last 7 days vs prior 23 days)
    cutoff_7d = datetime.now(timezone.utc) - timedelta(days=7)
    
    def _ensure_tz(dt: datetime) -> datetime:
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    recent_logs = [l for l in logs_30d if _ensure_tz(l.timestamp) >= cutoff_7d]
    prior_logs = [l for l in logs_30d if _ensure_tz(l.timestamp) < cutoff_7d]
    
    recent_avg = sum(l.risk_score for l in recent_logs) / len(recent_logs) if recent_logs else 0.0
    prior_avg = sum(l.risk_score for l in prior_logs) / len(prior_logs) if prior_logs else 0.0
    trend = _calculate_trend(recent_avg, prior_avg)

    # ── Anomaly Detection ──
    flags = []
    if total_requests >= settings.MIN_REQUESTS_FOR_ANOMALY:
        if block_rate > 0.20:
            flags.append(f"High block rate ({block_rate*100:.1f}%)")
        
        if prior_avg > 0 and (recent_avg - prior_avg) / prior_avg > 0.5:
            flags.append("Risk score increased by >50% in last 7 days")
            
        recent_intents = Counter(l.intent_category for l in recent_logs)
        prior_intents = Counter(l.intent_category for l in prior_logs)
        if prior_intents and recent_intents:
            prior_top = prior_intents.most_common(1)[0][0]
            recent_top = recent_intents.most_common(1)[0][0]
            if prior_top != recent_top:
                flags.append(f"Intent shifted from {prior_top} to {recent_top}")

    return {
        "employee_id": employee_id,
        "total_requests": total_requests,
        "block_count": block_count,
        "block_rate": block_rate,
        "avg_risk_score": avg_risk,
        "max_risk_score": max_risk,
        "top_intents": dict(intents.most_common(3)),
        "risk_trend": trend,
        "anomaly_flags": flags,
    }


def _precompute_all_profiles() -> None:
    """Computes profiles for all active employees and atomically updates the cache."""
    global _precomputed_profiles
    new_cache = {}
    with get_session() as s:
        active_emps = s.exec(select(Employee).where(Employee.is_active == True)).all()
        for emp in active_emps:
            profile = build_employee_profile(emp.id, days=30)
            # Mix in some basic employee details for dashboard convenience
            profile["employee_name"] = emp.name
            profile["department"] = emp.department
            new_cache[emp.id] = profile
    
    _precomputed_profiles = new_cache
    log.info("Precomputed risk profiles for %d employees", len(active_emps))


async def profile_worker_loop():
    """Background task to refresh profiles periodically."""
    while True:
        try:
            # Run the synchronous computation in a thread pool to avoid blocking the event loop
            await asyncio.to_thread(_precompute_all_profiles)
        except Exception as exc:
            log.error("Error precomputing profiles: %s", exc, exc_info=True)
            
        await asyncio.sleep(settings.PROFILE_REFRESH_INTERVAL_SECONDS)


def get_all_profiles() -> List[Dict[str, Any]]:
    """Return the cached profiles for the dashboard."""
    return list(_precomputed_profiles.values())


def get_profile(employee_id: str) -> Optional[Dict[str, Any]]:
    return _precomputed_profiles.get(employee_id)
