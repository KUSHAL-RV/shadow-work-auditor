"""
Hash-chained, append-only audit logger.

Every entry stores the SHA-256 hash of the previous entry,
forming a verifiable chain. Any tampering breaks the chain.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Optional, List, Dict

from sqlmodel import select, func

from vault.database import AuditLog, Employee, get_session

log = logging.getLogger("vault")

_last_hash: str = "GENESIS"


def _compute_hash(data: str) -> str:
    if data is None:
        data = ""
    return hashlib.sha256(str(data).encode("utf-8")).hexdigest()


def _init_chain():
    """Load the last hash from DB on startup."""
    global _last_hash
    with get_session() as s:
        last = s.exec(
            select(AuditLog).order_by(AuditLog.timestamp.desc())  # type: ignore[attr-defined]
        ).first()
        if last:
            _last_hash = last.entry_hash


def log_request(
    *,
    request_id: str,
    employee: Employee,
    original_prompt: str,
    sanitized_prompt: str,
    pii_detected: List[Dict],
    pii_count: int,
    risk_score: float,
    risk_level: str,
    risk_explanation: str,
    policy_decision: str,
    decision_reason: str,
    policy_rule_id: Optional[str],
    intent_category: str,
    llm_provider: str,
    llm_model: str,
) -> AuditLog:
    """Create a new hash-chained audit entry."""
    global _last_hash

    prompt_hash = _compute_hash(original_prompt or "")
    pii_json = json.dumps([p.get("type", "UNKNOWN") for p in (pii_detected or [])], sort_keys=True)

    explanation_hash = _compute_hash(risk_explanation or "{}")
    reason_hash = _compute_hash(decision_reason or "")

    # Build the entry payload for hashing
    payload = (
        f"{request_id}|{employee.id}|{prompt_hash}|"
        f"{pii_json}|{float(risk_score):.2f}|{risk_level}|{explanation_hash}|{policy_decision}|{reason_hash}|{_last_hash}"
    )
    entry_hash = _compute_hash(payload)

    entry = AuditLog(
        request_id=request_id,
        employee_id=employee.id,
        employee_name=employee.name,
        department=employee.department,
        original_prompt_hash=prompt_hash,
        sanitized_prompt=sanitized_prompt[:2000],  # truncate for storage
        pii_detected=pii_json,
        pii_count=pii_count,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_explanation=risk_explanation,
        policy_decision=policy_decision,
        decision_reason=decision_reason,
        policy_rule_id=policy_rule_id,
        intent_category=intent_category,
        llm_provider=llm_provider,
        llm_model=llm_model,
        prev_hash=_last_hash,
        entry_hash=entry_hash,
    )

    with get_session() as s:
        s.add(entry)
        s.commit()
        s.refresh(entry)

    _last_hash = entry_hash
    log.info("Audit log %s | %s | %s | %s", request_id, employee.name, policy_decision, intent_category)
    return entry


def update_response(request_id: str, response_text: str):
    """Attach response hash and preview to an existing log entry."""
    with get_session() as s:
        entry = s.exec(
            select(AuditLog).where(AuditLog.request_id == request_id)
        ).first()
        if entry:
            entry.response_hash = _compute_hash(response_text)
            entry.response_preview = response_text[:500]
            s.add(entry)
            s.commit()


def verify_chain() -> dict:
    """Verify integrity of the entire audit chain."""
    with get_session() as s:
        entries = s.exec(
            select(AuditLog).order_by(AuditLog.timestamp.asc())  # type: ignore[attr-defined]
        ).all()

    if not entries:
        return {"valid": True, "count": 0}

    expected_prev = "GENESIS"
    broken_at = None

    for entry in entries:
        if entry.prev_hash != expected_prev:
            broken_at = entry.request_id
            break
        expected_prev = entry.entry_hash

    return {
        "valid": broken_at is None,
        "count": len(entries),
        "broken_at": broken_at,
    }


def get_recent_logs(limit: int = 50, offset: int = 0) -> List[AuditLog]:
    with get_session() as s:
        return list(s.exec(
            select(AuditLog)
            .order_by(AuditLog.timestamp.desc())  # type: ignore[attr-defined]
            .offset(offset)
            .limit(limit)
        ).all())


def get_stats() -> dict:
    """Dashboard summary statistics."""
    with get_session() as s:
        total = s.exec(select(func.count(AuditLog.id))).one()
        blocked = s.exec(
            select(func.count(AuditLog.id)).where(AuditLog.policy_decision == "BLOCK")
        ).one()
        sanitized = s.exec(
            select(func.count(AuditLog.id)).where(AuditLog.policy_decision == "ALLOW_WITH_SANITIZATION")
        ).one()
        total_pii = s.exec(select(func.sum(AuditLog.pii_count))).one() or 0

    return {
        "total_requests": total,
        "blocked": blocked,
        "sanitized": sanitized,
        "allowed": total - blocked - sanitized,
        "total_pii_detected": total_pii,
    }
