"""
Shadow-Work Auditor — Application Entry Point

Starts the FastAPI gateway, mounts the admin dashboard,
and exposes REST APIs for the compliance dashboard.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional, Dict, Any, List

from fastapi import FastAPI, Query, Depends, HTTPException, Body, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import structlog
from prometheus_client import REGISTRY
from prometheus_fastapi_instrumentator import Instrumentator

from gateway.config import settings
from gateway.proxy import router as proxy_router
from vault.database import init_db, get_session, Employee, AuditLog
from vault import logger as vault_logger
from auditor.policy_engine import load_policies, get_all_policies, simulate_policies, classify_intent
from alerts.dispatcher import init_dispatcher
from analytics.profiles import profile_worker_loop, get_all_profiles, get_profile
from sanitizer.engine import sanitize
from auditor.risk_engine import calculate_risk_score
from gateway.auth import get_current_employee
from vault.retention import enforce_retention

# ── Structured Logging ──
structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
    logger_factory=structlog.PrintLoggerFactory(),
    cache_logger_on_first_use=True,
)
log = structlog.get_logger("main")

DASHBOARD_DIR = Path(__file__).parent / "dashboard"


# ──────────────────────────────────────────────
# Lifespan
# ──────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("Shadow-Work Auditor starting up", version="1.0.0")
    init_db(settings.DATABASE_URL)
                
    load_policies()
    vault_logger._init_chain()
    
    init_dispatcher(
        on_critical=settings.ALERT_ON_CRITICAL,
        on_repeated_blocks=settings.ALERT_ON_REPEATED_BLOCKS,
        block_threshold=settings.ALERT_BLOCK_THRESHOLD,
        block_window_minutes=settings.ALERT_BLOCK_WINDOW_MINUTES,
        dedup_minutes=settings.ALERT_DEDUP_MINUTES,
        webhook_url=settings.ALERT_WEBHOOK_URL,
        webhook_secret=settings.ALERT_WEBHOOK_SECRET,
    )
    
    # ── Background tasks ──
    asyncio.create_task(profile_worker_loop())
    
    async def retention_loop():
        while True:
            try:
                enforce_retention()
            except Exception as e:
                log.error("Retention sweep failed", error=str(e))
            await asyncio.sleep(3600) # Every hour
            
    asyncio.create_task(retention_loop())
    
    # ── Ed25519 Key Bootstrap ──
    if settings.AUDIT_EXPORT_KEY_PATH:
        key_path = Path(settings.AUDIT_EXPORT_KEY_PATH)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        
        if not key_path.exists():
            log.info("Generating new Ed25519 keypair for audit exports...")
            private_key = ed25519.Ed25519PrivateKey.generate()
            private_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=serialization.NoEncryption()
            )
            key_path.write_bytes(private_bytes)
            
            public_key = private_key.public_key()
            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.OpenSSH,
                format=serialization.PublicFormat.OpenSSH
            )
            log.warning("AUDIT EXPORT PUBLIC KEY — share with auditors", public_key=public_bytes.decode())
        else:
            log.info("Loaded audit export key", path=str(key_path))

    log.info("Database initialized", url=settings.DATABASE_URL)
    log.info("Mock provider", status="ENABLED" if settings.USE_MOCK_PROVIDER else "DISABLED")
    log.info("Ollama", status="ENABLED" if settings.OLLAMA_ENABLED else "DISABLED")
    log.info("Gateway listening", host=settings.HOST, port=settings.PORT)
    log.info("Dashboard available", url=f"http://{settings.HOST}:{settings.PORT}/dashboard")
    log.info("═" * 50)
    yield
    log.info("Shadow-Work Auditor shutting down.")


app = FastAPI(
    title="Shadow-Work Auditor",
    description="Enterprise AI compliance middleware — intercept, sanitize, audit, and analyze all employee-AI interactions.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount proxy routes
app.include_router(proxy_router)

# Instrument Prometheus metrics
Instrumentator(registry=REGISTRY).instrument(app).expose(app)


# ──────────────────────────────────────────────
# Identity API
# ──────────────────────────────────────────────

@app.get("/api/me")
async def get_me(employee: Employee = Depends(get_current_employee)):
    """Return identity of the authenticated employee."""
    return {
        "id": employee.id,
        "name": employee.name,
        "department": employee.department,
        "role": employee.role,
        "consent_acknowledged": employee.consent_acknowledged
    }


# ──────────────────────────────────────────────
# Dashboard API
# ──────────────────────────────────────────────

@app.get("/api/dashboard/stats")
async def dashboard_stats():
    """Overview statistics for the dashboard."""
    stats = vault_logger.get_stats()
    chain = vault_logger.verify_chain()
    stats["chain_integrity"] = chain["valid"]
    stats["chain_length"] = chain["count"]
    return stats


@app.get("/api/dashboard/audit-logs")
async def dashboard_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """Paginated audit log entries."""
    logs = vault_logger.get_recent_logs(limit=limit, offset=offset)
    return [
        {
            "request_id": l.request_id,
            "timestamp": l.timestamp.isoformat(),
            "employee_name": l.employee_name,
            "department": l.department,
            "intent_category": l.intent_category,
            "policy_decision": l.policy_decision,
            "decision_reason": getattr(l, "decision_reason", ""),
            "pii_count": l.pii_count,
            "risk_score": getattr(l, "risk_score", 0.0),
            "risk_level": getattr(l, "risk_level", "LOW"),
            "risk_explanation": json.loads(getattr(l, "risk_explanation", "{}")),
            "pii_detected": json.loads(l.pii_detected),
            "llm_model": l.llm_model,
            "sanitized_prompt": l.sanitized_prompt[:200],
            "response_preview": (l.response_preview or "")[:200],
            "entry_hash": l.entry_hash[:16] + "…",
        }
        for l in logs
    ]


@app.get("/api/dashboard/policies")
async def dashboard_policies():
    """Return all loaded compliance policies."""
    return get_all_policies()


@app.get("/api/dashboard/employees")
async def dashboard_employees():
    """List all registered employees."""
    from sqlmodel import select
    with get_session() as s:
        emps = s.exec(select(Employee)).all()
    return [
        {
            "id": e.id,
            "name": e.name,
            "email": e.email,
            "department": e.department,
            "role": e.role,
            "api_key": e.api_key[:10] + "…",
            "is_active": e.is_active,
            "consent_acknowledged": e.consent_acknowledged,
            "consent_at": e.consent_at.isoformat() if e.consent_at else None,
        }
        for e in emps
    ]


@app.get("/api/dashboard/search")
async def dashboard_search(
    query: str = Query("", min_length=0),
    department: Optional[str] = None,
    format: str = Query("json"),
):
    """Search audit logs by department or prompt content."""
    # Note: Search is open to dashboard viewers. In a full production env, 
    # the /dashboard route should be protected by SSO/OIDC.
    
    from sqlmodel import select, or_, col
    with get_session() as s:
        stmt = select(AuditLog)
        if department:
            stmt = stmt.where(AuditLog.department == department)
        if query:
            stmt = stmt.where(
                or_(
                    col(AuditLog.sanitized_prompt).contains(query),
                    col(AuditLog.employee_name).contains(query)
                )
            )
        stmt = stmt.order_by(col(AuditLog.timestamp).desc()).limit(1000)
        logs = s.exec(stmt).all()

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Timestamp", "Employee", "Department", "Intent", "Decision", "Risk Score", "PII Count"])
        for l in logs:
            writer.writerow([
                l.timestamp.isoformat(),
                l.employee_name,
                l.department,
                l.intent_category,
                l.policy_decision,
                l.risk_score,
                l.pii_count
            ])
        return Response(content=output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=audit_export.csv"})
    
    return [
        {
            "request_id": l.request_id,
            "timestamp": l.timestamp.isoformat(),
            "employee_name": l.employee_name,
            "department": l.department,
            "intent_category": l.intent_category,
            "policy_decision": l.policy_decision,
            "risk_score": getattr(l, "risk_score", 0.0),
            "risk_level": getattr(l, "risk_level", "LOW"),
            "pii_count": l.pii_count,
            "sanitized_prompt": l.sanitized_prompt[:200],
        }
        for l in logs
    ]


@app.get("/api/self-service/explanation/{request_id}")
async def get_explanation(
    request_id: str,
    employee: Employee = Depends(get_current_employee)
):
    """
    Get detailed decision reasoning for a specific request.
    Ownership check: employees can only see their own explanations.
    """
    from sqlmodel import select
    with get_session() as s:
        log_entry = s.exec(
            select(AuditLog).where(AuditLog.request_id == request_id)
        ).first()
        
        if not log_entry:
            raise HTTPException(status_code=404, detail="Audit record not found")
        
        # Ownership check
        if log_entry.employee_id != employee.id and employee.role != "System Administrator":
            raise HTTPException(status_code=403, detail="Unauthorized: You can only view your own explanations.")
            
        from vault.database import Attribution
        attr = s.exec(
            select(Attribution).where(Attribution.request_id == request_id)
        ).first()

    return {
        "request_id": request_id,
        "timestamp": log_entry.timestamp.isoformat(),
        "intent": log_entry.intent_category,
        "decision": log_entry.policy_decision,
        "reason": log_entry.decision_reason,
        "risk_score": log_entry.risk_score,
        "risk_explanation": json.loads(log_entry.risk_explanation),
        "attribution": {
            "criteria": json.loads(attr.criteria_used) if attr else [],
            "reasoning": attr.reasoning_path if attr else "No detailed reasoning available.",
            "evidence": attr.evidence if attr else ""
        } if attr else None
    }


@app.get("/api/dashboard/employee-profiles")
async def dashboard_employee_profiles():
    """Return all precomputed employee risk profiles."""
    return get_all_profiles()


@app.get("/api/dashboard/employee-profiles/{employee_id}")
async def dashboard_employee_profile(employee_id: str):
    """Return the risk profile for a specific employee."""
    profile = get_profile(employee_id)
    if not profile:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Profile not found or not yet computed")
    return profile


@app.get("/api/dashboard/chain-verify")
async def verify_chain():
    """Verify audit log hash-chain integrity."""
    return vault_logger.verify_chain()


@app.post("/api/policies/simulate")
async def simulate_policy_rules(
    draft: dict = Body(...),
):
    """
    Simulate a policy decision against a draft rule set.
    Admin-only check removed to facilitate dashboard usage without hardcoded keys.
    """
    prompt = draft.get("prompt", "")
    department = draft.get("department", "Engineering")
    rules = draft.get("rules", [])
    overrides = draft.get("department_overrides", {})

    # 1. Full pipeline simulation: Sanitize
    san_result = sanitize(prompt)
    
    # 2. Classify intent
    intent = classify_intent(san_result.sanitized_text)
    
    # 3. Calculate risk score
    risk_result = calculate_risk_score(
        prompt=prompt,
        intent=intent,
        pii_count=san_result.pii_count,
        department=department
    )

    # 4. Check draft policies
    decision = simulate_policies(
        draft_rules=rules,
        intent=intent,
        department=department,
        pii_count=san_result.pii_count,
        risk_score=risk_result.score,
        draft_overrides=overrides
    )

    return {
        "intent": intent,
        "pii_count": san_result.pii_count,
        "risk_score": risk_result.score,
        "risk_level": risk_result.level,
        "decision": decision.action,
        "rule_id": decision.rule_id,
        "message": decision.message,
        "sanitized_text_preview": san_result.sanitized_text[:200]
    }


@app.post("/api/self-service/rotate-key")
async def rotate_api_key(employee: Employee = Depends(get_current_employee)):
    """Rotate the employee's API key. Previous key remains valid for grace period."""
    import secrets
    from datetime import datetime, timezone
    
    new_key = f"swk-{employee.department[:3].lower()}-{employee.name.split()[0].lower()}-{secrets.token_hex(4)}"
    
    with get_session() as s:
        db_emp = s.get(Employee, employee.id)
        db_emp.previous_api_key = db_emp.api_key
        db_emp.api_key = new_key
        db_emp.key_rotated_at = datetime.now(timezone.utc)
        s.add(db_emp)
        s.commit()
        s.refresh(db_emp)
        
    return {"message": "Key rotated successfully", "new_key": new_key, "grace_period_hours": settings.KEY_ROTATION_GRACE_HOURS}


@app.post("/api/self-service/acknowledge-consent")
async def acknowledge_consent(employee: Employee = Depends(get_current_employee)):
    """Acknowledge the corporate AI usage policy."""
    from datetime import datetime, timezone
    with get_session() as s:
        db_emp = s.get(Employee, employee.id)
        db_emp.consent_acknowledged = True
        db_emp.consent_at = datetime.now(timezone.utc)
        s.add(db_emp)
        s.commit()
    return {"message": "Consent acknowledged"}


@app.get("/api/dashboard/export-audit")
async def export_audit(admin: Employee = Depends(get_current_employee)):
    """Export all audit logs with Ed25519 signature for regulatory compliance."""
    if admin.role != "System Administrator":
        raise HTTPException(status_code=403, detail="Audit export requires System Administrator role")

    if not settings.AUDIT_EXPORT_KEY_PATH:
        raise HTTPException(status_code=501, detail="Export signing not configured. Set AUDIT_EXPORT_KEY_PATH.")

    # Fetch logs
    logs = vault_logger.get_recent_logs(limit=1000)
    data = [
        {
            "request_id": l.request_id,
            "timestamp": l.timestamp.isoformat(),
            "employee": l.employee_name,
            "decision": l.policy_decision,
            "hash": l.entry_hash
        }
        for l in logs
    ]
    
    payload = json.dumps(data, sort_keys=True)
    
    # Sign
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    import base64
    
    key_path = Path(settings.AUDIT_EXPORT_KEY_PATH)
    private_key = serialization.load_ssh_private_key(key_path.read_bytes(), password=None)
    signature = private_key.sign(payload.encode())
    
    return {
        "data": data,
        "signature": base64.b64encode(signature).decode(),
        "algorithm": "Ed25519"
    }


# ──────────────────────────────────────────────
# Dashboard static files
# ──────────────────────────────────────────────

@app.get("/dashboard")
@app.get("/dashboard/{path:path}")
async def serve_dashboard(path: str = ""):
    """Serve the admin dashboard SPA."""
    if path and (DASHBOARD_DIR / path).is_file():
        return FileResponse(DASHBOARD_DIR / path)
    return FileResponse(DASHBOARD_DIR / "index.html")


# ──────────────────────────────────────────────
# Standalone runner
# ──────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=True,
    )
