"""
OpenAI-compatible proxy endpoint.

Intercepts employee requests, runs them through the sanitizer → auditor → vault
pipeline, then forwards to the configured LLM provider (mock or real).
"""

from __future__ import annotations

import json
import logging
import uuid
import base64
from typing import Dict, List

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import text

from gateway.auth import get_current_employee
from gateway.config import settings
from gateway.streaming import stream_and_desanitize
from sanitizer.engine import sanitize, desanitize_text
from auditor.policy_engine import classify_intent, check_policies
from auditor.risk_engine import calculate_risk_score
from vault.database import Employee
from vault import logger as vault_logger
from vault.attribution import extract_attribution
import asyncio
from alerts.dispatcher import get_dispatcher
from gateway.metrics import track_request

log = logging.getLogger("proxy")
router = APIRouter()


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def _get_provider_url() -> str:
    if settings.USE_MOCK_PROVIDER:
        return settings.MOCK_PROVIDER_URL
    return settings.OPENAI_BASE_URL


def _get_provider_headers() -> Dict[str, str]:
    if settings.USE_MOCK_PROVIDER:
        return {"Content-Type": "application/json"}
    return {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {settings.OPENAI_API_KEY}",
    }


def _extract_user_prompt(messages: List[Dict]) -> str:
    """Concatenate user message contents."""
    parts = []
    for m in messages:
        if m.get("role") in ("user", "system"):
            content = m.get("content", "")
            if isinstance(content, str):
                parts.append(content)
    return "\n".join(parts)


def _sanitize_messages(messages: List[Dict], mapping: Dict[str, str]) -> List[Dict]:
    """Replace originals with placeholders in each message."""
    sanitized = []
    for m in messages:
        new_m = dict(m)
        content = new_m.get("content", "")
        if isinstance(content, str):
            for placeholder, original in mapping.items():
                content = content.replace(original, placeholder)
            new_m["content"] = content
        sanitized.append(new_m)
    return sanitized


# ──────────────────────────────────────────────
# Main proxy endpoint
# ──────────────────────────────────────────────

@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    employee: Employee = Depends(get_current_employee),
):
    body = await request.json()
    request_id = str(uuid.uuid4())
    messages = body.get("messages", [])
    model = body.get("model", "unknown")
    is_streaming = body.get("stream", False)

    # ── 0. Consent check ──────────────────────
    if settings.REQUIRE_CONSENT and not employee.consent_acknowledged:
        return JSONResponse(
            status_code=451, # Unavailable For Legal Reasons
            content={
                "error": {
                    "message": "Consent required to use AI services. Please acknowledge the corporate AI policy in the dashboard.",
                    "type": "consent_required",
                    "request_id": request_id,
                }
            },
        )

    # ── 1. Extract & sanitize ─────────────────
    user_prompt = _extract_user_prompt(messages)
    result = sanitize(user_prompt)

    # ── 2. Classify intent, calculate risk & check policy ─────
    intent = classify_intent(result.sanitized_text)
    
    risk_result = calculate_risk_score(
        prompt=user_prompt,
        intent=intent,
        pii_count=result.pii_count,
        department=employee.department
    )
    risk_score = risk_result.score
    risk_level = risk_result.level
    risk_explanation = risk_result.explanation
    risk_explanation_json = json.dumps(risk_explanation)

    decision = check_policies(
        intent=intent,
        department=employee.department,
        pii_findings=result.findings,
        pii_count=result.pii_count,
        risk_score=risk_score,
    )

    # ── 3. Log to vault ──────────────────────
    provider_name = "mock" if settings.USE_MOCK_PROVIDER else "openai"
    vault_logger.log_request(
        request_id=request_id,
        employee=employee,
        original_prompt=user_prompt,
        sanitized_prompt=result.sanitized_text,
        pii_detected=result.findings,
        pii_count=result.pii_count,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_explanation=risk_explanation_json,
        policy_decision=decision.action,
        decision_reason=decision.message,
        policy_rule_id=decision.rule_id,
        intent_category=intent,
        llm_provider=provider_name,
        llm_model=model,
    )

    # ── 3.5 Dispatch Alerts ────────────────────
    dispatcher = get_dispatcher()
    if dispatcher:
        asyncio.create_task(
            dispatcher.evaluate(
                employee_id=employee.id,
                employee_name=employee.name,
                department=employee.department,
                request_id=request_id,
                risk_level=risk_level,
                risk_score=risk_score,
                policy_decision=decision.action,
            )
        )

    # ── 3.6 Record Metrics ──────────────────────
    track_request(
        action=decision.action,
        department=employee.department,
        intent=intent,
        risk_score=risk_score,
        pii_findings=result.findings
    )

    # ── 4. Block if policy says so ────────────
    if decision.action == "BLOCK":
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": decision.message,
                    "type": "policy_violation",
                    "code": decision.rule_id,
                    "request_id": request_id,
                }
            },
        )

    # ── 5. Prepare forwarded request ─────────
    fwd_body = dict(body)
    if result.pii_count > 0:
        fwd_body["messages"] = _sanitize_messages(messages, result.mapping)

    url = f"{_get_provider_url()}/v1/chat/completions"
    headers = _get_provider_headers()

    warning_message = decision.message if decision.action == "ALLOW_WITH_WARNING" else None
    
    resp_headers = {
        "X-Shadow-Work-Risk-Score": str(risk_score),
        "X-Shadow-Work-Risk-Level": risk_level
    }
    if warning_message:
        resp_headers["X-Shadow-Work-Warning"] = warning_message

    # ── 6. Forward (streaming or not) ─────────
    if is_streaming:
        if settings.SCAN_RESPONSES and settings.RESPONSE_PII_ACTION == "block":
            log.warning("RESPONSE_PII_ACTION=block ineffective for streaming — falling back to redact")

        response_collector: list[str] = []

        async def _stream_wrapper():
            async for chunk in stream_and_desanitize(
                url=url, 
                headers=headers, 
                body=fwd_body, 
                mapping=result.mapping,
                scan_response=settings.SCAN_RESPONSES,
                response_collector=response_collector,
            ):
                yield chunk
            # After stream completes, log the response from the per-request collector
            full_resp = response_collector[0] if response_collector else ""
            vault_logger.update_response(request_id, full_resp)
            extract_attribution(request_id, full_resp)

        return StreamingResponse(
            _stream_wrapper(), 
            media_type="text/event-stream",
            headers=resp_headers
        )

    # Non-streaming
    try:
        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(url, headers=headers, json=fwd_body)
            resp_data = resp.json()
    except Exception as exc:
        log.error("LLM provider error: %s", exc)
        raise HTTPException(status_code=502, detail=f"LLM provider unreachable: {exc}")

    # De-sanitize response content
    try:
        content = resp_data["choices"][0]["message"]["content"]
        clean_content = desanitize_text(content, result.mapping)
        
        # ── Response PII Scanning ──
        if settings.SCAN_RESPONSES:
            res_scan = sanitize(clean_content)
            if res_scan.pii_count > 0:
                if settings.RESPONSE_PII_ACTION == "block":
                    log.error("Blocking response due to PII: %s", res_scan.findings)
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "message": "The AI response contained sensitive PII and was blocked for your safety.",
                                "type": "response_pii_violation",
                                "request_id": request_id,
                            }
                        },
                    )
                elif settings.RESPONSE_PII_ACTION == "redact":
                    clean_content = res_scan.sanitized_text
                    warning_message = f"Note: AI response was redacted due to sensitive content. {warning_message or ''}"
                elif settings.RESPONSE_PII_ACTION == "warn":
                    warning_message = f"Warning: AI response contains sensitive PII. {warning_message or ''}"

        resp_data["choices"][0]["message"]["content"] = clean_content

        # Log & check for evaluative content
        vault_logger.update_response(request_id, clean_content)
        extract_attribution(request_id, clean_content)
    except (KeyError, IndexError):
        pass

    # Inject our request_id, risk score, and warning for traceability
    resp_data["shadow_work_request_id"] = request_id
    resp_data["shadow_work_risk_score"] = risk_score
    resp_data["shadow_work_risk_level"] = risk_level
    resp_data["shadow_work_risk_explanation"] = risk_explanation
    if warning_message:
        resp_data["shadow_work_warning"] = warning_message
    return JSONResponse(content=resp_data)


# ──────────────────────────────────────────────
# Health Probes (Phase 6 but implementing skeleton now for correctness)
# ──────────────────────────────────────────────

@router.get("/health/live")
async def health_live():
    """Process alive."""
    return {"status": "ok"}


@router.get("/health/ready")
async def health_ready():
    """DB + Sanitizer loaded."""
    from vault.database import get_engine
    try:
        # Check DB
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ok"}
    except Exception as exc:
        log.error("Readiness check failed: %s", exc)
        raise HTTPException(status_code=503, detail="Service not ready")


@router.get("/health/dependencies")
async def health_deps():
    """External LLM providers."""
    url = f"{_get_provider_url()}/health"
    try:
        async with httpx.AsyncClient(timeout=2) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                return {"status": "ok", "provider": "up"}
    except Exception:
        pass
    return {"status": "degraded", "provider": "down"}


@router.get("/health")
async def health():
    # Legacy endpoint for Phase 1 verification
    return {"status": "ok", "provider": "mock" if settings.USE_MOCK_PROVIDER else "openai"}
