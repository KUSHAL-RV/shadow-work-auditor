"""
Webhook delivery for alerts.
"""

import asyncio
import hashlib
import hmac
import json
import logging
from typing import Any, Dict

import httpx
from pydantic.json import pydantic_encoder

log = logging.getLogger("alerts.webhook")


async def send_webhook_alert(
    *,
    record: Any,  # AlertRecord
    webhook_url: str,
    webhook_secret: str,
) -> bool:
    """
    Sends an async POST request to the webhook URL with the alert payload.
    Implements exponential backoff (1s, 2s, 4s) for retries.
    """
    payload = {
        "alert_type": record.alert_type,
        "employee_id": record.employee_id,
        "employee_name": record.employee_name,
        "department": record.department,
        "request_id": record.request_id,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "message": record.message,
        "timestamp": record.created_at.isoformat(),
    }
    
    payload_bytes = json.dumps(payload).encode("utf-8")
    
    headers = {"Content-Type": "application/json"}
    
    # ── Add HMAC-SHA256 signature if secret is provided ──
    if webhook_secret:
        signature = hmac.new(
            webhook_secret.encode("utf-8"),
            payload_bytes,
            hashlib.sha256
        ).hexdigest()
        headers["X-Shadow-Work-Signature"] = f"sha256={signature}"

    # ── Retry loop with exponential backoff ──
    retries = 3
    delay = 1.0

    async with httpx.AsyncClient(timeout=10.0) as client:
        for attempt in range(retries):
            try:
                resp = await client.post(
                    webhook_url,
                    content=payload_bytes,
                    headers=headers
                )
                resp.raise_for_status()
                log.info("Webhook delivered successfully to %s", webhook_url)
                return True
                
            except httpx.HTTPError as exc:
                log.warning(
                    "Webhook delivery failed (attempt %d/%d): %s",
                    attempt + 1, retries, exc
                )
                if attempt < retries - 1:
                    await asyncio.sleep(delay)
                    delay *= 2.0
            except Exception as exc:
                log.error("Unexpected error delivering webhook: %s", exc)
                break
                
    return False
