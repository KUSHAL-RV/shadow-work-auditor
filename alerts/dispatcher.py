"""
Alert dispatcher — real-time alerting on CRITICAL risk or repeated BLOCK events.

Uses DB-backed tracking (BlockEvent table) so alert state survives
gateway restarts.  Deduplication window is configurable via
ALERT_DEDUP_MINUTES.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlmodel import Field, SQLModel, select, col
from vault.database import get_session

log = logging.getLogger("alerts")


# ──────────────────────────────────────────────
# Models
# ──────────────────────────────────────────────

class BlockEvent(SQLModel, table=True):
    __tablename__ = "block_events"

    id: Optional[str] = Field(
        default_factory=lambda: __import__("uuid").uuid4().hex,
        primary_key=True,
    )
    employee_id: str = Field(index=True)
    request_id: str = ""
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class AlertRecord(SQLModel, table=True):
    __tablename__ = "alert_records"

    id: Optional[str] = Field(
        default_factory=lambda: __import__("uuid").uuid4().hex,
        primary_key=True,
    )
    alert_type: str = ""          # CRITICAL_RISK | REPEATED_BLOCK
    employee_id: str = Field(index=True)
    employee_name: str = ""
    department: str = ""
    request_id: str = ""
    risk_score: float = 0.0
    risk_level: str = ""
    message: str = ""
    webhook_delivered: bool = False
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


# ──────────────────────────────────────────────
# Dispatcher
# ──────────────────────────────────────────────

class AlertDispatcher:
    """
    Evaluates each request for alert conditions:
      1. CRITICAL risk level → immediate alert
      2. Repeated BLOCK decisions within a sliding window → alert

    State is DB-backed (BlockEvent rows). Deduplication prevents
    the same alert type for the same employee from firing within
    ALERT_DEDUP_MINUTES.
    """

    def __init__(
        self,
        *,
        on_critical: bool = True,
        on_repeated_blocks: bool = True,
        block_threshold: int = 3,
        block_window_minutes: int = 30,
        dedup_minutes: int = 5,
        webhook_url: str = "",
        webhook_secret: str = "",
    ):
        self.on_critical = on_critical
        self.on_repeated_blocks = on_repeated_blocks
        self.block_threshold = block_threshold
        self.block_window_minutes = block_window_minutes
        self.dedup_minutes = dedup_minutes
        self.webhook_url = webhook_url
        self.webhook_secret = webhook_secret

    async def evaluate(
        self,
        *,
        employee_id: str,
        employee_name: str,
        department: str,
        request_id: str,
        risk_level: str,
        risk_score: float,
        policy_decision: str,
    ) -> None:
        """
        Check alert conditions and fire webhook if triggered.
        Called via asyncio.create_task() so it never blocks the response.
        """
        try:
            # ── Record block event if decision was BLOCK ──
            if policy_decision == "BLOCK":
                self._record_block_event(employee_id, request_id)

            # ── Prune old block events on every call ──
            self._prune_old_block_events()

            # ── Check 1: CRITICAL risk ──
            if self.on_critical and risk_level == "CRITICAL":
                if not self._is_duplicate("CRITICAL_RISK", employee_id):
                    await self._fire_alert(
                        alert_type="CRITICAL_RISK",
                        employee_id=employee_id,
                        employee_name=employee_name,
                        department=department,
                        request_id=request_id,
                        risk_score=risk_score,
                        risk_level=risk_level,
                        message=(
                            f"CRITICAL risk detected for {employee_name} "
                            f"({department}). Risk score: {risk_score:.1f}. "
                            f"Request ID: {request_id}"
                        ),
                    )

            # ── Check 2: Repeated BLOCKs ──
            if self.on_repeated_blocks and policy_decision == "BLOCK":
                block_count = self._count_recent_blocks(employee_id)
                if block_count >= self.block_threshold:
                    if not self._is_duplicate("REPEATED_BLOCK", employee_id):
                        await self._fire_alert(
                            alert_type="REPEATED_BLOCK",
                            employee_id=employee_id,
                            employee_name=employee_name,
                            department=department,
                            request_id=request_id,
                            risk_score=risk_score,
                            risk_level=risk_level,
                            message=(
                                f"Employee {employee_name} ({department}) has "
                                f"been blocked {block_count} times in the last "
                                f"{self.block_window_minutes} minutes. "
                                f"Request ID: {request_id}"
                            ),
                        )
        except Exception as exc:
            log.error("Alert evaluation failed: %s", exc, exc_info=True)

    # ── DB operations ────────────────────────

    def _record_block_event(self, employee_id: str, request_id: str) -> None:
        with get_session() as s:
            s.add(BlockEvent(employee_id=employee_id, request_id=request_id))
            s.commit()

    def _prune_old_block_events(self) -> None:
        """Delete BlockEvent rows older than the sliding window."""
        cutoff = datetime.now(timezone.utc) - timedelta(
            minutes=self.block_window_minutes
        )
        with get_session() as s:
            stale = s.exec(
                select(BlockEvent).where(col(BlockEvent.timestamp) < cutoff)
            ).all()
            for row in stale:
                s.delete(row)
            s.commit()

    def _count_recent_blocks(self, employee_id: str) -> int:
        cutoff = datetime.now(timezone.utc) - timedelta(
            minutes=self.block_window_minutes
        )
        with get_session() as s:
            rows = s.exec(
                select(BlockEvent).where(
                    BlockEvent.employee_id == employee_id,
                    col(BlockEvent.timestamp) >= cutoff,
                )
            ).all()
            return len(rows)

    def _is_duplicate(self, alert_type: str, employee_id: str) -> bool:
        """Check if an alert of the same type fired recently for this employee."""
        cutoff = datetime.now(timezone.utc) - timedelta(
            minutes=self.dedup_minutes
        )
        with get_session() as s:
            existing = s.exec(
                select(AlertRecord).where(
                    AlertRecord.alert_type == alert_type,
                    AlertRecord.employee_id == employee_id,
                    col(AlertRecord.created_at) >= cutoff,
                )
            ).first()
            return existing is not None

    async def _fire_alert(
        self,
        *,
        alert_type: str,
        employee_id: str,
        employee_name: str,
        department: str,
        request_id: str,
        risk_score: float,
        risk_level: str,
        message: str,
    ) -> None:
        """Create AlertRecord and dispatch webhook."""
        record = AlertRecord(
            alert_type=alert_type,
            employee_id=employee_id,
            employee_name=employee_name,
            department=department,
            request_id=request_id,
            risk_score=risk_score,
            risk_level=risk_level,
            message=message,
            webhook_delivered=False,
        )
        with get_session() as s:
            s.add(record)
            s.commit()
            s.refresh(record)

        log.warning(
            "🚨 ALERT [%s] %s | %s (%s) | risk=%.1f",
            alert_type, request_id, employee_name, department, risk_score,
        )

        # Dispatch webhook if configured
        if self.webhook_url:
            from alerts.webhook import send_webhook_alert
            delivered = await send_webhook_alert(
                record=record,
                webhook_url=self.webhook_url,
                webhook_secret=self.webhook_secret,
            )
            with get_session() as s:
                db_record = s.get(AlertRecord, record.id)
                if db_record:
                    db_record.webhook_delivered = delivered
                    s.add(db_record)
                    s.commit()


# ──────────────────────────────────────────────
# Module-level singleton (initialized in main.py lifespan)
# ──────────────────────────────────────────────

_dispatcher: Optional[AlertDispatcher] = None


def init_dispatcher(
    *,
    on_critical: bool = True,
    on_repeated_blocks: bool = True,
    block_threshold: int = 3,
    block_window_minutes: int = 30,
    dedup_minutes: int = 5,
    webhook_url: str = "",
    webhook_secret: str = "",
) -> AlertDispatcher:
    global _dispatcher
    _dispatcher = AlertDispatcher(
        on_critical=on_critical,
        on_repeated_blocks=on_repeated_blocks,
        block_threshold=block_threshold,
        block_window_minutes=block_window_minutes,
        dedup_minutes=dedup_minutes,
        webhook_url=webhook_url,
        webhook_secret=webhook_secret,
    )
    log.info(
        "Alert dispatcher initialized │ critical=%s blocks=%s "
        "threshold=%d window=%dm dedup=%dm webhook=%s",
        on_critical, on_repeated_blocks, block_threshold,
        block_window_minutes, dedup_minutes,
        "CONFIGURED" if webhook_url else "NONE",
    )
    return _dispatcher


def get_dispatcher() -> Optional[AlertDispatcher]:
    return _dispatcher
