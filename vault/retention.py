"""
Data retention enforcement.
Periodically sweeps old audit logs, alerts, and block events.
Leaves a RetentionStub for deleted AuditLogs to maintain regulatory transparency.
"""

import logging
from datetime import datetime, timezone, timedelta
from typing import List

from sqlmodel import select, col
from vault.database import get_session, AuditLog, RetentionStub
from alerts.dispatcher import AlertRecord, BlockEvent
from gateway.config import settings

log = logging.getLogger("vault.retention")


def enforce_retention():
    """
    Purge records older than the configured retention period.
    Called on startup and periodically (via Phase 6 tasks later).
    """
    if settings.AUDIT_RETENTION_DAYS == 0:
        log.info("Audit retention disabled (AUDIT_RETENTION_DAYS=0)")
        return

    audit_cutoff = datetime.now(timezone.utc) - timedelta(days=settings.AUDIT_RETENTION_DAYS)
    
    # Alert retention: inherit or use override
    alert_days = settings.ALERT_RETENTION_DAYS or settings.AUDIT_RETENTION_DAYS
    alert_cutoff = datetime.now(timezone.utc) - timedelta(days=alert_days)

    with get_session() as s:
        # 1. Prune Audit Logs
        to_prune_audit = s.exec(
            select(AuditLog).where(col(AuditLog.timestamp) < audit_cutoff)
        ).all()
        
        for record in to_prune_audit:
            # Create a stub before deleting
            stub = RetentionStub(
                original_id=record.id,
                table_name="audit_logs",
                reason=f"Retention period ({settings.AUDIT_RETENTION_DAYS} days) exceeded"
            )
            s.add(stub)
            s.delete(record)
        
        # 2. Prune Alert Records
        to_prune_alerts = s.exec(
            select(AlertRecord).where(col(AlertRecord.created_at) < alert_cutoff)
        ).all()
        for record in to_prune_alerts:
            s.delete(record)

        # 3. Prune Block Events (usually pruned by dispatcher, but sweep for good measure)
        to_prune_blocks = s.exec(
            select(BlockEvent).where(col(BlockEvent.timestamp) < alert_cutoff)
        ).all()
        for record in to_prune_blocks:
            s.delete(record)

        s.commit()
        
        total_deleted = len(to_prune_audit) + len(to_prune_alerts) + len(to_prune_blocks)
        if total_deleted > 0:
            log.info(
                "Retention sweep complete │ deleted: %d audit logs, %d alerts, %d block events",
                len(to_prune_audit), len(to_prune_alerts), len(to_prune_blocks)
            )
        else:
            log.debug("Retention sweep: no records to purge.")
