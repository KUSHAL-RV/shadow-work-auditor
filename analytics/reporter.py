"""
Weekly insight report generator.

Aggregates audit data and produces a structured report
for IT/HR leadership on shadow AI usage patterns.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from analytics.clusterer import cluster_recent_prompts, generate_recommendations
from vault import logger as vault_logger

log = logging.getLogger("reporter")


def generate_weekly_report() -> dict:
    """Produce a weekly shadow-AI insight report."""
    stats = vault_logger.get_stats()
    clusters = cluster_recent_prompts(days=7)
    recommendations = generate_recommendations(clusters)
    chain = vault_logger.verify_chain()

    report = {
        "title": "Shadow-Work Auditor — Weekly Insight Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "period": "Last 7 days",
        "summary": {
            "total_requests": stats["total_requests"],
            "blocked": stats["blocked"],
            "sanitized": stats["sanitized"],
            "pii_entities_detected": stats["total_pii_detected"],
            "chain_integrity": chain["valid"],
        },
        "usage_clusters": clusters,
        "recommendations": recommendations,
        "compliance_notes": [
            "All audit entries are hash-chained for tamper detection.",
            f"Chain integrity: {'VALID ✓' if chain['valid'] else 'BROKEN ✗ — INVESTIGATE IMMEDIATELY'}",
            f"Total chain entries: {chain['count']}",
        ],
    }

    log.info("Weekly report generated: %d requests, %d clusters, %d recommendations",
             stats["total_requests"], len(clusters), len(recommendations))
    return report
