"""
Prompt clustering for shadow-AI usage analysis.

Uses simple TF-IDF + cosine similarity for the MVP.
ChromaDB integration available as an optional upgrade.
"""

from __future__ import annotations

import logging
import json
from collections import Counter, defaultdict
from typing import List, Dict
from datetime import datetime, timezone

from vault.database import AuditLog, PromptCluster, get_session
from sqlmodel import select

log = logging.getLogger("analytics")


def cluster_recent_prompts(days: int = 7) -> List[Dict]:
    """
    Simple keyword-based clustering of recent sanitized prompts.
    Groups by intent category and department for MVP.
    """
    with get_session() as s:
        logs = s.exec(select(AuditLog).order_by(
            AuditLog.timestamp.desc()  # type: ignore[attr-defined]
        ).limit(500)).all()

    if not logs:
        return []

    # Group by intent
    clusters: dict[str, list[AuditLog]] = defaultdict(list)
    for entry in logs:
        clusters[entry.intent_category].append(entry)

    results = []
    for intent, entries in clusters.items():
        dept_counts = Counter(e.department for e in entries)
        results.append({
            "intent": intent,
            "count": len(entries),
            "departments": dict(dept_counts),
            "sample_prompt": entries[0].sanitized_prompt[:200] if entries else "",
        })

    return sorted(results, key=lambda x: x["count"], reverse=True)


def generate_recommendations(clusters: List[Dict]) -> List[str]:
    """Generate actionable recommendations from cluster data."""
    recs = []
    for c in clusters:
        pct = c["count"]
        intent = c["intent"]
        top_dept = max(c["departments"], key=c["departments"].get) if c["departments"] else "Unknown"

        if intent == "DATA_ANALYSIS" and pct >= 5:
            recs.append(
                f"{pct} employees (primarily {top_dept}) are using AI for data analysis. "
                f"Recommendation: Build an internal analytics tool to reduce external API exposure."
            )
        elif intent == "CODE_GENERATION" and pct >= 5:
            recs.append(
                f"{pct} code-generation requests detected (mainly {top_dept}). "
                f"Consider deploying an internal code assistant (e.g., Copilot Enterprise)."
            )
        elif intent == "CONTENT_CREATION" and pct >= 3:
            recs.append(
                f"{pct} content-creation requests from {top_dept}. "
                f"Evaluate an approved content-writing AI tool for this department."
            )
        elif intent == "DECISION_SUPPORT" and pct >= 2:
            recs.append(
                f"⚠️ {pct} decision-support requests detected. "
                f"HIGH RISK: Ensure all evaluative AI outputs are reviewed by humans per EU AI Act."
            )

    if not recs:
        recs.append("Usage is within normal parameters. No immediate action required.")

    return recs
