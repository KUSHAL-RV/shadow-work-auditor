"""
Decision attribution extractor.

When an LLM response contains evaluative language (hiring, lending,
scoring decisions), this module extracts the reasoning path and
saves a structured Attribution record for EU AI Act compliance.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Optional

from vault.database import Attribution, get_session

log = logging.getLogger("attribution")

# Keywords that indicate an evaluative / high-risk AI decision
_EVAL_KEYWORDS = [
    "recommend", "should hire", "should not hire", "reject",
    "approve", "deny", "risk score", "risk rating",
    "qualified", "unqualified", "suitable", "unsuitable",
    "score:", "rating:", "rank:", "probability",
    "based on the criteria", "based on the evidence",
    "strengths:", "weaknesses:", "conclusion:",
]


def is_evaluative(text: str) -> bool:
    """Check if response text contains evaluative decision language."""
    lower = text.lower()
    return sum(1 for kw in _EVAL_KEYWORDS if kw in lower) >= 2


def extract_attribution(request_id: str, response_text: str) -> Optional[Attribution]:
    """
    If the response is evaluative, extract reasoning and persist it.
    Returns the Attribution record or None.
    """
    if not is_evaluative(response_text):
        return None

    # Extract criteria (look for bullet points, numbered lists, or key headers)
    criteria = _extract_criteria(response_text)
    evidence = _extract_evidence(response_text)
    risk_score = _extract_risk_score(response_text)

    attr = Attribution(
        request_id=request_id,
        criteria_used=json.dumps(criteria),
        evidence=evidence[:2000],
        risk_score=risk_score,
        reasoning_path=response_text[:3000],
    )

    with get_session() as s:
        s.add(attr)
        s.commit()
        s.refresh(attr)

    log.info("Attribution recorded for request %s (risk_score=%.2f)", request_id, risk_score)
    return attr


def _extract_criteria(text: str) -> list[str]:
    """Pull out bullet-pointed or numbered criteria."""
    lines = text.split("\n")
    criteria = []
    for line in lines:
        stripped = line.strip()
        if re.match(r"^[-•*]\s+", stripped) or re.match(r"^\d+[.)]\s+", stripped):
            clean = re.sub(r"^[-•*\d.)\s]+", "", stripped).strip()
            if len(clean) > 5:
                criteria.append(clean[:200])
    return criteria[:20]  # cap at 20


def _extract_evidence(text: str) -> str:
    """Extract the conclusion / summary paragraph."""
    lower = text.lower()
    for marker in ["conclusion", "summary", "recommendation", "overall", "in summary"]:
        idx = lower.find(marker)
        if idx >= 0:
            return text[idx:idx + 1000].strip()
    # Fallback: last paragraph
    paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
    return paragraphs[-1][:1000] if paragraphs else ""


def _extract_risk_score(text: str) -> float:
    """Try to find a numeric score in the response."""
    patterns = [
        r"(?:risk\s*score|rating|score|probability)[:\s]*(\d+\.?\d*)",
        r"(\d+\.?\d*)\s*(?:/\s*10|/\s*100|%)",
    ]
    for pat in patterns:
        m = re.search(pat, text.lower())
        if m:
            val = float(m.group(1))
            if val > 1:
                val = val / 100 if val <= 100 else val / 1000
            return min(val, 1.0)
    return 0.5  # default moderate risk
