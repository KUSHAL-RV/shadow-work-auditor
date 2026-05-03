"""
Risk Engine module for Shadow-Work Auditor.
Calculates a risk score based on intent, PII count, and prompt heuristics.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Dict, Any

log = logging.getLogger("auditor")

HIGH_RISK_KEYWORDS = [
    "confidential", "password", "secret", "proprietary", "insider",
    "ssn", "social security", "credit card", "auth token", "api key"
]

@dataclass
class RiskResult:
    score: float
    level: str
    explanation: Dict[str, Any]

def calculate_risk_score(prompt: str, intent: str, pii_count: int, department: str) -> RiskResult:
    """
    Calculate a risk score (0-100) based on various factors.
    Returns a RiskResult with the score and structured explanation.
    """
    score = 0.0
    explanation = {
        "factors": [],
        "pii_score": 0.0,
        "intent_score": 0.0,
        "department_score": 0.0,
        "keyword_score": 0.0,
    }

    # PII factor (capped at 40)
    pii_score = min(pii_count * 10.0, 40.0)
    if pii_score > 0:
        explanation["pii_score"] = pii_score
        explanation["factors"].append(f"{pii_count} PII entities")
    score += pii_score

    # Intent factor (capped at 30)
    intent_score = 0.0
    if intent == "DECISION_SUPPORT":
        intent_score = 30.0
    elif intent == "DATA_ANALYSIS":
        intent_score = 15.0
    elif intent == "CODE_GENERATION":
        intent_score = 10.0
    
    if intent_score > 0:
        explanation["intent_score"] = intent_score
        explanation["factors"].append(f"Intent: {intent}")
    score += intent_score

    # Department factor (capped at 20)
    dept_score = 0.0
    if department in ("HR", "Legal"):
        dept_score = 20.0
    elif department == "Finance":
        dept_score = 10.0
    
    if dept_score > 0:
        explanation["department_score"] = dept_score
        explanation["factors"].append(f"Department: {department}")
    score += dept_score

    # Keyword factor (capped at 40)
    prompt_lower = prompt.lower()
    keyword_hits = [kw for kw in HIGH_RISK_KEYWORDS if kw in prompt_lower]
    keyword_score = min(len(keyword_hits) * 20.0, 40.0)
    
    if keyword_score > 0:
        explanation["keyword_score"] = keyword_score
        explanation["factors"].append(f"Keywords: {', '.join(keyword_hits)}")
    score += keyword_score

    final_score = min(score, 100.0)
    
    if final_score > 80:
        level = "CRITICAL"
    elif final_score > 50:
        level = "HIGH"
    elif final_score > 30:
        level = "MEDIUM"
    else:
        level = "LOW"
    
    log.debug("Risk score calculated: %.2f (%s) | Factors: %s", final_score, level, explanation["factors"])
    
    return RiskResult(score=final_score, level=level, explanation=explanation)
