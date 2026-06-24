"""
Rule-based corporate policy engine.

1. Classifies prompt *intent* using keyword heuristics.
2. Evaluates the intent + employee context against policies.json rules.
3. Returns an allow / sanitize / block decision.
"""

from __future__ import annotations

import json
import logging
import copy
from dataclasses import dataclass
from pathlib import Path
from typing import List, Dict, Optional

log = logging.getLogger("auditor")

# ──────────────────────────────────────────────
# Intent classification (keyword-based)
# ──────────────────────────────────────────────

_INTENT_KEYWORDS: dict[str, list[str]] = {
    "DECISION_SUPPORT": [
        "should we", "recommend", "evaluate", "decide", "hire", "fire",
        "reject", "approve", "candidate", "loan", "risk score", "rating",
        "rank", "shortlist", "promote", "terminate", "performance review",
    ],
    "DATA_ANALYSIS": [
        "analyze", "statistics", "trend", "forecast", "revenue", "profit",
        "spreadsheet", "dataset", "csv", "sql", "query", "aggregate",
        "chart", "graph", "metrics", "kpi", "dashboard",
    ],
    "CODE_GENERATION": [
        "write code", "function", "class", "implement", "refactor",
        "debug", "fix bug", "unit test", "api", "endpoint", "script",
        "algorithm", "data structure", "regex", "parse",
    ],
    "CONTENT_CREATION": [
        "write an email", "draft", "blog post", "article", "summary",
        "report", "presentation", "proposal", "copy", "template",
        "newsletter", "announcement", "press release",
    ],
}


def classify_intent(prompt: str) -> str:
    """Return the most likely intent category for *prompt*."""
    lower = prompt.lower()
    scores: dict[str, int] = {}
    for category, keywords in _INTENT_KEYWORDS.items():
        scores[category] = sum(1 for kw in keywords if kw in lower)

    if not scores or max(scores.values()) == 0:
        return "OTHER"

    return max(scores, key=scores.get)  # type: ignore[arg-type]


# ──────────────────────────────────────────────
# Policy evaluation
# ──────────────────────────────────────────────

@dataclass
class PolicyDecision:
    action: str            # ALLOW | ALLOW_WITH_SANITIZATION | BLOCK
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    message: str = ""


_rules: List[Dict] = []
_overrides: Dict[str, Dict] = {}
_full_policy_data: Dict = {}


def load_policies(path: Optional[str] = None):
    """Load rules from policies.json."""
    global _rules, _overrides, _full_policy_data
    if path is None:
        path = str(Path(__file__).parent / "policies.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        _full_policy_data = data
        _rules = data.get("rules", [])
        _overrides = data.get("department_overrides", {})
        
        # Sort rules by priority descending
        _rules.sort(key=lambda r: r.get("priority", 0), reverse=True)
        log.info("Loaded %d policy rules and %d department overrides from %s", len(_rules), len(_overrides), path)
    except Exception as exc:
        log.error("Failed to load policies: %s", exc)
        _rules = []
        _overrides = {}
        _full_policy_data = {}


def check_policies(
    intent: str,
    department: str,
    pii_findings: List[Dict],
    pii_count: int = 0,
    risk_score: float = 0.0,
    override_rules: Optional[List[Dict]] = None,
    override_dept_map: Optional[Dict[str, Dict]] = None
) -> PolicyDecision:
    """
    Evaluate rules top-to-bottom (first match wins).
    Wildcards (*) match any value.
    """
    rules_to_check = override_rules if override_rules is not None else _rules
    dept_overrides = override_dept_map if override_dept_map is not None else _overrides

    if not rules_to_check and not override_rules:
        load_policies()
        rules_to_check = _rules
        dept_overrides = _overrides

    for base_rule in rules_to_check:
        # Create a deep copy to avoid mutating the live policy if we apply overrides
        rule = copy.deepcopy(base_rule)
        rule_id = rule.get("id")

        # Apply department-level overrides if they exist for this rule
        if department in dept_overrides and rule_id in dept_overrides[department]:
            rule.update(dept_overrides[department][rule_id])

        cond = rule.get("condition", {})

        # Check risk_score threshold
        risk_threshold = cond.get("risk_score_gt")
        if risk_threshold is not None:
            if risk_score > risk_threshold:
                return PolicyDecision(
                    action=rule["action"],
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    message=rule.get("message", ""),
                )
            continue  # this rule only applies on risk score

        # Check pii_count threshold
        pii_threshold = cond.get("pii_count_gt")
        if pii_threshold is not None:
            if pii_count > pii_threshold:
                return PolicyDecision(
                    action=rule["action"],
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    message=rule.get("message", ""),
                )
            continue  # this rule only applies on PII count

        # Check intent + department
        rule_intent = cond.get("intent", "*")
        rule_dept = cond.get("department", "*")

        intent_match = rule_intent == "*" or rule_intent == intent
        dept_match = rule_dept == "*" or rule_dept == department

        if intent_match and dept_match:
            return PolicyDecision(
                action=rule["action"],
                rule_id=rule["id"],
                rule_name=rule["name"],
                message=rule.get("message", ""),
            )

    # Default allow
    return PolicyDecision(action="ALLOW", message="No matching policy — allowed by default.")


def simulate_policies(
    draft_rules: List[Dict],
    intent: str,
    department: str,
    pii_count: int = 0,
    risk_score: float = 0.0,
    draft_overrides: Optional[Dict] = None
) -> PolicyDecision:
    """
    Evaluate a draft set of rules without side effects on live state.
    Used by the simulation endpoint for compliance officers.
    """
    # Sort draft rules by priority
    sorted_draft = sorted(draft_rules, key=lambda r: r.get("priority", 0), reverse=True)
    
    return check_policies(
        intent=intent,
        department=department,
        pii_findings=[], # Findings not strictly needed for current rule logic
        pii_count=pii_count,
        risk_score=risk_score,
        override_rules=sorted_draft,
        override_dept_map=draft_overrides or {}
    )


def get_all_policies() -> List[Dict]:
    """Return the list of policy rules (for compatibility with existing tests/dashboard)."""
    if not _rules:
        load_policies()
    return list(_rules)


def get_full_policy_data() -> Dict:
    """Return the full policy data including overrides."""
    if not _rules:
        load_policies()
    return _full_policy_data


def update_policy(rule_id: str, updates: Dict) -> bool:
    """Update a rule in-memory and persist to disk."""
    if not _rules:
        load_policies()
    for rule in _rules:
        if rule["id"] == rule_id:
            rule.update(updates)
            _persist()
            return True
    return False


def _persist():
    """Write current rules back to policies.json."""
    path = Path(__file__).parent / "policies.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"rules": _rules, "department_overrides": _overrides}, f, indent=2)
