"""
Prometheus metrics for operational observability.
Tracks policy decisions, risk scores, and latency.
"""

from prometheus_client import Counter, Histogram, Gauge

# 1. Policy Decision Counters
POLICY_DECISIONS = Counter(
    "shadow_work_policy_decisions_total",
    "Total count of policy decisions by action and department",
    ["action", "department", "intent"]
)

# 2. Risk Score Distribution
RISK_SCORES = Histogram(
    "shadow_work_risk_scores",
    "Distribution of request risk scores",
    buckets=[0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
)

# 3. PII Detection Counters
PII_DETECTED = Counter(
    "shadow_work_pii_detected_total",
    "Total count of PII entities detected by type",
    ["pii_type", "department"]
)

# 4. Latency
# Note: Handled automatically by the FastAPI instrumentator, 
# but we can add custom ones if needed.

# 5. Alert Counters
ALERTS_DISPATCHED = Counter(
    "shadow_work_alerts_total",
    "Total count of alerts dispatched via webhook",
    ["type", "status"] # status = success | failure
)

def track_request(action: str, department: str, intent: str, risk_score: float, pii_findings: list):
    """Update metrics for a single request."""
    POLICY_DECISIONS.labels(action=action, department=department, intent=intent).inc()
    RISK_SCORES.observe(risk_score)
    for finding in pii_findings:
        pii_type = finding if isinstance(finding, str) else finding.get("type", "UNKNOWN")
        PII_DETECTED.labels(pii_type=pii_type, department=department).inc()
