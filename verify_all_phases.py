"""
Phase-by-Phase Verification Script
Validates every component of the Shadow-Work Auditor.
"""
import sys
import os
os.environ["PYTHONIOENCODING"] = "utf-8"
sys.stdout.reconfigure(encoding="utf-8")
import json
import hashlib

PASS = "\033[92m✅ PASS\033[0m"
FAIL = "\033[91m❌ FAIL\033[0m"
HEAD = "\033[96m"
RESET = "\033[0m"
results = []


def check(name, condition, detail=""):
    status = PASS if condition else FAIL
    results.append(condition)
    extra = f" — {detail}" if detail else ""
    print(f"  {status}  {name}{extra}")


def header(phase, title):
    print(f"\n{HEAD}{'='*60}")
    print(f"  Phase {phase}: {title}")
    print(f"{'='*60}{RESET}")


# ══════════════════════════════════════════════
#  Phase 1: Gateway Proxy + Auth
# ══════════════════════════════════════════════
header(1, "Gateway Proxy + Auth")

import httpx

# Health check
r = httpx.get("http://localhost:8000/health")
check("Gateway health endpoint", r.status_code == 200, r.json().get("status"))

# Auth: valid key
r = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    headers={"Authorization": "Bearer swk-eng-alice-001"},
    json={"model": "gpt-4", "messages": [{"role": "user", "content": "Hello"}]},
)
check("Auth: valid API key accepted", r.status_code == 200)

# Auth: invalid key
r = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    headers={"Authorization": "Bearer invalid-key-12345"},
    json={"model": "gpt-4", "messages": [{"role": "user", "content": "Hello"}]},
)
check("Auth: invalid API key rejected", r.status_code == 401, f"HTTP {r.status_code}")

# Auth: missing key
r = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    json={"model": "gpt-4", "messages": [{"role": "user", "content": "Hello"}]},
)
check("Auth: missing key rejected", r.status_code == 401, f"HTTP {r.status_code}")

# Mock provider health
r = httpx.get("http://localhost:8001/health")
check("Mock LLM provider running", r.status_code == 200)


# ══════════════════════════════════════════════
#  Phase 2: Semantic Guardrails (Sanitizer)
# ══════════════════════════════════════════════
header(2, "Semantic Guardrails (Sanitizer)")

from sanitizer.engine import sanitize, desanitize_text

# Email detection
result = sanitize("Contact john.doe@company.com for details")
check("Regex: Email detected", result.pii_count >= 1,
      f"{result.pii_count} PII found, types: {[f['type'] for f in result.findings]}")
check("Email replaced with placeholder", "[EMAIL" in result.sanitized_text,
      result.sanitized_text[:80])

# SSN detection
result = sanitize("SSN is 123-45-6789")
check("Regex: SSN detected", any(f["type"] == "SSN" for f in result.findings))

# Phone detection
result = sanitize("Call me at 555-123-4567")
check("Regex: Phone detected", any(f["type"] == "PHONE" for f in result.findings))

# Credit card detection
result = sanitize("Card number 4532-1234-5678-9012")
check("Regex: Credit card detected", any(f["type"] == "CREDIT_CARD" for f in result.findings))

# IP address detection
result = sanitize("Server at 192.168.1.100")
check("Regex: IP address detected", any(f["type"] == "IP_ADDRESS" for f in result.findings))

# Multiple PII
result = sanitize(
    "Email: alice@corp.com, Phone: 555-999-8888, SSN: 111-22-3333, "
    "Card: 4111-1111-1111-1111, IP: 10.0.0.1"
)
check("Multiple PII types detected", result.pii_count >= 5,
      f"{result.pii_count} PII entities found")

# De-sanitization
result = sanitize("Send to john@acme.com about Project Alpha")
desanitized = desanitize_text(result.sanitized_text, result.mapping)
check("De-sanitization restores original", "john@acme.com" in desanitized,
      desanitized[:80])

# Bidirectional mapper consistency
from sanitizer.mapper import SanitizationMapper
mapper = SanitizationMapper()
p1 = mapper.get_placeholder("EMAIL", "test@test.com")
p2 = mapper.get_placeholder("EMAIL", "test@test.com")  # same value
check("Mapper: stable placeholders for same value", p1 == p2, f"{p1} == {p2}")
applied = mapper.apply_to_text("Email: test@test.com")
restored = mapper.desanitize(applied)
check("Mapper: full round-trip works", "test@test.com" in restored)

# Presidio NER check
from sanitizer.engine import _presidio_available
check("Presidio NER engine loaded",  _presidio_available, 
      "Available" if _presidio_available else "Fallback to regex-only")

if _presidio_available:
    result = sanitize("John Smith lives in New York and works at Google")
    person_found = any(f["type"] == "PERSON" for f in result.findings)
    check("Presidio: Person name detected", person_found,
          f"Findings: {[f['type'] for f in result.findings]}")


# ══════════════════════════════════════════════
#  Phase 3: Policy Auditor
# ══════════════════════════════════════════════
header(3, "Policy Auditor (Corporate Compliance)")

from auditor.policy_engine import classify_intent, check_policies, get_all_policies, load_policies

load_policies()

# Intent classification
check("Intent: DECISION_SUPPORT detected",
      classify_intent("Should we hire this candidate? Evaluate their qualifications") == "DECISION_SUPPORT")
check("Intent: CODE_GENERATION detected",
      classify_intent("Write a Python function to sort a list") == "CODE_GENERATION")
check("Intent: DATA_ANALYSIS detected",
      classify_intent("Analyze the revenue trend from the Q3 report") == "DATA_ANALYSIS")
check("Intent: CONTENT_CREATION detected",
      classify_intent("Write an email to the team about the new project launch") == "CONTENT_CREATION")
check("Intent: OTHER for ambiguous",
      classify_intent("What is the weather today?") == "OTHER")

# Policy: HR decision support → BLOCK
decision = check_policies("DECISION_SUPPORT", "HR", [], 0)
check("Policy: HR + DECISION_SUPPORT → BLOCK",
      decision.action == "BLOCK", f"Rule: {decision.rule_id}")

# Policy: Excessive PII → BLOCK
decision = check_policies("CODE_GENERATION", "Engineering", [{}]*6, 6)
check("Policy: >5 PII entities → BLOCK",
      decision.action == "BLOCK", f"Rule: {decision.rule_id}")

# Policy: Finance data analysis → SANITIZE
decision = check_policies("DATA_ANALYSIS", "Finance", [], 0)
check("Policy: Finance + DATA_ANALYSIS → SANITIZE",
      decision.action == "ALLOW_WITH_SANITIZATION", f"Rule: {decision.rule_id}")

# Policy: Legal decision support → SANITIZE
decision = check_policies("DECISION_SUPPORT", "Legal", [], 0)
check("Policy: Legal + DECISION_SUPPORT → SANITIZE",
      decision.action == "ALLOW_WITH_SANITIZATION", f"Rule: {decision.rule_id}")

# Policy: Default → SANITIZE
decision = check_policies("OTHER", "Marketing", [], 0)
check("Policy: Default fallback → SANITIZE",
      decision.action == "ALLOW_WITH_SANITIZATION", f"Rule: {decision.rule_id}")

# Policies loaded
policies = get_all_policies()
check("Policies loaded from JSON", len(policies) == 7, f"{len(policies)} rules")


# ══════════════════════════════════════════════
#  Phase 4: Traceability Vault
# ══════════════════════════════════════════════
header(4, "Traceability Vault (Tamper-Proof Logging)")

from vault import logger as vault_logger
from vault.database import get_session, AuditLog, init_db
from vault.attribution import is_evaluative, extract_attribution
from sqlmodel import select

init_db("sqlite:///./shadow_work.db")

# Chain integrity
chain = vault_logger.verify_chain()
check("Hash chain integrity verified", chain["valid"], f"{chain['count']} entries")

# Stats
stats = vault_logger.get_stats()
check("Stats API returns data", stats["total_requests"] > 0,
      f"Total: {stats['total_requests']}, Blocked: {stats['blocked']}, PII: {stats['total_pii_detected']}")

# Recent logs
logs = vault_logger.get_recent_logs(limit=5)
check("Recent logs retrievable", len(logs) > 0, f"{len(logs)} entries returned")

# Verify hash chain manually
with get_session() as s:
    all_logs = s.exec(select(AuditLog).order_by(AuditLog.timestamp.asc())).all()

if len(all_logs) >= 2:
    check("First entry prev_hash is GENESIS", all_logs[0].prev_hash == "GENESIS")
    check("Chain links: entry[1].prev_hash == entry[0].entry_hash",
          all_logs[1].prev_hash == all_logs[0].entry_hash)

# Evaluative detection
check("Attribution: evaluative text detected",
      is_evaluative("We recommend hiring this candidate. Risk Score: 0.35. Strengths: excellent skills"))
check("Attribution: non-evaluative text ignored",
      not is_evaluative("Here is a Python function to sort a list"))


# ══════════════════════════════════════════════
#  Phase 5: Full Pipeline (Proxy Integration)
# ══════════════════════════════════════════════
header(5, "Full Pipeline Integration")

# Standard request with PII
r = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    headers={"Authorization": "Bearer swk-eng-alice-001"},
    json={"model": "gpt-4", "messages": [{"role": "user", "content": 
        "My colleague sarah@internal.net needs help writing a debug script for the API"}]},
)
data = r.json()
check("Full pipeline: request succeeds", r.status_code == 200)
check("Response has shadow_work_request_id", "shadow_work_request_id" in data)
check("Response has valid content", 
      len(data.get("choices", [{}])[0].get("message", {}).get("content", "")) > 0)

# Blocked request
r = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    headers={"Authorization": "Bearer swk-hr-bob-002"},
    json={"model": "gpt-4", "messages": [{"role": "user", "content":
        "Should we hire candidate Jane Doe? Evaluate her qualifications and recommend a decision."}]},
)
check("Policy block returns 403", r.status_code == 403)
check("Block response includes rule ID", "RULE-001" in r.json().get("error", {}).get("code", ""))


# ══════════════════════════════════════════════
#  Phase 6: Admin Dashboard API
# ══════════════════════════════════════════════
header(6, "Admin Dashboard")

r = httpx.get("http://localhost:8000/api/dashboard/stats")
check("Dashboard stats API", r.status_code == 200, str(r.json()))

r = httpx.get("http://localhost:8000/api/dashboard/audit-logs?limit=5")
check("Dashboard audit-logs API", r.status_code == 200, f"{len(r.json())} entries")

r = httpx.get("http://localhost:8000/api/dashboard/policies")
check("Dashboard policies API", r.status_code == 200, f"{len(r.json())} rules")

r = httpx.get("http://localhost:8000/api/dashboard/employees")
check("Dashboard employees API", r.status_code == 200, f"{len(r.json())} employees")

r = httpx.get("http://localhost:8000/api/dashboard/chain-verify")
check("Dashboard chain-verify API", r.status_code == 200 and r.json()["valid"])

r = httpx.get("http://localhost:8000/dashboard")
check("Dashboard HTML served", r.status_code == 200 and "Shadow-Work" in r.text)

r = httpx.get("http://localhost:8000/dashboard/styles.css")
check("Dashboard CSS served", r.status_code == 200)

r = httpx.get("http://localhost:8000/dashboard/app.js")
check("Dashboard JS served", r.status_code == 200)


# ══════════════════════════════════════════════
#  Phase 7: Analytics
# ══════════════════════════════════════════════
header(7, "Analytics (Feedback Loop)")

from analytics.clusterer import cluster_recent_prompts, generate_recommendations
from analytics.reporter import generate_weekly_report

clusters = cluster_recent_prompts(days=7)
check("Prompt clustering works", len(clusters) > 0, f"{len(clusters)} clusters found")
for c in clusters:
    print(f"    📊 {c['intent']}: {c['count']} requests from {c['departments']}")

recs = generate_recommendations(clusters)
check("Recommendations generated", len(recs) > 0, f"{len(recs)} recommendations")
for rec in recs:
    print(f"    💡 {rec[:100]}...")

report = generate_weekly_report()
check("Weekly report generated", report["summary"]["total_requests"] > 0)
check("Report includes chain integrity", "chain_integrity" in report["summary"])


# ══════════════════════════════════════════════
#  Summary
# ══════════════════════════════════════════════
total = len(results)
passed = sum(results)
failed = total - passed

print(f"\n{HEAD}{'='*60}")
print(f"  VERIFICATION SUMMARY")
print(f"{'='*60}{RESET}")
print(f"  Total checks:  {total}")
print(f"  {PASS}: {passed}")
if failed:
    print(f"  {FAIL}: {failed}")
print(f"\n  {'🎉 ALL PHASES COMPLETE!' if failed == 0 else '⚠️  Some checks failed.'}")
print()
