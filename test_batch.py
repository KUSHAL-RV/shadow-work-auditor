"""Batch test: send multiple requests to populate the dashboard."""
import httpx

base = "http://localhost:8000/v1/chat/completions"

tests = [
    ("swk-fin-carol-003", "Analyze the revenue trend from this dataset with Bob Johnson at bob.j@corp.com reporting. His phone is 555-123-4567."),
    ("swk-eng-alice-001", "Write a Python function to connect to our database and query user records. Contact admin at admin@internal.net if issues arise."),
    ("swk-legal-david-004", "Should we approve this contract? Evaluate the risk and recommend a decision based on the terms. Credit card 4532-1234-5678-9012 on file."),
    ("swk-eng-alice-001", "Debug this code: the API at 192.168.1.100 is returning 500 errors. My colleague Sarah Davis (sarah.davis@acme.com, SSN 987-65-4321) reported it."),
    ("swk-hr-bob-002", "Write an email template for our new employee onboarding process."),
]

for key, msg in tests:
    r = httpx.post(
        base,
        headers={"Authorization": f"Bearer {key}"},
        json={"model": "gpt-4", "messages": [{"role": "user", "content": msg}]},
    )
    dept = key.split("-")[1]
    if r.status_code == 200:
        print(f"  ALLOWED  | {dept:>5} | {msg[:70]}...")
    elif r.status_code == 403:
        print(f"  BLOCKED  | {dept:>5} | {msg[:70]}...")
    else:
        print(f"  ERROR {r.status_code} | {dept:>5} | {msg[:70]}...")

print("\nDone! Check the dashboard at http://localhost:8000/dashboard")
