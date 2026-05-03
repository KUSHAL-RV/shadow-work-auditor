# Deployment Guide

This document covers the three things most likely to trip up an ops team on first production deployment.

---

## 1. Ed25519 Audit Export Signing

The `/api/dashboard/export-audit` endpoint signs every export payload with an Ed25519 private key so regulators can verify data integrity independently.

### Generating the keypair

**Option A — Let the system auto-generate.**  
Set `AUDIT_EXPORT_KEY_PATH=./audit_export.pem` in your `.env`. On first startup with no file at that path, the application will:

1. Generate a new Ed25519 keypair
2. Write the private key to `./audit_export.pem`
3. Log the **public key** to stderr at `WARNING` level:
   ```
   AUDIT EXPORT PUBLIC KEY — share with auditors: ssh-ed25519 AAAA...
   ```

> [!CAUTION]
> The public key is printed **once**, at first startup. Capture it from your log drain immediately. If you miss it, derive it from the private key:
> ```bash
> ssh-keygen -y -f audit_export.pem
> ```

**Option B — Bring your own key.**  
Generate offline and deploy the private key as a secret:
```bash
ssh-keygen -t ed25519 -f audit_export.pem -N ""
```

### Distributing the public key

Give `audit_export.pem.pub` to your external auditors. They verify exports with:

```python
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
import base64, json

public_key = serialization.load_ssh_public_key(open("audit_export.pem.pub", "rb").read())
export = json.load(open("export.json"))
signature = base64.b64decode(export["signature"])
public_key.verify(signature, json.dumps(export["data"], sort_keys=True).encode())
# Raises InvalidSignature if tampered
```

### What happens when `AUDIT_EXPORT_KEY_PATH` is empty

The export endpoint returns **HTTP 501 Not Implemented** with:
```json
{"detail": "Export signing not configured. Set AUDIT_EXPORT_KEY_PATH."}
```

This is deliberate — unsigned exports are worse than no exports.

---

## 2. `AUDIT_EXPORT_KEY_PATH` in production

| Environment | Value | Notes |
|---|---|---|
| **Local dev** | `""` (empty) | Export endpoint returns 501. Fine for development. |
| **Staging** | `./audit_export.pem` | Auto-generates on first boot. Check logs for public key. |
| **Production** | `/run/secrets/audit_export.pem` | Mount from your secrets manager (Vault, AWS Secrets Manager, K8s secret). Never commit to source control. |

The file must be readable by the application process. It is loaded on each export request (not cached in memory), so you can rotate it without restarting the service — but you must redistribute the new public key to auditors.

---

## 3. `RESPONSE_PII_ACTION=block` and streaming

### The problem

When `RESPONSE_PII_ACTION=block` and `SCAN_RESPONSES=true`, the system blocks non-streaming responses that contain PII by returning HTTP 403 instead of the LLM output.

**This cannot work for streaming (SSE) responses.** By the time PII is detected in a chunk, earlier chunks have already been flushed to the client. There is no way to "un-send" them.

### What the system does

- On a streaming request where `RESPONSE_PII_ACTION=block`, the system logs a warning:
  ```
  RESPONSE_PII_ACTION=block ineffective for streaming — falling back to redact
  ```
- It then **redacts** PII in each chunk inline (same behavior as `RESPONSE_PII_ACTION=redact`).

### Recommendations

| Scenario | Recommended setting |
|---|---|
| You must guarantee no PII ever reaches the client | Set `RESPONSE_PII_ACTION=block` **and** disable streaming at the proxy level (`stream: false` enforced by policy) |
| You can tolerate redacted placeholders in output | `RESPONSE_PII_ACTION=redact` (works for both streaming and non-streaming) |
| You only need an audit trail of PII exposure | `RESPONSE_PII_ACTION=warn` (PII passes through, warning header added) |

---

## Quick reference: production `.env`

```env
# ── Security ──
SEED_DEMO_KEYS=false          # Generate random API keys (CRITICAL for production)
REQUIRE_CONSENT=true           # Enforce AI usage consent
SCAN_RESPONSES=true            # Scan LLM responses for PII leakage
RESPONSE_PII_ACTION=redact     # redact | warn | block (block=non-streaming only)
KEY_ROTATION_GRACE_HOURS=1     # Grace period for rotated API keys

# ── Audit Export ──
AUDIT_EXPORT_KEY_PATH=/run/secrets/audit_export.pem

# ── Retention ──
AUDIT_RETENTION_DAYS=365       # Retain audit logs for 1 year
ALERT_RETENTION_DAYS=0         # 0 = inherit AUDIT_RETENTION_DAYS
```
