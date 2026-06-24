# Shadow-Work Auditor

An enterprise-grade AI compliance middleware for the EU AI Act. Intercept, sanitize, audit, and analyze all employee-AI interactions to prevent data leakage and ensure regulatory transparency.

## 📊 Admin Dashboard Preview

![Admin Dashboard Preview](dashboard_preview.png)

---

## 🏗️ System Architecture

The Shadow-Work Auditor acts as a secure "Meta-AI" gateway between your workforce and LLM providers.

```mermaid
flowchart TB
    subgraph "Workspace"
        A["VS Code Plugin"]
        B["Browser / CLI"]
    end

    subgraph "Security Pipeline (Gateway :8000)"
        C["🚪 Auth Middleware\n(API Key → Employee)"]
        D["🔍 PII Sanitizer\n(Regex + Presidio)"]
        E["📊 Risk Engine\n(Contextual Scoring)"]
        F["🛡️ Policy Auditor\n(Rule Engine)"]
        G["Forwarding Client\n(Streaming SSE)"]
    end

    subgraph "External Providers"
        H["OpenAI / Anthropic / Gemini"]
        I["Mock Provider (:8001)"]
    end

    subgraph "Compliance Vault"
        J["📝 Audit Log\n(Hash-Chained DB)"]
        K["✍️ Attribution Agent\n(EU AI Act Reasoning)"]
        L["🔏 Signed Export\n(Ed25519 PEM)"]
    end

    A & B --> C
    C --> D --> E --> F
    F -->|"ALLOW"| G
    F -->|"BLOCK"| A & B
    G --> H & I
    H & I -->|"SSE Stream"| G
    G -->|"De-sanitize"| A & B
    
    F & G --> J
    J --> K
    J --> L
```

## 🚀 Quick Start (Docker)

```bash
# Start the full stack
docker compose up -d

# Open Admin Dashboard
# http://localhost:8000/dashboard
```

## 🛡️ Key Features

*   **Multi-Layer PII Sanitization**: Uses Regex and Microsoft Presidio to redact sensitive data before it leaves the network.
*   **Tamper-Proof Audit Vault**: SHA-256 hash-chaining ensures an immutable record of every AI interaction.
*   **Contextual Risk Engine**: Scores prompts based on intent, department, and sensitivity.
*   **EU AI Act Compliance**: Automated decision attribution and Ed25519-signed regulatory exports.
*   **Admin Dashboard**: Premium dark-mode SPA for real-time monitoring and behavioral analytics.
*   **VS Code Integration**: Secure chat extension for developers.

## 📈 Production Deployment

For production environments, use the recommended override to enforce security hardening:

```bash
docker compose -f compose.yml -f compose.prod.yml up -d
```

## 🔍 For Auditors: Verifying Signed Exports

1.  **Public Key**: Obtain the `audit_export.pub` from the System Administrator.
2.  **Verification**: Verify the `signature` field in the export against the JSON `data` payload using Ed25519.
3.  **Integrity**: Ensure the `hash` field of each entry correctly links to the previous entry's hash.

## 🛠️ Demo API Keys (Development Mode)

> [!NOTE]
> These keys are only seeded if `SEED_DEMO_KEYS=true` (default in dev).

| Employee | Department | Key |
|----------|------------|-----|
| Alice Johnson | Engineering | `swk-eng-alice-001` |
| Bob Smith | HR | `swk-hr-bob-002` |
| Carol Williams| Finance | `swk-fin-carol-003` |
| Admin User | IT | `swk-admin-master-key` |

---

© 2026 Shadow-Work Compliance Team. Built for the EU AI Act.
