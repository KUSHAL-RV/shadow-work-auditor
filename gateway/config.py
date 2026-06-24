"""
Centralized configuration loaded from environment / .env file.
"""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # ── Server ────────────────────────────────
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # ── Database ──────────────────────────────
    DATABASE_URL: str = "sqlite:///./shadow_work.db"

    # ── LLM Providers ────────────────────────
    OPENAI_API_KEY: str = ""
    OPENAI_BASE_URL: str = "https://api.openai.com"
    ANTHROPIC_API_KEY: str = ""
    GEMINI_API_KEY: str = ""

    # ── Mock Provider (MVP) ──────────────────
    USE_MOCK_PROVIDER: bool = True
    MOCK_PROVIDER_URL: str = "http://localhost:8001"

    # ── Ollama (Optional Advanced Layer) ─────
    OLLAMA_ENABLED: bool = False
    OLLAMA_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3:8b"

    # ── Sanitizer ────────────────────────────
    BLOCK_ON_PII: bool = False
    PII_SENSITIVITY: str = "medium"  # low | medium | high

    # ── Logging ──────────────────────────────
    LOG_LEVEL: str = "INFO"

    # ── Alerts (Phase 1) ──────────────────────
    ALERT_ON_CRITICAL: bool = True
    ALERT_ON_REPEATED_BLOCKS: bool = True
    ALERT_BLOCK_THRESHOLD: int = 3
    ALERT_BLOCK_WINDOW_MINUTES: int = 30
    ALERT_WEBHOOK_URL: str = ""
    ALERT_WEBHOOK_SECRET: str = ""
    ALERT_DEDUP_MINUTES: int = 5
    ALERT_RETENTION_DAYS: int = 0      # 0 = inherit AUDIT_RETENTION_DAYS (which itself 0 = never purge)

    # ── Profiles (Phase 2) ───────────────────
    PROFILE_REFRESH_INTERVAL_SECONDS: int = 300
    MIN_REQUESTS_FOR_ANOMALY: int = 20

    # ── Security & Compliance (Phase 4) ──────
    SCAN_RESPONSES: bool = True
    RESPONSE_PII_ACTION: str = "redact" # redact | warn | block (block=non-streaming only)
    REQUIRE_CONSENT: bool = False
    KEY_ROTATION_GRACE_HOURS: int = 1
    AUDIT_EXPORT_KEY_PATH: str = ""     # Empty = 501; missing file = auto-generate
    AUDIT_RETENTION_DAYS: int = 0       # 0 = never purge
    SEED_DEMO_KEYS: bool = True         # Use predictable demo keys; set false in prod

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


settings = Settings()
