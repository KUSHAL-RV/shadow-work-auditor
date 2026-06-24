"""
SQLModel ORM models and database initialization.

Tables:
  employees       – API-key ↔ employee identity mapping
  audit_logs      – Hash-chained, append-only request/response log
  attributions    – Evaluative-decision reasoning records
  prompt_clusters – Aggregated shadow-AI usage patterns
"""

from datetime import datetime, timezone
from typing import Optional
import uuid

from sqlmodel import Field, Session, SQLModel, create_engine, select


# ──────────────────────────────────────────────
# Models
# ──────────────────────────────────────────────

class Employee(SQLModel, table=True):
    __tablename__ = "employees"

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), primary_key=True)
    name: str
    email: str
    department: str
    role: str
    api_key: str = Field(unique=True, index=True)
    previous_api_key: Optional[str] = None
    key_rotated_at: Optional[datetime] = None
    consent_acknowledged: bool = Field(default=False)
    consent_at: Optional[datetime] = None
    is_active: bool = Field(default=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_logs"

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), primary_key=True)
    request_id: str = Field(index=True)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    employee_id: str = Field(foreign_key="employees.id", index=True)
    employee_name: str = ""
    department: str = ""
    original_prompt_hash: str = ""
    sanitized_prompt: str = ""
    pii_detected: str = "[]"            # JSON array of PII type strings
    pii_count: int = 0
    risk_score: float = 0.0
    risk_level: str = "LOW"
    risk_explanation: str = "{}"
    policy_decision: str = "ALLOW"       # ALLOW | ALLOW_WITH_SANITIZATION | BLOCK
    decision_reason: str = ""
    policy_rule_id: Optional[str] = None
    intent_category: str = "OTHER"
    llm_provider: str = ""
    llm_model: str = ""
    response_hash: Optional[str] = None
    response_preview: Optional[str] = None
    prev_hash: str = ""
    entry_hash: str = ""


class Attribution(SQLModel, table=True):
    __tablename__ = "attributions"

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), primary_key=True)
    request_id: str = Field(index=True)
    criteria_used: str = "[]"   # JSON array
    evidence: str = ""
    risk_score: float = 0.0
    reasoning_path: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PromptCluster(SQLModel, table=True):
    __tablename__ = "prompt_clusters"

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), primary_key=True)
    cluster_label: str = ""
    prompt_count: int = 0
    representative_prompt: str = ""
    department_breakdown: str = "{}"  # JSON
    recommendation: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RetentionStub(SQLModel, table=True):
    """Placeholder for data that was pruned due to retention policies."""
    __tablename__ = "retention_stubs"

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), primary_key=True)
    original_id: str = Field(index=True)
    table_name: str = ""
    deleted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reason: str = "Policy retention sweep"


# ──────────────────────────────────────────────
# Engine & Session helpers
# ──────────────────────────────────────────────

_engine = None


def init_db(database_url: str = "sqlite:///./shadow_work.db"):
    """Create tables and seed default employees."""
    global _engine
    connect_args = {"check_same_thread": False} if "sqlite" in database_url else {}
    _engine = create_engine(database_url, echo=False, connect_args=connect_args)
    # Import all models before create_all so SQLModel registers them
    from alerts.dispatcher import BlockEvent, AlertRecord
    
    SQLModel.metadata.create_all(_engine)
    _run_migrations()
    _seed_defaults()


def _run_migrations():
    """Ensure existing tables have new columns (for Phase 1-4 expansion)."""
    from sqlalchemy import text
    with Session(_engine) as s:
        # audit_logs table
        try:
            s.exec(text("ALTER TABLE audit_logs ADD COLUMN risk_score FLOAT DEFAULT 0.0"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE audit_logs ADD COLUMN risk_level TEXT DEFAULT 'LOW'"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE audit_logs ADD COLUMN risk_explanation TEXT DEFAULT '{}'"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE audit_logs ADD COLUMN decision_reason TEXT DEFAULT ''"))
            s.commit()
        except Exception:
            s.rollback()

        # employees table
        try:
            s.exec(text("ALTER TABLE employees ADD COLUMN previous_api_key TEXT"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE employees ADD COLUMN key_rotated_at DATETIME"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE employees ADD COLUMN consent_acknowledged BOOLEAN DEFAULT 0"))
            s.commit()
        except Exception:
            s.rollback()
        try:
            s.exec(text("ALTER TABLE employees ADD COLUMN consent_at DATETIME"))
            s.commit()
        except Exception:
            s.rollback()


def get_engine():
    return _engine


def get_session():
    return Session(_engine)


# ──────────────────────────────────────────────
# Seed data
# ──────────────────────────────────────────────

def _seed_defaults():
    """Insert demo employees on first run.

    When SEED_DEMO_KEYS=true (default in .env for dev), uses predictable
    keys like ``swk-eng-alice-001`` so verify_all_phases.py works.
    In production set SEED_DEMO_KEYS=false — keys will be generated with
    ``secrets.token_hex`` and printed to the startup log **once**.
    """
    import secrets, logging
    log = logging.getLogger("seed")

    from gateway.config import settings as app_settings
    use_demo = app_settings.SEED_DEMO_KEYS

    with Session(_engine) as s:
        if s.exec(select(Employee)).first():
            return

        demo_specs = [
            ("emp-001", "Alice Johnson",  "alice@corp.com", "Engineering", "Senior Engineer",     "swk-eng-alice-001"),
            ("emp-002", "Bob Smith",      "bob@corp.com",   "HR",          "HR Manager",          "swk-hr-bob-002"),
            ("emp-003", "Carol Williams", "carol@corp.com", "Finance",     "Financial Analyst",   "swk-fin-carol-003"),
            ("emp-004", "David Lee",      "david@corp.com", "Legal",       "Compliance Officer",  "swk-legal-david-004"),
            ("emp-005", "Admin User",     "admin@corp.com", "IT",          "System Administrator","swk-admin-master-key"),
        ]

        for eid, name, email, dept, role, demo_key in demo_specs:
            key = demo_key if use_demo else f"swk-{secrets.token_hex(16)}"
            emp = Employee(id=eid, name=name, email=email,
                           department=dept, role=role, api_key=key)
            s.add(emp)
            if not use_demo:
                log.warning("GENERATED KEY │ %-18s │ %s", name, key)

        s.commit()
        if not use_demo:
            log.warning("═══ Keys shown above will NOT be printed again. Save them now. ═══")

