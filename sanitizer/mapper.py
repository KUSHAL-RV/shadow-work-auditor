"""
Bidirectional sanitization mapper.

Maintains a per-request mapping table:
    original value  ⟷  placeholder

The mapper is ephemeral — mappings live only for the request lifetime
to avoid re-creating a PII store.
"""

from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class SanitizationResult:
    """Outcome of running the sanitizer on a piece of text."""
    sanitized_text: str
    mapping: dict[str, str] = field(default_factory=dict)   # placeholder → original
    findings: list[dict] = field(default_factory=list)       # [{type, value, start, end}]
    pii_count: int = 0


class SanitizationMapper:
    """
    Creates and applies placeholder ↔ original-value mappings.
    Thread-safe: one mapper instance per request.
    """

    def __init__(self):
        self._fwd: dict[str, str] = {}   # original → placeholder
        self._rev: dict[str, str] = {}   # placeholder → original
        self._counters: dict[str, int] = {}

    # ── public API ────────────────────────────

    def get_placeholder(self, entity_type: str, original_value: str) -> str:
        """Return a stable placeholder for *original_value*, creating one if needed."""
        if original_value in self._fwd:
            return self._fwd[original_value]

        count = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = count
        placeholder = f"[{entity_type}_{count:03d}]"

        self._fwd[original_value] = placeholder
        self._rev[placeholder] = original_value
        return placeholder

    def apply_to_text(self, text: str) -> str:
        """Replace all known originals with their placeholders."""
        result = text
        # Sort by length descending to avoid partial replacements
        for original in sorted(self._fwd, key=len, reverse=True):
            result = result.replace(original, self._fwd[original])
        return result

    def desanitize(self, text: str) -> str:
        """Reverse: replace placeholders back to originals."""
        result = text
        for placeholder, original in self._rev.items():
            result = result.replace(placeholder, original)
        return result

    @property
    def mapping(self) -> dict[str, str]:
        """placeholder → original (for audit logging)."""
        return dict(self._rev)
