"""
Multi-layered PII detection engine.

Layer 1 — Regex   : Fast patterns for emails, phones, SSNs, credit cards, IPs.
Layer 2 — Presidio: NER-backed detection (optional, degrades gracefully).
Layer 3 — Ollama  : Contextual / company-specific detection (optional).
"""

from __future__ import annotations

import logging
import re
from typing import List, Dict

from sanitizer.mapper import SanitizationMapper, SanitizationResult

log = logging.getLogger("sanitizer")

# ──────────────────────────────────────────────
# Layer 1 — Regex patterns (always available)
# ──────────────────────────────────────────────

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("EMAIL",       re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b")),
    ("PHONE",       re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b")),
    ("SSN",         re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
    ("IP_ADDRESS",  re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("DATE_OF_BIRTH", re.compile(r"\b(?:0[1-9]|1[0-2])[/\-](?:0[1-9]|[12]\d|3[01])[/\-](?:19|20)\d{2}\b")),
    ("EMPLOYEE_ID", re.compile(r"(?i)\b(?:emp(?:loyee)?\s*id(?: is|:)?\s*)([a-zA-Z0-9]+)\b")),
    ("FINANCIAL_DATA", re.compile(r"(?i)\b(?:salary|pay|bonus|revenue|income)(?: is|:)?\s*[\$£€]?\s*([\d,\.]+[kmbKMB]?)\b")),
]


def _regex_detect(text: str) -> List[Dict]:
    """Return list of {type, value, start, end} dicts."""
    hits: list[dict] = []
    for entity_type, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            if m.lastindex:
                val = m.group(1)
                start = m.start(1)
                end = m.end(1)
            else:
                val = m.group()
                start = m.start()
                end = m.end()
            hits.append({
                "type": entity_type,
                "value": val,
                "start": start,
                "end": end,
            })
    return hits


# ──────────────────────────────────────────────
# Layer 2 — Presidio (optional)
# ──────────────────────────────────────────────

_presidio_analyzer = None
_presidio_available = False

try:
    from presidio_analyzer import AnalyzerEngine  # type: ignore
    _presidio_analyzer = AnalyzerEngine()
    _presidio_available = True
    log.info("Presidio NER engine loaded successfully.")
except Exception:
    log.warning("Presidio not available — falling back to regex-only PII detection.")


def _presidio_detect(text: str) -> List[Dict]:
    """Use Presidio for NER-based PII detection."""
    if not _presidio_available or _presidio_analyzer is None:
        return []
    try:
        results = _presidio_analyzer.analyze(
            text=text,
            language="en",
            entities=[
                "PERSON", "LOCATION", "ORGANIZATION",
                "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD",
                "US_SSN", "IP_ADDRESS", "DATE_TIME",
            ],
        )
        hits: list[dict] = []
        for r in results:
            hits.append({
                "type": r.entity_type,
                "value": text[r.start:r.end],
                "start": r.start,
                "end": r.end,
            })
        return hits
    except Exception as exc:
        log.error("Presidio detection failed: %s", exc)
        return []


# ──────────────────────────────────────────────
# Layer 3 — Ollama (optional, deferred)
# ──────────────────────────────────────────────

async def _ollama_detect(text: str, ollama_url: str, model: str) -> List[Dict]:
    """
    Use a local LLM via Ollama for contextual sanitization.
    Returns additional entities not caught by regex/Presidio.
    """
    try:
        import httpx
        prompt = (
            "Identify any company-specific project names, internal code names, "
            "proprietary product names, or confidential business terms in the "
            "following text. Return ONLY a JSON array of objects with keys "
            "'type', 'value'. If none found, return []. Text:\n\n" + text
        )
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{ollama_url}/api/generate",
                json={"model": model, "prompt": prompt, "stream": False},
            )
            if resp.status_code == 200:
                import json
                body = resp.json()
                raw = body.get("response", "[]")
                # Try to extract JSON from response
                start = raw.find("[")
                end = raw.rfind("]") + 1
                if start >= 0 and end > start:
                    entities = json.loads(raw[start:end])
                    return [
                        {"type": e.get("type", "PROPRIETARY"), "value": e["value"],
                         "start": text.find(e["value"]), "end": text.find(e["value"]) + len(e["value"])}
                        for e in entities if "value" in e and e["value"] in text
                    ]
    except Exception as exc:
        log.warning("Ollama detection skipped: %s", exc)
    return []


# ──────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────

def sanitize(text: str, use_ollama: bool = False,
             ollama_url: str = "", ollama_model: str = "") -> SanitizationResult:
    """
    Run all available detection layers and return a SanitizationResult
    with sanitized text, mapping, and findings.
    """
    mapper = SanitizationMapper()

    # Collect findings from all layers
    findings: list[dict] = []
    findings.extend(_regex_detect(text))
    findings.extend(_presidio_detect(text))

    # Deduplicate by (value, type) — keep first occurrence
    seen: set[tuple[str, str]] = set()
    unique: list[dict] = []
    for f in findings:
        key = (f["value"], f["type"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    findings = unique

    # Build mapping & sanitize
    for f in findings:
        mapper.get_placeholder(f["type"], f["value"])

    sanitized = mapper.apply_to_text(text)

    return SanitizationResult(
        sanitized_text=sanitized,
        mapping=mapper.mapping,
        findings=findings,
        pii_count=len(findings),
    )


async def sanitize_async(text: str, use_ollama: bool = False,
                         ollama_url: str = "", ollama_model: str = "") -> SanitizationResult:
    """Async version that optionally includes Ollama Layer 3."""
    mapper = SanitizationMapper()

    findings: list[dict] = []
    findings.extend(_regex_detect(text))
    findings.extend(_presidio_detect(text))

    if use_ollama and ollama_url:
        ollama_hits = await _ollama_detect(text, ollama_url, ollama_model)
        findings.extend(ollama_hits)

    # Deduplicate
    seen: set[tuple[str, str]] = set()
    unique: list[dict] = []
    for f in findings:
        key = (f["value"], f["type"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    findings = unique

    for f in findings:
        mapper.get_placeholder(f["type"], f["value"])

    sanitized = mapper.apply_to_text(text)

    return SanitizationResult(
        sanitized_text=sanitized,
        mapping=mapper.mapping,
        findings=findings,
        pii_count=len(findings),
    )


def desanitize_text(text: str, mapping: dict[str, str]) -> str:
    """Reverse placeholders in *text* using the given mapping."""
    result = text
    for placeholder, original in mapping.items():
        result = result.replace(placeholder, original)
    return result
