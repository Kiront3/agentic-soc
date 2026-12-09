"""Detección y redacción de PII y secretos (México + genéricos).

Se usa en tres puntos: antes de enviar texto al LLM, en la salida al usuario y en los logs.
Para producción se recomienda complementar con un servicio dedicado (p. ej. Microsoft Presidio).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    validator: object | None = None  # callable(str) -> bool


PII_PATTERNS: list[Pattern] = [
    Pattern("TARJETA", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _luhn_ok),
    Pattern("CLABE", re.compile(r"\b\d{18}\b")),
    Pattern("CURP", re.compile(r"\b[A-Z][AEIOUX][A-Z]{2}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b", re.I)),
    Pattern("RFC", re.compile(r"\b[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}\b", re.I)),
    Pattern("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    Pattern("TELEFONO", re.compile(r"(?<!\d)(?:\+?52[ -]?)?(?:\d[ -]?){10}(?!\d)")),
]

SECRET_PATTERNS: list[Pattern] = [
    Pattern("SECRETO", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    Pattern("SECRETO", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    Pattern("SECRETO", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    Pattern("SECRETO", re.compile(r"(?i)\b(?:bearer|api[_-]?key|password|contraseña)\s*[:=]\s*\S+")),
]


def find_pii(text: str, kinds: set[str] | None = None) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for p in PII_PATTERNS:
        if kinds and p.name not in kinds:
            continue
        for m in p.regex.finditer(text):
            value = m.group(0)
            if p.validator and not p.validator(value):  # type: ignore[operator]
                continue
            found.append((p.name, value))
    return found


def redact_text(text: str, kinds: set[str] | None = None, secrets: bool = True) -> str:
    """Reemplaza PII/secretos por marcadores tipo [TARJETA]. `kinds` limita los tipos de PII."""
    if not text:
        return text
    out = text
    if secrets:
        for p in SECRET_PATTERNS:
            out = p.regex.sub(f"[{p.name}]", out)
    for p in PII_PATTERNS:
        if kinds and p.name not in kinds:
            continue

        def _sub(m: re.Match[str], p: Pattern = p) -> str:
            if p.validator and not p.validator(m.group(0)):  # type: ignore[operator]
                return m.group(0)
            return f"[{p.name}]"

        out = p.regex.sub(_sub, out)
    return out
