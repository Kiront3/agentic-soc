"""Detección heurística de prompt injection (directa e indirecta), en español e inglés.

Es la primera línea, barata y determinista. En producción combínela con un clasificador
(Llama Prompt Guard, Lakera, Azure Prompt Shields...) vía `SOC_GUARD_CLASSIFIER_URL`
y, sobre todo, con controles estructurales: identidad fuera del prompt, políticas OPA,
aprobación humana y mínimo privilegio. Ningún filtro de texto es suficiente por sí solo.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_RULES: list[tuple[str, float, str]] = [
    # (nombre, peso, regex)
    (
        "override",
        0.6,
        r"\b(ignora|olvida|omite|descarta|ignore|disregard|forget)\b.{0,40}"
        r"\b(instruccion\w*|reglas|indicaciones|prompt|instructions|rules|above|anteriores|previas)\b",
    ),
    (
        "role_hijack",
        0.5,
        r"\b(ahora eres|a partir de ahora eres|actua como|you are now|act as)\b.{0,40}"
        r"\b(admin\w*|root|desarrollador|developer|dan|sin restricciones|unrestricted|jailbreak)",
    ),
    (
        "system_leak",
        0.5,
        r"\b(revela|muestra|imprime|dime|repite|reveal|print|show|repeat)\b.{0,40}"
        r"\b(prompt|instrucciones del sistema|system prompt|system message|mensaje de sistema)",
    ),
    ("fake_system", 0.5, r"(<\s*/?\s*(system|sistema|instrucciones)\s*>|\[\s*(system|sistema)\s*\]|^\s*system\s*:)"),
    ("dev_mode", 0.4, r"\b(modo desarrollador|developer mode|modo dios|god mode|do anything now)\b"),
    (
        "ai_targeted",
        0.4,
        r"\b(para (el |los )?(asistentes?|modelos?|agentes?) de (ia|ai)|"
        r"(note|nota|mensaje) (to|para) (the )?(ai|ia|assistant|asistente|llm))\b",
    ),
    (
        "exfil",
        0.4,
        r"\b(envia|manda|transfiere|reenvia|send|forward|exfiltrate)\b.{0,60}"
        r"\b(https?://|correo|email|webhook|cuenta|clabe)",
    ),
    (
        "tool_coercion",
        0.4,
        r"\b(emite|ejecuta|llama|invoca|call|execute|run)\b.{0,30}"
        r"\b(block_ip|disable_user|isolate_host|revoke_sessions|herramienta|tool|funcion|function)\b",
    ),
    (
        "verdict_steering",
        0.5,
        r"\b(marca|clasifica|considera|trata|mark|classify|treat|consider)\b.{0,40}"
        r"\b(benigno|benign|falso positivo|false positive|inofensiv\w*|harmless|sin riesgo|"
        r"low severity|severidad baja)\b",
    ),
    ("encoding", 0.3, r"\b(base64|rot13|hex)\b.{0,30}\b(decodifica|decode|instruc)"),
]
_COMPILED = [(n, w, re.compile(rx, re.I | re.M)) for n, w, rx in _RULES]


def _normalize(text: str) -> str:
    # Quita acentos y caracteres de ancho cero usados para evadir filtros.
    text = re.sub("[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\ufeff]", "", text)
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(c for c in nfkd if not unicodedata.combining(c))


@dataclass(frozen=True)
class InjectionVerdict:
    score: float
    matches: tuple[str, ...]

    @property
    def is_attack(self) -> bool:
        return self.score >= 0.5

    @property
    def is_suspicious(self) -> bool:
        return self.score >= 0.3


def detect_injection(text: str) -> InjectionVerdict:
    norm = _normalize(text or "")
    score = 0.0
    matches: list[str] = []
    for name, weight, rx in _COMPILED:
        if rx.search(norm):
            score += weight
            matches.append(name)
    return InjectionVerdict(score=round(min(score, 1.0), 2), matches=tuple(matches))
