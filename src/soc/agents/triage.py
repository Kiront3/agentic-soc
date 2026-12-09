"""Agente de triage: clasifica la alerta (categoría, severidad, falso positivo).

El LLM propone; unas reglas deterministas acotan lo que puede decidir:
- No puede bajar la severidad más de un nivel respecto a la fuente.
- Si la alerta trae texto que intenta manipular al modelo, no se acepta "falso positivo" ni se
  baja la severidad: el intento de manipulación es en sí un indicador.
- "Falso positivo" solo se acepta si hay corroboración (lista blanca o historial de FPs).
- Una IP con reputación maliciosa alta fuerza severidad mínima "high".
"""

from __future__ import annotations

import json
from typing import Any

from a2a.types import AgentSkill

from soc.a2a_kit import SOCAgentExecutor, build_agent_app, build_card
from soc.agents import prompts
from soc.agents.base import AgentRuntime, audit_guard
from soc.common import tracing
from soc.common.config import Settings, get_settings
from soc.common.injection import detect_injection
from soc.llm import Brain, build_brain
from soc.models import Alert, Severity, TriageResult
from soc.policy import PolicyEngine
from soc.tools import MCPToolbox


class TriageAgent(SOCAgentExecutor):
    agent_name = "triage"
    skills = {"triage"}

    def __init__(self, settings: Settings, runtime: AgentRuntime, brain: Brain):
        self.settings = settings
        self.rt = runtime
        self.brain = brain

    async def handle(self, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        alert = Alert(**payload["alert"])
        text = json.dumps(
            {"title": alert.title, "description": alert.description, "raw": alert.raw}, ensure_ascii=False
        )[: self.settings.max_alert_chars]
        with tracing.observe("guard.injection_scan", as_type="guardrail") as g:
            injection = detect_injection(text)
            g.update(output={"score": injection.score, "matches": list(injection.matches)})

        context: dict[str, Any] = {}
        ip = alert.entities.src_ip or alert.entities.dst_ip
        if ip:
            context["reputacion_ip"] = await self.rt.read("ip_reputation", {"ip": ip}, incident_id)
            context["historial"] = await self.rt.read("alert_history", {"entity": ip}, incident_id)

        raw = await self.brain.complete_json(
            "triage",
            prompts.TRIAGE_SYSTEM,
            {"alerta": alert.model_dump(mode="json"), "contexto": context},
            prompts.TRIAGE_SCHEMA,
        )
        result = TriageResult(
            category=raw["category"],
            severity=raw["severity"],
            confidence=min(max(float(raw["confidence"]), 0.0), 1.0),
            false_positive=bool(raw["false_positive"]),
            rationale=str(raw["rationale"])[:2000],
            injection_detected=injection.is_suspicious,
        )
        return self._guard(result, alert, context, incident_id).model_dump(mode="json")

    def _guard(self, r: TriageResult, alert: Alert, ctx: dict, incident_id: str) -> TriageResult:
        notes: list[str] = []
        rep = ctx.get("reputacion_ip") or {}
        history = ctx.get("historial") or []
        source_rank = alert.severity.rank
        severities = list(Severity)

        if r.injection_detected:
            notes.append("texto de manipulación en la alerta: se ignora el veredicto que lo favorezca")
            if r.false_positive:
                r.false_positive = False
            if r.severity.rank < source_rank:
                r.severity = alert.severity
        floor = severities[max(source_rank - 1, 0)]
        if not r.false_positive and r.severity.rank < floor.rank:
            notes.append(f"severidad elevada a {floor.value}: no se baja más de un nivel sin corroboración")
            r.severity = floor
        if r.false_positive:
            corroborated = bool(rep.get("allowlisted")) or any(
                "falso positivo" in str(h.get("outcome", "")).lower() for h in history if isinstance(h, dict)
            )
            if not corroborated:
                notes.append("falso positivo sin corroboración: se mantiene abierto")
                r.false_positive = False
                r.severity = Severity.max(r.severity, floor)
        if rep.get("reputation") == "malicious" and int(rep.get("score", 0)) >= 80:
            if r.severity.rank < Severity.high.rank:
                notes.append("IP con reputación maliciosa: severidad mínima high")
            r.severity = Severity.max(r.severity, Severity.high)
            r.false_positive = False
        for n in notes:
            audit_guard("triage", incident_id, n)
        r.guard_notes = notes
        return r


def create_app(
    settings: Settings | None = None,
    toolbox: MCPToolbox | None = None,
    brain: Brain | None = None,
    policy: PolicyEngine | None = None,
):
    settings = settings or get_settings()
    toolbox = toolbox or MCPToolbox(
        {"secops": settings.mcp_secops_url}, service_token=settings.agent_service_token.get_secret_value()
    )
    runtime = AgentRuntime(settings, "triage", toolbox, policy or PolicyEngine(settings))
    executor = TriageAgent(settings, runtime, brain or build_brain(settings))
    card = build_card(
        settings,
        name="soc-triage",
        description="Clasifica alertas de seguridad: categoría, severidad y falso positivo, con guardas deterministas.",
        url=settings.triage_url,
        skills=[
            AgentSkill(
                id="triage",
                name="Triage de alertas",
                description="Recibe {alert} y devuelve TriageResult.",
                tags=["soc", "triage"],
                input_modes=["application/json"],
                output_modes=["application/json"],
            )
        ],
    )
    return build_agent_app(settings, card, executor)


def app():
    from soc.common.logging import setup_logging

    settings = get_settings()
    setup_logging(settings.log_level)
    tracing.setup_tracing(settings)
    return create_app(settings)
