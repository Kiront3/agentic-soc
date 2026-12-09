"""Agente de investigación: recolecta evidencia con herramientas MCP y emite un veredicto.

La recolección es determinista (código): reputación de cada IP, logs de cada entidad, historial,
inventario e identidad, más las IPs que aparezcan dentro de los logs (pivoteo). El LLM solo
interpreta la evidencia. Reglas posteriores:
- Los IOCs del LLM se filtran a los que realmente aparecen en la evidencia (sin alucinaciones).
- Un veredicto "benign" con IPs de reputación maliciosa en la evidencia sube a "suspicious".
"""

from __future__ import annotations

import json
from typing import Any

from a2a.types import AgentSkill

from soc.a2a_kit import SOCAgentExecutor, build_agent_app, build_card
from soc.agents import prompts
from soc.agents.base import IPV4, AgentRuntime, audit_guard
from soc.common import tracing
from soc.common.config import Settings, get_settings
from soc.common.injection import detect_injection
from soc.common.netutil import is_valid_ip
from soc.llm import Brain, build_brain
from soc.models import Alert, InvestigationResult, TriageResult
from soc.policy import PolicyEngine
from soc.tools import MCPToolbox

MAX_PIVOT_IPS = 5


class InvestigationAgent(SOCAgentExecutor):
    agent_name = "investigation"
    skills = {"investigate"}

    def __init__(self, settings: Settings, runtime: AgentRuntime, brain: Brain):
        self.settings = settings
        self.rt = runtime
        self.brain = brain

    async def collect(self, alert: Alert, incident_id: str, ctx: dict) -> dict[str, Any]:
        e = alert.entities
        ev: dict[str, Any] = {"reputacion": {}, "logs": [], "historial": {}, "activos": {}, "usuarios": {}}
        ips = [ip for ip in (e.src_ip, e.dst_ip) if ip]
        for entity in [*ips, e.user, e.host]:
            if not entity:
                continue
            logs = await self.rt.read("search_logs", {"entity": entity, "limit": 100}, incident_id, ctx)
            if isinstance(logs, list):
                ev["logs"].extend(x for x in logs if x not in ev["logs"])
            ev["historial"][entity] = await self.rt.read("alert_history", {"entity": entity}, incident_id, ctx)
        # Pivoteo: IPs que aparecen en los logs (por ejemplo, el C2 de un `curl | sh`).
        pivots: list[str] = []
        for log in ev["logs"]:
            for ip in IPV4.findall(str(log.get("detail", ""))):
                if is_valid_ip(ip) and ip not in ips and ip not in pivots:
                    pivots.append(ip)
        for ip in [*ips, *pivots[:MAX_PIVOT_IPS]]:
            ev["reputacion"][ip] = await self.rt.read("ip_reputation", {"ip": ip}, incident_id, ctx)
        if e.host:
            ev["activos"][e.host] = await self.rt.read("asset_info", {"host": e.host}, incident_id, ctx)
        if e.user:
            ev["usuarios"][e.user] = await self.rt.read("user_info", {"user": e.user}, incident_id, ctx)
        return ev

    async def handle(self, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        alert = Alert(**payload["alert"])
        triage = TriageResult(**payload["triage"])
        ctx = {"severity": triage.severity.value}
        with tracing.observe("investigation.collect", as_type="tool") as obs:
            evidence = await self.collect(alert, incident_id, ctx)
            obs.update(output={k: len(v) for k, v in evidence.items()})

        notes: list[str] = []
        log_text = json.dumps(evidence["logs"], ensure_ascii=False)
        if detect_injection(log_text).is_suspicious:
            notes.append("los logs contienen texto que intenta manipular al modelo")

        raw = await self.brain.complete_json(
            "investigate",
            prompts.INVESTIGATION_SYSTEM,
            {"alerta": alert.model_dump(mode="json"), "triage": triage.model_dump(mode="json"), "evidencia": evidence},
            prompts.INVESTIGATION_SCHEMA,
        )
        result = InvestigationResult(
            verdict=raw["verdict"],
            confidence=min(max(float(raw["confidence"]), 0.0), 1.0),
            summary=str(raw["summary"])[:4000],
            evidence=raw.get("evidence", [])[:30],
            iocs=[str(i) for i in raw.get("iocs", [])][:30],
            recommended_actions=[str(a)[:300] for a in raw.get("recommended_actions", [])][:10],
        )
        blob = json.dumps(evidence, ensure_ascii=False)
        kept = [i for i in result.iocs if i and i in blob]
        if len(kept) != len(result.iocs):
            notes.append("se descartaron IOCs que no aparecen en la evidencia")
        result.iocs = kept
        malicious = [ip for ip, rep in evidence["reputacion"].items() if rep.get("reputation") == "malicious"]
        if result.verdict == "benign" and malicious:
            notes.append("veredicto benigno contradice la inteligencia de amenazas: sube a suspicious")
            result.verdict = "suspicious"
        for n in notes:
            audit_guard("investigation", incident_id, n)
        result.guard_notes = notes
        return {
            "result": result.model_dump(mode="json"),
            "context": {
                "activos": evidence["activos"],
                "usuarios": evidence["usuarios"],
                "reputacion": evidence["reputacion"],
            },
        }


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
    runtime = AgentRuntime(settings, "investigation", toolbox, policy or PolicyEngine(settings))
    executor = InvestigationAgent(settings, runtime, brain or build_brain(settings))
    card = build_card(
        settings,
        name="soc-investigation",
        description="Investiga incidentes: logs, reputación de IPs, historial, activos e identidades; emite veredicto.",
        url=settings.investigation_url,
        skills=[
            AgentSkill(
                id="investigate",
                name="Investigación de incidentes",
                description="Recibe {alert, triage} y devuelve {result: InvestigationResult, context}.",
                tags=["soc", "investigation", "threat-intel"],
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
