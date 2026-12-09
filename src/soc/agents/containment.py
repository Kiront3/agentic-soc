"""Agente de contención: genera un script, lo ejecuta en el sandbox y aplica lo que la política permita.

Skill `plan`:
  1. El LLM escribe un script con el SDK `soc_actions` (solo declara intenciones).
  2. El sandbox lo valida (AST) y lo ejecuta aislado, sin red ni credenciales → intenciones JSON.
  3. Para cada intención, el CÓDIGO resuelve hechos del objetivo (interno, lista blanca, criticidad,
     VIP, si está en el alcance del incidente) y OPA decide: permitir, pedir aprobación o denegar.

Skill `execute`:
  Re-evalúa OPA para cada acción (con la aprobación humana, si la hay) y solo entonces llama a la
  herramienta MCP con argumentos fijados por el sistema (incident_id, idempotency_key, approval_ref).
  El estado que llega en la petición no se cree: la política se vuelve a calcular siempre.
"""

from __future__ import annotations

import hashlib
from typing import Any

from a2a.types import AgentSkill

from soc.a2a_kit import SOCAgentExecutor, build_agent_app, build_card
from soc.agents import prompts
from soc.agents.base import AgentRuntime
from soc.common import tracing
from soc.common.config import Settings, get_settings
from soc.common.logging import audit
from soc.llm import Brain, build_brain
from soc.models import (
    ActionIntent,
    Alert,
    ContainmentPlan,
    InvestigationResult,
    PlannedAction,
    SandboxReport,
    TriageResult,
)
from soc.policy import PolicyEngine
from soc.sandbox.runner import LocalSandbox, RemoteSandbox, build_sandbox
from soc.tools import MCPToolbox

TARGET_ARG = {"block_ip": "ip", "isolate_host": "host", "disable_user": "user", "revoke_sessions": "user"}


def _scope(alert: Alert, investigation: InvestigationResult) -> set[str]:
    e = alert.entities
    return {v for v in (e.src_ip, e.dst_ip, e.user, e.host) if v} | set(investigation.iocs)


class ContainmentAgent(SOCAgentExecutor):
    agent_name = "containment"
    skills = {"plan", "execute"}

    def __init__(self, settings: Settings, runtime: AgentRuntime, brain: Brain, sandbox: LocalSandbox | RemoteSandbox):
        self.settings = settings
        self.rt = runtime
        self.brain = brain
        self.sandbox = sandbox

    async def handle(self, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if skill == "plan":
            return (await self.plan(incident_id, payload)).model_dump(mode="json")
        return {"actions": [a.model_dump(mode="json") for a in await self.run_actions(incident_id, payload)]}

    # ------------------------------------------------------------------------------- plan
    async def plan(self, incident_id: str, payload: dict[str, Any]) -> ContainmentPlan:
        alert = Alert(**payload["alert"])
        triage = TriageResult(**payload["triage"])
        inv = InvestigationResult(**payload["investigation"])
        context = payload.get("context") or {}
        raw = await self.brain.complete_json(
            "containment",
            prompts.CONTAINMENT_SYSTEM,
            {
                "incidente": {
                    "entidades": alert.entities.model_dump(),
                    "triage": triage.model_dump(mode="json"),
                    "investigacion": inv.model_dump(mode="json"),
                    "activos": context.get("activos", {}),
                    "usuarios": context.get("usuarios", {}),
                }
            },
            prompts.CONTAINMENT_SCHEMA,
        )
        script = str(raw.get("script", ""))
        digest = hashlib.sha256(script.encode()).hexdigest()
        if not script.strip():
            return ContainmentPlan(
                script="",
                script_sha256=digest,
                sandbox=SandboxReport(ok=True),
                rejected_reason="el agente no propuso acciones",
            )
        with tracing.observe("containment.sandbox", as_type="tool", input={"script_sha256": digest}) as obs:
            result = await self.sandbox.run(script)
            obs.update(output=result.report.model_dump())
        audit(
            "containment.sandbox",
            incident_id=incident_id,
            ok=result.report.ok,
            script_sha256=digest,
            intents=len(result.intents),
            error=result.report.error,
        )
        plan = ContainmentPlan(script=script, script_sha256=digest, sandbox=result.report)
        if not result.report.ok:
            plan.rejected_reason = result.report.error
            return plan

        scope = _scope(alert, inv)
        seen: set[tuple[str, str]] = set()
        for n, intent in enumerate(result.intents, start=1):
            key = (intent.action, intent.target)
            if key in seen:
                continue
            seen.add(key)
            plan.actions.append(await self._decide(incident_id, f"a{n}", intent, scope, triage, inv, approval=None))
        return plan

    async def _decide(
        self,
        incident_id: str,
        action_id: str,
        intent: ActionIntent,
        scope: set[str],
        triage: TriageResult,
        inv: InvestigationResult,
        approval: dict | None,
    ) -> PlannedAction:
        target = await self.rt.target_context(intent.action, intent.target, incident_id, intent.target in scope)
        args = {TARGET_ARG[intent.action]: intent.target, **intent.params}
        decision = await self.rt.policy.decide(
            agent="containment",
            tool=intent.action,
            args=args,
            target=target,
            context={
                "incident_id": incident_id,
                "severity": triage.severity.value,
                "verdict": inv.verdict,
                "tool_calls": self.rt.calls[incident_id],
                "approval": approval,
            },
        )
        status = "denied" if not decision.allow else ("pending_approval" if decision.require_approval else "auto")
        return PlannedAction(id=action_id, intent=intent, decision=decision, target_context=target, status=status)

    # ------------------------------------------------------------------------------- ejecución
    async def run_actions(self, incident_id: str, payload: dict[str, Any]) -> list[PlannedAction]:
        alert = Alert(**payload["alert"])
        triage = TriageResult(**payload["triage"])
        inv = InvestigationResult(**payload["investigation"])
        approval = payload.get("approval")  # {"approved_by", "ref"} lo fija el workflow tras la señal humana
        scope = _scope(alert, inv)
        done: list[PlannedAction] = []
        for raw in payload["actions"]:
            requested = PlannedAction(**raw)
            fresh = await self._decide(incident_id, requested.id, requested.intent, scope, triage, inv, approval)
            fresh.approved_by = (approval or {}).get("approved_by") if requested.status == "approved" else None
            if not fresh.decision.allow or fresh.decision.require_approval:
                fresh.status = "denied" if not fresh.decision.allow else "pending_approval"
                audit(
                    "containment.blocked_at_execution",
                    incident_id=incident_id,
                    action=requested.intent.action,
                    reason=fresh.decision.reason,
                )
                done.append(fresh)
                continue
            args = {
                TARGET_ARG[requested.intent.action]: requested.intent.target,
                **(
                    {"duration_hours": int(requested.intent.params.get("duration_hours", 24))}
                    if requested.intent.action == "block_ip"
                    else {}
                ),
                "reason": requested.intent.reason or f"incidente {incident_id}",
                "incident_id": incident_id,
                "idempotency_key": f"{incident_id}:{requested.id}:{requested.intent.action}:{requested.intent.target}",
                "approval_ref": (approval or {}).get("ref"),
            }
            self.rt.calls[incident_id] += 1
            with tracing.observe(
                f"containment.{requested.intent.action}", as_type="tool", input={"target": requested.intent.target}
            ) as obs:
                result = await self.rt.call(requested.intent.action, args)
                obs.update(output=result)
            failed = not isinstance(result, dict) or "error" in result
            fresh.status = "failed" if failed else "executed"
            fresh.result = result if isinstance(result, dict) else {"raw": str(result)}
            audit(
                "containment.executed",
                incident_id=incident_id,
                action=requested.intent.action,
                status=fresh.status,
                approval_ref=args["approval_ref"],
            )
            done.append(fresh)
        return done


def create_app(
    settings: Settings | None = None,
    toolbox: MCPToolbox | None = None,
    brain: Brain | None = None,
    policy: PolicyEngine | None = None,
    sandbox: LocalSandbox | RemoteSandbox | None = None,
):
    settings = settings or get_settings()
    toolbox = toolbox or MCPToolbox(
        {"secops": settings.mcp_secops_url}, service_token=settings.agent_service_token.get_secret_value()
    )
    runtime = AgentRuntime(settings, "containment", toolbox, policy or PolicyEngine(settings))
    executor = ContainmentAgent(settings, runtime, brain or build_brain(settings), sandbox or build_sandbox(settings))
    card = build_card(
        settings,
        name="soc-containment",
        description=(
            "Propone contención con scripts ejecutados en sandbox y aplica lo que la política y las personas aprueban."
        ),
        url=settings.containment_url,
        skills=[
            AgentSkill(
                id="plan",
                name="Planear contención",
                description="Recibe {alert, triage, investigation, context} y devuelve ContainmentPlan.",
                tags=["soc", "containment", "sandbox"],
                input_modes=["application/json"],
                output_modes=["application/json"],
            ),
            AgentSkill(
                id="execute",
                name="Ejecutar contención",
                description="Recibe {alert, triage, investigation, actions, approval} y devuelve {actions}.",
                tags=["soc", "containment"],
                input_modes=["application/json"],
                output_modes=["application/json"],
            ),
        ],
    )
    return build_agent_app(settings, card, executor)


def app():
    from soc.common.logging import setup_logging

    settings = get_settings()
    setup_logging(settings.log_level)
    tracing.setup_tracing(settings)
    return create_app(settings)
