"""Motor de políticas para herramientas y acciones de contención.

- `opa`: consulta OPA (policies/actions.rego). Producción: políticas versionadas, probadas con
  `opa test` y modificables sin redeploy (kill switch y límites vía API de datos de OPA).
- `local`: réplica en Python de la misma lógica para desarrollo y pruebas. Una prueba de paridad
  compara ambas implementaciones caso por caso.

En ambos casos el sistema FALLA CERRADO: si OPA no responde, la acción se deniega.
"""

from __future__ import annotations

from typing import Any

import httpx

from soc.common.config import Settings
from soc.common.logging import audit
from soc.models import PolicyDecision

AGENT_TOOLS: dict[str, set[str]] = {
    "triage": {"alert_history", "ip_reputation"},
    "investigation": {"search_logs", "ip_reputation", "alert_history", "asset_info", "user_info"},
    "containment": {
        "asset_info",
        "user_info",
        "ip_reputation",
        "block_ip",
        "disable_user",
        "isolate_host",
        "revoke_sessions",
    },
}
CONTAINMENT_ACTIONS = {"block_ip", "disable_user", "isolate_host", "revoke_sessions"}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
NON_HUMAN_APPROVERS = {"llm", "agent", "system", "worker"}


class PolicyEngine:
    def __init__(self, settings: Settings, disabled_agents: set[str] | None = None):
        self.settings = settings
        self.disabled_agents = disabled_agents if disabled_agents is not None else set(settings.disabled_agents)
        self._client = httpx.AsyncClient(timeout=settings.opa_timeout_s) if settings.policy_engine == "opa" else None

    async def decide(
        self, *, agent: str, tool: str, args: dict[str, Any], target: dict[str, Any], context: dict[str, Any]
    ) -> PolicyDecision:
        payload = {"agent": agent, "tool": tool, "args": args, "target": target, "context": context}
        decision = await self._decide_opa(payload) if self._client is not None else self.decide_local(payload)
        audit(
            "policy.decision",
            agent=agent,
            tool=tool,
            args=args,
            decision=decision.outcome,
            reason=decision.reason,
            incident_id=context.get("incident_id"),
        )
        return decision

    async def _decide_opa(self, payload: dict) -> PolicyDecision:
        try:
            r = await self._client.post(self.settings.opa_url, json={"input": payload})  # type: ignore[union-attr]
            r.raise_for_status()
            result = r.json().get("result")
            if not isinstance(result, dict):
                return PolicyDecision(
                    allow=False, require_approval=False, reason="política sin resultado (falla cerrada)"
                )
            return PolicyDecision(
                allow=bool(result.get("allow")),
                require_approval=bool(result.get("require_approval")),
                reason=str(result.get("reason")),
            )
        except httpx.HTTPError as exc:
            return PolicyDecision(
                allow=False,
                require_approval=False,
                reason=f"motor de políticas no disponible (falla cerrada): {type(exc).__name__}",
            )

    def decide_local(self, p: dict) -> PolicyDecision:
        s = self.settings
        agent, tool, args = p["agent"], p["tool"], p.get("args") or {}
        target, ctx = p.get("target") or {}, p.get("context") or {}
        is_action = tool in CONTAINMENT_ACTIONS

        deny: set[str] = set()
        if agent in self.disabled_agents:
            deny.add("agente deshabilitado por kill switch")
        if tool not in AGENT_TOOLS.get(agent, set()):
            deny.add("herramienta no permitida para este agente")
        if ctx.get("tool_calls", 0) >= s.max_tool_calls_per_incident:
            deny.add("presupuesto de llamadas del incidente agotado")
        if is_action:
            if ctx.get("verdict") not in {"malicious", "suspicious"}:
                deny.add("el veredicto no justifica contención")
            if SEVERITY_RANK.get(ctx.get("severity"), 0) < 2:
                deny.add("severidad insuficiente para contener")
            if target.get("exists") is False:
                deny.add("objetivo inexistente")
            if target.get("in_scope") is False:
                deny.add("objetivo fuera del alcance del incidente")
        if tool == "block_ip":
            if target.get("internal") is True:
                deny.add("IP interna o reservada")
            if target.get("allowlisted") is True:
                deny.add("IP en lista blanca")
            hours = args.get("duration_hours")
            if not isinstance(hours, int | float) or not 1 <= hours <= s.max_block_hours:
                deny.add("duración de bloqueo inválida")
        if deny:
            return PolicyDecision(allow=False, require_approval=False, reason="; ".join(sorted(deny)))

        needs: set[str] = set()
        if tool == "disable_user":
            needs.add("deshabilitar cuentas siempre requiere aprobación")
        if tool == "isolate_host" and target.get("asset_criticality") in {"high", "critical"}:
            needs.add("activo de criticidad alta")
        if tool == "block_ip":
            if args["duration_hours"] > s.auto_block_max_hours:
                needs.add("bloqueo prolongado")
            if target.get("reputation") != "malicious":
                needs.add("IP sin reputación maliciosa confirmada")
        if tool in {"revoke_sessions", "disable_user"} and target.get("user_vip") is True:
            needs.add("usuario VIP")
        if is_action and ctx.get("verdict") == "suspicious":
            needs.add("veredicto solo sospechoso")
        if not needs:
            return PolicyDecision(allow=True, require_approval=False, reason="permitido")

        approval = ctx.get("approval") or {}
        approver = approval.get("approved_by") or ""
        if str(approval.get("ref") or "").startswith("apr-") and approver and approver not in NON_HUMAN_APPROVERS:
            return PolicyDecision(allow=True, require_approval=False, reason=f"aprobado por {approver}")
        return PolicyDecision(
            allow=True, require_approval=True, reason="requiere aprobación humana: " + "; ".join(sorted(needs))
        )
