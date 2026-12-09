"""Infraestructura compartida por los agentes: herramientas MCP con política previa y contexto de objetivos."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from soc.common.config import Settings
from soc.common.logging import audit
from soc.common.netutil import is_protected_ip, is_valid_ip
from soc.models import PolicyDecision
from soc.policy import PolicyEngine
from soc.tools import MCPToolbox, ToolCallError

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class PolicyDenied(Exception):
    def __init__(self, tool: str, decision: PolicyDecision):
        super().__init__(f"{tool}: {decision.reason}")
        self.decision = decision


class AgentRuntime:
    """Herramientas MCP envueltas en OPA. Cada llamada cuenta para el presupuesto del incidente."""

    def __init__(self, settings: Settings, agent: str, toolbox: MCPToolbox, policy: PolicyEngine):
        self.settings = settings
        self.agent = agent
        self.toolbox = toolbox
        self.policy = policy
        self.calls: dict[str, int] = defaultdict(int)

    async def read(self, tool: str, args: dict[str, Any], incident_id: str, ctx: dict | None = None) -> Any:
        """Herramienta de lectura: política + llamada. Devuelve {"error": ...} si la herramienta falla."""
        decision = await self.policy.decide(
            agent=self.agent,
            tool=tool,
            args=args,
            target={},
            context={"incident_id": incident_id, "tool_calls": self.calls[incident_id], **(ctx or {})},
        )
        if not decision.allow:
            raise PolicyDenied(tool, decision)
        self.calls[incident_id] += 1
        return await self.call(tool, args)

    async def call(self, tool: str, args: dict[str, Any]) -> Any:
        if not self.toolbox.tools:  # descubrimiento perezoso: el MCP puede arrancar después del agente
            await self.toolbox.discover()
        try:
            return await self.toolbox.call(tool, args)
        except ToolCallError as exc:
            return {"error": str(exc)}

    async def target_context(self, action: str, target: str, incident_id: str, in_scope: bool) -> dict[str, Any]:
        """Hechos sobre el objetivo, resueltos por código (nunca por el LLM) para la política."""
        ctx: dict[str, Any] = {"in_scope": in_scope, "exists": True}
        if action == "block_ip":
            if not is_valid_ip(target):
                return {**ctx, "exists": False, "internal": True}
            rep = await self.read("ip_reputation", {"ip": target}, incident_id)
            ctx.update(
                internal=bool(rep.get("internal", is_protected_ip(target, self.settings.protected_networks))),
                allowlisted=bool(rep.get("allowlisted")),
                reputation=rep.get("reputation", "unknown"),
            )
        elif action == "isolate_host":
            info = await self.read("asset_info", {"host": target}, incident_id)
            ctx.update(exists="error" not in info, asset_criticality=info.get("criticality", "unknown"))
        elif action in ("disable_user", "revoke_sessions"):
            info = await self.read("user_info", {"user": target}, incident_id)
            ctx.update(
                exists="error" not in info,
                user_privileged=bool(info.get("privileged")),
                user_vip=bool(info.get("vip")),
            )
        return ctx


def audit_guard(agent: str, incident_id: str, note: str) -> None:
    audit("guard.override", agent=agent, incident_id=incident_id, note=note)
