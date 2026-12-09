"""Actividades de Temporal: cada una invoca a un agente por A2A.

Las actividades son el único lugar con E/S. Temporal las reintenta con backoff si un agente
cae; la contención es idempotente (idempotency_key por acción), así que un reintento no ejecuta
dos veces la misma acción. Mientras esperan a un agente lento, envían heartbeats.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import Any

from temporalio import activity
from temporalio.exceptions import ApplicationError

from soc.a2a_kit import A2AAgentClient, A2AError
from soc.common.config import Settings


async def _with_heartbeat(coro, every_s: float = 10.0):
    async def beat() -> None:
        while True:
            await asyncio.sleep(every_s)
            activity.heartbeat()

    task = asyncio.create_task(beat())
    try:
        return await coro
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


class IncidentActivities:
    def __init__(self, settings: Settings, client: A2AAgentClient | None = None):
        self.settings = settings
        self.client = client or A2AAgentClient(settings)

    async def _call(self, url: str, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return await _with_heartbeat(self.client.call(url, skill, incident_id, payload))
        except A2AError as exc:
            # "petición inválida" no mejora con reintentos; lo demás (caídas, timeouts) sí.
            raise ApplicationError(str(exc), non_retryable="petición inválida" in str(exc)) from exc

    @activity.defn(name="triage")
    async def triage(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._call(self.settings.triage_url, "triage", incident_id, payload)

    @activity.defn(name="investigate")
    async def investigate(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._call(self.settings.investigation_url, "investigate", incident_id, payload)

    @activity.defn(name="plan_containment")
    async def plan_containment(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._call(self.settings.containment_url, "plan", incident_id, payload)

    @activity.defn(name="execute_containment")
    async def execute_containment(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._call(self.settings.containment_url, "execute", incident_id, payload)

    def all(self) -> list:
        return [self.triage, self.investigate, self.plan_containment, self.execute_containment]
