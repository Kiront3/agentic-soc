"""Consumidor de alertas: NATS JetStream → workflow de Temporal (uno por incidente).

- Alerta inválida → DLQ con el motivo, y `term` (no se reintenta).
- Temporal no disponible → `nak` con espera; JetStream la reentrega. Tras `max_deliver`
  intentos, a la DLQ.
- Idempotente: el id del workflow es la huella de la alerta (`inc-<sha256>`). Si ya existe un
  workflow para esa alerta, se reutiliza en vez de abrir otro incidente.
"""

from __future__ import annotations

import asyncio
import json

from pydantic import ValidationError
from temporalio.client import Client
from temporalio.common import WorkflowIDConflictPolicy, WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError
from temporalio.service import RPCError

from soc.common.config import Settings, get_settings
from soc.common.logging import audit, setup_logging
from soc.ingest.bus import AlertBus
from soc.models import Alert


class AlertIngestor:
    def __init__(self, settings: Settings, bus: AlertBus, temporal: Client):
        self.settings = settings
        self.bus = bus
        self.temporal = temporal

    async def start_incident(self, alert: Alert) -> str:
        s = self.settings
        try:
            handle = await self.temporal.start_workflow(
                "IncidentWorkflow",
                {"alert": alert.model_dump(mode="json"), "approval_timeout_s": s.approval_timeout_s},
                id=alert.incident_id,
                task_queue=s.temporal_task_queue,
                id_conflict_policy=WorkflowIDConflictPolicy.USE_EXISTING,
                id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
            )
            return handle.id
        except WorkflowAlreadyStartedError:
            return alert.incident_id  # incidente ya cerrado para esta misma alerta

    async def handle(self, msg) -> str:
        """Procesa un mensaje y devuelve el resultado: started | dlq | retry."""
        try:
            alert = Alert(**json.loads(msg.data))
        except (ValueError, ValidationError) as exc:
            await self.bus.publish_dlq(msg.data, f"alerta inválida: {type(exc).__name__}")
            await msg.term()
            audit("ingest.invalid", reason=type(exc).__name__)
            return "dlq"
        try:
            incident_id = await self.start_incident(alert)
        except RPCError as exc:
            delivered = getattr(msg.metadata, "num_delivered", 1) or 1
            if delivered >= self.settings.nats_max_deliver:
                await self.bus.publish_dlq(msg.data, f"temporal no disponible: {exc.status}", alert.source)
                await msg.term()
                return "dlq"
            await msg.nak(delay=min(2**delivered, 60))
            return "retry"
        await msg.ack()
        audit("ingest.started", incident_id=incident_id, source=alert.source, alert_id=alert.id)
        return "started"

    async def run(self, stop: asyncio.Event | None = None) -> None:
        sub = await self.bus.subscribe()
        while not (stop and stop.is_set()):
            try:
                msgs = await sub.fetch(10, timeout=2)
            except TimeoutError:
                continue
            for msg in msgs:
                await self.handle(msg)


async def main() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    bus = await AlertBus(settings).connect()
    temporal = await Client.connect(settings.temporal_address, namespace=settings.temporal_namespace)
    try:
        await AlertIngestor(settings, bus, temporal).run()
    finally:
        await bus.close()


if __name__ == "__main__":
    asyncio.run(main())
