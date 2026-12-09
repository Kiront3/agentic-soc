"""Worker de Temporal: ejecuta IncidentWorkflow y sus actividades (llamadas A2A a los agentes)."""

from __future__ import annotations

import asyncio

from temporalio.client import Client
from temporalio.worker import Worker

from soc.common.config import get_settings
from soc.common.logging import setup_logging
from soc.workflows.activities import IncidentActivities
from soc.workflows.incident import IncidentWorkflow


async def main() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    client = await Client.connect(settings.temporal_address, namespace=settings.temporal_namespace)
    acts = IncidentActivities(settings)
    worker = Worker(
        client, task_queue=settings.temporal_task_queue, workflows=[IncidentWorkflow], activities=acts.all()
    )
    await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
