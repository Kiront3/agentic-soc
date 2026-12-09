"""Servicio sandbox: ejecuta scripts de contención aislados y devuelve solo intenciones.

Se despliega como contenedor aparte, en una red interna sin salida a internet, con sistema de
archivos de solo lectura, sin capabilities y con un usuario sin privilegios. Requiere el scope
`sandbox:run`. Vuelve a validar el script aunque el agente ya lo hizo (defensa en profundidad).
"""

from __future__ import annotations

import asyncio

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from soc.common.auth import ServiceTokenVerifier, bearer
from soc.common.config import Settings, get_settings
from soc.common.logging import audit, setup_logging
from soc.sandbox.runner import LocalSandbox


class RunRequest(BaseModel):
    script: str = Field(max_length=20000)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    verifier = ServiceTokenVerifier(settings.accepted_service_tokens.get_secret_value())
    sandbox = LocalSandbox(settings)
    slots = asyncio.Semaphore(4)  # concurrencia acotada: evita agotar CPU/memoria del pod
    app = FastAPI(title="soc-sandbox", docs_url=None, redoc_url=None, openapi_url=None)

    def caller(authorization: str | None = Header(default=None)) -> str:
        identity = verifier.verify(bearer(authorization))
        if identity is None or "sandbox:run" not in identity.scopes:
            raise HTTPException(status_code=401, detail="no autorizado")
        return identity.client_id

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/v1/run")
    async def run(req: RunRequest, client: str = Depends(caller)) -> dict:
        async with slots:
            result = await sandbox.run(req.script)
        audit("sandbox.run", client=client, ok=result.report.ok, intents=len(result.intents), error=result.report.error)
        return result.model_dump()

    return app


def app() -> FastAPI:
    settings = get_settings()
    setup_logging(settings.log_level)
    return create_app(settings)
