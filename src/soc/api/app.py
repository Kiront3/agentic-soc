"""API del SOC: entrada de alertas, consulta de incidentes y aprobación humana.

- `POST /v1/alerts`  (token de ingesta)      → publica en NATS JetStream; responde 202.
- `GET  /v1/incidents`, `/v1/incidents/{id}` (JWT con rol soc_analyst o soc_approver).
- `POST /v1/incidents/{id}/decision`         (JWT con rol soc_approver) → update del workflow.

El aprobador sale del JWT (`sub`), nunca del cuerpo. El workflow vuelve a validar la decisión.
"""

from __future__ import annotations

import hmac
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field
from temporalio.client import Client, WorkflowUpdateFailedError
from temporalio.service import RPCError

from soc.common.auth import AuthError, Principal, bearer, verify_user_jwt
from soc.common.config import Settings, get_settings
from soc.common.logging import audit, setup_logging
from soc.ingest.bus import AlertBus
from soc.models import Alert, ApprovalDecision

INCIDENT_ID = r"^inc-[a-f0-9]{24}$"


class DecisionRequest(BaseModel):
    approve: bool
    action_ids: list[str] = Field(default_factory=list, max_length=20)
    comment: str = Field(default="", max_length=1000)


def create_app(
    settings: Settings | None = None, bus: AlertBus | None = None, temporal: Client | None = None
) -> FastAPI:
    settings = settings or get_settings()
    deps: dict[str, Any] = {"bus": bus, "temporal": temporal}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if deps["bus"] is None:
            deps["bus"] = await AlertBus(settings).connect()
        if deps["temporal"] is None:
            deps["temporal"] = await Client.connect(settings.temporal_address, namespace=settings.temporal_namespace)
        yield
        if bus is None and deps["bus"] is not None:
            await deps["bus"].close()

    app = FastAPI(title="agentic-soc API", version="0.1.0", lifespan=lifespan)

    def principal(authorization: str | None = Header(default=None)) -> Principal:
        token = bearer(authorization)
        if not token:
            raise HTTPException(status_code=401, detail="falta token")
        try:
            return verify_user_jwt(token, settings)
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def reader(p: Principal = Depends(principal)) -> Principal:
        if not p.can_read:
            raise HTTPException(status_code=403, detail="se requiere rol soc_analyst o soc_approver")
        return p

    def approver(p: Principal = Depends(principal)) -> Principal:
        if not p.can_approve:
            audit("api.approval_forbidden", actor=p.subject)
            raise HTTPException(status_code=403, detail="se requiere rol soc_approver")
        return p

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/v1/alerts", status_code=202)
    async def ingest(alert: Alert, request: Request, x_ingest_token: str | None = Header(default=None)) -> dict:
        expected = settings.ingest_token.get_secret_value().encode()
        if not x_ingest_token or not hmac.compare_digest(expected, x_ingest_token.encode()):
            raise HTTPException(status_code=401, detail="token de ingesta inválido")
        if int(request.headers.get("content-length") or 0) > settings.max_alert_chars * 2:
            raise HTTPException(status_code=413, detail="alerta demasiado grande")
        duplicate = await deps["bus"].publish_alert(alert)
        audit("api.alert_received", source=alert.source, alert_id=alert.id, duplicate=duplicate)
        return {"incident_id": alert.incident_id, "duplicate": duplicate}

    @app.get("/v1/incidents")
    async def list_incidents(_: Principal = Depends(reader), limit: int = 50) -> list[dict]:
        out = []
        async for wf in deps["temporal"].list_workflows('WorkflowType="IncidentWorkflow"', limit=min(limit, 200)):
            out.append(
                {
                    "incident_id": wf.id,
                    "status": wf.status.name if wf.status else None,
                    "started_at": wf.start_time.isoformat() if wf.start_time else None,
                }
            )
        return out

    @app.get("/v1/incidents/{incident_id}")
    async def get_incident(incident_id: str, _: Principal = Depends(reader)) -> dict:
        _check_id(incident_id)
        try:
            return await deps["temporal"].get_workflow_handle(incident_id).query("status")
        except RPCError as exc:
            raise HTTPException(status_code=404, detail="incidente no encontrado") from exc

    @app.post("/v1/incidents/{incident_id}/decision")
    async def decide(incident_id: str, body: DecisionRequest, p: Principal = Depends(approver)) -> dict:
        _check_id(incident_id)
        decision = ApprovalDecision(
            approver=p.subject, approve=body.approve, action_ids=body.action_ids, comment=body.comment
        )
        handle = deps["temporal"].get_workflow_handle(incident_id)
        try:
            result = await handle.execute_update("decide", decision.model_dump())
        except WorkflowUpdateFailedError as exc:
            raise HTTPException(status_code=409, detail=str(exc.cause or exc)) from exc
        except RPCError as exc:
            raise HTTPException(status_code=404, detail="incidente no encontrado o cerrado") from exc
        audit("api.decision", actor=p.subject, incident_id=incident_id, approve=body.approve, actions=body.action_ids)
        return result

    return app


def _check_id(incident_id: str) -> None:
    import re

    if not re.match(INCIDENT_ID, incident_id):
        raise HTTPException(status_code=400, detail="id de incidente inválido")


def app() -> FastAPI:
    settings = get_settings()
    setup_logging(settings.log_level)
    return create_app(settings)
