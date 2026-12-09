"""Piezas comunes A2A: servidor de cada agente y cliente que usa el worker de Temporal.

Cada agente es un servicio independiente que publica su AgentCard en
`/.well-known/agent-card.json` y atiende JSON-RPC A2A en `/`. Contrato de mensajes:

    petición  → Message(role=user, parts=[data{"skill", "incident_id", "payload"}])
    respuesta → Task(COMPLETED, artifacts=[data{...resultado...}]) o Task(FAILED, mensaje)

Seguridad: todas las rutas salvo la AgentCard exigen un token de servicio con scope
`a2a:invoke`. La AgentCard declara el esquema Bearer para que los clientes lo sepan.
"""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from typing import Any

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_task_from_user_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentProvider,
    AgentSkill,
    HTTPAuthSecurityScheme,
    Message,
    Part,
    Role,
    SecurityRequirement,
    SecurityScheme,
    SendMessageRequest,
    StringList,
    TaskState,
)
from fastapi import FastAPI
from google.protobuf.json_format import MessageToDict
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from soc.common import tracing
from soc.common.auth import ServiceTokenVerifier, bearer
from soc.common.config import Settings
from soc.common.logging import audit
from soc.common.redaction import redact_text

AGENT_CARD_PATH = "/.well-known/agent-card.json"
A2A_SCOPE = "a2a:invoke"


class A2AError(Exception):
    pass


# ===================================================================================== servidor
def build_card(settings: Settings, *, name: str, description: str, url: str, skills: list[AgentSkill]) -> AgentCard:
    return AgentCard(
        name=name,
        description=description,
        version="0.1.0",
        provider=AgentProvider(organization="agentic-soc", url="https://github.com/Kiront3/agentic-soc"),
        supported_interfaces=[
            AgentInterface(
                protocol_binding="JSONRPC", protocol_version="1.0", url=(settings.public_base_url or url) + "/"
            )
        ],
        capabilities=AgentCapabilities(streaming=False, push_notifications=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=skills,
        security_schemes={
            "service_bearer": SecurityScheme(
                http_auth_security_scheme=HTTPAuthSecurityScheme(
                    scheme="bearer", description="Token de servicio con scope a2a:invoke"
                )
            )
        },
        security_requirements=[SecurityRequirement(schemes={"service_bearer": StringList(list=[A2A_SCOPE])})],
    )


class ServiceAuthMiddleware:
    """Exige token de servicio con scope a2a:invoke en todo salvo la AgentCard y /healthz."""

    def __init__(self, app: ASGIApp, verifier: ServiceTokenVerifier):
        self.app = app
        self.verifier = verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in (AGENT_CARD_PATH, "/healthz"):
            await self.app(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        identity = self.verifier.verify(bearer(headers.get("authorization")))
        if identity is None or A2A_SCOPE not in identity.scopes:
            audit("a2a.unauthorized", path=scope["path"])
            await JSONResponse({"error": "no autorizado"}, status_code=401)(scope, receive, send)
            return
        scope.setdefault("state", {})["service_client"] = identity.client_id
        await self.app(scope, receive, send)


def _to_plain(value: Any) -> Any:
    """Normaliza partes data: protobuf → Python y floats enteros → int (Struct no distingue int de float)."""
    if hasattr(value, "DESCRIPTOR"):
        value = MessageToDict(value)
    if isinstance(value, dict):
        return {k: _to_plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_plain(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


class SOCAgentExecutor(AgentExecutor, ABC):
    """Base de los agentes: valida el mensaje, traza en Langfuse y publica el resultado como artefacto."""

    agent_name: str = "agent"
    skills: set[str] = set()

    @abstractmethod
    async def handle(self, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]: ...

    async def execute(self, context: RequestContext, event_queue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.start_work()
        data = [_to_plain(d) for d in get_data_parts(context.message.parts)]
        request = data[0] if data and isinstance(data[0], dict) else {}
        skill, incident_id = request.get("skill"), str(request.get("incident_id") or "")
        if (
            skill not in self.skills
            or not incident_id.startswith("inc-")
            or not isinstance(request.get("payload"), dict)
        ):
            await updater.failed(updater.new_agent_message([Part(text="petición inválida")]))
            return
        with tracing.observe(
            f"{self.agent_name}.{skill}", as_type="agent", incident_id=incident_id, input=request["payload"]
        ) as obs:
            try:
                result = await self.handle(skill, incident_id, request["payload"])
            except Exception as exc:  # el error viaja al worker, que decide reintentar
                audit(
                    "a2a.agent_error",
                    agent=self.agent_name,
                    skill=skill,
                    incident_id=incident_id,
                    error=type(exc).__name__,
                )
                obs.update(level="ERROR", status_message=type(exc).__name__)
                msg = redact_text(f"{type(exc).__name__}: {exc}")[:500]
                await updater.failed(updater.new_agent_message([Part(text=msg)]))
                return
            obs.update(output=result)
        await updater.add_artifact([new_data_part(json.loads(json.dumps(result, default=str)))], name="result")
        await updater.complete()

    async def cancel(self, context: RequestContext, event_queue) -> None:
        task = context.current_task
        if task is not None:
            await TaskUpdater(event_queue, task.id, task.context_id).cancel()


def build_agent_app(settings: Settings, card: AgentCard, executor: SOCAgentExecutor) -> FastAPI:
    app = FastAPI(title=card.name, docs_url=None, redoc_url=None, openapi_url=None)
    handler = DefaultRequestHandler(agent_executor=executor, task_store=InMemoryTaskStore(), agent_card=card)
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=create_jsonrpc_routes(handler, rpc_url="/"),
    )

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok", "agent": card.name}

    app.add_middleware(
        ServiceAuthMiddleware, verifier=ServiceTokenVerifier(settings.accepted_service_tokens.get_secret_value())
    )
    return app


# ===================================================================================== cliente
class A2AAgentClient:
    """Cliente A2A del worker. `transports` permite inyectar ASGITransport en pruebas."""

    def __init__(
        self,
        settings: Settings,
        transports: dict[str, httpx.AsyncBaseTransport] | None = None,
        timeout_s: float = 300.0,
    ):
        self.settings = settings
        self.transports = transports or {}
        self.timeout_s = timeout_s

    async def call(self, url: str, skill: str, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.settings.service_token.get_secret_value()}"}
        async with httpx.AsyncClient(
            base_url=url, headers=headers, timeout=self.timeout_s, transport=self.transports.get(url)
        ) as http:
            client = await create_client(url, ClientConfig(httpx_client=http, streaming=False))
            message = Message(
                message_id=str(uuid.uuid4()),
                role=Role.ROLE_USER,
                parts=[new_data_part({"skill": skill, "incident_id": incident_id, "payload": payload})],
            )
            final = None
            async for event in client.send_message(SendMessageRequest(message=message)):
                if event.HasField("task"):
                    final = event.task
                elif event.HasField("message"):
                    raise A2AError("el agente respondió con un mensaje en vez de una tarea")
        if final is None:
            raise A2AError("el agente no devolvió tarea")
        if final.status.state != TaskState.TASK_STATE_COMPLETED:
            reason = " ".join(p.text for p in final.status.message.parts if p.text) or "sin detalle"
            raise A2AError(f"tarea {TaskState.Name(final.status.state)}: {reason}")
        for artifact in final.artifacts:
            for data in get_data_parts(artifact.parts):
                plain = _to_plain(data)
                if isinstance(plain, dict):
                    return plain
        raise A2AError("la tarea no trae artefacto de datos")
