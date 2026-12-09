"""Cliente MCP de los agentes: descubre herramientas y las llama con el token de servicio del agente.

Puntos de seguridad:
- Cada agente se autentica ante el servidor MCP con su token de servicio (scopes).
- Los argumentos sensibles (incident_id, idempotency_key, approval_ref) los fija el sistema,
  nunca el modelo.
- Las descripciones de herramientas de terceros se escanean (tool poisoning, ASI04).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from soc.common.injection import detect_injection
from soc.common.logging import audit

SYSTEM_PINNED_ARGS = {"incident_id", "idempotency_key", "approval_ref"}


class ToolCallError(Exception):
    pass


@dataclass
class ToolSpec:
    name: str
    server: str
    description: str
    input_schema: dict[str, Any]


class MCPToolbox:
    """`servers` mapea nombre → URL (Streamable HTTP) o instancia MCPServer (tests en memoria)."""

    def __init__(
        self, servers: dict[str, Any], service_token: str | None = None, timeout_s: float = 20.0, transport: Any = None
    ):
        self.servers = servers
        self.transport = transport  # tests: httpx2.ASGITransport
        self.service_token = service_token
        self.timeout_s = timeout_s
        self.tools: dict[str, ToolSpec] = {}

    def _client(self, target: Any, http: httpx2.AsyncClient | None) -> Client:
        if isinstance(target, str):
            return Client(streamable_http_client(target, http_client=http), read_timeout_seconds=self.timeout_s)
        return Client(target)

    def _http(self) -> httpx2.AsyncClient:
        headers = {"Authorization": f"Bearer {self.service_token}"} if self.service_token else {}
        return httpx2.AsyncClient(headers=headers, timeout=self.timeout_s, transport=self.transport)

    async def discover(self) -> dict[str, ToolSpec]:
        for server, target in self.servers.items():
            async with self._http() as http, self._client(target, http) as client:
                result = await client.list_tools()
            for t in result.tools:
                verdict = detect_injection(t.description or "")
                if verdict.is_suspicious:
                    audit("mcp.tool_rejected", server=server, tool=t.name, reason="tool_poisoning", score=verdict.score)
                    continue
                self.tools[t.name] = ToolSpec(t.name, server, t.description or "", t.input_schema)
        return self.tools

    async def call(self, tool: str, args: dict[str, Any]) -> Any:
        spec = self.tools.get(tool)
        if spec is None:
            raise ToolCallError(f"herramienta desconocida: {tool}")
        async with self._http() as http, self._client(self.servers[spec.server], http) as client:
            result = await client.call_tool(tool, args)
        text = "\n".join(getattr(c, "text", "") for c in result.content or [])
        if result.is_error:
            raise ToolCallError(re.sub(r"^Error executing tool \w+:\s*", "", text) or "error en la herramienta")
        if result.structured_content is not None:
            sc = result.structured_content
            return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
