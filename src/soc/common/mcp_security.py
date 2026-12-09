"""Piezas compartidas por los servidores MCP: autenticación, scopes y app HTTP endurecida."""

from __future__ import annotations

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from soc.common.auth import ServiceTokenVerifier
from soc.common.config import Settings
from soc.common.logging import audit


class ScopeGuard:
    """Autorización por herramienta según los scopes del token del llamador (mínimo privilegio).

    `allow_in_process=True` solo para tests con cliente en memoria (sin capa HTTP ni token).
    Por defecto falla cerrado: sin token no hay acceso.
    """

    def __init__(self, server_name: str, allow_in_process: bool = False):
        self.server_name = server_name
        self.allow_in_process = allow_in_process

    def require(self, scope: str, tool: str) -> str:
        token = get_access_token()
        if token is None:
            if self.allow_in_process:
                return "in-process-test"
            raise ToolError("no autenticado")
        if scope not in token.scopes:
            audit("mcp.scope_denied", server=self.server_name, tool=tool, client=token.client_id, scope=scope)
            raise ToolError(f"el cliente no tiene el scope requerido: {scope}")
        return token.client_id


def build_mcp_server(name: str, instructions: str, settings: Settings, authenticated: bool = True) -> MCPServer:
    kwargs: dict = {}
    if authenticated:
        resource_url = f"{settings.mcp_public_base_url}/{name}/mcp"
        kwargs = {
            "token_verifier": ServiceTokenVerifier(settings.accepted_service_tokens.get_secret_value()),
            "auth": AuthSettings(
                issuer_url=settings.jwt_issuer,
                resource_server_url=resource_url,
                validate_token_resource=False,  # el verificador estático no emite `aud`
            ),
        }
    server = MCPServer(name, instructions=instructions, version="0.1.0", **kwargs)

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "server": name})

    return server


def http_app(server: MCPServer, settings: Settings):
    return server.streamable_http_app(
        stateless_http=True,  # escalable horizontalmente, sin afinidad de sesión
        json_response=True,
        # Escucha en todas las interfaces DENTRO del pod; el acceso lo limitan las NetworkPolicy.
        host="0.0.0.0",  # noqa: S104  # nosec B104
        max_request_body_size=256 * 1024,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=settings.mcp_allowed_hosts
        ),
    )
