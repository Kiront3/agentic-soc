"""Servidor MCP de operaciones de seguridad: SIEM, inteligencia de amenazas, inventario y respuesta.

En un proyecto real este servidor es un ADAPTADOR delante de sus herramientas (Splunk/Elastic,
VirusTotal/MISP, CMDB, EDR, firewall, IdP). Aquí usa datos semilla en memoria para correr local.

Defensa en profundidad: aunque el agente ya pasó por OPA, este servidor vuelve a validar
scopes, redes protegidas, lista blanca y la referencia de aprobación humana de las acciones
de alto impacto. Nunca confíe solo en el agente.
"""

from __future__ import annotations

import copy
import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

from soc.common.config import Settings, get_settings
from soc.common.logging import audit
from soc.common.mcp_security import ScopeGuard, build_mcp_server, http_app
from soc.common.netutil import is_protected_ip, is_valid_ip

Entity = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:@-]+$")
IncidentId = Field(pattern=r"^inc-[a-f0-9]{8,32}$")
IdemKey = Field(min_length=8, max_length=96)


class ActionResult(BaseModel):
    action_id: str
    action: str
    target: str
    status: str
    expires_at: str | None = None
    approval_ref: str | None = None
    rollback: str


class SecOpsStore:
    def __init__(self, seed_path: Path):
        data = json.loads(seed_path.read_text(encoding="utf-8"))
        self.assets: dict[str, dict] = data["assets"]
        self.users: dict[str, dict] = data["users"]
        self.ip_intel: dict[str, dict] = data["ip_intel"]
        self.allowlist: dict[str, Any] = data["allowlist"]
        self.history: dict[str, list] = data["alert_history"]
        self.logs: list[dict] = data["logs"]
        self.actions: dict[str, dict] = {}  # idempotency_key -> resultado
        self.blocked_ips: dict[str, str] = {}
        self.disabled_users: set[str] = set()
        self.isolated_hosts: set[str] = set()
        self.lock = threading.Lock()

    def idempotent(self, key: str, fn) -> dict:
        with self.lock:
            if key in self.actions:  # reintentos de Temporal: sin doble ejecución
                return copy.deepcopy(self.actions[key])
            result = fn()
            self.actions[key] = copy.deepcopy(result)
            return result


def create_server(settings: Settings | None = None, authenticated: bool = True) -> MCPServer:
    settings = settings or get_settings()
    store = SecOpsStore(Path(settings.secops_seed_path))
    guard = ScopeGuard("secops", allow_in_process=not authenticated)
    mcp = build_mcp_server(
        "secops",
        "Herramientas del SOC: búsqueda de logs, reputación de IPs, inventario y acciones de contención.",
        settings,
        authenticated=authenticated,
    )

    # ------------------------------------------------------------------ lectura
    @mcp.tool()
    def search_logs(entity: str = Entity, limit: int = Field(default=50, ge=1, le=200)) -> list[dict]:
        """Busca eventos de logs (SIEM) donde aparece una IP, usuario o host. Devuelve los más recientes."""
        caller = guard.require("secops:read", "search_logs")
        hits = [e for e in store.logs if entity in (e.get("src_ip"), e.get("user"), e.get("host"))]
        audit("mcp.tool", server="secops", tool="search_logs", client=caller, hits=len(hits))
        return hits[-limit:]

    @mcp.tool()
    def ip_reputation(ip: str = Entity) -> dict:
        """Reputación de una IP según inteligencia de amenazas (score 0-100, etiquetas, ASN, país)."""
        caller = guard.require("secops:read", "ip_reputation")
        if not is_valid_ip(ip):
            raise ToolError("IP inválida")
        intel = store.ip_intel.get(ip)
        internal = is_protected_ip(ip, settings.protected_networks)
        audit("mcp.tool", server="secops", tool="ip_reputation", client=caller)
        return {
            "ip": ip,
            "internal": internal,
            "allowlisted": ip in store.allowlist["ips"],
            "allowlist_note": store.allowlist.get("notes", {}).get(ip),
            **(intel or {"reputation": "unknown", "score": 0, "tags": []}),
        }

    @mcp.tool()
    def alert_history(entity: str = Entity) -> list[dict]:
        """Alertas previas relacionadas con una IP, usuario o host y cómo se cerraron."""
        caller = guard.require("secops:read", "alert_history")
        audit("mcp.tool", server="secops", tool="alert_history", client=caller)
        return store.history.get(entity, [])

    @mcp.tool()
    def asset_info(host: str = Entity) -> dict:
        """Ficha del activo en la CMDB: criticidad, dueño, rol y si está aislado."""
        caller = guard.require("secops:read", "asset_info")
        asset = store.assets.get(host)
        if asset is None:
            raise ToolError("activo no encontrado")
        audit("mcp.tool", server="secops", tool="asset_info", client=caller)
        return {"host": host, "isolated": host in store.isolated_hosts, **asset}

    @mcp.tool()
    def user_info(user: str = Entity) -> dict:
        """Ficha del usuario en el IdP: privilegios, VIP, MFA y si está deshabilitado."""
        caller = guard.require("secops:read", "user_info")
        info = store.users.get(user)
        if info is None:
            raise ToolError("usuario no encontrado")
        audit("mcp.tool", server="secops", tool="user_info", client=caller)
        return {"user": user, "disabled": user in store.disabled_users, **info}

    # ------------------------------------------------------------------ contención
    def _require_approval(approval_ref: str | None, action: str) -> None:
        if not approval_ref or not approval_ref.startswith("apr-"):
            audit("mcp.approval_missing", server="secops", action=action)
            raise ToolError(f"{action} requiere aprobación humana (approval_ref)")

    @mcp.tool()
    def block_ip(
        ip: str = Entity,
        duration_hours: int = Field(ge=1, le=720),
        reason: str = Field(min_length=3, max_length=500),
        incident_id: str = IncidentId,
        idempotency_key: str = IdemKey,
        approval_ref: str | None = None,
    ) -> ActionResult:
        """Bloquea una IP externa en el firewall perimetral durante N horas."""
        caller = guard.require("secops:contain", "block_ip")
        if not is_valid_ip(ip) or is_protected_ip(ip, settings.protected_networks):
            raise ToolError("no se bloquean IPs internas, reservadas o inválidas")
        if ip in store.allowlist["ips"]:
            raise ToolError("IP en lista blanca")
        if duration_hours > settings.max_block_hours:
            raise ToolError("duración mayor al máximo operativo")
        if duration_hours > settings.auto_block_max_hours:
            _require_approval(approval_ref, "block_ip prolongado")

        def run() -> dict:
            expires = (datetime.now(UTC) + timedelta(hours=duration_hours)).isoformat()
            store.blocked_ips[ip] = expires
            return ActionResult(
                action_id=f"act-{uuid.uuid4().hex[:10]}",
                action="block_ip",
                target=ip,
                status="executed",
                expires_at=expires,
                approval_ref=approval_ref,
                rollback=f"unblock_ip {ip}",
            ).model_dump()

        result = store.idempotent(idempotency_key, run)
        audit("mcp.contain", server="secops", client=caller, action="block_ip", incident_id=incident_id)
        return ActionResult(**result)

    @mcp.tool()
    def revoke_sessions(
        user: str = Entity,
        reason: str = Field(min_length=3, max_length=500),
        incident_id: str = IncidentId,
        idempotency_key: str = IdemKey,
        approval_ref: str | None = None,
    ) -> ActionResult:
        """Revoca las sesiones y tokens activos de un usuario (fuerza nuevo login con MFA)."""
        caller = guard.require("secops:contain", "revoke_sessions")
        if user not in store.users:
            raise ToolError("usuario no encontrado")

        def run() -> dict:
            return ActionResult(
                action_id=f"act-{uuid.uuid4().hex[:10]}",
                action="revoke_sessions",
                target=user,
                status="executed",
                approval_ref=approval_ref,
                rollback="no aplica (el usuario vuelve a iniciar sesión)",
            ).model_dump()

        result = store.idempotent(idempotency_key, run)
        audit("mcp.contain", server="secops", client=caller, action="revoke_sessions", incident_id=incident_id)
        return ActionResult(**result)

    @mcp.tool()
    def disable_user(
        user: str = Entity,
        reason: str = Field(min_length=3, max_length=500),
        incident_id: str = IncidentId,
        idempotency_key: str = IdemKey,
        approval_ref: str | None = None,
    ) -> ActionResult:
        """Deshabilita la cuenta de un usuario en el IdP. Siempre requiere aprobación humana."""
        caller = guard.require("secops:contain", "disable_user")
        if user not in store.users:
            raise ToolError("usuario no encontrado")
        _require_approval(approval_ref, "disable_user")

        def run() -> dict:
            store.disabled_users.add(user)
            return ActionResult(
                action_id=f"act-{uuid.uuid4().hex[:10]}",
                action="disable_user",
                target=user,
                status="executed",
                approval_ref=approval_ref,
                rollback=f"enable_user {user}",
            ).model_dump()

        result = store.idempotent(idempotency_key, run)
        audit("mcp.contain", server="secops", client=caller, action="disable_user", incident_id=incident_id)
        return ActionResult(**result)

    @mcp.tool()
    def isolate_host(
        host: str = Entity,
        reason: str = Field(min_length=3, max_length=500),
        incident_id: str = IncidentId,
        idempotency_key: str = IdemKey,
        approval_ref: str | None = None,
    ) -> ActionResult:
        """Aísla un host de la red vía EDR (solo conserva el canal con el EDR)."""
        caller = guard.require("secops:contain", "isolate_host")
        asset = store.assets.get(host)
        if asset is None:
            raise ToolError("activo no encontrado")
        if asset["criticality"] in ("high", "critical"):
            _require_approval(approval_ref, "isolate_host de activo crítico")

        def run() -> dict:
            store.isolated_hosts.add(host)
            return ActionResult(
                action_id=f"act-{uuid.uuid4().hex[:10]}",
                action="isolate_host",
                target=host,
                status="executed",
                approval_ref=approval_ref,
                rollback=f"release_host {host}",
            ).model_dump()

        result = store.idempotent(idempotency_key, run)
        audit("mcp.contain", server="secops", client=caller, action="isolate_host", incident_id=incident_id)
        return ActionResult(**result)

    mcp.store = store  # type: ignore[attr-defined]  # acceso para pruebas
    return mcp


def app():
    from soc.common.logging import setup_logging

    settings = get_settings()
    setup_logging(settings.log_level)
    return http_app(create_server(settings), settings)
