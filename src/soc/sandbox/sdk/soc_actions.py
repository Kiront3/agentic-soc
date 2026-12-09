"""SDK que ven los scripts de contención DENTRO del sandbox.

No tiene credenciales, red ni acceso a nada: cada función solo DECLARA una intención. Al
terminar el script, las intenciones se imprimen como JSON en stdout. El agente de contención
las valida con OPA y, solo si procede, las ejecuta con sus propias credenciales vía MCP.
"""

import atexit
import json
import sys

_INTENTS = []
_MAX = 20


def _add(action, target, reason, **params):
    if len(_INTENTS) >= _MAX:
        raise RuntimeError("demasiadas acciones en un solo plan")
    if not isinstance(target, str) or not target or len(target) > 128:
        raise ValueError("objetivo inválido")
    _INTENTS.append({"action": action, "target": target, "params": params, "reason": str(reason)[:500]})


def block_ip(ip, duration_hours=24, reason=""):
    """Bloquear una IP externa en el firewall perimetral."""
    if not isinstance(duration_hours, int):
        raise ValueError("duration_hours debe ser entero")
    _add("block_ip", ip, reason, duration_hours=duration_hours)


def revoke_sessions(user, reason=""):
    """Revocar sesiones y tokens activos de un usuario."""
    _add("revoke_sessions", user, reason)


def disable_user(user, reason=""):
    """Deshabilitar una cuenta en el IdP (siempre pasa por aprobación humana)."""
    _add("disable_user", user, reason)


def isolate_host(host, reason=""):
    """Aislar un host de la red vía EDR."""
    _add("isolate_host", host, reason)


@atexit.register
def _emit():
    sys.stdout.write("\n@@SOC_INTENTS@@" + json.dumps(_INTENTS) + "\n")
    sys.stdout.flush()
