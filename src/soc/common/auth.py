"""Identidad de personas (JWT del IdP) y de servicios (tokens con scopes).

- Personas: el aprobador de una contención SIEMPRE sale del token firmado, nunca del texto de
  una alerta ni de la salida del LLM. Un agente no puede aprobarse a sí mismo.
- Servicios: worker → agentes A2A y agentes → MCP/sandbox se autentican con tokens de servicio
  con scopes (mínimo privilegio). En dev son estáticos; en prod use mTLS/SPIFFE u OAuth.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass, field

import jwt

from soc.common.config import Settings

APPROVER_ROLE = "soc_approver"
ANALYST_ROLE = "soc_analyst"


@dataclass(frozen=True)
class Principal:
    subject: str
    roles: frozenset[str] = field(default_factory=frozenset)

    @property
    def can_approve(self) -> bool:
        return APPROVER_ROLE in self.roles

    @property
    def can_read(self) -> bool:
        return bool({APPROVER_ROLE, ANALYST_ROLE} & self.roles)


class AuthError(Exception):
    pass


_jwks_clients: dict[str, jwt.PyJWKClient] = {}


def verify_user_jwt(token: str, settings: Settings) -> Principal:
    try:
        if settings.jwt_jwks_url:
            client = _jwks_clients.setdefault(settings.jwt_jwks_url, jwt.PyJWKClient(settings.jwt_jwks_url))
            key = client.get_signing_key_from_jwt(token).key
        else:
            key = settings.jwt_secret.get_secret_value()
        claims = jwt.decode(
            token,
            key=key,
            algorithms=settings.jwt_algorithms,
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "sub", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthError(f"token inválido: {exc.__class__.__name__}") from exc
    return Principal(subject=claims["sub"], roles=frozenset(claims.get("roles") or []))


def issue_dev_jwt(settings: Settings, subject: str, roles: list[str] | None = None, ttl_s: int = 3600) -> str:
    """Solo desarrollo y pruebas. En producción los tokens los emite su IdP (Entra ID, Okta, Keycloak...)."""
    if settings.environment == "prod":
        raise RuntimeError("issue_dev_jwt no está permitido en prod")
    now = int(time.time())
    claims = {
        "sub": subject,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "exp": now + ttl_s,
        "roles": roles or [],
    }
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm="HS256")


@dataclass(frozen=True)
class ServiceIdentity:
    client_id: str
    scopes: frozenset[str]


class ServiceTokenVerifier:
    """Tokens de servicio estáticos con scopes. Comparación en tiempo constante."""

    def __init__(self, spec: str):
        self._tokens: list[tuple[str, ServiceIdentity]] = []
        for entry in filter(None, (e.strip() for e in spec.split(";"))):
            token, client_id, scopes = entry.split(":", 2)
            self._tokens.append((token, ServiceIdentity(client_id, frozenset(s for s in scopes.split(",") if s))))

    def verify(self, token: str | None) -> ServiceIdentity | None:
        if not token:
            return None
        match: ServiceIdentity | None = None
        for expected, identity in self._tokens:
            if hmac.compare_digest(expected.encode(), token.encode()):
                match = identity
        return match

    async def verify_token(self, token: str):  # interfaz TokenVerifier de MCP
        from mcp.server.auth.provider import AccessToken

        identity = self.verify(token)
        if identity is None:
            return None
        return AccessToken(token=token, client_id=identity.client_id, scopes=sorted(identity.scopes))


def bearer(header: str | None) -> str | None:
    if header and header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return None
