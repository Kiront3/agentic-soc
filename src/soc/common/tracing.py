"""Trazas de agentes y LLM en Langfuse.

Cada incidente es UNA traza en Langfuse aunque la atraviesen cuatro servicios: el id de traza
se deriva del id del incidente (`create_trace_id(seed=incident_id)`), así que triage,
investigación y contención cuelgan del mismo árbol sin propagar cabeceras.

Todo lo que se exporta pasa antes por `redact_text` (PII y secretos). Sin claves de Langfuse
el módulo es un no-op: no hay red ni dependencias en tiempo de ejecución.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any

from soc.common.config import Settings
from soc.common.redaction import redact_text

_client: Any = None


def _mask(*, data: Any, **_: Any) -> Any:
    """Redacta PII y secretos valor por valor (sin romper la estructura) antes de exportar."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, dict):
        return {k: _mask(data=v) for k, v in data.items()}
    if isinstance(data, list | tuple):
        return [_mask(data=v) for v in data]
    return data


def setup_tracing(settings: Settings, span_exporter: Any = None) -> None:
    """`span_exporter` solo se usa en pruebas (exportador en memoria en vez de la red)."""
    global _client
    if _client is not None or not settings.langfuse_enabled:
        return
    from langfuse import Langfuse

    _client = Langfuse(
        span_exporter=span_exporter,
        public_key=settings.langfuse_public_key,
        secret_key=settings.langfuse_secret_key.get_secret_value(),  # type: ignore[union-attr]
        base_url=settings.langfuse_base_url,
        environment=settings.environment,
        release=settings.service_name,
        mask=_mask,
    )


def enabled() -> bool:
    return _client is not None


class _NoopObservation:
    def update(self, **_: Any) -> None:
        return None

    def score(self, **_: Any) -> None:
        return None


@contextmanager
def observe(name: str, *, as_type: str = "span", incident_id: str | None = None, **fields: Any):
    """Abre una observación (agent, generation, tool, guardrail, span) ligada al incidente."""
    if _client is None:
        yield _NoopObservation()
        return
    kwargs: dict[str, Any] = {"name": name, "as_type": as_type, **{k: v for k, v in fields.items() if v is not None}}
    if incident_id:
        kwargs["trace_context"] = {"trace_id": _client.create_trace_id(seed=incident_id)}
        kwargs.setdefault("metadata", {})["incident_id"] = incident_id
    with _client.start_as_current_observation(**kwargs) as obs:
        yield obs


def reset() -> None:
    """Solo pruebas: apaga el cliente para poder reconfigurarlo."""
    global _client
    if _client is not None:
        _client.shutdown()
    _client = None


def flush() -> None:
    if _client is not None:
        _client.flush()
