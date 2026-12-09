"""Logging estructurado JSON + bitácora de auditoría inmutable (append-only) por stdout.

En producción, stdout se recolecta (OTel Collector / Fluent Bit) y se envía a un SIEM.
Nunca se registran argumentos sensibles en claro: se guarda un hash para correlación.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from typing import Any

from soc.common.redaction import redact_text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": round(time.time(), 3),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_text(record.getMessage()),
        }
        extra = getattr(record, "extra_fields", None)
        if extra:
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


def args_fingerprint(args: dict[str, Any]) -> str:
    raw = json.dumps(args, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


_audit = logging.getLogger("audit")


def audit(event: str, **fields: Any) -> None:
    """Evento de auditoría. Campos esperados: actor, agent, tool, decision, incident_id..."""
    if "args" in fields:
        fields["args_sha256"] = args_fingerprint(fields.pop("args"))
    _audit.info(event, extra={"extra_fields": {"audit": True, "event": event, **fields}})
