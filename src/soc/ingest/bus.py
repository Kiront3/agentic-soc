"""Bus de alertas sobre NATS JetStream.

- Stream `SOC_ALERTS` (subjects `soc.alerts.<fuente>`) con ventana de deduplicación: la misma
  alerta reenviada por el SIEM no genera dos incidentes (cabecera `Nats-Msg-Id` = huella).
- Stream `SOC_DLQ` para mensajes inválidos o que agotaron reintentos, con el motivo en cabeceras.
- Consumidor *pull* durable con `ack` explícito: si el proceso cae, el mensaje se reentrega.
"""

from __future__ import annotations

import nats
from nats.js.api import AckPolicy, ConsumerConfig, RetentionPolicy, StorageType, StreamConfig
from nats.js.errors import BadRequestError

from soc.common.config import Settings
from soc.models import Alert


class AlertBus:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.nc = None
        self.js = None

    async def connect(self) -> AlertBus:
        s = self.settings
        self.nc = await nats.connect(s.nats_url, name=s.service_name, max_reconnect_attempts=-1)
        self.js = self.nc.jetstream()
        await self._ensure(
            StreamConfig(
                name=s.nats_stream,
                subjects=[f"{s.nats_subject_prefix}.>"],
                retention=RetentionPolicy.LIMITS,
                storage=StorageType.FILE,
                max_age=7 * 24 * 3600,
                duplicate_window=3600,
                max_msg_size=64 * 1024,
            )
        )
        await self._ensure(
            StreamConfig(
                name=f"{s.nats_stream}_DLQ",
                subjects=[f"{s.nats_dlq_subject}.>"],
                storage=StorageType.FILE,
                max_age=30 * 24 * 3600,
            )
        )
        return self

    async def _ensure(self, config: StreamConfig) -> None:
        try:
            await self.js.add_stream(config)  # type: ignore[union-attr]
        except BadRequestError:
            await self.js.update_stream(config)  # type: ignore[union-attr]

    async def publish_alert(self, alert: Alert) -> bool:
        """Publica la alerta. Devuelve True si JetStream la descartó por duplicada."""
        subject = f"{self.settings.nats_subject_prefix}.{alert.source}"
        ack = await self.js.publish(  # type: ignore[union-attr]
            subject, alert.model_dump_json().encode(), headers={"Nats-Msg-Id": alert.fingerprint}
        )
        return bool(ack.duplicate)

    async def publish_dlq(self, data: bytes, reason: str, source: str = "unknown") -> None:
        await self.js.publish(  # type: ignore[union-attr]
            f"{self.settings.nats_dlq_subject}.{source}", data[: 64 * 1024], headers={"Soc-Dlq-Reason": reason[:200]}
        )

    async def subscribe(self):
        s = self.settings
        return await self.js.pull_subscribe(  # type: ignore[union-attr]
            f"{s.nats_subject_prefix}.>",
            durable=s.nats_consumer,
            stream=s.nats_stream,
            config=ConsumerConfig(
                ack_policy=AckPolicy.EXPLICIT, ack_wait=30, max_deliver=s.nats_max_deliver, max_ack_pending=100
            ),
        )

    async def close(self) -> None:
        if self.nc is not None:
            await self.nc.close()  # consumidor pull con ack explícito: no hay nada que drenar
