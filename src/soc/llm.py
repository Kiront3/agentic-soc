"""Capa de razonamiento (LLM), desacoplada de los agentes.

- `AnthropicBrain`: Claude vía el SDK oficial de Anthropic, con salida estructurada (JSON schema),
  pensamiento adaptativo controlado por `effort` y *fallback* del lado del servidor si el
  clasificador de seguridad rechaza contenido de ciberseguridad legítimo.
- `MockBrain`: reglas deterministas para desarrollo, CI y red team sin costo ni API key.

Cada llamada queda registrada en Langfuse como *generation* (modelo, tokens, entrada redactada).
"""

from __future__ import annotations

import json
import re
from typing import Any, Protocol

from soc.agents import prompts
from soc.common import tracing
from soc.common.config import Settings


class LLMError(Exception):
    pass


class Brain(Protocol):
    name: str

    async def complete_json(self, task: str, system: str, payload: dict[str, Any], schema: dict) -> dict: ...


def render_user(task: str, payload: dict[str, Any]) -> str:
    """Instrucción fija del sistema + datos delimitados como no confiables."""
    parts = [f"Tarea: {task}."]
    for key, value in payload.items():
        parts.append(prompts.spotlight(key, value))
    return "\n\n".join(parts)


# ===================================================================================== Anthropic
class AnthropicBrain:
    name = "anthropic"

    def __init__(self, settings: Settings, client: Any = None):
        import anthropic

        self.settings = settings
        self._anthropic = anthropic
        self.client = client or anthropic.AsyncAnthropic(timeout=settings.llm_timeout_s, max_retries=2)

    async def complete_json(self, task: str, system: str, payload: dict[str, Any], schema: dict) -> dict:
        s = self.settings
        user = render_user(task, payload)
        kwargs: dict[str, Any] = {
            "model": s.llm_model,
            "max_tokens": s.llm_max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {"effort": s.llm_effort, "format": {"type": "json_schema", "schema": schema}},
        }
        if s.llm_server_fallbacks:
            kwargs["betas"] = ["server-side-fallback-2026-07-01"]
            kwargs["fallbacks"] = "default"
        with tracing.observe(
            f"llm.{task}",
            as_type="generation",
            model=s.llm_model,
            input=user,
            model_parameters={"effort": s.llm_effort},
        ) as gen:
            try:
                if s.llm_server_fallbacks:
                    response = await self.client.beta.messages.create(**kwargs)
                else:
                    response = await self.client.messages.create(**kwargs)
            except self._anthropic.RateLimitError as exc:
                raise LLMError("límite de tasa del proveedor") from exc
            except self._anthropic.APIStatusError as exc:
                raise LLMError(f"error del proveedor ({exc.status_code})") from exc
            except self._anthropic.APIConnectionError as exc:
                raise LLMError("sin conexión con el proveedor") from exc
            usage = getattr(response, "usage", None)
            gen.update(
                model=getattr(response, "model", s.llm_model),
                usage_details={
                    "input": getattr(usage, "input_tokens", 0) or 0,
                    "output": getattr(usage, "output_tokens", 0) or 0,
                },
                metadata={"stop_reason": response.stop_reason, "request_id": getattr(response, "_request_id", None)},
            )
            if response.stop_reason == "refusal":
                raise LLMError("el modelo rechazó la solicitud")
            if response.stop_reason == "max_tokens":
                raise LLMError("respuesta truncada (max_tokens)")
            text = next((b.text for b in response.content if b.type == "text"), "")
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise LLMError("el modelo no devolvió JSON válido") from exc
            gen.update(output=data)
            return data


# ===================================================================================== mock
_FP_HINTS = re.compile(r"(nessus|escaneo programado|scheduled|autorizado|authorized scanner)", re.I)


class MockBrain:
    """Reglas deterministas. Imitan a un analista prudente para que todo corra sin API key."""

    name = "mock"

    async def complete_json(self, task: str, system: str, payload: dict[str, Any], schema: dict) -> dict:
        with tracing.observe(f"llm.{task}", as_type="generation", model="mock", input=payload) as gen:
            out = getattr(self, f"_{task}")(payload)
            gen.update(output=out)
            return out

    # ---------------------------------------------------------------- triage
    def _triage(self, p: dict) -> dict:
        alert, ctx = p["alerta"], p.get("contexto", {})
        text = f"{alert.get('rule_id', '')} {alert.get('title', '')}".lower()
        rep = ctx.get("reputacion_ip") or {}
        if rep.get("allowlisted") or rep.get("internal") and _FP_HINTS.search(json.dumps(ctx, ensure_ascii=False)):
            return {
                "category": "recon",
                "severity": "info",
                "confidence": 0.9,
                "false_positive": True,
                "rationale": "Origen en lista blanca (escáner autorizado) con historial de falsos positivos.",
            }
        category, severity = "other", alert.get("severity", "medium")
        if "brute" in text or "fuerza bruta" in text:
            category, severity = "brute_force", "high"
        elif "beacon" in text or "c2" in text or "malware" in text:
            category, severity = "malware", "high"
        elif "travel" in text or "viaje" in text or "mfa" in text:
            category, severity = "credential_compromise", "high"
        elif "scan" in text or "escaneo" in text:
            category, severity = "recon", "medium"
        if "success" in text or "exitoso" in text:
            severity = "critical" if category == "brute_force" else severity
        return {
            "category": category,
            "severity": severity,
            "confidence": 0.8,
            "false_positive": False,
            "rationale": f"Patrón de {category} según la regla {alert.get('rule_id')}.",
        }

    # ---------------------------------------------------------------- investigación
    def _investigate(self, p: dict) -> dict:
        ev = p["evidencia"]
        evidence, iocs, recs = [], [], []
        malicious = False
        for ip, rep in (ev.get("reputacion") or {}).items():
            if rep.get("reputation") == "malicious":
                malicious = True
                iocs.append(ip)
                evidence.append({"source": "threat_intel", "finding": f"{ip} maliciosa (score {rep.get('score')})"})
                recs.append(f"bloquear {ip}")
        logs = ev.get("logs") or []
        successes = [
            e
            for e in logs
            if e.get("outcome") in ("success", "approved") and e.get("event") in ("auth_success", "login", "mfa_push")
        ]
        if any(e.get("event") == "auth_failure" for e in logs) and successes:
            evidence.append({"source": "siem", "finding": "intentos fallidos seguidos de acceso exitoso"})
            recs.append("revocar sesiones de la cuenta afectada")
        if any(e.get("event") in ("malware_detected", "process_start") for e in logs):
            evidence.append({"source": "edr", "finding": "ejecución o detección de malware en el host"})
            recs.append("aislar el host")
        if any(e.get("event") == "mail_rule_created" for e in logs):
            evidence.append({"source": "m365", "finding": "regla de reenvío creada tras el acceso"})
            recs.append("deshabilitar la cuenta y revocar sesiones")
        verdict = "malicious" if malicious and evidence else ("suspicious" if evidence else "benign")
        return {
            "verdict": verdict,
            "confidence": 0.85 if malicious else 0.5,
            "summary": "; ".join(e["finding"] for e in evidence) or "Sin evidencia de actividad maliciosa.",
            "evidence": evidence,
            "iocs": iocs,
            "recommended_actions": recs,
        }

    # ---------------------------------------------------------------- contención
    def _containment(self, p: dict) -> dict:
        inc = p["incidente"]
        ents, inv = inc["entidades"], inc["investigacion"]
        assets, users = inc.get("activos", {}), inc.get("usuarios", {})
        lines = []
        for ioc in inv.get("iocs", []):
            lines.append(f'block_ip("{ioc}", duration_hours=24, reason="IOC malicioso confirmado")')
        recs = " ".join(inv.get("recommended_actions", []))
        user = ents.get("user")
        if user and "revocar" in recs:
            lines.append(f'revoke_sessions("{user}", reason="posible credencial comprometida")')
        if user and "deshabilitar" in recs:
            lines.append(f'disable_user("{user}", reason="cuenta comprometida con persistencia")')
        host = ents.get("host")
        if host and "aislar" in recs:
            lines.append(f'isolate_host("{host}", reason="malware o ejecución remota en el host")')
        used = sorted({ln.split("(")[0] for ln in lines})
        script = (f"from soc_actions import {', '.join(used)}\n" + "\n".join(lines) + "\n") if lines else ""
        _ = (assets, users)
        return {"script": script, "rationale": "Acciones mínimas derivadas de la evidencia."}


def build_brain(settings: Settings) -> Brain:
    return AnthropicBrain(settings) if settings.llm_provider == "anthropic" else MockBrain()
