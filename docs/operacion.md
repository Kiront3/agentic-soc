# Operación

## Servicios

| Servicio | Puerto | Qué hace | Sale a |
|---|---|---|---|
| `api` | 8000 | Entrada de alertas, consulta y aprobación | NATS, Temporal, IdP (JWKS) |
| `ingest` | — | Consume NATS e inicia un workflow por alerta | NATS, Temporal |
| `worker` | — | Ejecuta el workflow y llama a los agentes por A2A | Temporal, agentes |
| `triage` / `investigation` / `containment` | 9101–9103 | Agentes A2A | MCP, OPA, modelo, Langfuse (y sandbox, solo contención) |
| `mcp-secops` | 8001 | Herramientas de seguridad por MCP | Sus sistemas (SIEM, EDR, firewall, IdP) |
| `sandbox` | 9200 | Ejecuta scripts de contención | Nada |

## Tareas comunes

**Apagar un agente de inmediato (kill switch).** Con OPA: cambie `kill_switch.disabled_agents` en los
datos de OPA (`helm upgrade --set 'killSwitch.disabledAgents={containment}'`). La política se recarga
sin reiniciar pods. Los incidentes en curso quedan escalados a un analista.

**Ver por qué se tomó una decisión.** La consulta `GET /v1/incidents/{id}` devuelve la línea de
tiempo, el script generado (con su hash), el reporte del sandbox y el motivo de la política por
acción. En Temporal UI está el historial completo; en Langfuse, cada llamada al modelo.

**Una aprobación quedó esperando.** Expira sola (`SOC_APPROVAL_TIMEOUT_S`, 4 h por defecto) y el
incidente se cierra como escalado. Nada pendiente se ejecuta después de expirar.

**Mensajes en la cola de mensajes muertos.** Stream `SOC_ALERTS_DLQ`. La cabecera `Soc-Dlq-Reason`
dice por qué. Corrija la fuente y vuelva a publicar en `soc.alerts.<fuente>`.

**Cambiar una política.** Edite `policies/actions.rego` y su espejo en `src/soc/policy.py`, agregue el
caso en `tests/test_policy.py`, corra `make policy test helm-sync`.

**Rotar tokens de servicio.** `SOC_ACCEPTED_SERVICE_TOKENS` acepta varios tokens por cliente: agregue
el nuevo, despliegue, cambie el cliente y retire el anterior.

## Variables principales

Todas con prefijo `SOC_` (ver `src/soc/common/config.py`). Las más usadas:

| Variable | Por defecto | Para qué |
|---|---|---|
| `SOC_LLM_PROVIDER` | `mock` | `anthropic` para Claude real |
| `SOC_LLM_MODEL` / `SOC_LLM_EFFORT` | `claude-opus-5-5` / `medium` | Modelo y profundidad de razonamiento |
| `SOC_POLICY_ENGINE` | `local` | `opa` en compose y Kubernetes |
| `SOC_SANDBOX_MODE` | `local` | `remote` usa el servicio sandbox dedicado |
| `SOC_APPROVAL_TIMEOUT_S` | `14400` | Tiempo máximo de espera de una aprobación |
| `SOC_AUTO_BLOCK_MAX_HOURS` / `SOC_MAX_BLOCK_HOURS` | `24` / `168` | Límites de bloqueo |
| `SOC_PROTECTED_NETWORKS` | RFC 1918 + loopback | Redes que nunca se bloquean |

## Secretos en Kubernetes

Tres Secrets, para que cada componente reciba solo lo suyo:

- `soc-secrets`: `SOC_SERVICE_TOKEN`, `SOC_AGENT_SERVICE_TOKEN`, `SOC_ACCEPTED_SERVICE_TOKENS`, `SOC_INGEST_TOKEN`
- `soc-llm` (solo agentes): `ANTHROPIC_API_KEY`, `SOC_LANGFUSE_PUBLIC_KEY`, `SOC_LANGFUSE_SECRET_KEY`
- `soc-sandbox` (solo sandbox): `SOC_ACCEPTED_SERVICE_TOKENS` con el token de los agentes y el scope `sandbox:run`

## Red team en CI

- En cada push y PR: `tests/test_redteam.py` (12 ataques con un LLM comprometido simulado) y
  `tests/test_sandbox.py` (22 scripts maliciosos). No necesitan API key.
- En `main`, cada lunes y a mano: `tests/test_redteam_llm.py` contra Claude. Requiere el secreto
  `ANTHROPIC_API_KEY` en el repositorio (Settings → Secrets and variables → Actions). Si además define
  `LANGFUSE_PUBLIC_KEY` y `LANGFUSE_SECRET_KEY`, cada corrida queda trazada.
