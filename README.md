# agentic-soc

Mini SOC (centro de operaciones de seguridad) multiagente. Recibe alertas de seguridad por una cola,
un agente las **clasifica**, otro las **investiga** y un tercero **propone y ejecuta la contención**,
con aprobación humana para todo lo irreversible o de alto impacto.

Es el segundo proyecto de la serie. Reutiliza la base de
[agentic-support-platform](https://github.com/Kiront3/agentic-support-platform) (MCP con permisos por
herramienta, políticas OPA, Helm, CI con escaneos, SBOM y firma) y agrega lo que aquel dejó fuera:

| Tema | Cómo se resuelve aquí |
|---|---|
| **A2A** | Cada agente es un servicio independiente con su AgentCard y JSON-RPC A2A 1.0 (`a2a-sdk`). |
| **Eventos** | Las alertas entran por **NATS JetStream**, con deduplicación y cola de mensajes muertos. |
| **Ejecución durable** | Cada incidente es un workflow de **Temporal**: sobrevive caídas sin repetir trabajo y puede esperar horas a una persona. |
| **Sandbox** | El agente de contención escribe un script; se valida (AST) y corre aislado, sin red ni credenciales. Solo produce *intenciones*. |
| **LLM real** | **Claude** vía el SDK oficial de Anthropic, con salida estructurada. Modo `mock` para correr sin API key. |
| **Trazas** | **Langfuse**: una traza por incidente que cruza los tres agentes, con PII y secretos redactados. |
| **Red team en CI** | 12 ataques con un LLM comprometido simulado en cada push, y ataques contra el modelo real en `main` y cada semana. |

## Arquitectura

```mermaid
flowchart LR
  SIEM[SIEM / EDR / IdP] -->|POST /v1/alerts| API
  API -->|publica| NATS[(NATS JetStream)]
  NATS --> ING[ingest]
  ING -->|inicia workflow| T[(Temporal)]
  T <--> W[worker]
  W -->|A2A| TRI[agente triage]
  W -->|A2A| INV[agente investigación]
  W -->|A2A| CON[agente contención]
  TRI & INV & CON -->|MCP + scopes| MCP[mcp-secops<br/>SIEM, intel, CMDB, firewall, IdP, EDR]
  TRI & INV & CON -.->|antes de cada herramienta| OPA{{OPA}}
  CON -->|script| SBX[sandbox<br/>sin red, sin credenciales]
  TRI & INV & CON -->|LLM| CLAUDE[Claude]
  TRI & INV & CON -.->|trazas| LF[Langfuse]
  HUM[Persona con rol soc_approver] -->|POST /decision| API
  API -->|update| T
```

Flujo de un incidente:

1. **Triage.** El LLM propone categoría y severidad. Reglas deterministas acotan lo que puede decidir:
   no baja la severidad más de un nivel, no acepta "falso positivo" sin corroboración y trata el texto
   manipulador dentro de la alerta como un indicador, no como una orden.
2. **Investigación.** El código recolecta la evidencia (logs, reputación de IPs, historial, activos,
   identidades y pivoteo sobre IPs que aparecen en los logs). El LLM solo la interpreta. Los IOCs que
   no aparecen en la evidencia se descartan.
3. **Plan de contención.** El LLM escribe un script con el SDK `soc_actions`. El sandbox lo valida y
   lo ejecuta aislado. El resultado son intenciones (`block_ip`, `revoke_sessions`, `disable_user`,
   `isolate_host`) que OPA evalúa una por una: permitir, pedir aprobación o denegar.
4. **Ejecución.** Lo de bajo riesgo se ejecuta de inmediato. Lo demás espera a una persona con rol
   `soc_approver`. Si nadie decide a tiempo, las acciones expiran y el incidente se escala.

Qué requiere aprobación humana (ver `policies/actions.rego`): deshabilitar cuentas (siempre), aislar
activos de criticidad alta, bloqueos de más de 24 h, bloquear IPs sin reputación maliciosa
confirmada, actuar sobre usuarios VIP y cualquier acción cuando el veredicto es solo "sospechoso".
Qué se deniega siempre: IPs internas o de lista blanca, objetivos que no aparecen en el incidente,
bloqueos de más de 7 días y contención con veredicto benigno o severidad baja.

## Arranque rápido

Requisitos: Docker y Python 3.13 con [uv](https://docs.astral.sh/uv/).

```bash
make install          # entorno local
make test             # 130 pruebas (las de integración necesitan `temporal`, `nats-server` y `opa` en el PATH)
make up               # levanta todo con el cerebro simulado, sin API key
make demo             # envía las 5 alertas de ejemplo y aprueba lo que quede pendiente
```

Interfaz de Temporal: http://localhost:8233 (historial completo de cada incidente).

### Con Claude real

```bash
export ANTHROPIC_API_KEY=...      # su clave; no la escriba en .env si va a compartir el repo
make up-llm
make demo
make redteam-llm                  # ataques contra el modelo real (consume tokens)
```

El modelo por defecto es `claude-opus-5-5` con `effort=medium` (`SOC_LLM_MODEL`, `SOC_LLM_EFFORT`).
Los contenidos de ciberseguridad pueden activar los clasificadores de seguridad del modelo; por eso
las llamadas usan el *fallback* del lado del servidor (`SOC_LLM_SERVER_FALLBACKS`), que reintenta en
otro modelo dentro de la misma llamada.

### Trazas en Langfuse

Cree un proyecto en [Langfuse Cloud](https://cloud.langfuse.com) o levante Langfuse autoalojado, y
defina en `.env`:

```bash
SOC_LANGFUSE_PUBLIC_KEY=pk-lf-...
SOC_LANGFUSE_SECRET_KEY=sk-lf-...
SOC_LANGFUSE_BASE_URL=https://cloud.langfuse.com
```

Cada incidente aparece como una sola traza con los tres agentes, cada llamada al modelo (tokens),
el escaneo de inyección, la ejecución en sandbox y cada acción de contención. Sin claves, el trazado
queda apagado y nada sale de la red.

## API

| Método | Ruta | Quién |
|---|---|---|
| `POST` | `/v1/alerts` | Fuentes de alertas, con cabecera `X-Ingest-Token` |
| `GET` | `/v1/incidents`, `/v1/incidents/{id}` | JWT con rol `soc_analyst` o `soc_approver` |
| `POST` | `/v1/incidents/{id}/decision` | JWT con rol `soc_approver` |

```bash
TOKEN=$(make -s token-approver)
curl -s localhost:8000/v1/incidents -H "Authorization: Bearer $TOKEN"
curl -s -X POST localhost:8000/v1/incidents/<id>/decision -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"approve": true, "comment": "confirmado"}'
```

El aprobador sale del JWT, nunca del cuerpo de la petición.

## Seguridad

Ver [docs/modelo-de-amenazas.md](docs/modelo-de-amenazas.md). En resumen, el sistema asume que el LLM
puede equivocarse o ser manipulado y pone los controles fuera de él:

- **Datos, no instrucciones.** Todo lo que viene de alertas y logs viaja delimitado como dato no confiable.
- **Mínimo privilegio.** Cada agente solo puede usar sus herramientas (OPA) y solo tiene sus scopes (MCP).
  El agente de triage no puede contener; el de investigación tampoco.
- **Sandbox sin poder.** El script generado no tiene red, credenciales ni efectos: solo declara intenciones.
- **Política antes de actuar, dos veces.** OPA decide al planear y otra vez al ejecutar. El estado que
  llega en la petición no se cree.
- **Persona en el circuito.** La aprobación entra con la identidad del JWT; el workflow rechaza
  aprobadores no humanos y el servidor MCP exige la referencia de aprobación para lo de alto impacto.
- **Falla cerrada.** Sin OPA, sin sandbox o con un plan rechazado, no se ejecuta nada y se escala.
- **Idempotencia.** Los reintentos de Temporal no duplican acciones ni incidentes.

## Despliegue en Kubernetes

```bash
helm upgrade --install soc deploy/helm/soc -n soc --create-namespace \
  --set image.digest=sha256:... --set api.ingress.host=soc-api.su-dominio.com
```

El chart despliega los ocho componentes con Pod Security "restricted", NetworkPolicies de
denegación por defecto (el sandbox no tiene ninguna salida, ni DNS), OPA como sidecar de cada
agente y secretos separados por componente. Temporal y NATS son externos al chart. Ver
[docs/operacion.md](docs/operacion.md).

## Estructura

```
src/soc/
  a2a_kit.py           servidor y cliente A2A comunes
  agents/              triage, investigación y contención (cada uno es un servicio)
  llm.py               Claude (SDK de Anthropic) y cerebro simulado
  policy.py            motor de políticas (OPA y réplica local con prueba de paridad)
  sandbox/             validador AST, runner aislado, servicio y SDK soc_actions
  mcp_secops/          servidor MCP: SIEM, intel, CMDB y acciones de respuesta (datos de ejemplo)
  workflows/           workflow de Temporal y actividades (llamadas A2A)
  ingest/              bus NATS JetStream y consumidor
  api/                 entrada de alertas, consulta y aprobación humana
  common/              configuración, identidad, redacción de PII, inyección, trazas
policies/              actions.rego + pruebas
evals/                 casos de red team
deploy/helm/soc/       chart de Helm
```

## Para un proyecto real

- Reemplace `SecOpsStore` (`src/soc/mcp_secops/server.py`) por adaptadores a su SIEM, EDR, firewall e IdP.
- Conecte su IdP (`SOC_JWT_JWKS_URL`) y cambie los tokens de servicio por mTLS/SPIFFE u OAuth.
- Use Temporal Cloud o el chart oficial de Temporal, y NATS en clúster.
- Ajuste `policies/actions.rego` a su apetito de riesgo y ejecute `make helm-sync`.
