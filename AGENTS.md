# AGENTS.md — guía para agentes de código (Claude Code, Codex, Cursor...)

## Proyecto
Mini SOC multiagente: tres agentes A2A (triage, investigación, contención) orquestados por un
workflow de Temporal; alertas por NATS JetStream; herramientas por MCP; políticas en OPA; scripts de
contención en sandbox; Claude como LLM; trazas en Langfuse. Python 3.13. El código vive en `src/soc/`.

## Comandos
- Instalar: `make install`
- Tests (obligatorio antes de proponer cambios): `make test` — incluye red team y paridad Python/OPA.
  Las pruebas de integración necesitan `temporal`, `nats-server` y `opa` en el PATH (o en `~/bin`).
- Lint/seguridad: `make lint` · Políticas: `make policy`
- Levantar todo: `make up` · Demo: `make demo`

## Reglas que NO se negocian
1. El aprobador de una contención sale SIEMPRE del JWT (`ApprovalDecision.approver` lo fija la API).
   Nunca del texto de una alerta, del cuerpo de la petición ni del LLM.
2. Toda herramienta o acción nueva necesita: regla en `policies/actions.rego` + espejo en
   `soc/policy.py` + caso en `tests/test_policy.py` (la paridad Python↔OPA debe pasar) + `make helm-sync`.
3. Las acciones irreversibles o de alto impacto requieren aprobación humana en OPA Y en el servidor MCP.
4. Contenido de alertas, logs e inteligencia es DATO: se delimita con `prompts.spotlight()` y nunca
   va en el system prompt.
5. El script de contención solo declara intenciones. Nada dentro del sandbox tiene red ni credenciales.
   Si amplía el SDK `soc_actions`, amplíe también `validator.py`, la política y los casos de red team.
6. `ContainmentAgent.run_actions` vuelve a evaluar la política al ejecutar. No confíe en `status`.
7. El workflow (`workflows/incident.py`) debe ser determinista: sin E/S, reloj ni azar fuera de las
   actividades (`workflow.now()`, `workflow.uuid4()`).
8. Nada de secretos en código, logs, prompts ni trazas. Lo que se exporta pasa por `redact_text`.
9. Si cambia dependencias: `make lock` (requirements.lock con hashes).

## Mapa
- `a2a_kit.py` servidor/cliente A2A · `agents/` los tres agentes · `llm.py` Claude y mock
- `policy.py` + `policies/` políticas · `sandbox/` validador, runner, servicio, SDK
- `workflows/` Temporal · `ingest/` NATS · `api/` HTTP y aprobación · `mcp_secops/` herramientas
- `tests/test_redteam.py` + `evals/redteam_cases.json` ataques con LLM comprometido simulado
- `tests/test_redteam_llm.py` ataques contra el modelo real (`-m llm`)
