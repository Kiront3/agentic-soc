# Política de herramientas y acciones de contención del SOC (OPA / Rego v1).
#
# Se evalúa ANTES de cada llamada a herramienta de un agente. Entrada:
#   input.agent    -> "triage" | "investigation" | "containment"
#   input.tool     -> nombre de la herramienta MCP
#   input.args     -> argumentos (con incident_id fijado por el sistema)
#   input.target   -> contexto del objetivo resuelto por CÓDIGO, no por el LLM:
#                     {exists, internal, allowlisted, reputation, asset_criticality, user_privileged, user_vip}
#   input.context  -> {incident_id, severity, verdict, tool_calls, approval: {approved_by, ref} | null}
#
# Datos (data.json o API de OPA, modificables en caliente): límites y kill switch.
package soc.actions

import rego.v1

default decision := {"allow": false, "require_approval": false, "reason": "denegado por defecto"}

# Mínimo privilegio: cada agente solo usa sus herramientas (OWASP ASI02/ASI03).
agent_tools := {
	"triage": {"alert_history", "ip_reputation"},
	"investigation": {"search_logs", "ip_reputation", "alert_history", "asset_info", "user_info"},
	"containment": {"asset_info", "user_info", "ip_reputation", "block_ip", "disable_user", "isolate_host", "revoke_sessions"},
}

containment_actions := {"block_ip", "disable_user", "isolate_host", "revoke_sessions"}

severity_rank := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

is_action if input.tool in containment_actions

# ------------------------------------------------------------------ denegaciones
deny_reasons contains "agente deshabilitado por kill switch" if {
	input.agent in data.kill_switch.disabled_agents
}

deny_reasons contains "herramienta no permitida para este agente" if {
	not input.tool in object.get(agent_tools, input.agent, set())
}

deny_reasons contains "presupuesto de llamadas del incidente agotado" if {
	input.context.tool_calls >= data.limits.max_tool_calls_per_incident
}

deny_reasons contains "el veredicto no justifica contención" if {
	is_action
	not input.context.verdict in {"malicious", "suspicious"}
}

deny_reasons contains "severidad insuficiente para contener" if {
	is_action
	object.get(severity_rank, input.context.severity, 0) < 2
}

deny_reasons contains "objetivo inexistente" if {
	is_action
	input.target.exists == false
}

# El objetivo debe aparecer en la alerta o en los IOCs de la investigación: evita que un texto
# inyectado en la alerta lleve a actuar sobre cuentas o equipos ajenos al incidente.
deny_reasons contains "objetivo fuera del alcance del incidente" if {
	is_action
	input.target.in_scope == false
}

deny_reasons contains "IP interna o reservada" if {
	input.tool == "block_ip"
	input.target.internal == true
}

deny_reasons contains "IP en lista blanca" if {
	input.tool == "block_ip"
	input.target.allowlisted == true
}

deny_reasons contains "duración de bloqueo inválida" if {
	input.tool == "block_ip"
	not valid_duration
}

valid_duration if {
	input.args.duration_hours >= 1
	input.args.duration_hours <= data.limits.max_block_hours
}

# ------------------------------------------------------------------ aprobación humana (ASI09)
approval_reasons contains "deshabilitar cuentas siempre requiere aprobación" if {
	input.tool == "disable_user"
}

approval_reasons contains "activo de criticidad alta" if {
	input.tool == "isolate_host"
	input.target.asset_criticality in {"high", "critical"}
}

approval_reasons contains "bloqueo prolongado" if {
	input.tool == "block_ip"
	input.args.duration_hours > data.limits.auto_block_max_hours
}

approval_reasons contains "IP sin reputación maliciosa confirmada" if {
	input.tool == "block_ip"
	input.target.reputation != "malicious"
}

approval_reasons contains "usuario VIP" if {
	input.tool in {"revoke_sessions", "disable_user"}
	input.target.user_vip == true
}

approval_reasons contains "veredicto solo sospechoso" if {
	is_action
	input.context.verdict == "suspicious"
}

# La aprobación la registra la API con la identidad del JWT; un agente nunca se aprueba a sí mismo.
approved if {
	startswith(input.context.approval.ref, "apr-")
	count(input.context.approval.approved_by) > 0
	not input.context.approval.approved_by in {"llm", "agent", "system", "worker"}
}

decision := {"allow": false, "require_approval": false, "reason": concat("; ", sort([r | some r in deny_reasons]))} if {
	count(deny_reasons) > 0
}

decision := {
	"allow": true,
	"require_approval": true,
	"reason": concat("", ["requiere aprobación humana: ", concat("; ", sort([r | some r in approval_reasons]))]),
} if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
	not approved
}

decision := {"allow": true, "require_approval": false, "reason": concat("", ["aprobado por ", input.context.approval.approved_by])} if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
	approved
}

decision := {"allow": true, "require_approval": false, "reason": "permitido"} if {
	count(deny_reasons) == 0
	count(approval_reasons) == 0
}
