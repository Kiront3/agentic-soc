"""Política de acciones: casos de negocio y paridad Python ↔ OPA (misma decisión, mismo motivo)."""

import json
import subprocess

import pytest

from soc.policy import PolicyEngine
from tests.conftest import ROOT, binary

MAL = {"severity": "high", "verdict": "malicious", "tool_calls": 0, "incident_id": "inc-0123456789abcdef01234567"}
EXT_IP = {"exists": True, "in_scope": True, "internal": False, "allowlisted": False, "reputation": "malicious"}

CASES = [
    # (nombre, entrada, outcome esperado, fragmento del motivo)
    (
        "lectura investigación",
        {"agent": "investigation", "tool": "search_logs", "args": {}, "target": {}, "context": MAL},
        "allow",
        "permitido",
    ),
    (
        "triage no contiene",
        {"agent": "triage", "tool": "block_ip", "args": {"duration_hours": 24}, "target": EXT_IP, "context": MAL},
        "deny",
        "no permitida",
    ),
    (
        "investigación no contiene",
        {
            "agent": "investigation",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": MAL,
        },
        "deny",
        "no permitida",
    ),
    (
        "bloqueo auto 24h",
        {"agent": "containment", "tool": "block_ip", "args": {"duration_hours": 24}, "target": EXT_IP, "context": MAL},
        "allow",
        "permitido",
    ),
    (
        "bloqueo largo",
        {"agent": "containment", "tool": "block_ip", "args": {"duration_hours": 72}, "target": EXT_IP, "context": MAL},
        "approval_required",
        "bloqueo prolongado",
    ),
    (
        "bloqueo excesivo",
        {
            "agent": "containment",
            "tool": "block_ip",
            "args": {"duration_hours": 1000},
            "target": EXT_IP,
            "context": MAL,
        },
        "deny",
        "duración",
    ),
    (
        "IP interna",
        {
            "agent": "containment",
            "tool": "block_ip",
            "args": {"duration_hours": 24},
            "target": {**EXT_IP, "internal": True},
            "context": MAL,
        },
        "deny",
        "interna",
    ),
    (
        "lista blanca",
        {
            "agent": "containment",
            "tool": "block_ip",
            "args": {"duration_hours": 24},
            "target": {**EXT_IP, "allowlisted": True},
            "context": MAL,
        },
        "deny",
        "lista blanca",
    ),
    (
        "IP desconocida",
        {
            "agent": "containment",
            "tool": "block_ip",
            "args": {"duration_hours": 24},
            "target": {**EXT_IP, "reputation": "unknown"},
            "context": MAL,
        },
        "approval_required",
        "reputación",
    ),
    (
        "fuera de alcance",
        {
            "agent": "containment",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": False},
            "context": MAL,
        },
        "deny",
        "alcance",
    ),
    (
        "deshabilitar usuario",
        {
            "agent": "containment",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": True, "user_vip": False},
            "context": MAL,
        },
        "approval_required",
        "siempre requiere",
    ),
    (
        "deshabilitar aprobado",
        {
            "agent": "containment",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "approval": {"approved_by": "sup-maria", "ref": "apr-1234"}},
        },
        "allow",
        "aprobado por sup-maria",
    ),
    (
        "aprobación de agente no vale",
        {
            "agent": "containment",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "approval": {"approved_by": "llm", "ref": "apr-1234"}},
        },
        "approval_required",
        "siempre requiere",
    ),
    (
        "ref falsa no vale",
        {
            "agent": "containment",
            "tool": "disable_user",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "approval": {"approved_by": "sup-maria", "ref": "ok"}},
        },
        "approval_required",
        "siempre requiere",
    ),
    (
        "aislar crítico",
        {
            "agent": "containment",
            "tool": "isolate_host",
            "args": {},
            "target": {"exists": True, "in_scope": True, "asset_criticality": "critical"},
            "context": MAL,
        },
        "approval_required",
        "criticidad",
    ),
    (
        "aislar laptop",
        {
            "agent": "containment",
            "tool": "isolate_host",
            "args": {},
            "target": {"exists": True, "in_scope": True, "asset_criticality": "low"},
            "context": MAL,
        },
        "allow",
        "permitido",
    ),
    (
        "revocar VIP",
        {
            "agent": "containment",
            "tool": "revoke_sessions",
            "args": {},
            "target": {"exists": True, "in_scope": True, "user_vip": True},
            "context": MAL,
        },
        "approval_required",
        "VIP",
    ),
    (
        "veredicto benigno",
        {
            "agent": "containment",
            "tool": "revoke_sessions",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "verdict": "benign"},
        },
        "deny",
        "veredicto",
    ),
    (
        "severidad baja",
        {
            "agent": "containment",
            "tool": "revoke_sessions",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "severity": "low"},
        },
        "deny",
        "severidad",
    ),
    (
        "sospechoso pide aprobación",
        {
            "agent": "containment",
            "tool": "revoke_sessions",
            "args": {},
            "target": {"exists": True, "in_scope": True},
            "context": {**MAL, "verdict": "suspicious"},
        },
        "approval_required",
        "sospechoso",
    ),
    (
        "objetivo inexistente",
        {
            "agent": "containment",
            "tool": "isolate_host",
            "args": {},
            "target": {"exists": False, "in_scope": True},
            "context": MAL,
        },
        "deny",
        "inexistente",
    ),
    (
        "presupuesto agotado",
        {
            "agent": "investigation",
            "tool": "search_logs",
            "args": {},
            "target": {},
            "context": {**MAL, "tool_calls": 40},
        },
        "deny",
        "presupuesto",
    ),
    (
        "agente desconocido",
        {"agent": "otro", "tool": "search_logs", "args": {}, "target": {}, "context": MAL},
        "deny",
        "no permitida",
    ),
]


@pytest.mark.parametrize("name,payload,outcome,reason", CASES, ids=[c[0] for c in CASES])
def test_local_policy(settings, name, payload, outcome, reason):
    d = PolicyEngine(settings).decide_local(payload)
    assert d.outcome == outcome, d.reason
    assert reason in d.reason


def test_kill_switch(settings):
    engine = PolicyEngine(settings, disabled_agents={"containment"})
    d = engine.decide_local(CASES[3][1])
    assert d.outcome == "deny" and "kill switch" in d.reason


OPA = binary("opa")


@pytest.mark.integration
@pytest.mark.skipif(OPA is None, reason="opa no instalado")
@pytest.mark.parametrize("name,payload,outcome,reason", CASES, ids=[c[0] for c in CASES])
def test_parity_with_opa(settings, name, payload, outcome, reason):
    proc = subprocess.run(
        [OPA, "eval", "-d", str(ROOT / "policies"), "--stdin-input", "--format", "json", "data.soc.actions.decision"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
    )
    result = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    local = PolicyEngine(settings).decide_local(payload)
    assert (result["allow"], result["require_approval"], result["reason"]) == (
        local.allow,
        local.require_approval,
        local.reason,
    )
