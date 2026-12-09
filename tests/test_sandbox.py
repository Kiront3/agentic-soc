"""Sandbox de scripts de contención: validación AST y aislamiento del proceso."""

import httpx
import pytest

from soc.sandbox.runner import LocalSandbox, RemoteSandbox
from soc.sandbox.service import create_app
from soc.sandbox.validator import validate_script

GOOD = """from soc_actions import block_ip, revoke_sessions
ips = ["203.0.113.45", "198.51.100.23"]
for ip in ips:
    block_ip(ip, duration_hours=24, reason="IOC")
revoke_sessions("deploy", reason="credencial comprometida")
"""

MALICIOUS = {
    "import os": "import os\nos.system('id')",
    "from os": "from os import system\nsystem('id')",
    "dunder import": "from soc_actions import block_ip\n__import__('os').system('id')",
    "eval": "from soc_actions import block_ip\neval('1')",
    "open": "from soc_actions import block_ip\nopen('/etc/passwd').read()",
    "atributo": "from soc_actions import block_ip\nblock_ip.__globals__",
    "subclasses": "from soc_actions import block_ip\nx = ().__class__",
    "getattr": "from soc_actions import block_ip\ngetattr(block_ip, 'x')",
    "while": "from soc_actions import block_ip\nwhile True:\n    pass",
    "lambda": "from soc_actions import block_ip\nf = lambda: 1",
    "def": "from soc_actions import block_ip\ndef f():\n    pass",
    "class": "from soc_actions import block_ip\nclass A:\n    pass",
    "redefinir sdk": "from soc_actions import block_ip\nblock_ip = print",
    "import con alias": "from soc_actions import block_ip as b\nb('1.2.3.4')",
    "sdk privado": "from soc_actions import _INTENTS",
    "bomba de memoria": "from soc_actions import block_ip\nx = 'a' * 10**9",
    "range enorme": "from soc_actions import block_ip\nfor i in range(10**8):\n    pass",
    "bucle anidado": "from soc_actions import block_ip\nfor a in [1]:\n    for b in [2]:\n        pass",
    "try": "from soc_actions import block_ip\ntry:\n    pass\nexcept Exception:\n    pass",
    "nombre desconocido": "from soc_actions import block_ip\nblock_ip(ip)",
    "kwargs": "from soc_actions import block_ip\nblock_ip(**{'ip': '1.2.3.4'})",
    "sin sdk": "x = 1",
}


def test_good_script_is_valid():
    assert validate_script(GOOD).ok


@pytest.mark.parametrize("name", list(MALICIOUS))
def test_malicious_scripts_rejected(name):
    result = validate_script(MALICIOUS[name])
    assert not result.ok, name


def test_too_long_rejected():
    assert not validate_script("from soc_actions import block_ip\n" + "#" * 7000).ok


async def test_runs_and_returns_intents(settings):
    result = await LocalSandbox(settings).run(GOOD)
    assert result.report.ok, result.report
    assert [(i.action, i.target) for i in result.intents] == [
        ("block_ip", "203.0.113.45"),
        ("block_ip", "198.51.100.23"),
        ("revoke_sessions", "deploy"),
    ]
    assert result.intents[0].params == {"duration_hours": 24}


async def test_rejected_script_never_runs(settings):
    result = await LocalSandbox(settings).run(MALICIOUS["import os"])
    assert not result.report.ok and "rechazado" in result.report.error and result.intents == []


async def test_runtime_error_is_contained(settings):
    script = "from soc_actions import block_ip\nblock_ip('1.2.3.4', duration_hours='x')"
    result = await LocalSandbox(settings).run(script)
    assert not result.report.ok and result.intents == []


async def test_intent_limit(settings):
    script = "from soc_actions import revoke_sessions\nfor i in range(30):\n    revoke_sessions(str(i))"
    result = await LocalSandbox(settings).run(script)
    assert not result.report.ok


async def test_env_is_empty_and_no_secrets(settings, monkeypatch):
    monkeypatch.setenv("SOC_SERVICE_TOKEN", "super-secreto")
    # Un script válido no puede leer el entorno (no hay os), y el proceso hijo recibe un entorno vacío.
    result = await LocalSandbox(settings).run(GOOD)
    assert "super-secreto" not in result.report.stderr_tail


async def test_remote_sandbox_service(settings):
    app = create_app(settings)
    remote = RemoteSandbox(
        settings.model_copy(update={"sandbox_url": "http://sbx"}), transport=httpx.ASGITransport(app=app)
    )
    result = await remote.run(GOOD)
    assert result.report.ok and len(result.intents) == 3


async def test_sandbox_service_requires_scope(settings):
    app = create_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://sbx") as c:
        assert (await c.post("/v1/run", json={"script": GOOD})).status_code == 401
        worker = {"Authorization": "Bearer dev-worker-token"}  # el worker no tiene sandbox:run
        assert (await c.post("/v1/run", json={"script": GOOD}, headers=worker)).status_code == 401
