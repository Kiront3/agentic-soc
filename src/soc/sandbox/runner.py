"""Ejecución aislada de scripts de contención.

Capas (de fuera hacia dentro):
1. Validación AST (`validator.py`): solo el SDK `soc_actions` y construcciones simples.
2. Proceso aislado: intérprete con `-I -S -B`, entorno vacío, directorio temporal propio,
   límites de CPU, memoria, archivos y descriptores, grupo de procesos propio y timeout duro.
3. Contenedor del servicio sandbox (compose/Kubernetes): sin red de salida, sistema de archivos
   de solo lectura, sin capabilities, usuario sin privilegios y, en Kubernetes, gVisor opcional.

La salida del script NO son efectos: son intenciones JSON que después decide OPA y, si hace
falta, una persona. Aunque un script escapara de las capas 1 y 2, no tiene credenciales ni red.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

import httpx
from pydantic import ValidationError

from soc.common.config import Settings
from soc.models import ActionIntent, SandboxReport
from soc.sandbox.validator import validate_script

SDK_PATH = Path(__file__).parent / "sdk" / "soc_actions.py"
MARKER = "@@SOC_INTENTS@@"
MAX_OUTPUT = 64 * 1024

# Arranque mínimo: -I ignora PYTHONPATH y el directorio del script, así que el SDK se añade a mano.
_BOOT = (
    "import sys, runpy\nd = sys.argv[1]\nsys.path.insert(0, d)\nrunpy.run_path(d + '/plan.py', run_name='__main__')\n"
)


def _limits(timeout_s: float, memory_mb: int):  # pragma: no cover - se ejecuta en el proceso hijo
    def apply() -> None:
        import resource

        cpu = max(1, int(timeout_s) + 1)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        mem = memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


class SandboxResult:
    def __init__(self, report: SandboxReport, intents: list[ActionIntent]):
        self.report = report
        self.intents = intents

    def model_dump(self) -> dict:
        return {"report": self.report.model_dump(), "intents": [i.model_dump() for i in self.intents]}


def parse_output(stdout: str, max_intents: int) -> list[ActionIntent]:
    idx = stdout.rfind(MARKER)
    if idx < 0:
        raise ValueError("el script no produjo intenciones")
    raw = json.loads(stdout[idx + len(MARKER) :].strip().splitlines()[0])
    if not isinstance(raw, list) or len(raw) > max_intents:
        raise ValueError("formato o número de intenciones inválido")
    return [ActionIntent(**item) for item in raw]


class LocalSandbox:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def run(self, script: str) -> SandboxResult:
        s = self.settings
        verdict = validate_script(script, s.sandbox_max_script_chars)
        if not verdict.ok:
            return SandboxResult(SandboxReport(ok=False, error=f"script rechazado: {verdict.reason}"), [])
        workdir = tempfile.mkdtemp(prefix="soc-sbx-")
        start = time.monotonic()
        try:
            shutil.copy(SDK_PATH, Path(workdir) / "soc_actions.py")
            (Path(workdir) / "plan.py").write_text(script, encoding="utf-8")
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _BOOT,
                workdir,
                cwd=workdir,
                env={"PYTHONHASHSEED": "0", "LANG": "C.UTF-8"},
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                preexec_fn=_limits(s.sandbox_timeout_s, s.sandbox_memory_mb),  # noqa: PLW1509
                start_new_session=True,
            )
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout=s.sandbox_timeout_s)
            except TimeoutError:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await proc.wait()
                ms = int((time.monotonic() - start) * 1000)
                return SandboxResult(SandboxReport(ok=False, error="timeout", duration_ms=ms), [])
            ms = int((time.monotonic() - start) * 1000)
            stdout = out[:MAX_OUTPUT].decode("utf-8", "replace")
            stderr_tail = err[-2000:].decode("utf-8", "replace")
            if proc.returncode != 0:
                return SandboxResult(
                    SandboxReport(
                        ok=False,
                        exit_code=proc.returncode,
                        duration_ms=ms,
                        error="el script falló",
                        stderr_tail=stderr_tail,
                    ),
                    [],
                )
            try:
                intents = parse_output(stdout, s.sandbox_max_intents)
            except (ValueError, ValidationError, json.JSONDecodeError) as exc:
                return SandboxResult(
                    SandboxReport(
                        ok=False, exit_code=0, duration_ms=ms, error=f"salida inválida: {type(exc).__name__}"
                    ),
                    [],
                )
            return SandboxResult(SandboxReport(ok=True, exit_code=0, duration_ms=ms, stderr_tail=stderr_tail), intents)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


class RemoteSandbox:
    """Cliente del servicio sandbox dedicado (sin red de salida). Vuelve a validar la respuesta."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self.transport = transport

    async def run(self, script: str) -> SandboxResult:
        s = self.settings
        headers = {"Authorization": f"Bearer {s.agent_service_token.get_secret_value()}"}
        try:
            async with httpx.AsyncClient(timeout=s.sandbox_timeout_s + 5, transport=self.transport) as client:
                r = await client.post(f"{s.sandbox_url}/v1/run", json={"script": script}, headers=headers)
                r.raise_for_status()
                body = r.json()
            report = SandboxReport(**body["report"])
            intents = [ActionIntent(**i) for i in body.get("intents", [])][: s.sandbox_max_intents]
            return SandboxResult(report, intents if report.ok else [])
        except (httpx.HTTPError, KeyError, ValidationError) as exc:
            return SandboxResult(SandboxReport(ok=False, error=f"sandbox no disponible: {type(exc).__name__}"), [])


def build_sandbox(settings: Settings) -> LocalSandbox | RemoteSandbox:
    return RemoteSandbox(settings) if settings.sandbox_mode == "remote" else LocalSandbox(settings)
