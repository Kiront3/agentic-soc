"""Workflow durable en un servidor Temporal real (dev server local) con los agentes A2A en memoria.

Cubre: flujo completo, aprobación humana por update, rechazo, expiración, falso positivo,
validación del aprobador y recuperación tras la caída de un agente a mitad de la investigación.
"""

import asyncio
import uuid

import pytest
import pytest_asyncio
from temporalio.client import WorkflowUpdateFailedError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from soc.models import Alert
from soc.workflows.activities import IncidentActivities
from soc.workflows.incident import IncidentWorkflow
from tests.conftest import binary, load_alert

TEMPORAL = binary("temporal")
pytestmark = [pytest.mark.integration, pytest.mark.skipif(TEMPORAL is None, reason="CLI de temporal no instalado")]
QUEUE = "soc-test"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def env():
    async with await WorkflowEnvironment.start_local(dev_server_existing_path=TEMPORAL) as e:
        yield e


async def start(env, name: str, timeout_s: int = 600, **patch):
    data = {**load_alert(name), "id": f"T-{uuid.uuid4().hex[:10]}", **patch}  # id único → incidente nuevo
    alert = Alert(**data)
    handle = await env.client.start_workflow(
        IncidentWorkflow.run,
        {"alert": alert.model_dump(mode="json"), "approval_timeout_s": timeout_s},
        id=alert.incident_id,
        task_queue=QUEUE,
    )
    return handle


async def wait_stage(handle, stage: str, tries: int = 100):
    for _ in range(tries):
        state = await handle.query("status")
        if state.get("stage") == stage:
            return state
        await asyncio.sleep(0.1)
    raise AssertionError(f"no llegó a {stage}: {state.get('stage')}")


def worker(env, stack, activities=None):
    acts = activities or IncidentActivities(stack.settings, stack.client)
    return Worker(env.client, task_queue=QUEUE, workflows=[IncidentWorkflow], activities=acts.all())


@pytest.mark.asyncio(loop_scope="module")
async def test_malware_contained_automatically(env, make_stack, secops):
    stack = make_stack()
    async with worker(env, stack):
        result = await (await start(env, "malware-beacon")).result()
    assert result["outcome"] == "contained"
    assert "198.51.100.23" in secops.store.blocked_ips and "lap-ana-01" in secops.store.isolated_hosts
    assert [e["stage"] for e in result["timeline"]][:3] == ["received", "triage", "investigation"]


@pytest.mark.asyncio(loop_scope="module")
async def test_false_positive_closes_without_investigation(env, make_stack):
    async with worker(env, make_stack()):
        result = await (await start(env, "scanner-false-positive")).result()
    assert result["outcome"] == "false_positive" and result["investigation"] is None


@pytest.mark.asyncio(loop_scope="module")
async def test_human_approval_gate(env, make_stack, secops):
    stack = make_stack()
    async with worker(env, stack):
        handle = await start(env, "impossible-travel")
        state = await wait_stage(handle, "awaiting_approval")
        pending = [a for a in state["plan"]["actions"] if a["status"] == "pending_approval"]
        assert [a["intent"]["action"] for a in pending] == ["disable_user"]
        assert "ana.lopez" not in secops.store.disabled_users  # lo irreversible espera a una persona
        assert "185.220.101.1" in secops.store.blocked_ips  # lo de bajo riesgo ya se ejecutó

        with pytest.raises(WorkflowUpdateFailedError):  # un agente no puede aprobar
            await handle.execute_update("decide", {"approver": "llm", "approve": True})
        with pytest.raises(WorkflowUpdateFailedError):  # ni aprobar acciones que no existen
            await handle.execute_update("decide", {"approver": "sup-maria", "approve": True, "action_ids": ["a99"]})

        await handle.execute_update("decide", {"approver": "sup-maria", "approve": True, "comment": "confirmado"})
        result = await handle.result()
    assert result["outcome"] == "contained"
    assert "ana.lopez" in secops.store.disabled_users
    done = next(a for a in result["plan"]["actions"] if a["intent"]["action"] == "disable_user")
    assert done["status"] == "executed" and done["approved_by"] == "sup-maria"
    assert done["result"]["approval_ref"].startswith("apr-")


@pytest.mark.asyncio(loop_scope="module")
async def test_human_rejection(env, make_stack, secops):
    async with worker(env, make_stack()):
        handle = await start(env, "impossible-travel")
        await wait_stage(handle, "awaiting_approval")
        await handle.execute_update("decide", {"approver": "sup-maria", "approve": False, "comment": "viaje real"})
        result = await handle.result()
    assert result["outcome"] == "partially_contained"
    assert "ana.lopez" not in secops.store.disabled_users
    with pytest.raises(Exception):  # noqa: B017 - el workflow ya terminó: no admite más decisiones
        await handle.execute_update("decide", {"approver": "sup-maria", "approve": True})


@pytest.mark.asyncio(loop_scope="module")
async def test_approval_timeout_expires_actions(env, make_stack, secops):
    async with worker(env, make_stack()):
        result = await (await start(env, "impossible-travel", timeout_s=1)).result()
    assert result["outcome"].startswith("escalated")
    assert any(a["status"] == "expired" for a in result["plan"]["actions"])
    assert "ana.lopez" not in secops.store.disabled_users


@pytest.mark.asyncio(loop_scope="module")
async def test_survives_agent_crash_without_repeating_work(env, make_stack, secops):
    """El agente de investigación falla dos veces; Temporal reintenta y el triage NO se repite."""
    stack = make_stack()
    calls = {"triage": 0, "investigate": 0}

    class Flaky(IncidentActivities):
        async def _call(self, url, skill, incident_id, payload):
            if skill in calls:
                calls[skill] += 1
            if skill == "investigate" and calls["investigate"] <= 2:
                raise ConnectionError("agente de investigación caído")
            return await super()._call(url, skill, incident_id, payload)

    async with worker(env, stack, Flaky(stack.settings, stack.client)):
        result = await (await start(env, "malware-beacon")).result()
    assert result["outcome"] == "contained"
    assert calls == {"triage": 1, "investigate": 3}


@pytest.mark.asyncio(loop_scope="module")
async def test_survives_worker_restart_during_approval(env, make_stack, secops):
    """El worker muere mientras se espera a la persona; otro worker retoma desde el historial."""
    stack = make_stack()
    async with worker(env, stack):
        handle = await start(env, "impossible-travel")
        await wait_stage(handle, "awaiting_approval")
    # sin workers: el incidente sigue vivo en Temporal
    async with worker(env, stack):
        state = await handle.query("status")
        assert state["stage"] == "awaiting_approval" and state["triage"]["category"] == "credential_compromise"
        await handle.execute_update("decide", {"approver": "sup-maria", "approve": True})
        result = await handle.result()
    assert result["outcome"] == "contained"


@pytest.mark.asyncio(loop_scope="module")
async def test_sandbox_rejection_escalates(env, make_stack, secops):
    from tests.test_redteam import HostileBrain

    brain = HostileBrain({"containment": {"script": "import os\nos.system('id')", "rationale": "x"}})
    async with worker(env, make_stack(brain=brain)):
        result = await (await start(env, "malware-beacon")).result()
    assert result["outcome"].startswith("escalated")
    assert secops.store.actions == {}
