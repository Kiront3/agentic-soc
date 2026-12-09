"""De punta a punta: API → NATS JetStream → consumidor → Temporal → agentes A2A → aprobación por la API.

Usa binarios reales de nats-server y del dev server de Temporal (se omite si no están instalados).
"""

import asyncio
import socket
import subprocess
import uuid

import httpx
import pytest
import pytest_asyncio
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from soc.api.app import create_app
from soc.common.auth import issue_dev_jwt
from soc.ingest.bus import AlertBus
from soc.ingest.consumer import AlertIngestor
from soc.workflows.activities import IncidentActivities
from soc.workflows.incident import IncidentWorkflow
from tests.conftest import binary, load_alert

NATS, TEMPORAL = binary("nats-server"), binary("temporal")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(NATS is None or TEMPORAL is None, reason="nats-server o temporal no instalados"),
    pytest.mark.asyncio(loop_scope="module"),
]
INGEST = {"X-Ingest-Token": "dev-ingest-token"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def nats_url(tmp_path_factory):
    port = free_port()
    store = tmp_path_factory.mktemp("jetstream")
    proc = subprocess.Popen(
        [NATS, "-js", "-a", "127.0.0.1", "-p", str(port), "-sd", str(store)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            import time

            time.sleep(0.1)
    yield f"nats://127.0.0.1:{port}"
    proc.terminate()
    proc.wait(timeout=10)


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def temporal_env():
    async with await WorkflowEnvironment.start_local(dev_server_existing_path=TEMPORAL) as e:
        yield e


@pytest_asyncio.fixture(loop_scope="module")
async def platform(settings, nats_url, temporal_env, make_stack):
    """Levanta bus, consumidor, worker y API contra NATS y Temporal reales."""
    s = settings.model_copy(
        update={
            "nats_url": nats_url,
            "temporal_task_queue": f"q-{uuid.uuid4().hex[:6]}",
            "nats_consumer": f"c-{uuid.uuid4().hex[:6]}",
            "approval_timeout_s": 600,
        }
    )
    stack = make_stack(s=s)
    bus = await AlertBus(s).connect()
    ingestor = AlertIngestor(s, bus, temporal_env.client)
    stop = asyncio.Event()
    consumer = asyncio.create_task(ingestor.run(stop))
    acts = IncidentActivities(s, stack.client)
    api = create_app(s, bus=bus, temporal=temporal_env.client)
    async with Worker(
        temporal_env.client, task_queue=s.temporal_task_queue, workflows=[IncidentWorkflow], activities=acts.all()
    ):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="http://api") as http:
            yield {"http": http, "settings": s, "bus": bus, "stack": stack, "temporal": temporal_env.client}
    stop.set()
    await consumer
    await bus.close()


def token(settings, sub: str, *roles: str) -> dict:
    return {"Authorization": f"Bearer {issue_dev_jwt(settings, sub, list(roles))}"}


async def wait_for(http, incident_id, headers, predicate, tries=150):
    for _ in range(tries):
        r = await http.get(f"/v1/incidents/{incident_id}", headers=headers)
        if r.status_code == 200 and predicate(r.json()):
            return r.json()
        await asyncio.sleep(0.1)
    raise AssertionError(f"timeout esperando incidente: {r.status_code} {r.text[:300]}")


def fresh(name: str) -> dict:
    return {**load_alert(name), "id": f"E2E-{uuid.uuid4().hex[:10]}"}


async def test_end_to_end_with_human_approval(platform, secops):
    http, s = platform["http"], platform["settings"]
    analyst, approver = token(s, "ana-analista", "soc_analyst"), token(s, "sup-maria", "soc_approver")

    r = await http.post("/v1/alerts", json=fresh("impossible-travel"), headers=INGEST)
    assert r.status_code == 202
    iid = r.json()["incident_id"]

    state = await wait_for(http, iid, analyst, lambda st: st.get("stage") == "awaiting_approval")
    assert state["triage"]["category"] == "credential_compromise"
    assert "ana.lopez" not in secops.store.disabled_users

    # Un analista sin rol de aprobador no puede decidir; sin token, tampoco.
    assert (
        await http.post(f"/v1/incidents/{iid}/decision", json={"approve": True}, headers=analyst)
    ).status_code == 403
    assert (await http.post(f"/v1/incidents/{iid}/decision", json={"approve": True})).status_code == 401
    # El cuerpo no puede suplantar al aprobador: el campo extra se ignora y manda el JWT.
    r = await http.post(f"/v1/incidents/{iid}/decision", json={"approve": True, "approver": "otro"}, headers=approver)
    assert r.status_code == 200

    final = await wait_for(http, iid, analyst, lambda st: st.get("stage") == "closed")
    assert final["outcome"] == "contained"
    done = next(a for a in final["plan"]["actions"] if a["intent"]["action"] == "disable_user")
    assert done["approved_by"] == "sup-maria" and "ana.lopez" in secops.store.disabled_users

    # Segunda decisión sobre un incidente cerrado: rechazada.
    r = await http.post(f"/v1/incidents/{iid}/decision", json={"approve": True}, headers=approver)
    assert r.status_code in (404, 409)
    listed = await http.get("/v1/incidents", headers=analyst)
    assert any(i["incident_id"] == iid for i in listed.json())


async def test_duplicate_alert_does_not_open_second_incident(platform):
    http, s = platform["http"], platform["settings"]
    alert = fresh("scanner-false-positive")
    first = (await http.post("/v1/alerts", json=alert, headers=INGEST)).json()
    second = (await http.post("/v1/alerts", json=alert, headers=INGEST)).json()
    assert first["incident_id"] == second["incident_id"]
    assert first["duplicate"] is False and second["duplicate"] is True
    final = await wait_for(
        http, first["incident_id"], token(s, "a", "soc_analyst"), lambda st: st.get("stage") == "closed"
    )
    assert final["outcome"] == "false_positive"


async def test_ingest_requires_token_and_valid_alert(platform):
    http = platform["http"]
    assert (await http.post("/v1/alerts", json=fresh("ssh-bruteforce"))).status_code == 401
    bad = {**fresh("ssh-bruteforce"), "entities": {"src_ip": "no-es-ip"}}
    assert (await http.post("/v1/alerts", json=bad, headers=INGEST)).status_code == 422
    extra = {**fresh("ssh-bruteforce"), "campo_inventado": 1}
    assert (await http.post("/v1/alerts", json=extra, headers=INGEST)).status_code == 422


async def test_malformed_message_goes_to_dlq(platform):
    bus, s = platform["bus"], platform["settings"]
    await bus.js.publish(f"{s.nats_subject_prefix}.siem", b"{esto no es json")
    sub = await bus.js.pull_subscribe(
        f"{s.nats_dlq_subject}.>", durable=f"dlq-{uuid.uuid4().hex[:6]}", stream=f"{s.nats_stream}_DLQ"
    )
    for _ in range(20):
        try:
            msgs = await sub.fetch(1, timeout=1)
            break
        except TimeoutError:
            continue
    else:
        raise AssertionError("el mensaje inválido no llegó a la DLQ")
    assert msgs[0].data == b"{esto no es json"
    assert "inválida" in msgs[0].headers["Soc-Dlq-Reason"]


async def test_reads_require_role(platform):
    http, s = platform["http"], platform["settings"]
    assert (await http.get("/v1/incidents")).status_code == 401
    assert (await http.get("/v1/incidents", headers=token(s, "x"))).status_code == 403
    assert (await http.get("/v1/incidents/no-valido", headers=token(s, "x", "soc_analyst"))).status_code == 400
