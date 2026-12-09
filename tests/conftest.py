import json
import logging
import shutil
from pathlib import Path

import httpx
import pytest

from soc.a2a_kit import A2AAgentClient
from soc.agents import containment, investigation, triage
from soc.common.config import Settings
from soc.llm import MockBrain
from soc.mcp_secops.server import create_server as create_secops
from soc.policy import PolicyEngine
from soc.sandbox.runner import LocalSandbox
from soc.tools import MCPToolbox

logging.getLogger("mcp").setLevel(logging.WARNING)
ROOT = Path(__file__).resolve().parent.parent
ALERTS = ROOT / "data" / "alerts"

TRIAGE_URL = "http://triage.test"
INVESTIGATION_URL = "http://investigation.test"
CONTAINMENT_URL = "http://containment.test"


def load_alert(name: str) -> dict:
    return json.loads((ALERTS / f"{name}.json").read_text(encoding="utf-8"))


def binary(name: str) -> str | None:
    return shutil.which(name) or (str(Path.home() / "bin" / name) if (Path.home() / "bin" / name).exists() else None)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        llm_provider="mock",
        policy_engine="local",
        sandbox_mode="local",
        secops_seed_path=str(ROOT / "data" / "secops_seed.json"),
        triage_url=TRIAGE_URL,
        investigation_url=INVESTIGATION_URL,
        containment_url=CONTAINMENT_URL,
    )


@pytest.fixture
def secops(settings):
    return create_secops(settings, authenticated=False)


@pytest.fixture
def toolbox(secops) -> MCPToolbox:
    return MCPToolbox({"secops": secops})


class Stack:
    """Los tres agentes A2A en memoria (ASGI), con el mismo MCP y un cerebro configurable."""

    def __init__(self, settings: Settings, toolbox: MCPToolbox, secops, brain=None, policy=None):
        brain = brain or MockBrain()
        policy = policy or PolicyEngine(settings)
        self.settings = settings
        self.secops = secops
        self.apps = {
            TRIAGE_URL: triage.create_app(settings, toolbox, brain, policy),
            INVESTIGATION_URL: investigation.create_app(settings, toolbox, brain, policy),
            CONTAINMENT_URL: containment.create_app(settings, toolbox, brain, policy, LocalSandbox(settings)),
        }
        self.client = A2AAgentClient(
            settings, transports={url: httpx.ASGITransport(app=a) for url, a in self.apps.items()}
        )


@pytest.fixture
def make_stack(settings, toolbox, secops):
    def _make(brain=None, policy=None, s=None):
        return Stack(s or settings, toolbox, secops, brain, policy)

    return _make
