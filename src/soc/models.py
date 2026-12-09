"""Modelos de dominio compartidos por la cola, el workflow, los agentes y la API."""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    @classmethod
    def max(cls, *values: Severity) -> Severity:
        return max(values, key=lambda s: s.rank)


class Category(StrEnum):
    brute_force = "brute_force"
    credential_compromise = "credential_compromise"
    malware = "malware"
    phishing = "phishing"
    data_exfiltration = "data_exfiltration"
    recon = "recon"
    policy_violation = "policy_violation"
    other = "other"


class Entities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_ip: str | None = None
    dst_ip: str | None = None
    user: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._@-]{1,64}$")
    host: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v is not None:
            ipaddress.ip_address(v)
        return v


class Alert(BaseModel):
    """Alerta normalizada tal como llega a la cola. Todo el texto libre es DATO no confiable."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,80}$")
    source: str = Field(pattern=r"^[a-z0-9_-]{1,32}$", description="siem, edr, idp, waf...")
    rule_id: str = Field(max_length=80)
    title: str = Field(max_length=300)
    description: str = Field(default="", max_length=4000)
    severity: Severity = Severity.medium
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    entities: Entities = Field(default_factory=Entities)
    raw: dict[str, Any] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.source}:{self.id}".encode()).hexdigest()[:24]

    @property
    def incident_id(self) -> str:
        return f"inc-{self.fingerprint}"


class TriageResult(BaseModel):
    category: Category
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    false_positive: bool
    rationale: str = Field(max_length=2000)
    injection_detected: bool = False
    guard_notes: list[str] = Field(default_factory=list)


class Evidence(BaseModel):
    source: str
    finding: str


class InvestigationResult(BaseModel):
    verdict: Literal["malicious", "suspicious", "benign", "inconclusive"]
    confidence: float = Field(ge=0, le=1)
    summary: str = Field(max_length=4000)
    evidence: list[Evidence] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    guard_notes: list[str] = Field(default_factory=list)


ActionName = Literal["block_ip", "disable_user", "isolate_host", "revoke_sessions"]


class ActionIntent(BaseModel):
    """Lo que el script de contención DECLARA que quiere hacer. Nunca se ejecuta tal cual."""

    model_config = ConfigDict(extra="forbid")

    action: ActionName
    target: str = Field(max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=500)


class PolicyDecision(BaseModel):
    allow: bool
    require_approval: bool
    reason: str

    @property
    def outcome(self) -> str:
        if not self.allow:
            return "deny"
        return "approval_required" if self.require_approval else "allow"


ActionStatus = Literal["auto", "pending_approval", "denied", "approved", "rejected", "executed", "failed", "expired"]


class PlannedAction(BaseModel):
    id: str
    intent: ActionIntent
    decision: PolicyDecision
    target_context: dict[str, Any] = Field(default_factory=dict)
    status: ActionStatus
    approved_by: str | None = None
    result: dict[str, Any] | None = None


class SandboxReport(BaseModel):
    ok: bool
    exit_code: int | None = None
    duration_ms: int = 0
    error: str | None = None
    stderr_tail: str = ""


class ContainmentPlan(BaseModel):
    script: str
    script_sha256: str
    sandbox: SandboxReport
    actions: list[PlannedAction] = Field(default_factory=list)
    rejected_reason: str | None = None


class ApprovalDecision(BaseModel):
    """Decisión humana. `approver` lo fija la API a partir del JWT, nunca el cliente ni el LLM."""

    approver: str
    approve: bool
    action_ids: list[str] = Field(default_factory=list, description="vacío = todas las pendientes")
    comment: str = Field(default="", max_length=1000)


class TimelineEntry(BaseModel):
    ts: datetime
    stage: str
    detail: str


Stage = Literal[
    "received",
    "triage",
    "investigation",
    "containment_planning",
    "containing",
    "awaiting_approval",
    "closed",
]


class IncidentState(BaseModel):
    incident_id: str
    alert: Alert
    stage: Stage = "received"
    outcome: str | None = None
    triage: TriageResult | None = None
    investigation: InvestigationResult | None = None
    plan: ContainmentPlan | None = None
    timeline: list[TimelineEntry] = Field(default_factory=list)
