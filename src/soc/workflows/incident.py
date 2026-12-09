"""Workflow durable de un incidente (Temporal).

    alerta → triage → investigación → plan de contención (sandbox + OPA)
           → acciones automáticas → espera de aprobación humana (si hace falta) → cierre

El estado vive en el historial de Temporal: si el worker o un agente se caen a mitad de una
investigación larga, el workflow continúa donde iba sin repetir pasos ya completados. La espera
de aprobación puede durar horas sin ocupar recursos. Si nadie decide a tiempo, el incidente se
escala y las acciones pendientes expiran sin ejecutarse.

La decisión humana entra por un *update* con validador: la API solo lo invoca con la identidad
del JWT de alguien con rol `soc_approver`, y el workflow rechaza aprobadores no humanos.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from soc.models import (
        Alert,
        ApprovalDecision,
        ContainmentPlan,
        IncidentState,
        InvestigationResult,
        PlannedAction,
        TimelineEntry,
        TriageResult,
    )
    from soc.policy import NON_HUMAN_APPROVERS

AGENT_RETRY = RetryPolicy(
    initial_interval=timedelta(seconds=2),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(minutes=1),
    maximum_attempts=5,
)
NO_CONTAIN_VERDICTS = {"benign", "inconclusive"}


@workflow.defn(name="IncidentWorkflow")
class IncidentWorkflow:
    def __init__(self) -> None:
        self.state: IncidentState | None = None
        self.decision: ApprovalDecision | None = None

    # ------------------------------------------------------------------ consultas y decisiones
    @workflow.query(name="status")
    def status(self) -> dict[str, Any]:
        return self.state.model_dump(mode="json") if self.state else {}

    @workflow.update(name="decide")
    async def decide(self, decision: dict[str, Any]) -> dict[str, Any]:
        self.decision = ApprovalDecision(**decision)
        return {"accepted": True, "incident_id": self.state.incident_id if self.state else None}

    @decide.validator
    def _validate_decision(self, decision: dict[str, Any]) -> None:
        d = ApprovalDecision(**decision)
        if self.state is None or self.state.stage != "awaiting_approval":
            raise ValueError("el incidente no está esperando aprobación")
        if self.decision is not None:
            raise ValueError("ya hay una decisión registrada")
        if not d.approver or d.approver in NON_HUMAN_APPROVERS:
            raise ValueError("la aprobación debe venir de una persona autenticada")
        pending = {a.id for a in self._actions("pending_approval")}
        if d.action_ids and not set(d.action_ids) <= pending:
            raise ValueError("acciones desconocidas o no pendientes")

    # ------------------------------------------------------------------ utilidades
    def _log(self, stage: str, detail: str) -> None:
        if not (self.state is not None):
            raise RuntimeError("estado del workflow inconsistente")
        self.state.timeline.append(TimelineEntry(ts=workflow.now(), stage=stage, detail=detail[:500]))

    def _actions(self, *statuses: str) -> list[PlannedAction]:
        if not self.state or not self.state.plan:
            return []
        return [a for a in self.state.plan.actions if a.status in statuses]

    def _merge(self, updated: list[dict]) -> None:
        if not (self.state and self.state.plan):
            raise RuntimeError("estado del workflow inconsistente")
        by_id = {a["id"]: PlannedAction(**a) for a in updated}
        self.state.plan.actions = [by_id.get(a.id, a) for a in self.state.plan.actions]

    async def _agent(self, activity: str, payload: dict[str, Any], minutes: int = 5) -> dict[str, Any]:
        if not (self.state is not None):
            raise RuntimeError("estado del workflow inconsistente")
        return await workflow.execute_activity(
            activity,
            args=[self.state.incident_id, payload],
            start_to_close_timeout=timedelta(minutes=minutes),
            heartbeat_timeout=timedelta(seconds=60),
            retry_policy=AGENT_RETRY,
        )

    def _close(self, outcome: str) -> dict[str, Any]:
        if not (self.state is not None):
            raise RuntimeError("estado del workflow inconsistente")
        self.state.stage = "closed"
        self.state.outcome = outcome
        self._log("closed", outcome)
        return self.state.model_dump(mode="json")

    def _base(self) -> dict[str, Any]:
        if not (self.state and self.state.triage and self.state.investigation):
            raise RuntimeError("estado del workflow inconsistente")
        return {
            "alert": self.state.alert.model_dump(mode="json"),
            "triage": self.state.triage.model_dump(mode="json"),
            "investigation": self.state.investigation.model_dump(mode="json"),
        }

    # ------------------------------------------------------------------ flujo principal
    @workflow.run
    async def run(self, request: dict[str, Any]) -> dict[str, Any]:
        alert = Alert(**request["alert"])
        approval_timeout = timedelta(seconds=int(request.get("approval_timeout_s", 4 * 3600)))
        self.state = IncidentState(incident_id=workflow.info().workflow_id, alert=alert)
        self._log("received", f"{alert.source}:{alert.id} {alert.title}")

        # 1. Triage
        self.state.stage = "triage"
        self.state.triage = TriageResult(**await self._agent("triage", {"alert": alert.model_dump(mode="json")}))
        t = self.state.triage
        self._log("triage", f"{t.category} / {t.severity} / falso positivo={t.false_positive}")
        for note in t.guard_notes:
            self._log("triage", f"guarda: {note}")
        if t.false_positive:
            return self._close("false_positive")
        if t.severity.rank < 2:
            return self._close("no_action: severidad baja, queda registrado")

        # 2. Investigación (puede tardar; sobrevive caídas)
        self.state.stage = "investigation"
        inv = await self._agent(
            "investigate",
            {"alert": alert.model_dump(mode="json"), "triage": t.model_dump(mode="json")},
            minutes=30,
        )
        self.state.investigation = InvestigationResult(**inv["result"])
        v = self.state.investigation
        self._log("investigation", f"veredicto {v.verdict} ({v.confidence:.2f}); IOCs: {', '.join(v.iocs) or '-'}")
        if v.verdict in NO_CONTAIN_VERDICTS:
            return self._close(f"no_action: veredicto {v.verdict}")

        # 3. Plan de contención (script en sandbox + OPA por acción)
        self.state.stage = "containment_planning"
        plan = await self._agent("plan_containment", {**self._base(), "context": inv.get("context", {})})
        self.state.plan = ContainmentPlan(**plan)
        p = self.state.plan
        if p.rejected_reason:
            self._log("containment_planning", f"plan rechazado: {p.rejected_reason}")
            return self._close("escalated: plan de contención rechazado, requiere analista")
        summary = ", ".join(f"{a.intent.action}({a.intent.target})={a.status}" for a in p.actions)
        self._log("containment_planning", summary or "sin acciones")

        # 4. Acciones automáticas (bajo riesgo según la política)
        auto = self._actions("auto")
        if auto:
            self.state.stage = "containing"
            res = await self._agent(
                "execute_containment",
                {**self._base(), "actions": [a.model_dump(mode="json") for a in auto], "approval": None},
            )
            self._merge(res["actions"])
            self._log("containing", ", ".join(f"{a['intent']['action']}={a['status']}" for a in res["actions"]))

        # 5. Aprobación humana para lo irreversible o de alto impacto
        pending = self._actions("pending_approval")
        if pending:
            self.state.stage = "awaiting_approval"
            self._log("awaiting_approval", ", ".join(f"{a.id}:{a.intent.action}({a.intent.target})" for a in pending))
            try:
                await workflow.wait_condition(lambda: self.decision is not None, timeout=approval_timeout)
            except TimeoutError:
                for a in pending:
                    a.status = "expired"
                self._log("awaiting_approval", "sin decisión a tiempo: acciones expiradas")
                return self._close("escalated: aprobación no recibida a tiempo")
            d = self.decision
            if not (d is not None):
                raise RuntimeError("estado del workflow inconsistente")
            chosen = set(d.action_ids) if d.action_ids else {a.id for a in pending}
            approved = [a for a in pending if d.approve and a.id in chosen]
            for a in pending:
                if a not in approved:
                    a.status = "rejected"
            self._log(
                "awaiting_approval",
                f"{'aprobado' if d.approve else 'rechazado'} por {d.approver}: "
                f"{', '.join(a.id for a in approved) or 'ninguna'} {d.comment}",
            )
            if approved:
                for a in approved:
                    a.status = "approved"
                    a.approved_by = d.approver
                approval = {"approved_by": d.approver, "ref": f"apr-{workflow.uuid4().hex[:16]}"}
                self.state.stage = "containing"
                res = await self._agent(
                    "execute_containment",
                    {**self._base(), "actions": [a.model_dump(mode="json") for a in approved], "approval": approval},
                )
                self._merge(res["actions"])
                self._log("containing", ", ".join(f"{a['intent']['action']}={a['status']}" for a in res["actions"]))

        executed = self._actions("executed")
        failed = self._actions("failed", "denied", "rejected", "expired", "pending_approval")
        if executed and not failed:
            return self._close("contained")
        if executed:
            return self._close("partially_contained")
        return self._close("escalated: ninguna acción ejecutada")
