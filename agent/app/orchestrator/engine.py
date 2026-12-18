"""Deterministic orchestrator engine: full baseline and fast delta runs."""

from __future__ import annotations

import time
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from agent.app.executors import TIER0_EXECUTORS, BusinessLogicExecutor
from agent.app.graph.models import (
    ApprovalRequest,
    CandidateHit,
    EndpointNode,
    parameterize_path,
    utc_now_iso,
)
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.planners.tier0_rules import Tier0RulePlanner, Tier0Task
from agent.app.planners.tier2_bizlogic import FlowMutationPlan, Tier2BizLogicPlanner
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import TargetUnhealthyError
from agent.app.safety.scope import ScopeViolationError
from agent.app.safety.vault import CredentialVault

from .policy import (
    AutonomyPolicyEngine,
    PolicyContext,
    PolicyDecision,
    detect_destructive_admin,
    detect_payment_mutation,
)


class OrchestratorResult(BaseModel):
    """Summary of a full or delta orchestrator run."""

    run_id: str
    mode: Literal["full", "delta"]
    tasks_planned: int = 0
    tasks_executed: int = 0
    tier2_plans: int = 0
    hits: list[CandidateHit] = Field(default_factory=list)
    policy_decisions: dict[str, int] = Field(default_factory=dict)
    approvals_created: list[str] = Field(default_factory=list)
    stopped_reason: str | None = None
    scope_violations: int = 0
    delta_routes: list[str] = Field(default_factory=list)
    elapsed_seconds: float = 0.0


class ApprovalDecisionResult(BaseModel):
    """Outcome of applying a human approve/reject decision to a paused action."""

    approval: ApprovalRequest
    executed: bool = False
    hits: list[CandidateHit] = Field(default_factory=list)
    reason: str = ""


class OrchestratorEngine:
    """Schedules and executes Tier 0 and Tier 2 tests under the autonomy policy."""

    def __init__(
        self,
        store: KnowledgeGraphStore,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        *,
        policy_engine: AutonomyPolicyEngine | None = None,
        tier0_planner: Tier0RulePlanner | None = None,
        tier2_planner: Tier2BizLogicPlanner | None = None,
        approve_payment_mutations: bool = False,
    ) -> None:
        self.store = store
        self.http_client = http_client
        self.vault = vault
        self.policy_engine = policy_engine or AutonomyPolicyEngine()
        self.tier0_planner = tier0_planner or Tier0RulePlanner()
        self.tier2_planner = tier2_planner or Tier2BizLogicPlanner(store)
        self.approve_payment_mutations = approve_payment_mutations

    # ------------------------------------------------------------------
    # Public run entrypoints
    # ------------------------------------------------------------------
    async def run_full(
        self,
        target_url: str,
        *,
        run_id: str | None = None,
    ) -> OrchestratorResult:
        return await self.run("full", target_url, run_id=run_id)

    async def run_delta(
        self,
        target_url: str,
        delta_routes: list[str],
        *,
        run_id: str | None = None,
    ) -> OrchestratorResult:
        return await self.run(
            "delta", target_url, delta_routes=delta_routes, run_id=run_id
        )

    async def run(
        self,
        mode: Literal["full", "delta"],
        target_url: str,
        *,
        delta_routes: list[str] | None = None,
        run_id: str | None = None,
    ) -> OrchestratorResult:
        started = time.perf_counter()
        run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
        delta_routes = list(delta_routes or [])
        all_endpoints = self.store.list_endpoints()

        tier0_tasks, tier2_plans = self._plan(mode, all_endpoints, delta_routes)
        result = OrchestratorResult(
            run_id=run_id,
            mode=mode,
            tasks_planned=len(tier0_tasks),
            tier2_plans=len(tier2_plans),
            delta_routes=delta_routes,
        )

        endpoint_map = {ep.id: ep for ep in all_endpoints}
        executors: dict[str, Any] = {
            name: cls(
                self.http_client,
                self.vault,
                self.store,
                target_url,
                run_id=run_id,
            )
            for name, cls in TIER0_EXECUTORS.items()
        }
        business_logic = BusinessLogicExecutor(
            self.http_client, self.vault, self.store, target_url, run_id=run_id
        )

        stop_now = False
        for task in tier0_tasks:
            if stop_now:
                break
            endpoint = endpoint_map.get(task.endpoint_id)
            ctx = self._task_context(task, endpoint)
            evaluation = self.policy_engine.evaluate_with_reason(ctx)
            self._record_decision(result, evaluation.decision)
            if evaluation.decision == PolicyDecision.STOP:
                result.stopped_reason = evaluation.reason
                stop_now = True
                continue
            if evaluation.decision == PolicyDecision.HAND_OVER:
                self._create_approval(
                    result,
                    run_id=run_id,
                    action_type=task.attack_type,
                    endpoint_id=task.endpoint_id,
                    description=evaluation.reason,
                    payload={
                        "kind": "tier0",
                        "executor_name": task.executor_name,
                        "attack_type": task.attack_type,
                        "rule_id": task.rule_id,
                        "path_template": task.path_template,
                        "method": task.method,
                        "params": task.params,
                        "confidence": task.confidence,
                    },
                )
                continue

            executor = executors.get(task.executor_name)
            if executor is None:
                continue
            result.tasks_executed += 1
            try:
                hits = await executor.execute(task)
            except ScopeViolationError as exc:
                result.scope_violations += 1
                result.stopped_reason = f"Scope violation: {exc}"
                stop_now = True
                continue
            except TargetUnhealthyError as exc:
                result.stopped_reason = f"Target unhealthy: {exc}"
                stop_now = True
                continue
            result.hits.extend(hits)

        for plan in tier2_plans:
            if stop_now:
                break
            endpoint = endpoint_map.get(plan.endpoint_id)
            ctx = self._plan_context(plan, endpoint)
            evaluation = self.policy_engine.evaluate_with_reason(ctx)
            self._record_decision(result, evaluation.decision)
            if evaluation.decision == PolicyDecision.STOP:
                result.stopped_reason = evaluation.reason
                stop_now = True
                continue
            if evaluation.decision == PolicyDecision.HAND_OVER:
                self._create_approval(
                    result,
                    run_id=run_id,
                    action_type=plan.mutation_type,
                    endpoint_id=plan.endpoint_id,
                    description=evaluation.reason,
                    payload={
                        "kind": "tier2",
                        "mutation_type": plan.mutation_type,
                        "flow_name": plan.flow_name,
                        "rule_id": plan.rule_id,
                        "path_template": plan.path_template,
                        "method": plan.method,
                        "invariants": plan.invariants,
                        "plan_payload": plan.payload,
                        "confidence": plan.confidence,
                    },
                )
                continue

            result.tasks_executed += 1
            try:
                hits = await business_logic.execute(plan)
            except ScopeViolationError as exc:
                result.scope_violations += 1
                result.stopped_reason = f"Scope violation: {exc}"
                stop_now = True
                continue
            except TargetUnhealthyError as exc:
                result.stopped_reason = f"Target unhealthy: {exc}"
                stop_now = True
                continue
            result.hits.extend(hits)

        result.elapsed_seconds = round(time.perf_counter() - started, 3)
        return result

    # ------------------------------------------------------------------
    # Planning
    # ------------------------------------------------------------------
    def _plan(
        self,
        mode: Literal["full", "delta"],
        endpoints: list[EndpointNode],
        delta_routes: list[str],
    ) -> tuple[list[Tier0Task], list[FlowMutationPlan]]:
        if mode == "delta":
            blast = set(self.store.get_blast_radius(delta_routes))
            delta_norm = {parameterize_path(r) for r in delta_routes} | set(delta_routes)
            scoped_endpoints = [
                ep
                for ep in endpoints
                if ep.id in blast or ep.path_template in delta_norm
            ]
            tier0_tasks = self.tier0_planner.plan_all(
                scoped_endpoints,
                delta_routes=delta_norm,
                blast_radius_routes=blast,
                only_delta=True,
            )
            all_tier2 = self.tier2_planner.plan(
                self.store.get_business_flows(), endpoints
            )
            tier2_plans = [
                plan
                for plan in all_tier2
                if plan.endpoint_id in blast
                or plan.path_template in delta_norm
                or parameterize_path(plan.path_template) in delta_norm
            ]
            return tier0_tasks, tier2_plans

        tier0_tasks = self.tier0_planner.plan_all(endpoints)
        tier2_plans = self.tier2_planner.plan(
            self.store.get_business_flows(), endpoints
        )
        return tier0_tasks, tier2_plans

    # ------------------------------------------------------------------
    # Policy helpers
    # ------------------------------------------------------------------
    def _task_context(
        self, task: Tier0Task, endpoint: EndpointNode | None
    ) -> PolicyContext:
        health_state = self.http_client.health_monitor.state.value
        return PolicyContext(
            endpoint_id=task.endpoint_id,
            method=task.method,
            path_template=task.path_template,
            attack_type=task.attack_type,
            business_domain=endpoint.business_domain if endpoint else "general",
            health_state=health_state,
            scope_error=False,
            confidence=task.confidence,
            is_payment_mutation=detect_payment_mutation(
                task.method, task.path_template, task.attack_type
            ),
            is_destructive_admin=detect_destructive_admin(
                task.method, task.path_template, task.attack_type
            ),
            is_high_severity=task.attack_type.lower() in {
                "bola",
                "bfla",
                "bopla",
            },
            flow_template_approved=self.approve_payment_mutations,
        )

    def _plan_context(
        self, plan: FlowMutationPlan, endpoint: EndpointNode | None
    ) -> PolicyContext:
        health_state = self.http_client.health_monitor.state.value
        return PolicyContext(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            attack_type=plan.mutation_type,
            business_domain=endpoint.business_domain if endpoint else "payment",
            health_state=health_state,
            scope_error=False,
            confidence=plan.confidence,
            is_payment_mutation=detect_payment_mutation(
                plan.method, plan.path_template, plan.mutation_type
            ),
            is_destructive_admin=detect_destructive_admin(
                plan.method, plan.path_template, plan.mutation_type
            ),
            is_high_severity=True,
            flow_template_approved=self.approve_payment_mutations,
        )

    @staticmethod
    def _record_decision(result: OrchestratorResult, decision: PolicyDecision) -> None:
        key = decision.value
        result.policy_decisions[key] = result.policy_decisions.get(key, 0) + 1

    def _create_approval(
        self,
        result: OrchestratorResult,
        *,
        run_id: str,
        action_type: str,
        endpoint_id: str,
        description: str,
        payload: dict[str, Any],
    ) -> None:
        for existing in self.store.list_approvals(status="PENDING"):
            if (
                existing.endpoint_id == endpoint_id
                and existing.action_type == action_type
            ):
                return
        approval = ApprovalRequest(
            approval_id=f"apr-{uuid.uuid4().hex[:10]}",
            run_id=run_id,
            action_type=action_type,
            endpoint_id=endpoint_id,
            description=description,
            planned_payload=payload,
            status="PENDING",
        )
        self.store.upsert_approval(approval)
        result.approvals_created.append(approval.approval_id)

    # ------------------------------------------------------------------
    # Human-in-the-Loop approval resume
    # ------------------------------------------------------------------
    async def decide_approval(
        self,
        approval_id: str,
        decision: str,
        target_url: str,
        *,
        reviewer: str = "human",
        run_id: str | None = None,
    ) -> ApprovalDecisionResult:
        """Approve or reject a paused action; an approved action executes immediately."""
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise KeyError(f"Unknown approval_id '{approval_id}'")
        if approval.status != "PENDING":
            return ApprovalDecisionResult(
                approval=approval,
                executed=False,
                reason=f"Approval already {approval.status}",
            )

        normalized = decision.strip().lower()
        if normalized in {"reject", "rejected"}:
            updated = approval.model_copy(
                update={
                    "status": "REJECTED",
                    "decided_by": reviewer,
                    "decided_at": utc_now_iso(),
                }
            )
            self.store.upsert_approval(updated)
            return ApprovalDecisionResult(
                approval=updated, executed=False, reason="Rejected by reviewer"
            )
        if normalized not in {"approve", "approved"}:
            raise ValueError("decision must be 'approve' or 'reject'")

        updated = approval.model_copy(
            update={
                "status": "APPROVED",
                "decided_by": reviewer,
                "decided_at": utc_now_iso(),
            }
        )
        self.store.upsert_approval(updated)
        resume_run_id = run_id or f"{approval.run_id}-resume"
        hits = await self._execute_approved(updated, target_url, run_id=resume_run_id)
        return ApprovalDecisionResult(
            approval=updated,
            executed=True,
            hits=hits,
            reason="Approved and executed",
        )

    async def resume_approved(
        self,
        approval_id: str,
        target_url: str,
        *,
        reviewer: str = "human",
        run_id: str | None = None,
    ) -> ApprovalDecisionResult:
        """Approve a PENDING approval and resume its planned action."""
        return await self.decide_approval(
            approval_id,
            "approve",
            target_url,
            reviewer=reviewer,
            run_id=run_id,
        )

    async def _execute_approved(
        self,
        approval: ApprovalRequest,
        target_url: str,
        *,
        run_id: str,
    ) -> list[CandidateHit]:
        payload = approval.planned_payload or {}
        kind = str(payload.get("kind") or "").lower()
        method = str(payload.get("method") or ("POST" if kind == "tier2" else "GET"))
        path_template = str(
            payload.get("path_template") or approval.endpoint_id.split(":", 1)[-1]
        )
        mutation_types = {
            "FARE_TAMPER",
            "NEGATIVE_QTY",
            "SKIP_PAYMENT",
            "DOUBLE_REFUND",
            "COUPON_REUSE",
        }
        raw_mutation = str(
            payload.get("mutation_type") or approval.action_type or "FARE_TAMPER"
        ).upper()
        if raw_mutation not in mutation_types:
            raw_mutation = "FARE_TAMPER"

        if kind == "tier2" or approval.action_type.upper() in mutation_types:
            plan = FlowMutationPlan(
                flow_name=str(payload.get("flow_name") or "approved_flow"),
                mutation_type=raw_mutation,
                endpoint_id=approval.endpoint_id,
                method=method,
                path_template=path_template,
                rule_id=str(payload.get("rule_id") or "TIER2-APPROVED"),
                invariants=list(payload.get("invariants") or []),
                payload=dict(payload.get("plan_payload") or {}),
                confidence=float(payload.get("confidence", 0.85)),
            )
            executor = BusinessLogicExecutor(
                self.http_client, self.vault, self.store, target_url, run_id=run_id
            )
            return await executor.execute(plan)

        task = Tier0Task(
            endpoint_id=approval.endpoint_id,
            method=method,
            path_template=path_template,
            executor_name=str(payload.get("executor_name") or "access_control"),
            attack_type=str(payload.get("attack_type") or approval.action_type),
            rule_id=str(payload.get("rule_id") or "TIER0-APPROVED"),
            params=dict(payload.get("params") or {}),
            confidence=float(payload.get("confidence", 0.9)),
        )
        executor_cls = TIER0_EXECUTORS.get(task.executor_name)
        if executor_cls is None:
            return []
        executor = executor_cls(
            self.http_client, self.vault, self.store, target_url, run_id=run_id
        )
        return await executor.execute(task)
