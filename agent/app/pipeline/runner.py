"""ScanPipeline: Orchestrator -> Verifier -> Triage -> Reporter, plus HITL resume."""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import (
    ApprovalRequest,
    CandidateHit,
    DeployRun,
    VerifiedFinding,
    utc_now_iso,
)
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.orchestrator import OrchestratorEngine
from agent.app.pipeline.reporter import Reporter
from agent.app.pipeline.triage import BusinessTriageEngine
from agent.app.pipeline.verifier import PoCVerifier
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.vault import CredentialVault


class PipelineResult(BaseModel):
    """Summary of a verified and triaged scan run."""

    run_id: str
    mode: str
    raw_hits: int = 0
    verified_hits: int = 0
    dropped_hits: int = 0
    findings: list[VerifiedFinding] = Field(default_factory=list)
    approvals_created: list[str] = Field(default_factory=list)
    scope_violations: int = 0
    policy_decisions: dict[str, int] = Field(default_factory=dict)
    stopped_reason: str | None = None
    elapsed_seconds: float = 0.0


class ApprovalPipelineResult(BaseModel):
    """Outcome of approving or rejecting a paused action through the pipeline."""

    approval: ApprovalRequest
    executed: bool = False
    hits: list[CandidateHit] = Field(default_factory=list)
    findings: list[VerifiedFinding] = Field(default_factory=list)
    reason: str = ""


class ScanPipeline:
    """Wires the orchestrator, PoC verifier, triage engine, and reporter together."""

    def __init__(
        self,
        store: KnowledgeGraphStore,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        target_url: str,
        *,
        run_id: str = "pipeline",
        approve_payment_mutations: bool = False,
        tier2_planner: Any = None,
    ) -> None:
        self.store = store
        self.http_client = http_client
        self.vault = vault
        self.target_url = target_url.rstrip("/")
        self.run_id = run_id
        self.verifier = PoCVerifier(
            http_client, vault, store, self.target_url, run_id=run_id
        )
        self.triage = BusinessTriageEngine(store)
        self.reporter = Reporter()
        self.engine = OrchestratorEngine(
            store,
            http_client,
            vault,
            tier2_planner=tier2_planner,
            approve_payment_mutations=approve_payment_mutations,
        )

    async def run_full(
        self, *, deploy_id: str | None = None, trigger_type: str = "baseline"
    ) -> PipelineResult:
        return await self._run(
            "full", [], deploy_id=deploy_id, trigger_type=trigger_type
        )

    async def run_delta(
        self,
        delta_routes: list[str],
        *,
        deploy_id: str | None = None,
        trigger_type: str = "webhook",
    ) -> PipelineResult:
        return await self._run(
            "delta", delta_routes, deploy_id=deploy_id, trigger_type=trigger_type
        )

    async def _run(
        self,
        mode: str,
        delta_routes: list[str],
        *,
        deploy_id: str | None,
        trigger_type: str,
    ) -> PipelineResult:
        started = time.perf_counter()
        run = DeployRun(
            run_id=self.run_id,
            deploy_id=deploy_id,
            trigger_type=trigger_type,  # type: ignore[arg-type]
            status="RUNNING",
        )
        self.store.upsert_deploy_run(run)

        if mode == "delta":
            engine_result = await self.engine.run_delta(
                self.target_url, delta_routes, run_id=self.run_id
            )
        else:
            engine_result = await self.engine.run_full(
                self.target_url, run_id=self.run_id
            )

        verified_hits: list[CandidateHit] = []
        proofs: dict[str, dict[str, Any]] = {}
        dropped = 0
        for hit in engine_result.hits:
            verification = await self.verifier.verify(hit)
            if verification.verified and verification.hit is not None:
                verified_hits.append(verification.hit)
                proofs[verification.hit.hit_id] = verification.proof
            else:
                dropped += 1

        triage_result = self.triage.triage(
            verified_hits, proofs_by_hit_id=proofs, deploy_id=deploy_id
        )
        elapsed = round(time.perf_counter() - started, 3)
        tokens = (
            int(getattr(self.engine.tier2_planner, "tokens_used", 0) or 0)
            + int(getattr(getattr(self.engine.tier0_planner, "llm_gateway", None), "tokens_used", 0) or 0)
            + int(getattr(getattr(self.engine.policy_engine, "llm_gateway", None), "tokens_used", 0) or 0)
        )
        if engine_result.approvals_created:
            run_status = "PAUSED_APPROVAL"
        elif engine_result.stopped_reason:
            run_status = "STOPPED_SAFETY"
        else:
            run_status = "COMPLETED"
        first_verified = (
            triage_result.findings[0].verified_at
            if triage_result.findings
            else None
        )
        run = run.model_copy(
            update={
                "first_verified_at": first_verified,
                "finished_at": utc_now_iso(),
                "raw_hits_count": len(engine_result.hits),
                "verified_count": len(triage_result.findings),
                "scope_violations": engine_result.scope_violations,
                "llm_tokens_used": tokens,
                "status": run_status,
            }
        )
        self.store.upsert_deploy_run(run)

        return PipelineResult(
            run_id=self.run_id,
            mode=mode,
            raw_hits=len(engine_result.hits),
            verified_hits=len(verified_hits),
            dropped_hits=dropped,
            findings=triage_result.findings,
            approvals_created=list(engine_result.approvals_created),
            scope_violations=engine_result.scope_violations,
            policy_decisions=dict(engine_result.policy_decisions),
            stopped_reason=engine_result.stopped_reason,
            elapsed_seconds=elapsed,
        )

    async def decide_approval(
        self,
        approval_id: str,
        decision: str,
        *,
        reviewer: str = "human",
    ) -> ApprovalPipelineResult:
        """Approve/reject a pending action, verify any resulting hits, and persist findings."""
        decision_result = await self.engine.decide_approval(
            approval_id,
            decision,
            self.target_url,
            reviewer=reviewer,
            run_id=f"{self.run_id}-resume",
        )
        findings: list[VerifiedFinding] = []
        if decision_result.executed and decision_result.hits:
            verified_hits: list[CandidateHit] = []
            proofs: dict[str, dict[str, Any]] = {}
            for hit in decision_result.hits:
                verification = await self.verifier.verify(hit)
                if verification.verified and verification.hit is not None:
                    verified_hits.append(verification.hit)
                    proofs[verification.hit.hit_id] = verification.proof
            if verified_hits:
                triage_result = self.triage.triage(
                    verified_hits, proofs_by_hit_id=proofs
                )
                findings = triage_result.findings
        return ApprovalPipelineResult(
            approval=decision_result.approval,
            executed=decision_result.executed,
            hits=decision_result.hits,
            findings=findings,
            reason=decision_result.reason,
        )
