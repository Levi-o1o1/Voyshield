"""AutoRetestRunner: replays OPEN findings after deploys and closes patched bugs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import (
    CandidateHit,
    VerifiedFinding,
    parameterize_path,
    utc_now_iso,
)
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.pipeline.verifier import PoCVerifier
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.vault import CredentialVault


class RetestOutcome(BaseModel):
    """Result of retesting a single finding."""

    finding_id: str
    previous_status: str
    new_status: str
    outcome: str  # VERIFIED_FIXED | STILL_OPEN | REOPENED | SKIPPED
    verified: bool
    reason: str = ""
    retested_at: str
    finding: VerifiedFinding | None = None


class RetestReport(BaseModel):
    """Aggregate summary of an auto-retest batch."""

    total_checked: int = 0
    verified_fixed: int = 0
    still_open: int = 0
    reopened: int = 0
    skipped: int = 0
    outcomes: list[RetestOutcome] = Field(default_factory=list)


def _candidate_from_finding(finding: VerifiedFinding) -> CandidateHit:
    proof = finding.proof if isinstance(finding.proof, dict) else {}
    replay = proof.get("replay") if isinstance(proof.get("replay"), dict) else {}
    rule_id = str(replay.get("rule_id") or proof.get("rule_id") or "")
    evidence = replay.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    method = str(replay.get("method") or finding.method).upper()
    path_template = str(
        replay.get("path_template")
        or parameterize_path(finding.endpoint_id.split(":", 1)[-1])
    )
    return CandidateHit(
        hit_id=f"retest-{finding.finding_id}",
        endpoint_id=str(replay.get("endpoint_id") or finding.endpoint_id),
        method=method,
        path_template=path_template,
        vuln_class=str(replay.get("vuln_class") or finding.vuln_class),
        root_param=str(replay.get("root_param") or finding.root_param),
        rule_id=rule_id,
        confidence=float(replay.get("confidence", finding.confidence)),
        evidence=evidence,
    )


class AutoRetestRunner:
    """Re-runs stored PoC replays to transition fixed findings OPEN -> VERIFIED_FIXED."""

    def __init__(
        self,
        store: KnowledgeGraphStore,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        target_url: str,
        *,
        verifier: PoCVerifier | None = None,
        run_id: str = "retest",
    ) -> None:
        self.store = store
        self.http_client = http_client
        self.vault = vault
        self.target_url = target_url.rstrip("/")
        self.run_id = run_id
        self.verifier = verifier or PoCVerifier(
            http_client, vault, store, self.target_url, run_id=run_id
        )

    async def retest_finding(
        self, finding_id: str, *, run_id: str | None = None
    ) -> RetestOutcome:
        """Replay one finding and update its lifecycle status."""
        _ = run_id
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError(f"Unknown finding_id '{finding_id}'")

        candidate = _candidate_from_finding(finding)
        now = utc_now_iso()
        if not candidate.rule_id:
            return RetestOutcome(
                finding_id=finding_id,
                previous_status=finding.status,
                new_status=finding.status,
                outcome="SKIPPED",
                verified=False,
                reason="Finding has no stored replay recipe",
                retested_at=now,
                finding=finding,
            )

        verification = await self.verifier.verify(candidate)
        if verification.inconclusive:
            return RetestOutcome(
                finding_id=finding_id,
                previous_status=finding.status,
                new_status=finding.status,
                outcome="SKIPPED",
                verified=False,
                reason=verification.reason,
                retested_at=now,
                finding=finding,
            )

        if verification.verified:
            proof = dict(finding.proof or {})
            if verification.proof:
                proof.update(verification.proof)
            updated = finding.model_copy(
                update={
                    "status": "OPEN",
                    "retested_at": now,
                    "proof": proof,
                }
            )
            self.store.upsert_finding(updated)
            outcome = "REOPENED" if finding.status == "VERIFIED_FIXED" else "STILL_OPEN"
            return RetestOutcome(
                finding_id=finding_id,
                previous_status=finding.status,
                new_status="OPEN",
                outcome=outcome,
                verified=True,
                reason="Replay still confirms the vulnerability",
                retested_at=now,
                finding=updated,
            )

        updated = finding.model_copy(
            update={
                "status": "VERIFIED_FIXED",
                "retested_at": now,
            }
        )
        self.store.upsert_finding(updated)
        return RetestOutcome(
            finding_id=finding_id,
            previous_status=finding.status,
            new_status="VERIFIED_FIXED",
            outcome="VERIFIED_FIXED",
            verified=False,
            reason=verification.reason or "Replay no longer reproduces the finding",
            retested_at=now,
            finding=updated,
        )

    async def retest_all_open(
        self,
        *,
        changed_routes: list[str] | None = None,
        run_id: str | None = None,
    ) -> RetestReport:
        """Retest all OPEN findings, optionally scoped to changed routes/blast radius."""
        findings = self.store.list_findings(status="OPEN")
        if changed_routes:
            normalized = {parameterize_path(r) for r in changed_routes} | set(
                changed_routes
            )
            blast = set(self.store.get_blast_radius(changed_routes))
            findings = [
                f
                for f in findings
                if parameterize_path(f.endpoint_id.split(":", 1)[-1]) in normalized
                or f.endpoint_id in normalized
                or f.endpoint_id in blast
            ]

        report = RetestReport()
        for finding in findings:
            try:
                outcome = await self.retest_finding(finding.finding_id, run_id=run_id)
            except Exception as exc:  # pragma: no cover - defensive guard
                outcome = RetestOutcome(
                    finding_id=finding.finding_id,
                    previous_status=finding.status,
                    new_status=finding.status,
                    outcome="SKIPPED",
                    verified=False,
                    reason=f"Retest error: {exc}",
                    retested_at=utc_now_iso(),
                    finding=finding,
                )
            report.outcomes.append(outcome)
            report.total_checked += 1
            if outcome.outcome == "VERIFIED_FIXED":
                report.verified_fixed += 1
            elif outcome.outcome == "REOPENED":
                report.reopened += 1
            elif outcome.outcome == "SKIPPED":
                report.skipped += 1
            else:
                report.still_open += 1
        return report

    async def retest_all_findings(
        self, *, run_id: str | None = None
    ) -> RetestReport:
        """Retest every finding regardless of status (manual maintenance helper)."""
        findings = self.store.list_findings()
        report = RetestReport()
        for finding in findings:
            outcome = await self.retest_finding(finding.finding_id, run_id=run_id)
            report.outcomes.append(outcome)
            report.total_checked += 1
            if outcome.outcome == "VERIFIED_FIXED":
                report.verified_fixed += 1
            elif outcome.outcome == "REOPENED":
                report.reopened += 1
            elif outcome.outcome == "SKIPPED":
                report.skipped += 1
            else:
                report.still_open += 1
        return report
