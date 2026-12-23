"""Deploy webhook handler and ChangeTriggerService."""

from __future__ import annotations

import json
import os

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from agent.app.graph.models import ChangeDelta, parameterize_path
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.pipeline.events import event_bus
from agent.app.pipeline.retest import AutoRetestRunner
from agent.app.pipeline.runner import ScanPipeline
from agent.app.planners.llm_client import LLMGateway
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.scope import ScopeViolationError
from agent.app.safety.vault import CredentialVault

from .watchers import BundleWatcher

router = APIRouter(tags=["triggers"])


class DeployWebhookPayload(BaseModel):
    """Payload accepted by POST /webhook/deploy."""

    deploy_id: str
    commit_sha: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    release_notes: str = ""
    target_url: str | None = None
    added_routes: list[str] = Field(default_factory=list)
    modified_routes: list[str] = Field(default_factory=list)


class ChangeTriggerService:
    """Detects deploy and JS bundle changes and emits a structured ChangeDelta."""

    def __init__(
        self,
        watcher: BundleWatcher | None = None,
        *,
        llm_gateway: LLMGateway | None = None,
    ) -> None:
        self.watcher = watcher or BundleWatcher()
        self.llm_gateway = llm_gateway or LLMGateway()

    def _analyze_deploy_with_llm(
        self,
        payload: DeployWebhookPayload,
        known_routes: list[str],
        combined_added: list[str],
        modified: list[str],
    ) -> tuple[list[str], list[str]]:
        """Use Tier 1 LLM to infer additional impacted routes and risk hints from deploy context."""
        if not self.llm_gateway.has_budget:
            return modified, []
        if not (payload.release_notes or payload.changed_files):
            return modified, []

        prompt = (
            "You are the Voyshield Deployment Analysis Agent. Given a deploy webhook's "
            "release notes, changed files, and known API routes, identify which known "
            "routes may be impacted and return ONLY a JSON object with keys: "
            "impacted_routes (array of route paths), risk_summary (short string).\n"
            + json.dumps(
                {
                    "deploy_id": payload.deploy_id,
                    "release_notes": payload.release_notes,
                    "changed_files": payload.changed_files[:30],
                    "added_routes": combined_added,
                    "modified_routes": modified,
                    "known_routes": known_routes[:50],
                },
                separators=(",", ":"),
            )
        )
        parsed = self.llm_gateway.generate_json(prompt, tier=1)
        if not isinstance(parsed, dict):
            return modified, []

        inferred_routes = parsed.get("impacted_routes")
        extra_modified = set(modified)
        known_set = set(known_routes)
        if isinstance(inferred_routes, list):
            for route in inferred_routes:
                norm = parameterize_path(str(route))
                if norm in known_set or norm.startswith("/"):
                    extra_modified.add(norm)

        extra_hints: list[str] = []
        summary = parsed.get("risk_summary")
        if isinstance(summary, str) and summary.strip():
            extra_hints.append(f"[LLM Deploy Agent] {summary.strip()}")
        return sorted(extra_modified), extra_hints

    async def process_deploy(
        self,
        payload: DeployWebhookPayload,
        client: SafeHttpClient,
        store: KnowledgeGraphStore,
        *,
        log_routes: list[str] | None = None,
        run_id: str = "trigger",
    ) -> ChangeDelta:
        """Fetch target bundles, diff against previous snapshot, and emit ChangeDelta."""
        target_url = payload.target_url or os.getenv("TARGET_BASE_URL", "http://localhost:8001")
        snapshot = await self.watcher.capture_snapshot(client, target_url, run_id=run_id)
        prev_hash, bundle_added_routes, new_chunks = self.watcher.diff_and_update(snapshot)

        # Upsert newly discovered JS endpoints into the Knowledge Graph
        for ep in snapshot.endpoints:
            store.upsert_endpoint(ep)

        combined_added = sorted(
            set(bundle_added_routes)
            | {parameterize_path(r) for r in payload.added_routes}
        )
        modified = sorted({parameterize_path(r) for r in payload.modified_routes})
        known_routes = sorted({ep.path_template for ep in store.list_endpoints()})
        modified, llm_hints = self._analyze_deploy_with_llm(
            payload, known_routes, combined_added, modified
        )
        unseen_logs = self.watcher.find_unseen_log_routes(store, log_routes)

        hints: list[str] = []
        if payload.release_notes:
            hints.append(payload.release_notes)
        hints.extend(payload.changed_files)
        hints.extend(llm_hints)

        requires_full_recon = store.is_empty()

        return ChangeDelta(
            deploy_id=payload.deploy_id,
            js_bundle_hash_prev=prev_hash,
            js_bundle_hash_curr=snapshot.bundle_hash,
            added_routes=combined_added,
            modified_routes=modified,
            unseen_log_routes=unseen_logs,
            new_js_chunks=new_chunks,
            release_hints=hints,
            requires_full_recon=requires_full_recon,
        )


_default_service = ChangeTriggerService()


@router.post("/webhook/deploy", response_model=ChangeDelta)
async def webhook_deploy(payload: DeployWebhookPayload) -> ChangeDelta:
    """Receive a CI/CD deploy webhook, compute ChangeDelta, and auto-retest OPEN findings."""
    store = KnowledgeGraphStore()
    vault = CredentialVault.from_env()
    try:
        async with SafeHttpClient(vault=vault) as client:
            if payload.target_url:
                client.scope_guard.validate(payload.target_url)
            delta = await _default_service.process_deploy(
                payload,
                client,
                store,
                run_id=f"deploy_{payload.deploy_id}",
            )
            target_url = (
                payload.target_url
                or os.getenv("TARGET_BASE_URL", "http://localhost:8001")
            ).rstrip("/")
            changed_routes = sorted(
                set(delta.added_routes) | set(delta.modified_routes)
            )
            event_bus.publish(
                {
                    "type": "deploy_received",
                    "deploy_id": payload.deploy_id,
                    "added_routes": delta.added_routes,
                    "modified_routes": delta.modified_routes,
                }
            )
            try:
                runner = AutoRetestRunner(
                    store,
                    client,
                    vault,
                    target_url,
                    run_id=f"retest_{payload.deploy_id}",
                )
                report = await runner.retest_all_open(
                    changed_routes=changed_routes or None,
                    run_id=f"retest_{payload.deploy_id}",
                )
                event_bus.publish(
                    {
                        "type": "retest_completed",
                        "deploy_id": payload.deploy_id,
                        "total_checked": report.total_checked,
                        "verified_fixed": report.verified_fixed,
                        "still_open": report.still_open,
                        "reopened": report.reopened,
                    }
                )
            except Exception as exc:  # pragma: no cover - webhook stays responsive
                event_bus.publish(
                    {
                        "type": "retest_error",
                        "deploy_id": payload.deploy_id,
                        "error": str(exc),
                    }
                )

            if changed_routes:
                delta_run_id = f"delta_{payload.deploy_id}"
                event_bus.publish(
                    {
                        "type": "scan_started",
                        "mode": "delta",
                        "run_id": delta_run_id,
                    }
                )
                try:
                    pipeline = ScanPipeline(
                        store,
                        client,
                        vault,
                        target_url,
                        run_id=delta_run_id,
                    )
                    delta_result = await pipeline.run_delta(
                        changed_routes,
                        deploy_id=payload.deploy_id,
                        trigger_type="webhook",
                    )
                    event_bus.publish(
                        {
                            "type": "scan_completed",
                            "mode": "delta",
                            "run_id": delta_run_id,
                            "verified_hits": delta_result.verified_hits,
                            "findings": len(delta_result.findings),
                            "approvals_created": len(delta_result.approvals_created),
                        }
                    )
                except Exception as exc:  # pragma: no cover - webhook stays responsive
                    event_bus.publish(
                        {
                            "type": "scan_completed",
                            "mode": "delta",
                            "run_id": delta_run_id,
                            "error": str(exc),
                        }
                    )
            return delta
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    finally:
        store.close()
