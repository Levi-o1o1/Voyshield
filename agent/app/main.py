"""Voyshield Agent API FastAPI application (Phase 5 full routes + live stream)."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from agent.app.graph import (
    FlowEdge,
    KnowledgeGraphStore,
    build_openapi_spec,
    export_openapi_yaml,
    make_endpoint_id,
)
from agent.app.inventory import GatewayLogParser, InventoryClassifier
from agent.app.metrics import BenchmarkEvaluator
from agent.app.pipeline import AutoRetestRunner, Reporter, ScanPipeline, event_bus
from agent.app.pipeline.runner import PipelineResult
from agent.app.recon import CanarySeeder, JSBundleParser
from agent.app.safety import AuditLogger, CredentialVault, HealthMonitor, SafeHttpClient
from agent.app.triggers import router as triggers_router
from agent.app.triggers.webhook import DeployWebhookPayload, webhook_deploy

app = FastAPI(title="Voyshield Agentic DAST API", version="0.6.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(triggers_router)

_health_monitor = HealthMonitor()


# ----------------------------------------------------------------------
# Helpers & request/response models
# ----------------------------------------------------------------------
def _target_url(explicit: str | None = None) -> str:
    return (explicit or os.getenv("TARGET_BASE_URL", "http://localhost:8001")).rstrip("/")


class BaselineScanRequest(BaseModel):
    target_url: str | None = None
    deploy_id: str | None = None
    run_id: str | None = None
    approve_payment_mutations: bool = False
    run_recon: bool = True
    run_inventory: bool = True


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    reviewer: str = "human"


class DemoDeployRequest(BaseModel):
    enable_coupon_route: bool = True
    flags: dict[str, bool] | None = None


class DemoPatchRequest(BaseModel):
    flags: dict[str, bool] = Field(default_factory=dict)


_BASELINE_FLOW_SEQUENCE: tuple[tuple[str, str], ...] = (
    ("GET", "/v3/search"),
    ("POST", "/v3/holds"),
    ("POST", "/v3/quotes"),
    ("POST", "/v3/bookings"),
    ("POST", "/v3/payments"),
    ("POST", "/v3/bookings/{id}/confirm"),
    ("POST", "/v3/bookings/{id}/cancel"),
    ("POST", "/v3/bookings/{id}/refund"),
)


def _ensure_baseline_flow_edges(store: KnowledgeGraphStore) -> None:
    """Record the canonical booking flow edges from discovered endpoints."""
    endpoint_ids = {ep.id for ep in store.list_endpoints()}
    sequence = [
        make_endpoint_id(method, path)
        for method, path in _BASELINE_FLOW_SEQUENCE
        if make_endpoint_id(method, path) in endpoint_ids
    ]
    existing = {
        (edge.from_endpoint_id, edge.to_endpoint_id)
        for edge in store.list_flow_edges("booking_payment_refund")
    }
    for step, (from_id, to_id) in enumerate(zip(sequence, sequence[1:]), start=1):
        if (from_id, to_id) in existing:
            continue
        store.add_flow_edge(
            FlowEdge(
                flow_name="booking_payment_refund",
                step_order=step,
                from_endpoint_id=from_id,
                to_endpoint_id=to_id,
                invariants={
                    "charged_amount == quoted_amount": "payment"
                }
                if to_id.endswith("/v3/payments")
                else {},
            )
        )


def _pipeline_payload(result: PipelineResult, reporter: Reporter) -> dict[str, Any]:
    return {
        "run_id": result.run_id,
        "mode": result.mode,
        "raw_hits": result.raw_hits,
        "verified_hits": result.verified_hits,
        "dropped_hits": result.dropped_hits,
        "findings": [f.model_dump() for f in result.findings],
        "tickets": reporter.build_tickets(result.findings),
        "approvals_created": result.approvals_created,
        "scope_violations": result.scope_violations,
        "policy_decisions": result.policy_decisions,
        "stopped_reason": result.stopped_reason,
        "elapsed_seconds": result.elapsed_seconds,
    }


# ----------------------------------------------------------------------
# Health, runs, graph, inventory, OpenAPI
# ----------------------------------------------------------------------
@app.get("/api/health")
def api_health() -> dict[str, object]:
    """Healthcheck endpoint for Docker & dashboard."""
    target_health = _health_monitor.metrics()
    max_rps = float(os.getenv("MAX_RPS", "10"))
    return {
        "status": "ok",
        "service": "agent-api",
        "version": "0.6.0",
        "target_health": target_health,
        "max_rps": max_rps,
        "effective_rps": round(
            max_rps * float(target_health.get("rate_multiplier", 1.0)), 2
        ),
    }


@app.post("/api/scans/baseline")
async def run_baseline_scan(req: BaselineScanRequest | None = None) -> dict[str, Any]:
    """Trigger recon -> inventory -> full scan -> verify -> triage -> findings."""
    req = req or BaselineScanRequest()
    target_url = _target_url(req.target_url)
    run_id = req.run_id or f"baseline-{uuid.uuid4().hex[:8]}"
    store = KnowledgeGraphStore()
    vault = CredentialVault.from_env()
    event_bus.publish({"type": "scan_started", "mode": "baseline", "run_id": run_id})
    try:
        async with SafeHttpClient(vault=vault) as client:
            if req.run_recon and store.is_empty():
                parser = JSBundleParser()
                await parser.discover_from_target(
                    client, target_url, store=store, run_id=run_id
                )
                seeder = CanarySeeder(vault)
                await seeder.seed_all(client, target_url, store, run_id=run_id)
            if req.run_recon:
                _ensure_baseline_flow_edges(store)
            if req.run_inventory:
                log_path = os.getenv(
                    "GATEWAY_LOGS_PATH",
                    "mock_target/sample_logs/gateway_90d.jsonl",
                )
                if Path(log_path).exists():
                    log_result = GatewayLogParser(window_days=90).parse_file(log_path)
                    classifier = InventoryClassifier(store, client)
                    await classifier.classify(target_url, log_result, run_id=run_id)
            pipeline = ScanPipeline(
                store,
                client,
                vault,
                target_url,
                run_id=run_id,
                approve_payment_mutations=req.approve_payment_mutations,
            )
            result = await pipeline.run_full(
                deploy_id=req.deploy_id, trigger_type="baseline"
            )
            payload = _pipeline_payload(result, pipeline.reporter)
        event_bus.publish(
            {
                "type": "scan_completed",
                "mode": "baseline",
                "run_id": run_id,
                "verified_hits": result.verified_hits,
                "findings": len(result.findings),
                "approvals_created": len(result.approvals_created),
            }
        )
        return payload
    finally:
        store.close()


@app.get("/api/runs")
def list_runs() -> dict[str, Any]:
    store = KnowledgeGraphStore()
    try:
        runs = store.list_deploy_runs()
        return {"count": len(runs), "runs": [r.model_dump() for r in runs]}
    finally:
        store.close()


@app.get("/api/graph")
def get_graph() -> dict[str, Any]:
    store = KnowledgeGraphStore()
    try:
        endpoints = store.list_endpoints()
        edges = store.list_flow_edges()
        return {
            "node_count": len(endpoints),
            "edge_count": len(edges),
            "endpoints": [ep.model_dump() for ep in endpoints],
            "flow_edges": [edge.model_dump() for edge in edges],
        }
    finally:
        store.close()


@app.get("/api/inventory")
def get_inventory() -> dict[str, Any]:
    store = KnowledgeGraphStore()
    try:
        endpoints = store.list_endpoints()
        counts = {
            "ACTIVE": sum(1 for ep in endpoints if ep.inventory_status == "ACTIVE"),
            "ZOMBIE": sum(1 for ep in endpoints if ep.inventory_status == "ZOMBIE"),
            "SHADOW": sum(1 for ep in endpoints if ep.inventory_status == "SHADOW"),
            "total": len(endpoints),
        }
        return {
            "counts": counts,
            "total": len(endpoints),
            "endpoints": [ep.model_dump() for ep in endpoints],
        }
    finally:
        store.close()


@app.get("/api/openapi.json")
def get_discovered_openapi_json() -> dict[str, object]:
    """Export discovered target API endpoints as an OpenAPI 3.0.3 JSON specification."""
    store = KnowledgeGraphStore()
    try:
        return build_openapi_spec(store)
    finally:
        store.close()


@app.get("/api/openapi.yaml")
def get_discovered_openapi_yaml() -> Response:
    """Export discovered target API endpoints as an OpenAPI 3.0.3 YAML specification."""
    store = KnowledgeGraphStore()
    try:
        return Response(content=export_openapi_yaml(store), media_type="application/yaml")
    finally:
        store.close()


# ----------------------------------------------------------------------
# Findings & retest
# ----------------------------------------------------------------------
@app.get("/api/findings")
def get_findings(
    status: str | None = None,
    severity: str | None = None,
    vuln_class: str | None = None,
) -> dict[str, Any]:
    store = KnowledgeGraphStore()
    try:
        findings = store.list_findings(status=status, severity=severity)
        if vuln_class:
            wanted = vuln_class.upper()
            findings = [f for f in findings if f.vuln_class.upper() == wanted]
        reporter = Reporter()
        return {
            "count": len(findings),
            "findings": [f.model_dump() for f in findings],
            "tickets": reporter.build_tickets(findings),
        }
    finally:
        store.close()


@app.post("/api/findings/{finding_id}/retest")
async def retest_finding_endpoint(
    finding_id: str, target_url: str | None = None
) -> dict[str, Any]:
    """Manually re-run PoC verification for one finding."""
    target = _target_url(target_url)
    store = KnowledgeGraphStore()
    vault = CredentialVault.from_env()
    try:
        async with SafeHttpClient(vault=vault) as client:
            runner = AutoRetestRunner(
                store, client, vault, target, run_id=f"retest-{finding_id}"
            )
            try:
                outcome = await runner.retest_finding(finding_id)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        reporter = Reporter()
        finding_dict = outcome.finding.model_dump() if outcome.finding else None
        ticket = (
            reporter.build_ticket(outcome.finding) if outcome.finding else None
        )
        payload = {
            "outcome": outcome.model_dump(exclude={"finding"}),
            "finding": finding_dict,
            "ticket": ticket,
        }
        event_bus.publish(
            {
                "type": "finding_retested",
                "finding_id": finding_id,
                "outcome": outcome.outcome,
                "status": outcome.new_status,
            }
        )
        return payload
    finally:
        store.close()


# ----------------------------------------------------------------------
# Human-in-the-Loop approvals
# ----------------------------------------------------------------------
@app.get("/api/approvals")
def list_approvals(
    status: str | None = None, run_id: str | None = None
) -> dict[str, Any]:
    store = KnowledgeGraphStore()
    try:
        approvals = store.list_approvals(status=status, run_id=run_id)
        pending_count = len(store.list_approvals(status="PENDING"))
        return {
            "count": len(approvals),
            "pending_count": pending_count,
            "approvals": [a.model_dump() for a in approvals],
        }
    finally:
        store.close()


@app.post("/api/approvals/{approval_id}/decision")
async def decide_approval_endpoint(
    approval_id: str,
    req: ApprovalDecisionRequest,
    target_url: str | None = None,
) -> dict[str, Any]:
    """Approve or reject a PENDING approval; approval resumes the paused action."""
    target = _target_url(target_url)
    store = KnowledgeGraphStore()
    vault = CredentialVault.from_env()
    try:
        existing = store.get_approval(approval_id)
        if existing is None:
            raise HTTPException(
                status_code=404, detail=f"Approval '{approval_id}' not found"
            )
        if existing.status != "PENDING":
            raise HTTPException(
                status_code=409, detail=f"Approval already {existing.status}"
            )
        async with SafeHttpClient(vault=vault) as client:
            pipeline = ScanPipeline(
                store, client, vault, target, run_id=f"approval-{approval_id}"
            )
            try:
                result = await pipeline.decide_approval(
                    approval_id, req.decision, reviewer=req.reviewer
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        reporter = Reporter()
        payload = {
            "approval": result.approval.model_dump(),
            "executed": result.executed,
            "hits": [h.model_dump() for h in result.hits],
            "findings": [f.model_dump() for f in result.findings],
            "tickets": reporter.build_tickets(result.findings),
            "reason": result.reason,
        }
        event_bus.publish(
            {
                "type": "approval_decided",
                "approval_id": approval_id,
                "decision": req.decision,
                "executed": result.executed,
                "findings": len(result.findings),
            }
        )
        return payload
    finally:
        store.close()


# ----------------------------------------------------------------------
# Audit logs & metrics
# ----------------------------------------------------------------------
@app.get("/api/audit-logs")
def get_audit_logs(
    limit: int = Query(default=100, ge=0, le=5000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return paginated, PII-redacted replayable audit log records."""
    records = AuditLogger().read_records()
    total = len(records)
    limited = records[offset : offset + max(limit, 0)] if limit > 0 else records[offset:]
    return {
        "total": total,
        "count": len(limited),
        "offset": offset,
        "limit": limit,
        "records": [r.model_dump() for r in limited],
    }


@app.get("/api/safety/audit")
def get_audit_records(limit: int = 100) -> dict[str, object]:
    """Backward-compatible recent audit log endpoint."""
    records = AuditLogger().read_records(limit=limit)
    return {"count": len(records), "records": [r.model_dump() for r in records]}


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    """Return benchmark scorecard: precision, recall, F0.5, dedup, latency, safety."""
    store = KnowledgeGraphStore()
    try:
        return BenchmarkEvaluator(store, audit_logger=AuditLogger()).evaluate()
    finally:
        store.close()


# ----------------------------------------------------------------------
# Demo controls (proxy to VoyageMock)
# ----------------------------------------------------------------------
@app.post("/api/demo/simulate-deploy")
async def demo_simulate_deploy(
    req: DemoDeployRequest | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = (
        req.model_dump(exclude_none=True)
        if req is not None
        else {"enable_coupon_route": True}
    )
    mock_body = {**body, "notify_agent": False}
    async with SafeHttpClient() as client:
        resp = await client.request(
            "POST",
            f"{_target_url()}/admin/simulate-deploy",
            json=mock_body,
            run_id="demo-simulate-deploy",
            agent_name="demo_control",
            rule_id="DEMO-SIMULATE-DEPLOY",
        )
    if not (200 <= resp.status_code < 300):
        raise HTTPException(
            status_code=502,
            detail=f"Target simulate-deploy failed with HTTP {resp.status_code}",
        )
    result: dict[str, Any] = dict(resp.json())
    event_bus.publish({"type": "demo_simulate_deploy", "body": body})
    deploy_id = f"demo-deploy-{uuid.uuid4().hex[:6]}"
    try:
        delta = await webhook_deploy(
            DeployWebhookPayload(
                deploy_id=deploy_id,
                release_notes="Simulated vulnerable deploy via dashboard",
                changed_files=["static/app.js"],
                added_routes=(
                    ["/v3/coupons/redeem"]
                    if bool(body.get("enable_coupon_route", True))
                    else []
                ),
            )
        )
        result["delta"] = delta.model_dump()
        result["deploy_id"] = deploy_id
    except Exception as exc:  # pragma: no cover - demo proxy stays responsive
        result["deploy_error"] = str(exc)
    return result


@app.post("/api/demo/simulate-patch")
async def demo_simulate_patch(req: DemoPatchRequest) -> dict[str, Any]:
    target = _target_url()
    vault = CredentialVault.from_env()
    mock_body = {"flags": req.flags, "notify_agent": False}
    async with SafeHttpClient(vault=vault) as client:
        resp = await client.request(
            "POST",
            f"{target}/admin/simulate-patch",
            json=mock_body,
            run_id="demo-simulate-patch",
            agent_name="demo_control",
            rule_id="DEMO-SIMULATE-PATCH",
        )
        if not (200 <= resp.status_code < 300):
            raise HTTPException(
                status_code=502,
                detail=f"Target simulate-patch failed with HTTP {resp.status_code}",
            )
        result: dict[str, Any] = dict(resp.json())
        event_bus.publish({"type": "demo_simulate_patch", "flags": req.flags})
        patch_deploy_id = f"demo-patch-{uuid.uuid4().hex[:6]}"
        store = KnowledgeGraphStore()
        try:
            runner = AutoRetestRunner(
                store,
                client,
                vault,
                target,
                run_id=f"retest_{patch_deploy_id}",
            )
            report = await runner.retest_all_open(
                changed_routes=None, run_id=f"retest_{patch_deploy_id}"
            )
        finally:
            store.close()
        retest_payload = {
            "deploy_id": patch_deploy_id,
            "total_checked": report.total_checked,
            "verified_fixed": report.verified_fixed,
            "still_open": report.still_open,
            "reopened": report.reopened,
            "outcomes": [o.model_dump() for o in report.outcomes],
        }
        result["retest"] = retest_payload
        result["deploy_id"] = patch_deploy_id
        event_bus.publish(
            {"type": "retest_completed", **{k: v for k, v in retest_payload.items() if k != "outcomes"}}
        )
    return result


# ----------------------------------------------------------------------
# Live stream (SSE + WebSocket)
# ----------------------------------------------------------------------
@app.get("/api/stream")
async def stream_events(request: Request) -> StreamingResponse:
    """Server-Sent Events stream of scan, approval, and retest events."""

    async def event_generator():
        queue = event_bus.subscribe()
        try:
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=1.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            event_bus.unsubscribe(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    """WebSocket stream of scan, approval, and retest events."""
    await websocket.accept()
    queue = event_bus.subscribe()
    try:
        await websocket.send_json({"type": "connected"})
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=1.0)
                await websocket.send_json(event)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat"})
    except WebSocketDisconnect:
        pass
    finally:
        event_bus.unsubscribe(queue)
