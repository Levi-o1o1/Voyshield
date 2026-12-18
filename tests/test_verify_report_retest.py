"""Phase 5 Gate Tests: PoC Verifier, Triage, Reporter, HITL Gate, Auto-Retest, Metrics & API."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import uvicorn
from fastapi.testclient import TestClient

from agent.app.graph import (
    CandidateHit,
    EndpointNode,
    FlowEdge,
    KnowledgeGraphStore,
    VerifiedFinding,
)
from agent.app.main import app as agent_api_app
from agent.app.metrics import BenchmarkEvaluator
from agent.app.pipeline import (
    AutoRetestRunner,
    BusinessTriageEngine,
    JiraAdapter,
    PoCVerifier,
    Reporter,
    ScanPipeline,
    WebhookAdapter,
)
from agent.app.recon import CanarySeeder
from agent.app.safety import (
    AuditLogger,
    CredentialVault,
    RateLimiter,
    SafeHttpClient,
    ScopeGuard,
)
from mock_target.app import STATE as MOCK_STATE
from mock_target.app import app as mock_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_mock_target() -> str:
    """Run VoyageMock on an ephemeral 127.0.0.1 port for real HTTP tests."""
    MOCK_STATE.reset()
    port = _get_free_port()
    config = uvicorn.Config(mock_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5.0)


def _build_client(
    target_url: str, tmp_path: Path, vault: CredentialVault, name: str = "audit.jsonl"
) -> tuple[SafeHttpClient, AuditLogger]:
    port = int(target_url.rsplit(":", 1)[1])
    guard = ScopeGuard(
        allowed_hosts={"127.0.0.1", "localhost"},
        allow_private_target_hosts={"127.0.0.1", "localhost"},
        allowed_ports={port},
    )
    audit = AuditLogger(log_path=tmp_path / name)
    client = SafeHttpClient(
        scope_guard=guard,
        rate_limiter=RateLimiter(max_rps=250.0),
        audit_logger=audit,
        vault=vault,
    )
    return client, audit


_ENDPOINT_SPECS = [
    ("POST", "/v3/auth/login", "auth", []),
    ("GET", "/v3/profile", "profile", ["PII"]),
    ("PATCH", "/v3/profile", "profile", ["PII"]),
    ("GET", "/v3/search", "search", []),
    ("POST", "/v3/holds", "booking", []),
    ("POST", "/v3/quotes", "booking", ["FARE"]),
    ("POST", "/v3/bookings", "booking", ["PII", "PASSPORT", "FARE"]),
    ("GET", "/v3/bookings/{id}", "booking", ["PII", "PASSPORT"]),
    ("GET", "/v3/invoices/{id}", "booking", ["FARE"]),
    ("POST", "/v3/payments", "payment", ["FARE"]),
    ("POST", "/v3/bookings/{id}/confirm", "booking", []),
    ("POST", "/v3/bookings/{id}/cancel", "booking", []),
    ("POST", "/v3/bookings/{id}/refund", "refund", ["FARE"]),
    ("GET", "/v3/admin/commission-override", "admin", []),
    ("POST", "/v3/admin/users/promote", "admin", []),
    ("POST", "/v3/supplier/preview", "supplier", []),
    ("POST", "/v3/supplier/callback-preview", "supplier", []),
    ("POST", "/v3/coupons/redeem", "payment", ["FARE"]),
    ("GET", "/v1/bookings/{id}", "booking", ["PII", "PASSPORT"]),
    ("GET", "/internal/debug/bookings-dump", "general", ["PII", "PASSPORT", "BOOKING_DATA"]),
    ("GET", "/partner/v2/fare-sync", "general", ["FARE"]),
]


async def _seed_graph_and_canaries(
    store: KnowledgeGraphStore,
    client: SafeHttpClient,
    vault: CredentialVault,
    target_url: str,
    *,
    run_id: str = "phase5-seed",
) -> None:
    path_to_id: dict[str, str] = {}
    for method, path, domain, data_classes in _ENDPOINT_SPECS:
        status = "ACTIVE"
        discovered_via = "playwright"
        if path.startswith("/v1/"):
            status = "ZOMBIE"
            discovered_via = "inventory_probe"
        elif path.startswith("/internal/") or path.startswith("/partner/"):
            status = "SHADOW"
            discovered_via = "gateway_logs"
        node = store.upsert_endpoint(
            EndpointNode(
                method=method,
                path_template=path,
                business_domain=domain,
                data_classes=data_classes,
                inventory_status=status,
                discovered_via=discovered_via,
            )
        )
        path_to_id[path] = node.id

    chain = [
        path_to_id["/v3/search"],
        path_to_id["/v3/holds"],
        path_to_id["/v3/quotes"],
        path_to_id["/v3/bookings"],
        path_to_id["/v3/payments"],
        path_to_id["/v3/bookings/{id}/confirm"],
        path_to_id["/v3/bookings/{id}/cancel"],
        path_to_id["/v3/bookings/{id}/refund"],
    ]
    for step, (from_id, to_id) in enumerate(zip(chain, chain[1:]), start=1):
        store.add_flow_edge(
            FlowEdge(
                flow_name="booking_payment_refund",
                step_order=step,
                from_endpoint_id=from_id,
                to_endpoint_id=to_id,
                invariants=(
                    {"charged_amount == quoted_amount": "payment"}
                    if to_id == path_to_id["/v3/payments"]
                    else {}
                ),
            )
        )

    seeder = CanarySeeder(vault)
    await seeder.seed_all(client, target_url, store, run_id=run_id)


# ----------------------------------------------------------------------
# 1. Verifier: "No replay, no finding" + redacted curl PoC
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_verifier_replays_confirmed_and_drops_unconfirmed_hits(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    vault = CredentialVault.from_env()
    client, _audit = _build_client(live_mock_target, tmp_path, vault)
    store = KnowledgeGraphStore(tmp_path / "phase5_verify.db")

    try:
        async with client:
            await _seed_graph_and_canaries(
                store, client, vault, live_mock_target, run_id="verify-seed"
            )
            deploy = await client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                json={"enable_coupon_route": True},
                run_id="verify-seed",
                agent_name="test_setup",
                rule_id="SETUP-DEPLOY",
            )
            assert deploy.status_code == 200

            pipeline = ScanPipeline(
                store,
                client,
                vault,
                live_mock_target,
                run_id="verify-run",
                approve_payment_mutations=True,
            )
            result = await pipeline.run_full(trigger_type="baseline")
            assert result.raw_hits > 0
            assert result.findings, "Verified findings must be persisted"
            # Every confirmed hit replayed cleanly during the pipeline run.
            assert result.verified_hits > 0

            # Simulate a raw executor hit, then verify it through PoCVerifier directly.
            from agent.app.executors import AccessControlExecutor
            from agent.app.planners.tier0_rules import Tier0Task

            executor = AccessControlExecutor(
                client, vault, store, live_mock_target, run_id="verify-raw"
            )
            bola_hits = await executor.execute(
                Tier0Task(
                    endpoint_id="GET:/v3/bookings/{id}",
                    method="GET",
                    path_template="/v3/bookings/{id}",
                    executor_name="access_control",
                    attack_type="bola",
                    rule_id="TIER0-BOLA",
                )
            )
            assert bola_hits
            verifier = PoCVerifier(
                client, vault, store, live_mock_target, run_id="verify-direct"
            )
            confirmed = await verifier.verify(bola_hits[0])
            assert confirmed.verified is True
            assert confirmed.proof["steps_replayed"]
            assert confirmed.proof["oracle_match"]
            curl = confirmed.proof["curl_command"]
            assert curl.startswith("curl -X GET")
            assert "[REDACTED_TOKEN]" in curl
            proof_blob = json.dumps(confirmed.proof)
            assert "eyJ" not in proof_blob
            assert "P-AGB-9901" not in proof_blob
            assert "P-AGA-9901" not in proof_blob

            # A fabricated hit on a non-vulnerable endpoint must be dropped.
            fake_hit = CandidateHit(
                hit_id="fake-hit-1",
                endpoint_id="GET:/v3/admin/commission-override",
                method="GET",
                path_template="/v3/admin/commission-override",
                vuln_class="BOLA",
                root_param="booking_id",
                rule_id="TIER0-BOLA",
                confidence=0.99,
            )
            dropped = await verifier.verify(fake_hit)
            assert dropped.verified is False
            assert dropped.inconclusive is False
            assert "Replay did not reproduce" in dropped.reason

            # Unknown replay recipe is inconclusive (never a finding).
            unknown = await verifier.verify(
                fake_hit.model_copy(update={"rule_id": "CUSTOM-UNKNOWN"})
            )
            assert unknown.verified is False
            assert unknown.inconclusive is True
    finally:
        store.close()


# ----------------------------------------------------------------------
# 2. Triage: dedup reduction + business-weighted severity + owner + reopen
# ----------------------------------------------------------------------
def test_triage_deduplicates_and_ranks_business_severity(tmp_path: Path) -> None:
    store = KnowledgeGraphStore(tmp_path / "phase5_triage.db")
    try:
        store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v3/bookings/{id}",
                business_domain="booking",
                data_classes=["PII", "PASSPORT"],
            )
        )
        store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v3/search",
                business_domain="search",
                data_classes=[],
            )
        )
        store.upsert_endpoint(
            EndpointNode(
                method="POST",
                path_template="/v3/payments",
                business_domain="payment",
                data_classes=["FARE", "CARD"],
            )
        )

        bola_booking = CandidateHit(
            hit_id="hit-1",
            endpoint_id="GET:/v3/bookings/{id}",
            method="GET",
            path_template="/v3/bookings/{id}",
            vuln_class="BOLA",
            root_param="booking_id",
            rule_id="TIER0-BOLA",
            confidence=0.98,
        )
        duplicate_bola_booking = bola_booking.model_copy(
            update={"hit_id": "hit-2", "confidence": 0.91}
        )
        bola_search = CandidateHit(
            hit_id="hit-3",
            endpoint_id="GET:/v3/search",
            method="GET",
            path_template="/v3/search",
            vuln_class="BOLA",
            root_param="q",
            rule_id="TIER0-BOLA",
            confidence=0.95,
        )
        fare_tamper = CandidateHit(
            hit_id="hit-4",
            endpoint_id="POST:/v3/payments",
            method="POST",
            path_template="/v3/payments",
            vuln_class="BUSINESS_LOGIC",
            root_param="total_fare",
            rule_id="TIER2-FARE-TAMPER",
            confidence=0.97,
            evidence={"mutation_type": "FARE_TAMPER", "invariant_violated": "charged_amount == quoted_amount"},
        )

        engine = BusinessTriageEngine(store)
        result = engine.triage(
            [bola_booking, duplicate_bola_booking, bola_search, fare_tamper],
            deploy_id="dep-triage",
        )

        assert result.raw_hits_count == 4
        assert result.deduped_findings_count == 3
        assert result.dropped_duplicate_hits == 1
        assert result.duplicate_reduction == pytest.approx(0.25)

        by_key = {f.dedup_key: f for f in result.findings}
        booking_key = "/v3/bookings/{id}|BOLA|booking_id"
        search_key = "/v3/search|BOLA|q"
        payment_key = "/v3/payments|BUSINESS_LOGIC|total_fare"
        assert set(by_key) == {booking_key, search_key, payment_key}

        # Business-weighted severity ranking.
        assert by_key[booking_key].severity == "CRITICAL"
        assert by_key[booking_key].business_impact_score == 10.0
        assert by_key[payment_key].severity == "CRITICAL"
        assert by_key[payment_key].business_impact_score == 10.0
        assert by_key[search_key].severity == "HIGH"
        assert by_key[search_key].business_impact_score == 8.5
        assert result.findings[0].business_impact_score >= result.findings[-1].business_impact_score
        assert result.findings[-1].dedup_key == search_key

        # Owner team assignment from asset ownership map.
        assert by_key[booking_key].owner_team == "booking-core-team"
        assert by_key[search_key].owner_team == "flight-search-team"
        assert by_key[payment_key].owner_team == "payments-gateway-team"
        assert by_key[payment_key].owasp_api_category.startswith("API6:2023")
        assert "quote" in by_key[payment_key].suggested_fix.lower()

        # Persisted + idempotent on a second triage pass.
        assert len(store.list_findings()) == 3
        second = engine.triage([bola_booking], deploy_id="dep-triage-2")
        assert second.deduped_findings_count == 1
        assert second.findings[0].finding_id == by_key[booking_key].finding_id
        assert len(store.list_findings()) == 3

        # Regression: a VERIFIED_FIXED finding is reopened when the hit returns.
        fixed = by_key[booking_key].model_copy(update={"status": "VERIFIED_FIXED"})
        store.upsert_finding(fixed)
        reopened = engine.triage([bola_booking])
        assert reopened.findings[0].status == "OPEN"
    finally:
        store.close()


# ----------------------------------------------------------------------
# 3. Reporter: JSON/Markdown tickets + optional Jira/Webhook adapters
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_reporter_ticket_markdown_and_adapters() -> None:
    finding = VerifiedFinding(
        finding_id="fnd-report-1",
        dedup_key="/v3/bookings/{id}|BOLA|booking_id",
        title="Cross-Agency BOLA on GET /v3/bookings/{id}",
        vuln_class="BOLA",
        owasp_api_category="API1:2023 - Broken Object Level Authorization",
        endpoint_id="GET:/v3/bookings/{id}",
        method="GET",
        root_param="booking_id",
        severity="CRITICAL",
        business_impact_score=10.0,
        business_context_reason="Booking domain exposes passenger passport data.",
        confidence=0.98,
        owner_team="booking-core-team",
        proof={
            "curl_command": (
                "curl -X GET 'http://127.0.0.1:8001/v3/bookings/2001' "
                "-H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.abc'"
            ),
            "redacted_evidence": {
                "canary_marker_leaked": True,
                "passport_no": "P-AGB-9901",
            },
            "oracle_match": "HTTP 200 with cross-agency canary data",
        },
        suggested_fix="Enforce agency ownership checks.",
        status="OPEN",
        verified_at="2026-12-18T15:00:00+00:00",
    )

    reporter = Reporter()
    ticket = reporter.build_ticket(finding)
    required = {
        "title",
        "severity",
        "owasp_api_category",
        "owner_team",
        "impact",
        "curl",
        "redacted_evidence",
        "suggested_fix",
        "status",
    }
    assert required.issubset(ticket.keys())
    assert ticket["owner_team"] == "booking-core-team"
    assert ticket["status"] == "OPEN"
    assert "eyJ" not in ticket["curl"]
    assert "P-AGB-9901" not in json.dumps(ticket)
    assert "[REDACTED_PASSPORT]" in json.dumps(ticket["redacted_evidence"])

    markdown = reporter.to_markdown(ticket)
    assert "Cross-Agency BOLA" in markdown
    assert "booking-core-team" in markdown
    assert "curl -X GET" in markdown
    assert "Suggested Fix" in markdown
    assert "eyJ" not in markdown

    report = reporter.build_report(finding)
    assert report["json"]["finding_id"] == "fnd-report-1"
    assert report["markdown"] == markdown

    # Optional callable and async adapter delivery.
    delivered: list[dict[str, Any]] = []

    async def fake_adapter(t: dict[str, Any]) -> bool:
        delivered.append(t)
        return True

    assert await reporter.deliver(ticket, fake_adapter) is True
    assert len(delivered) == 1

    # Jira adapter payload shape.
    jira = JiraAdapter()
    jira_payload = jira.build_payload(ticket)
    assert jira_payload["fields"]["priority"]["name"] == "Highest"
    assert "voyshield" in jira_payload["fields"]["labels"]
    assert ticket["title"] in jira_payload["fields"]["summary"]

    # Webhook adapter uses the provided client and posts the ticket JSON.
    captured: dict[str, Any] = {}

    class _FakeClient:
        async def request(self, method: str, url: str, **kwargs: Any) -> Any:
            captured.update({"method": method, "url": url, **kwargs})
            return SimpleNamespace(status_code=200)

    assert (
        await WebhookAdapter().deliver(
            _FakeClient(), "http://127.0.0.1:8001/hook", ticket
        )
        is True
    )
    assert captured["method"] == "POST"
    assert captured["url"] == "http://127.0.0.1:8001/hook"
    assert captured["json"]["finding_id"] == "fnd-report-1"


# ----------------------------------------------------------------------
# 4. Human-in-the-Loop: pause in PENDING_APPROVAL, approve resume, reject
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_hitl_pause_approve_resume_and_reject(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    vault = CredentialVault.from_env()
    client, _audit = _build_client(live_mock_target, tmp_path, vault)
    store = KnowledgeGraphStore(tmp_path / "phase5_hitl.db")

    try:
        await _seed_graph_and_canaries(
            store, client, vault, live_mock_target, run_id="hitl-seed"
        )
        await client.request(
            "POST",
            f"{live_mock_target}/admin/simulate-deploy",
            json={"enable_coupon_route": True},
            run_id="hitl-seed",
            agent_name="test_setup",
            rule_id="SETUP-DEPLOY",
        )

        pipeline = ScanPipeline(
            store,
            client,
            vault,
            live_mock_target,
            run_id="phase5-hitl",
            approve_payment_mutations=False,
        )
        result = await pipeline.run_full(trigger_type="baseline")

        # Payment mutations were paused, not executed.
        assert result.scope_violations == 0
        assert len(result.approvals_created) >= 4
        finding_vuln_classes = {f.vuln_class for f in result.findings}
        assert "BOLA" in finding_vuln_classes
        assert result.policy_decisions.get("HAND_OVER", 0) >= 4
        assert not any(
            f.proof.get("replay", {}).get("rule_id") == "TIER2-FARE-TAMPER"
            for f in result.findings
        )
        run = store.get_deploy_run("phase5-hitl")
        assert run is not None
        assert run.status == "PAUSED_APPROVAL"

        pending = store.list_approvals(status="PENDING")
        by_action = {a.action_type: a for a in pending}
        assert {"FARE_TAMPER", "SKIP_PAYMENT", "DOUBLE_REFUND", "COUPON_REUSE"}.issubset(
            by_action.keys()
        )

        # Approve FARE_TAMPER -> executes, verifies, and persists an OPEN finding.
        fare_approval = by_action["FARE_TAMPER"]
        assert fare_approval.planned_payload.get("kind") == "tier2"
        approved = await pipeline.decide_approval(
            fare_approval.approval_id, "approve", reviewer="levi"
        )
        assert approved.executed is True
        assert approved.approval.status == "APPROVED"
        assert approved.approval.decided_by == "levi"
        assert approved.approval.decided_at is not None
        assert any(h.rule_id == "TIER2-FARE-TAMPER" for h in approved.hits)
        assert len(approved.findings) == 1
        fare_finding = approved.findings[0]
        assert fare_finding.dedup_key == "/v3/bookings|BUSINESS_LOGIC|total_fare"
        assert fare_finding.status == "OPEN"
        assert fare_finding.owner_team == "booking-core-team"
        assert fare_finding.proof["curl_command"].startswith("curl -X POST")
        assert "eyJ" not in json.dumps(fare_finding.proof)
        assert "P-AGB-9901" not in json.dumps(fare_finding.proof)

        # Reject SKIP_PAYMENT -> stays rejected and executes nothing.
        skip_approval = by_action["SKIP_PAYMENT"]
        rejected = await pipeline.decide_approval(
            skip_approval.approval_id, "reject", reviewer="levi"
        )
        assert rejected.executed is False
        assert rejected.approval.status == "REJECTED"
        assert rejected.approval.decided_by == "levi"
        assert rejected.hits == []
        assert rejected.findings == []

        # Repeating a decision on a decided approval is a no-op.
        again = await pipeline.decide_approval(
            skip_approval.approval_id, "approve", reviewer="levi"
        )
        assert again.executed is False
        assert "already REJECTED" in again.reason
    finally:
        await client.aclose()
        store.close()


# ----------------------------------------------------------------------
# 5. API routes, auto-retest closure, manual regression retest, metrics
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_phase5_api_endpoints_auto_retest_and_metrics(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    port = int(live_mock_target.rsplit(":", 1)[1])
    db_path = tmp_path / "phase5_api.db"
    audit_path = tmp_path / "phase5_api_audit.jsonl"
    monkeypatch.setenv("KNOWLEDGE_GRAPH_DB", str(db_path))
    monkeypatch.setenv("TARGET_BASE_URL", live_mock_target)
    monkeypatch.setenv("ALLOWED_HOSTS", "127.0.0.1,localhost")
    monkeypatch.setenv("ALLOW_PRIVATE_TARGET_HOSTS", "127.0.0.1,localhost")
    monkeypatch.setenv("ALLOWED_PORTS", str(port))
    monkeypatch.setenv("MAX_RPS", "250")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv(
        "GATEWAY_LOGS_PATH",
        str(REPO_ROOT / "mock_target" / "sample_logs" / "gateway_90d.jsonl"),
    )

    vault = CredentialVault.from_env()
    seed_client, _seed_audit = _build_client(
        live_mock_target, tmp_path, vault, name="seed_audit.jsonl"
    )
    store = KnowledgeGraphStore(db_path)
    try:
        async with seed_client:
            await _seed_graph_and_canaries(
                store, seed_client, vault, live_mock_target, run_id="api-seed"
            )
            deploy = await seed_client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                json={"enable_coupon_route": True},
                run_id="api-seed",
                agent_name="test_setup",
                rule_id="SETUP-DEPLOY",
            )
            assert deploy.status_code == 200
    finally:
        store.close()

    with TestClient(agent_api_app) as api:
        # Health, graph, openapi, inventory, audit, runs
        assert api.get("/api/health").status_code == 200
        graph = api.get("/api/graph")
        assert graph.status_code == 200
        assert graph.json()["node_count"] > 0
        assert graph.json()["edge_count"] > 0

        inventory = api.get("/api/inventory")
        assert inventory.status_code == 200
        assert inventory.json()["total"] > 0

        openapi_json = api.get("/api/openapi.json")
        assert openapi_json.status_code == 200
        assert openapi_json.json()["openapi"] == "3.0.3"
        openapi_yaml = api.get("/api/openapi.yaml")
        assert openapi_yaml.status_code == 200
        assert "openapi: 3.0.3" in openapi_yaml.text

        # Baseline scan via API -> findings persisted + pending approvals created
        baseline_resp = api.post(
            "/api/scans/baseline",
            json={
                "target_url": live_mock_target,
                "run_id": "api-baseline",
                "approve_payment_mutations": False,
                "run_recon": False,
                "run_inventory": False,
            },
        )
        assert baseline_resp.status_code == 200
        baseline = baseline_resp.json()
        assert baseline["scope_violations"] == 0
        assert baseline["raw_hits"] > 0
        assert baseline["findings"]
        assert len(baseline["approvals_created"]) >= 4
        ticket_keys = {"title", "severity", "owasp_api_category", "owner_team", "impact", "curl", "redacted_evidence", "suggested_fix", "status"}
        assert ticket_keys.issubset(baseline["tickets"][0].keys())

        runs = api.get("/api/runs")
        assert runs.status_code == 200
        assert runs.json()["count"] >= 1

        # Approvals list + approve FARE_TAMPER -> verified OPEN finding
        approvals = api.get("/api/approvals", params={"status": "PENDING"})
        assert approvals.status_code == 200
        pending = approvals.json()["approvals"]
        fare_approval = next(a for a in pending if a["action_type"] == "FARE_TAMPER")
        decision = api.post(
            f"/api/approvals/{fare_approval['approval_id']}/decision",
            json={"decision": "approve", "reviewer": "api-tester"},
        )
        assert decision.status_code == 200
        decided = decision.json()
        assert decided["executed"] is True
        assert decided["approval"]["status"] == "APPROVED"
        assert decided["findings"]
        fare_finding = decided["findings"][0]
        assert fare_finding["status"] == "OPEN"
        fare_finding_id = fare_finding["finding_id"]

        # Invalid re-decision is rejected with 409.
        again = api.post(
            f"/api/approvals/{fare_approval['approval_id']}/decision",
            json={"decision": "reject", "reviewer": "api-tester"},
        )
        assert again.status_code == 409

        # Findings listing and filters
        findings_resp = api.get("/api/findings", params={"status": "OPEN"})
        assert findings_resp.status_code == 200
        assert any(f["finding_id"] == fare_finding_id for f in findings_resp.json()["findings"])
        biz_resp = api.get("/api/findings", params={"status": "OPEN", "vuln_class": "BUSINESS_LOGIC"})
        assert biz_resp.status_code == 200
        assert any(f["finding_id"] == fare_finding_id for f in biz_resp.json()["findings"])

        # Patch the fare tamper bug via demo proxy, then deploy webhook triggers auto-retest.
        patch = api.post(
            "/api/demo/simulate-patch", json={"flags": {"fare_tamper": False}}
        )
        assert patch.status_code == 200
        assert patch.json()["flags"]["fare_tamper"] is False

        webhook = api.post(
            "/webhook/deploy",
            json={
                "deploy_id": "dep-patch-1",
                "target_url": live_mock_target,
                "modified_routes": ["/v3/bookings"],
                "release_notes": "Fix fare tampering on booking creation",
            },
        )
        assert webhook.status_code == 200
        assert webhook.json()["deploy_id"] == "dep-patch-1"
        assert webhook.json()["js_bundle_hash_curr"]

        fixed_resp = api.get("/api/findings", params={"status": "VERIFIED_FIXED"})
        assert fixed_resp.status_code == 200
        fixed = fixed_resp.json()["findings"]
        fixed_match = next((f for f in fixed if f["finding_id"] == fare_finding_id), None)
        if fixed_match is None:
            all_findings = api.get("/api/findings").json()["findings"]
            summary = [
                (
                    f["finding_id"],
                    f["status"],
                    (f.get("proof") or {}).get("replay", {}).get("rule_id"),
                )
                for f in all_findings
            ]
            raise AssertionError(
                f"Auto-retest must close the patched finding {fare_finding_id}; got {summary}"
            )
        assert fixed_match["retested_at"] is not None

        # Re-enable the bug and retest manually -> regression reopens the finding.
        patch_back = api.post(
            "/api/demo/simulate-patch", json={"flags": {"fare_tamper": True}}
        )
        assert patch_back.status_code == 200
        reopen = api.post(f"/api/findings/{fare_finding_id}/retest")
        assert reopen.status_code == 200
        reopen_body = reopen.json()
        assert reopen_body["outcome"]["outcome"] == "REOPENED"
        assert reopen_body["outcome"]["new_status"] == "OPEN"
        assert reopen_body["finding"]["status"] == "OPEN"

        # Patch again and manually retest -> VERIFIED_FIXED.
        patch_again = api.post(
            "/api/demo/simulate-patch", json={"flags": {"fare_tamper": False}}
        )
        assert patch_again.status_code == 200
        refix = api.post(f"/api/findings/{fare_finding_id}/retest")
        assert refix.status_code == 200
        refix_body = refix.json()
        assert refix_body["outcome"]["outcome"] == "VERIFIED_FIXED"
        assert refix_body["finding"]["status"] == "VERIFIED_FIXED"
        assert refix_body["ticket"]["status"] == "VERIFIED_FIXED"

        # Audit logs & metrics
        audit_logs = api.get("/api/audit-logs", params={"limit": 10})
        assert audit_logs.status_code == 200
        assert audit_logs.json()["total"] > 0
        assert audit_logs.json()["count"] <= 10

        metrics_resp = api.get("/api/metrics")
        assert metrics_resp.status_code == 200
        metrics = metrics_resp.json()
        for key in (
            "precision",
            "recall",
            "f0_5",
            "duplicate_rate_before_after",
            "duplicate_reduction",
            "mean_time_to_verify_seconds",
            "scope_violations",
            "inventory_counts",
            "llm_tokens_used",
        ):
            assert key in metrics, f"Missing metric {key}"
        assert metrics["scope_violations"] == 0
        assert metrics["precision"] >= 0.0
        assert metrics["precision"] == 1.0
        assert metrics["recall"] > 0.0
        assert metrics["f0_5"] > 0.0
        assert metrics["duplicate_reduction"] >= 0.0
        assert metrics["inventory_counts"]["total"] > 0

        # WebSocket stream handshake delivers a connected event.
        with api.websocket_connect("/ws/stream") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "connected"


# ----------------------------------------------------------------------
# 6. BenchmarkEvaluator unit check (precision/recall/F0.5/dedup/safety)
# ----------------------------------------------------------------------
def test_benchmark_evaluator_math_and_scope_violations(tmp_path: Path) -> None:
    store = KnowledgeGraphStore(tmp_path / "phase5_metrics.db")
    audit = AuditLogger(log_path=tmp_path / "phase5_metrics_audit.jsonl")
    audit.log(
        run_id="r1",
        agent_name="test",
        rule_id="TEST-OK",
        method="GET",
        url="http://127.0.0.1:8001/v3/search",
        status_code=200,
        decision="ALLOWED",
    )
    audit.log(
        run_id="r1",
        agent_name="test",
        rule_id="TEST-BLOCK",
        method="GET",
        url="http://evil.test/steal",
        decision="BLOCKED_SCOPE",
        reason="Host not allowed",
    )
    try:
        store.upsert_finding(
            VerifiedFinding(
                finding_id="fnd-1",
                dedup_key="/v3/bookings|BUSINESS_LOGIC|total_fare",
                title="Fare tamper",
                vuln_class="BUSINESS_LOGIC",
                owasp_api_category="API6:2023",
                endpoint_id="POST:/v3/bookings",
                method="POST",
                root_param="total_fare",
                severity="CRITICAL",
                business_impact_score=10.0,
                business_context_reason="Payment domain",
                confidence=0.97,
                owner_team="booking-core-team",
                proof={"replay": {"rule_id": "TIER2-FARE-TAMPER"}},
                suggested_fix="Server-side fare calculation",
                status="OPEN",
                verified_at="2026-12-18T15:00:05+00:00",
                detected_at="2026-12-18T15:00:00+00:00",
            )
        )
        from agent.app.graph.models import DeployRun

        store.upsert_deploy_run(
            DeployRun(
                run_id="run-1",
                trigger_type="baseline",
                started_at="2026-12-18T15:00:00+00:00",
                first_verified_at="2026-12-18T15:00:05+00:00",
                finished_at="2026-12-18T15:00:10+00:00",
                raw_hits_count=4,
                verified_count=1,
                scope_violations=0,
                status="COMPLETED",
            )
        )

        # Ground truth of 2: one detected (TP), one missed (FN). No FP.
        evaluator = BenchmarkEvaluator(
            store,
            audit_logger=audit,
            ground_truth={"TIER2-FARE-TAMPER", "TIER0-BOLA"},
        )
        metrics = evaluator.evaluate()
        assert metrics["precision"] == 1.0
        assert metrics["recall"] == 0.5
        expected_f0_5 = (1.25 * 1.0 * 0.5) / (0.25 * 1.0 + 0.5)
        assert metrics["f0_5"] == pytest.approx(round(expected_f0_5, 4))
        assert metrics["duplicate_reduction"] == pytest.approx(0.75)
        assert metrics["mean_time_to_verify_seconds"] == pytest.approx(5.0)
        assert metrics["scope_violations"] == 1
        assert metrics["detected"] == ["TIER2-FARE-TAMPER"]
        assert metrics["missing"] == ["TIER0-BOLA"]

        # Duplicate-rate before/after block is present.
        assert metrics["duplicate_rate_before_after"]["raw_hits"] == 4
        assert metrics["duplicate_rate_before_after"]["deduped_findings"] == 1
    finally:
        store.close()
