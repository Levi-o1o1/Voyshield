"""Phase 4 Gate Tests: Policy Engine, Tier 0 & Tier 2 Executors, Orchestrator."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from agent.app.executors import (
    AccessControlExecutor,
    AuthSessionExecutor,
    BusinessLogicExecutor,
    DataExposureExecutor,
    InjectionSsrfExecutor,
)
from agent.app.graph import (
    BusinessFlow,
    EndpointNode,
    FlowEdge,
    KnowledgeGraphStore,
    make_endpoint_id,
)
from agent.app.orchestrator import (
    AutonomyPolicyEngine,
    OrchestratorEngine,
    PolicyContext,
    PolicyDecision,
)
from agent.app.planners import (
    FlowMutationPlan,
    Tier0RulePlanner,
    Tier2BizLogicPlanner,
    compress_flow,
    flow_fingerprint,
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
    target_url: str, tmp_path: Path, vault: CredentialVault
) -> tuple[SafeHttpClient, AuditLogger]:
    port = int(target_url.rsplit(":", 1)[1])
    guard = ScopeGuard(
        allowed_hosts={"127.0.0.1", "localhost"},
        allow_private_target_hosts={"127.0.0.1", "localhost"},
        allowed_ports={port},
    )
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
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
    run_id: str = "phase4-seed",
) -> None:
    ids_by_key: dict[tuple[str, str], str] = {}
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
        ids_by_key[(method, node.path_template)] = node.id

    flow_sequence = [
        ("POST", "/v3/search"),
        ("POST", "/v3/holds"),
        ("POST", "/v3/quotes"),
        ("POST", "/v3/bookings"),
        ("POST", "/v3/payments"),
        ("POST", "/v3/bookings/{id}/confirm"),
        ("POST", "/v3/bookings/{id}/cancel"),
        ("POST", "/v3/bookings/{id}/refund"),
    ]
    # Note: /v3/search is GET in VoyageMock; resolve by path from our discovered map.
    path_to_id = {path: ep_id for (_m, path), ep_id in ids_by_key.items()}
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
    _ = flow_sequence  # keep spec self-documenting


def test_policy_engine_state_machine() -> None:
    engine = AutonomyPolicyEngine()

    base = dict(
        endpoint_id="GET:/v3/bookings/{id}",
        method="GET",
        path_template="/v3/bookings/{id}",
        attack_type="bola",
        business_domain="booking",
    )
    assert engine.evaluate(PolicyContext(**base)) == PolicyDecision.PROCEED

    assert (
        engine.evaluate(
            PolicyContext(**{**base, "scope_error": True})
        )
        == PolicyDecision.STOP
    )
    assert (
        engine.evaluate(
            PolicyContext(**{**base, "health_state": "STOP"})
        )
        == PolicyDecision.STOP
    )
    assert (
        engine.evaluate(
            PolicyContext(**{**base, "health_state": "SLOW_DOWN"})
        )
        == PolicyDecision.SLOW_DOWN
    )
    assert (
        engine.evaluate(
            PolicyContext(
                endpoint_id="POST:/v3/payments",
                method="POST",
                path_template="/v3/payments",
                attack_type="FARE_TAMPER",
                business_domain="payment",
                is_payment_mutation=True,
                flow_template_approved=False,
            )
        )
        == PolicyDecision.HAND_OVER
    )
    assert (
        engine.evaluate(
            PolicyContext(
                endpoint_id="POST:/v3/payments",
                method="POST",
                path_template="/v3/payments",
                attack_type="FARE_TAMPER",
                business_domain="payment",
                is_payment_mutation=True,
                flow_template_approved=True,
            )
        )
        == PolicyDecision.PROCEED
    )
    assert (
        engine.evaluate(
            PolicyContext(
                **{
                    **base,
                    "is_high_severity": True,
                    "confidence": 0.4,
                }
            )
        )
        == PolicyDecision.HAND_OVER
    )


@pytest.mark.asyncio
async def test_phase4_full_run_detects_all_planted_flaws_with_zero_scope_violations(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    vault = CredentialVault.from_env()
    client, audit = _build_client(live_mock_target, tmp_path, vault)
    store = KnowledgeGraphStore(tmp_path / "phase4_full.db")

    try:
        async with client:
            await _seed_graph_and_canaries(
                store, client, vault, live_mock_target, run_id="seed-full"
            )
            # Simulate a deploy so /v3/coupons/redeem is live for coupon checks.
            deploy = await client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                json={"enable_coupon_route": True},
                run_id="seed-full",
                agent_name="test_setup",
                rule_id="SETUP-DEPLOY",
            )
            assert deploy.status_code == 200

            engine = OrchestratorEngine(
                store,
                client,
                vault,
                approve_payment_mutations=True,
            )
            result = await engine.run_full(live_mock_target, run_id="p4-full")

        rules = {h.rule_id for h in result.hits}
        expected = {
            "TIER0-BOLA",
            "TIER0-BFLA",
            "TIER0-BOPLA",
            "TIER0-AUTH-UNAUTH",
            "TIER0-AUTH-JWT-NONE",
            "TIER0-DATA-PII",
            "TIER0-INJ-SQLI",
            "TIER0-INJ-SSRF",
            "TIER2-FARE-TAMPER",
            "TIER2-NEGATIVE-QTY",
            "TIER2-SKIP-PAYMENT",
            "TIER2-DOUBLE-REFUND",
            "TIER2-COUPON-REUSE",
        }
        missing = expected - rules
        assert not missing, f"Missing expected findings: {sorted(missing)}"
        assert "TIER0-INJ-SSTI" not in rules
        assert result.scope_violations == 0
        assert result.stopped_reason is None
        assert result.tier2_plans >= 5
        assert result.tasks_executed > 0

        # Zero scope violations in the audit log and no unredacted PII/JWT leaks.
        records = audit.read_records()
        assert records, "Audit log must contain executed requests"
        assert all(r.decision == "ALLOWED" for r in records)
        raw_audit = audit.log_path.read_text(encoding="utf-8")
        assert "P-AGB-9901" not in raw_audit
        assert "P-AGA-9901" not in raw_audit
        assert "eyJ" not in raw_audit
    finally:
        store.close()


@pytest.mark.asyncio
async def test_phase4_policy_pauses_first_time_payment_mutations_for_approval(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    vault = CredentialVault.from_env()
    client, audit = _build_client(live_mock_target, tmp_path, vault)
    store = KnowledgeGraphStore(tmp_path / "phase4_handover.db")

    try:
        async with client:
            await _seed_graph_and_canaries(
                store, client, vault, live_mock_target, run_id="seed-handover"
            )
            await client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                json={"enable_coupon_route": True},
                run_id="seed-handover",
                agent_name="test_setup",
                rule_id="SETUP-DEPLOY",
            )

            engine = OrchestratorEngine(
                store,
                client,
                vault,
                approve_payment_mutations=False,
            )
            result = await engine.run_full(
                live_mock_target, run_id="p4-handover"
            )

        rules = {h.rule_id for h in result.hits}
        # Payment-path mutations must be paused in PENDING approval.
        assert "TIER2-FARE-TAMPER" not in rules
        assert "TIER2-SKIP-PAYMENT" not in rules
        assert "TIER2-DOUBLE-REFUND" not in rules
        assert "TIER2-COUPON-REUSE" not in rules
        assert result.policy_decisions.get("HAND_OVER", 0) >= 4
        assert len(result.approvals_created) >= 4
        assert result.scope_violations == 0

        pending = store.list_approvals(status="PENDING")
        assert len(pending) >= 4
        assert {a.action_type for a in pending} >= {
            "FARE_TAMPER",
            "DOUBLE_REFUND",
            "SKIP_PAYMENT",
            "COUPON_REUSE",
        }
        raw_audit = audit.log_path.read_text(encoding="utf-8")
        assert "P-AGB-9901" not in raw_audit
        assert "P-AGA-9901" not in raw_audit
    finally:
        store.close()


@pytest.mark.asyncio
async def test_phase4_tier2_planner_llm_fallback_cache_and_delta_run(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    vault = CredentialVault.from_env()
    client, audit = _build_client(live_mock_target, tmp_path, vault)
    store = KnowledgeGraphStore(tmp_path / "phase4_delta.db")

    try:
        # ---- Planner-level tests (LLM key set, but provider unavailable) ----
        monkeypatch.setenv("GEMINI_API_KEY", "dummy-key-for-fallback-test")
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        endpoints = [
            EndpointNode(method="POST", path_template="/v3/holds"),
            EndpointNode(method="POST", path_template="/v3/bookings"),
            EndpointNode(method="POST", path_template="/v3/bookings/{id}/confirm"),
            EndpointNode(method="POST", path_template="/v3/bookings/{id}/refund"),
            EndpointNode(method="POST", path_template="/v3/coupons/redeem"),
        ]
        flow = BusinessFlow(
            flow_name="booking_flow",
            edges=[
                FlowEdge(
                    flow_name="booking_flow",
                    step_order=1,
                    from_endpoint_id="POST:/v3/holds",
                    to_endpoint_id="POST:/v3/bookings",
                ),
                FlowEdge(
                    flow_name="booking_flow",
                    step_order=2,
                    from_endpoint_id="POST:/v3/bookings",
                    to_endpoint_id="POST:/v3/bookings/{id}/refund",
                ),
            ],
            endpoints=[
                "POST:/v3/holds",
                "POST:/v3/bookings",
                "POST:/v3/bookings/{id}/refund",
            ],
        )
        compressed = compress_flow(flow, {ep.id: ep for ep in endpoints})
        assert compressed["flow_name"] == "booking_flow"
        assert len(compressed["steps"]) == 3
        fingerprint = flow_fingerprint(compressed)
        assert fingerprint == flow_fingerprint(compressed)

        planner = Tier2BizLogicPlanner(store)
        assert planner.use_llm is True
        plans = planner.plan([flow], endpoints)
        by_type = {p.mutation_type: p for p in plans}
        assert set(by_type) == {
            "FARE_TAMPER",
            "NEGATIVE_QTY",
            "SKIP_PAYMENT",
            "DOUBLE_REFUND",
            "COUPON_REUSE",
        }
        # Provider SDK unavailable -> deterministic fallback keeps the demo offline-safe.
        assert all(p.source == "deterministic" for p in plans)
        assert by_type["FARE_TAMPER"].invariants == ["charged_amount == quoted_amount"]
        assert by_type["DOUBLE_REFUND"].invariants == ["total_refunded <= total_paid"]

        # Second call served from flow_fingerprint cache.
        plans_again = planner.plan([flow], endpoints)
        assert planner.cache_size == 1
        assert [p.rule_id for p in plans_again] == [p.rule_id for p in plans]
        assert planner.tokens_used == 0

        # Injected LLM generator returning valid JSON is parsed and tokens counted.
        captured: dict[str, int] = {"calls": 0}

        def fake_llm(prompt: str, model: str) -> str:
            captured["calls"] += 1
            return (
                '[{"mutation_type":"FARE_TAMPER","endpoint_id":"POST:/v3/bookings",'
                '"method":"POST","path_template":"/v3/bookings","rule_id":"TIER2-FARE-TAMPER",'
                '"description":"llm plan","invariants":["charged_amount == quoted_amount"],'
                '"payload":{"total_fare":0.01}}]'
            )

        llm_planner = Tier2BizLogicPlanner(
            store, llm_generate=fake_llm, max_tokens_per_run=500
        )
        llm_plans = llm_planner.plan([flow], endpoints)
        assert captured["calls"] == 1
        assert any(p.source == "llm" for p in llm_plans)
        assert llm_planner.tokens_used > 0
        assert llm_planner.tokens_used <= llm_planner.max_tokens_per_run

        # Raising LLM generator must fall back to deterministic rules.
        def broken_llm(prompt: str, model: str) -> str:
            raise RuntimeError("offline")

        fallback_planner = Tier2BizLogicPlanner(store, llm_generate=broken_llm)
        fallback_plans = fallback_planner.plan([flow], endpoints)
        assert all(p.source == "deterministic" for p in fallback_plans)

        # ---- Delta orchestration run against VoyageMock ----
        async with client:
            await _seed_graph_and_canaries(
                store, client, vault, live_mock_target, run_id="seed-delta"
            )
            await client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                json={"enable_coupon_route": True},
                run_id="seed-delta",
                agent_name="test_setup",
                rule_id="SETUP-DEPLOY",
            )
            delta_planner = Tier2BizLogicPlanner(store)
            engine = OrchestratorEngine(
                store,
                client,
                vault,
                tier2_planner=delta_planner,
                approve_payment_mutations=True,
            )
            result = await engine.run_delta(
                live_mock_target,
                ["/v3/coupons/redeem"],
                run_id="p4-delta",
            )

        assert result.mode == "delta"
        assert result.delta_routes == ["/v3/coupons/redeem"]
        assert result.elapsed_seconds < 90.0
        assert result.scope_violations == 0
        delta_rules = {h.rule_id for h in result.hits}
        assert "TIER2-COUPON-REUSE" in delta_rules
        # Unrelated flows are outside the coupon blast radius and are skipped.
        assert "TIER2-FARE-TAMPER" not in delta_rules
        # Blast-radius planning only queued delta-scoped endpoints.
        assert result.tasks_planned > 0
        assert delta_planner.cache_size >= 1
        raw_audit = audit.log_path.read_text(encoding="utf-8")
        assert "P-AGB-9901" not in raw_audit
        assert all(r.decision == "ALLOWED" for r in audit.read_records())
    finally:
        await client.aclose()
        store.close()


def test_tier0_planner_delta_priority_and_zombie_inheritance() -> None:
    planner = Tier0RulePlanner()
    endpoints = [
        EndpointNode(
            method="GET",
            path_template="/v3/bookings/{id}",
            business_domain="booking",
            inventory_status="ACTIVE",
        ),
        EndpointNode(
            method="GET",
            path_template="/v1/bookings/{id}",
            business_domain="booking",
            inventory_status="ZOMBIE",
        ),
        EndpointNode(
            method="GET",
            path_template="/v3/admin/commission-override",
            business_domain="admin",
            inventory_status="ACTIVE",
        ),
    ]
    delta_tasks = planner.plan_all(
        endpoints,
        delta_routes={"/v3/bookings/{id}"},
        blast_radius_routes={"GET:/v3/bookings/{id}", "GET:/v1/bookings/{id}"},
        only_delta=True,
    )
    assert delta_tasks
    assert all(t.endpoint_id != "GET:/v3/admin/commission-override" for t in delta_tasks)
    v3_bola = next(
        t
        for t in delta_tasks
        if t.endpoint_id == "GET:/v3/bookings/{id}" and t.attack_type == "bola"
    )
    assert v3_bola.is_delta is True
    v1_bola = next(
        t
        for t in delta_tasks
        if t.endpoint_id == "GET:/v1/bookings/{id}" and t.attack_type == "bola"
    )
    assert v1_bola.is_zombie_inherited is True
    assert delta_tasks[0].priority >= v3_bola.priority


def test_business_logic_plan_model_roundtrip() -> None:
    plan = FlowMutationPlan(
        flow_name="booking_flow",
        mutation_type="FARE_TAMPER",
        endpoint_id="POST:/v3/bookings",
        method="POST",
        path_template="/v3/bookings",
        rule_id="TIER2-FARE-TAMPER",
        invariants=["charged_amount == quoted_amount"],
        payload={"total_fare": 1.0},
    )
    assert plan.plan_id.startswith("t2-")
    assert plan.source == "deterministic"
    restored = FlowMutationPlan.model_validate(plan.model_dump())
    assert restored == plan
