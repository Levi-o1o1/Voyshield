"""Phase 2 Gate Tests: Knowledge Graph, OpenAPI 3.0.3 Export, Recon, Triggers & Canaries."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
import yaml

from agent.app.graph import (
    ApprovalRequest,
    CanaryRecord,
    DeployRun,
    EndpointNode,
    FlowEdge,
    KnowledgeGraphStore,
    VerifiedFinding,
    build_openapi_spec,
    export_openapi_json,
    export_openapi_yaml,
    parameterize_path,
)
from agent.app.recon import CanarySeeder, JSBundleParser, PlaywrightCrawler
from agent.app.safety import AuditLogger, CredentialVault, SafeHttpClient, ScopeGuard
from agent.app.triggers import ChangeTriggerService, DeployWebhookPayload
from mock_target.app import STATE as MOCK_STATE
from mock_target.app import app as mock_app


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_mock_target() -> str:
    """Run VoyageMock on an ephemeral 127.0.0.1 port for real Playwright & HTTP tests."""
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


# ----------------------------------------------------------------------
# Phase 2A Unit Tests: Models, Path Parameterization, Store, NetworkX, OpenAPI
# ----------------------------------------------------------------------
def test_path_parameterization() -> None:
    assert parameterize_path("/v3/bookings/9812") == "/v3/bookings/{id}"
    assert (
        parameterize_path("/v3/users/550e8400-e29b-41d4-a716-446655440000")
        == "/v3/users/{id}"
    )
    assert parameterize_path("/v3/bookings/BK-9912A?expand=true") == "/v3/bookings/{id}"
    assert parameterize_path("/v1/bookings/42/confirm") == "/v1/bookings/{id}/confirm"
    assert parameterize_path("/v3/search") == "/v3/search"


def test_knowledge_graph_crud_and_networkx_traversal(tmp_path: Path) -> None:
    store = KnowledgeGraphStore(tmp_path / "kg.db")
    try:
        assert store.is_empty()

        ep_search = store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v3/search",
                params={"query": {"q": "string"}},
                roles_allowed=["agency_a:sub_agent"],
                business_domain="search",
                owner_team="search",
            )
        )
        ep_book_v3 = store.upsert_endpoint(
            EndpointNode(
                method="POST",
                path_template="/v3/bookings",
                params={"body": {"hold_id": "integer", "quote_id": "integer"}},
                roles_allowed=["agency_a:sub_agent"],
                business_domain="booking",
                data_classes=["PII", "FARE"],
                owner_team="bookings",
            )
        )
        ep_get_v3 = store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v3/bookings/101",
                roles_allowed=["agency_a:sub_agent"],
                business_domain="booking",
                data_classes=["PII", "PASSPORT"],
                owner_team="bookings",
            )
        )
        ep_get_v1 = store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v1/bookings/101",
                business_domain="booking",
                inventory_status="ZOMBIE",
                owner_team="bookings",
                discovered_via="version_probe",
            )
        )
        assert not store.is_empty()
        assert ep_get_v3.id == "GET:/v3/bookings/{id}"

        # Merge roles on re-upsert
        merged = store.upsert_endpoint(
            EndpointNode(
                method="GET",
                path_template="/v3/bookings/{id}",
                roles_allowed=["agency_b:sub_agent"],
            )
        )
        assert sorted(merged.roles_allowed) == ["agency_a:sub_agent", "agency_b:sub_agent"]

        # FlowEdges & BusinessFlows
        store.add_flow_edge(
            FlowEdge(
                flow_name="booking_flow",
                step_order=1,
                from_endpoint_id=ep_search.id,
                to_endpoint_id=ep_book_v3.id,
            )
        )
        store.add_flow_edge(
            FlowEdge(
                flow_name="booking_flow",
                step_order=2,
                from_endpoint_id=ep_book_v3.id,
                to_endpoint_id=ep_get_v3.id,
            )
        )
        flows = store.get_business_flows()
        assert len(flows) == 1
        assert flows[0].endpoints == [ep_search.id, ep_book_v3.id, ep_get_v3.id]

        # NetworkX connected neighbors & blast radius
        neighbors = store.get_connected_neighbors(ep_book_v3.id, max_hops=1)
        assert set(neighbors) == {ep_search.id, ep_get_v3.id}
        blast = store.get_blast_radius(["/v3/bookings/{id}"])
        assert ep_book_v3.id in blast
        assert ep_get_v1.id in blast

        # Version sibling lookup (v3 <-> v1)
        siblings = store.find_version_siblings(ep_get_v3.id)
        assert [s.id for s in siblings] == [ep_get_v1.id]

        # Canaries CRUD
        canary = store.upsert_canary(
            CanaryRecord(
                id="can_1",
                agency_id="agency_b",
                role="sub_agent",
                resource_type="booking",
                resource_id="42",
                canary_marker="CANARY-AGB-001",
                extra={"canary_passport": "P-AGB-9901"},
            )
        )
        assert store.get_canary("can_1") == canary
        assert len(store.list_canaries(agency_id="agency_b")) == 1

        # Findings CRUD
        finding = store.upsert_finding(
            VerifiedFinding(
                finding_id="fnd_1",
                dedup_key="/v3/bookings/{id}|BOLA|booking_id",
                title="Cross-Agency BOLA on Bookings",
                vuln_class="BOLA",
                owasp_api_category="API1:2023",
                endpoint_id=ep_get_v3.id,
                method="GET",
                root_param="booking_id",
                severity="CRITICAL",
                business_impact_score=9.5,
                business_context_reason="Exposes Agency B passport PII",
                confidence=0.98,
                owner_team="bookings",
                proof={"oracle_match": "CANARY-AGB-001"},
                suggested_fix="Enforce agency_id == user.agency_id",
            )
        )
        assert store.get_finding("fnd_1") == finding
        assert len(store.list_findings(severity="CRITICAL")) == 1

        # Approvals CRUD
        approval = store.upsert_approval(
            ApprovalRequest(
                approval_id="apr_1",
                run_id="run_1",
                action_type="PAYMENT_MUTATION_TEST",
                endpoint_id="POST:/v3/payments",
                description="Test negative payment amount",
                planned_payload={"amount": -100},
            )
        )
        assert store.get_approval("apr_1") == approval
        assert len(store.list_approvals(status="PENDING")) == 1

        # DeployRuns CRUD
        run = store.upsert_deploy_run(
            DeployRun(run_id="run_1", deploy_id="dep_1", trigger_type="webhook")
        )
        assert store.get_deploy_run("run_1") == run
        assert len(store.list_deploy_runs()) == 1

        # OpenAPI 3.0.3 JSON & YAML Export
        spec_json = export_openapi_json(store)
        spec_from_json = json.loads(spec_json)
        spec_from_yaml = yaml.safe_load(export_openapi_yaml(store))
        assert spec_from_json["openapi"] == "3.0.3"
        assert spec_from_yaml["openapi"] == "3.0.3"
        assert "bearerAuth" in spec_from_json["components"]["securitySchemes"]
        assert "/v3/bookings/{id}" in spec_from_json["paths"]
        op = spec_from_json["paths"]["/v3/bookings/{id}"]["get"]
        assert op["x-inventory-status"] == "ACTIVE"
        assert op["x-owner-team"] == "bookings"
        assert any(p["name"] == "id" and p["in"] == "path" for p in op["parameters"])
    finally:
        store.close()


# ----------------------------------------------------------------------
# Phase 2B Gate Test: Recon, JS Parser, Playwright, Canary Seeder & Triggers
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_phase2_recon_canary_trigger_and_openapi_gate(
    live_mock_target: str,
    tmp_path: Path,
) -> None:
    port = int(live_mock_target.rsplit(":", 1)[1])
    scope_guard = ScopeGuard(
        allowed_hosts={"127.0.0.1", "localhost"},
        allow_private_target_hosts={"127.0.0.1", "localhost"},
        allowed_ports={port},
    )
    audit_logger = AuditLogger(log_path=tmp_path / "audit.jsonl")
    vault = CredentialVault.from_env()
    store = KnowledgeGraphStore(tmp_path / "phase2_gate.db")

    try:
        # 1. JSBundleParser discovers hidden & UI routes from VoyageMock /static/app.js
        js_parser = JSBundleParser()
        async with SafeHttpClient(
            scope_guard=scope_guard,
            audit_logger=audit_logger,
            vault=vault,
        ) as client:
            bundle_hash, bundle_urls, js_nodes = await js_parser.discover_from_target(
                client, live_mock_target, store=store, run_id="gate-js"
            )
            assert bundle_hash
            assert len(bundle_urls) == 1
            js_paths = {n.path_template for n in js_nodes}
            assert "/v3/admin/commission-override" in js_paths
            assert "/v3/supplier/callback-preview" in js_paths
            assert "/v3/admin/users/promote" in js_paths
            assert "/v3/bookings/{id}/confirm" in js_paths

            # 2. PlaywrightCrawler exercises multi-role UI flows & captures XHR + FlowEdges
            crawler = PlaywrightCrawler(
                scope_guard=scope_guard,
                audit_logger=audit_logger,
                vault=vault,
            )
            crawl_result = await crawler.crawl(
                live_mock_target,
                store=store,
                token_handles=["tok_agency_a_sub_agent", "tok_agency_b_agent"],
                run_id="gate-pw",
            )
            assert crawl_result["observations_count"] >= 8
            assert len(crawl_result["flow_edges"]) >= 4
            crawled_paths = {ep.path_template for ep in store.list_endpoints()}
            assert "/v3/auth/login" in crawled_paths
            assert "/v3/search" in crawled_paths
            assert "/v3/holds" in crawled_paths
            assert "/v3/quotes" in crawled_paths
            assert "/v3/bookings" in crawled_paths
            assert "/v3/payments" in crawled_paths

            # Verify BusinessFlow persisted
            flows = store.get_business_flows()
            assert any(f.flow_name == "booking_payment_refund" for f in flows)

            # 3. CanarySeeder creates Agency B & Agency A booking + invoice canaries
            seeder = CanarySeeder(vault)
            canaries = await seeder.seed_all(
                client, live_mock_target, store, run_id="gate-canary"
            )
            assert len(canaries) == 4
            agb_canaries = store.list_canaries(agency_id="agency_b")
            aga_canaries = store.list_canaries(agency_id="agency_a")
            assert len(agb_canaries) == 2
            assert any(c.canary_marker.startswith("CANARY-AGB-") for c in agb_canaries)
            assert any(c.canary_marker.startswith("CANARY-AGA-") for c in aga_canaries)

            # 4. ChangeTriggerService detects simulated JS deploy diff
            trigger_svc = ChangeTriggerService()
            baseline_delta = await trigger_svc.process_deploy(
                DeployWebhookPayload(deploy_id="dep-001", target_url=live_mock_target),
                client,
                store,
                log_routes=["/partner/v2/fare-sync", "/v3/search"],
                run_id="gate-trig-1",
            )
            assert baseline_delta.requires_full_recon is False
            assert "/partner/v2/fare-sync" in baseline_delta.unseen_log_routes

            # Trigger simulated deploy on VoyageMock (enables /v3/coupons/redeem in app.js)
            sim_resp = await client.request(
                "POST",
                f"{live_mock_target}/admin/simulate-deploy",
                run_id="gate-sim",
                agent_name="test",
            )
            assert sim_resp.status_code == 200

            deploy_delta = await trigger_svc.process_deploy(
                DeployWebhookPayload(
                    deploy_id="dep-002",
                    target_url=live_mock_target,
                    release_notes="Added coupon redemption endpoint",
                    changed_files=["mock_target/static/app.js"],
                ),
                client,
                store,
                run_id="gate-trig-2",
            )
            assert deploy_delta.js_bundle_hash_prev == baseline_delta.js_bundle_hash_curr
            assert deploy_delta.js_bundle_hash_curr != deploy_delta.js_bundle_hash_prev
            assert "/v3/coupons/redeem" in deploy_delta.added_routes

            # 5. Export valid OpenAPI 3.0.3 spec from populated Knowledge Graph
            spec = build_openapi_spec(store, server_url=live_mock_target)
            assert spec["openapi"] == "3.0.3"
            assert "/v3/bookings" in spec["paths"]
            assert "/v3/coupons/redeem" in spec["paths"]
            assert "/v3/admin/users/promote" in spec["paths"]
    finally:
        store.close()
        MOCK_STATE.reset()
