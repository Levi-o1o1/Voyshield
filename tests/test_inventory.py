"""Phase 3 Gate Tests: 30-90d API Inventory, Zombie/Shadow Classifier & Zombie Inheritance."""

from __future__ import annotations

import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
import uvicorn

from agent.app.graph import EndpointNode, KnowledgeGraphStore, VerifiedFinding
from agent.app.inventory import (
    GatewayLogParser,
    InventoryClassifier,
    ZombieInheritanceQueue,
)
from agent.app.safety import AuditLogger, RateLimiter, SafeHttpClient, ScopeGuard
from mock_target.app import STATE as MOCK_STATE
from mock_target.app import app as mock_app

REPO_ROOT = Path(__file__).resolve().parent.parent
GATEWAY_LOG_PATH = REPO_ROOT / "mock_target" / "sample_logs" / "gateway_90d.jsonl"
OWNERS_PATH = REPO_ROOT / "mock_target" / "owners.json"


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_mock_target() -> str:
    """Run VoyageMock on an ephemeral 127.0.0.1 port."""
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


def test_log_parser_filters_scanners_and_normalizes_jsonl() -> None:
    parser = GatewayLogParser(window_days=90)
    result = parser.parse_file(GATEWAY_LOG_PATH)

    assert result.total_lines == 650
    assert result.filtered_scanner_entries > 0
    assert result.malformed_lines == 0
    assert "GET:/wp-login.php" not in result.endpoints

    bookings_stats = result.endpoints.get("GET:/v3/bookings/{id}")
    assert bookings_stats is not None
    assert bookings_stats.traffic_count_90d > 0
    assert bookings_stats.last_seen is not None

    search_stats = result.endpoints.get("GET:/v3/search")
    assert search_stats is not None
    assert search_stats.traffic_count_90d > 0

    assert "GET:/v1/bookings/{id}" not in result.endpoints
    assert "GET:/partner/v2/fare-sync" in result.endpoints
    assert "GET:/internal/debug/bookings-dump" in result.endpoints


def test_log_parser_clf_and_window_filtering() -> None:
    lines = [
        '10.0.0.1 - portal-web-ui [18/Dec/2026:10:00:00 +0000] "GET /v3/bookings/BK-9912A HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
        '10.0.0.2 - - [18/Dec/2026:10:05:00 +0000] "GET /v3/bookings/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1" 200 512 "-" "sqlmap/1.7"',
        '10.0.0.3 - ops-curl [01/Jan/2025:10:00:00 +0000] "GET /internal/debug/bookings-dump HTTP/1.1" 200 100 "-" "curl/8.0"',
        "not a valid log line",
    ]
    parser = GatewayLogParser(window_days=90)
    result = parser.parse_lines(lines, reference_time=datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc))

    assert result.filtered_scanner_entries == 1
    assert result.outside_window_entries == 1
    assert result.malformed_lines == 1
    assert result.parsed_entries == 1
    assert result.endpoints["GET:/v3/bookings/{id}"].traffic_count_90d == 1


@pytest.mark.asyncio
async def test_phase3_inventory_classification_and_zombie_inheritance(
    live_mock_target: str, tmp_path: Path
) -> None:
    store = KnowledgeGraphStore(tmp_path / "phase3.db")
    port = int(live_mock_target.rsplit(":", 1)[1])
    guard = ScopeGuard(
        allowed_hosts={"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={port},
    )
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = SafeHttpClient(
        scope_guard=guard,
        rate_limiter=RateLimiter(max_rps=100.0),
        audit_logger=audit,
    )

    try:
        # Seed Knowledge Graph with discovered /v3/ routes (simulating Phase 2 Recon)
        discovered_v3 = [
            ("POST", "/v3/auth/login"),
            ("GET", "/v3/search"),
            ("POST", "/v3/holds"),
            ("POST", "/v3/quotes"),
            ("POST", "/v3/bookings"),
            ("GET", "/v3/bookings/{id}"),
            ("GET", "/v3/invoices/{id}"),
            ("POST", "/v3/payments"),
            ("POST", "/v3/bookings/{id}/confirm"),
            ("POST", "/v3/bookings/{id}/cancel"),
            ("POST", "/v3/bookings/{id}/refund"),
            ("GET", "/v3/profile"),
        ]
        for method, path in discovered_v3:
            store.upsert_endpoint(
                EndpointNode(
                    method=method,
                    path_template=path,
                    discovered_via="playwright",
                    inventory_status="ACTIVE",
                )
            )

        log_parser = GatewayLogParser(window_days=90)
        log_result = log_parser.parse_file(GATEWAY_LOG_PATH)

        classifier = InventoryClassifier(
            store,
            client,
            owners_path=OWNERS_PATH,
        )
        report = await classifier.classify(live_mock_target, log_result, run_id="phase3-gate")

        # 1. ACTIVE: /v3/bookings/{id}
        v3_booking = report.get_by_path("/v3/bookings/{id}", method="GET")
        assert v3_booking is not None
        assert v3_booking.inventory_status == "ACTIVE"
        assert v3_booking.traffic_count_90d > 0
        assert v3_booking.last_seen is not None
        assert v3_booking.likely_owner == "booking-core-team"
        assert v3_booking.recommended_action is None

        # 2. ZOMBIE: /v1/bookings/{id}
        v1_booking = report.get_by_path("/v1/bookings/{id}", method="GET")
        assert v1_booking is not None
        assert v1_booking.inventory_status == "ZOMBIE"
        assert v1_booking.traffic_count_90d == 0
        assert v1_booking.probe_status_code is not None
        assert v1_booking.probe_status_code != 404
        assert v1_booking.likely_owner == "legacy-booking-team"
        assert v1_booking.recommended_action == "decommission"

        # 3. SHADOW: /partner/v2/fare-sync & /internal/debug/bookings-dump
        partner_sync = report.get_by_path("/partner/v2/fare-sync", method="GET")
        assert partner_sync is not None
        assert partner_sync.inventory_status == "SHADOW"
        assert partner_sync.traffic_count_90d > 0
        assert partner_sync.unauth_reachable is True
        assert partner_sync.likely_owner == "partner-integrations-team"
        assert partner_sync.recommended_action == "restrict"
        assert "FINANCIAL" in partner_sync.data_classes

        debug_dump = report.get_by_path("/internal/debug/bookings-dump", method="GET")
        assert debug_dump is not None
        assert debug_dump.inventory_status == "SHADOW"
        assert debug_dump.traffic_count_90d > 0
        assert debug_dump.unauth_reachable is True
        assert debug_dump.likely_owner == "platform-sre-team"
        assert debug_dump.recommended_action == "restrict"
        assert "BOOKING_DATA" in debug_dump.data_classes
        assert "PASSPORT" in debug_dump.data_classes

        # 4. Knowledge Graph persisted all 3 statuses
        stored_v1 = store.get_endpoint("GET:/v1/bookings/{id}")
        assert stored_v1 is not None
        assert stored_v1.inventory_status == "ZOMBIE"

        stored_shadow = store.get_endpoint("GET:/partner/v2/fare-sync")
        assert stored_shadow is not None
        assert stored_shadow.inventory_status == "SHADOW"

        # 5. Idempotency check: second classify() preserves classifications
        report_second = await classifier.classify(live_mock_target, log_result, run_id="phase3-gate-2")
        assert report_second.get_by_path("/v3/bookings/{id}", method="GET").inventory_status == "ACTIVE"
        assert report_second.get_by_path("/v1/bookings/{id}", method="GET").inventory_status == "ZOMBIE"
        assert report_second.get_by_path("/partner/v2/fare-sync", method="GET").inventory_status == "SHADOW"

        # 6. Zombie Inheritance: verified /v3/bookings/{id} bug auto-queues /v1/bookings/{id}
        finding = VerifiedFinding(
            finding_id="find-v3-bola-1",
            dedup_key="/v3/bookings/{id}|BOLA|booking_id",
            title="Cross-agency BOLA on /v3/bookings/{id}",
            vuln_class="BOLA",
            owasp_api_category="API1:2023",
            endpoint_id="GET:/v3/bookings/{id}",
            method="GET",
            root_param="booking_id",
            severity="CRITICAL",
            business_impact_score=9.5,
            business_context_reason="Exposes cross-agency passenger passport numbers.",
            confidence=0.98,
            owner_team="booking-core-team",
            proof={"status": 200},
            suggested_fix="Enforce agency_id ownership check.",
        )
        tasks = classifier.plan_zombie_inheritance(finding)
        assert len(tasks) == 1
        assert tasks[0].target_endpoint_id == "GET:/v1/bookings/{id}"
        assert tasks[0].vuln_class == "BOLA"
        assert tasks[0].rule_id == "ZOMBIE-INHERIT-BOLA"

        # Duplicate finding should not re-queue the same sibling
        assert classifier.plan_zombie_inheritance(finding) == []
        assert len(classifier.zombie_queue.drain()) == 1

        # Standalone ZombieInheritanceQueue works identically
        standalone_queue = ZombieInheritanceQueue(store)
        assert len(standalone_queue.on_verified_finding(finding)) == 1
    finally:
        await client.aclose()
        store.close()
