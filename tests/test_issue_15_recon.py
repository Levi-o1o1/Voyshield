from __future__ import annotations

from pathlib import Path

from agent.app.graph.store import KnowledgeGraphStore
from agent.app.recon.crawler import ObservedRequest, export_har, ingest_har
from agent.app.recon.shadow_discovery import PassiveShadowDiscoverer
from agent.app.safety.audit import AuditLogger
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import RateLimiter
from agent.app.safety.scope import ScopeGuard


def test_passive_shadow_discovery_enforces_scope_guard(tmp_path: Path) -> None:
    scope = ScopeGuard(
        allowed_hosts={"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={80, 443, 8001},
    )
    client = SafeHttpClient(
        scope_guard=scope,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        rate_limiter=RateLimiter(max_rps=50),
    )
    discoverer = PassiveShadowDiscoverer(client, scope_guard=scope)

    ct_hosts = discoverer.filter_ct_entries(
        [
            {"name_value": "127.0.0.1\nevil.outside.test"},
            {"common_name": "*.evil.outside.test"},
        ],
        scheme="http",
    )
    assert ct_hosts == ["http://127.0.0.1"]

    wayback_paths = discoverer.filter_wayback_urls(
        [
            "http://127.0.0.1:8001/v1/bookings/12345",
            "http://evil.outside.test/admin/secret",
        ]
    )
    assert wayback_paths == ["/v1/bookings/{id}"]


def test_har_export_and_ingest_into_knowledge_graph(tmp_path: Path) -> None:
    scope = ScopeGuard(
        allowed_hosts={"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={80, 443, 8001},
    )
    observations = [
        ObservedRequest(
            role_label="sub_agent",
            method="POST",
            url="http://127.0.0.1:8001/v3/holds",
            path_template="/v3/holds",
            status=200,
            req_body={"route": "DEL-BOM"},
        ),
        ObservedRequest(
            role_label="sub_agent",
            method="POST",
            url="http://127.0.0.1:8001/v3/bookings",
            path_template="/v3/bookings",
            status=201,
        ),
        ObservedRequest(
            role_label="sub_agent",
            method="GET",
            url="http://evil.outside.test/leak",
            path_template="/leak",
            status=200,
        ),
    ]
    har_file = export_har(observations, tmp_path / "crawl.har")
    store = KnowledgeGraphStore(db_path=str(tmp_path / "kg.db"))
    result = ingest_har(har_file, store, scope_guard=scope)

    assert len(result["endpoints"]) == 2
    assert len(result["flow_edges"]) == 1
    assert result["blocked_urls"] == ["http://evil.outside.test/leak"]
