from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from agent.app.graph.store import KnowledgeGraphStore
from agent.app.metrics.evaluator import BenchmarkEvaluator
from agent.app.pipeline.reporter import JiraAdapter
from agent.app.safety.audit import AuditLogger
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import RateLimiter
from agent.app.safety.scope import ScopeGuard


def test_benchmark_evaluator_includes_cost_and_inventory_pr(tmp_path: Path) -> None:
    store = KnowledgeGraphStore(db_path=str(tmp_path / "kg.db"))
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    evaluator = BenchmarkEvaluator(store, audit_logger=audit)
    metrics = evaluator.evaluate()

    assert "cost_per_verified_finding_usd" in metrics
    assert "inventory_precision_recall" in metrics
    assert "hungarian_matched_tp" in metrics
    assert set(metrics["inventory_precision_recall"].keys()) == {"ACTIVE", "ZOMBIE", "SHADOW"}


@pytest.mark.asyncio
async def test_jira_adapter_live_delivery_and_transition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = JiraAdapter()
    assert adapter.is_live_configured() is False

    monkeypatch.setenv("JIRA_BASE_URL", "http://127.0.0.1:8095")
    monkeypatch.setenv("JIRA_EMAIL", "sec@voyshield.test")
    monkeypatch.setenv("JIRA_API_TOKEN", "secret-token")
    monkeypatch.setenv("JIRA_PROJECT_KEY", "VOY")
    assert adapter.is_live_configured() is True

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path.endswith("/rest/api/3/issue"):
            return httpx.Response(201, json={"key": "VOY-42"})
        if request.url.path.endswith("/transitions"):
            return httpx.Response(204)
        return httpx.Response(404)

    scope = ScopeGuard(
        allowed_hosts={"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={80, 443, 8095},
    )
    client = SafeHttpClient(
        scope_guard=scope,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        rate_limiter=RateLimiter(max_rps=50),
        transport=httpx.MockTransport(handler),
    )

    ticket = {
        "finding_id": "f-1",
        "severity": "HIGH",
        "title": "IDOR on /v1/bookings",
        "vuln_class": "IDOR",
        "owner_team": "bookings",
    }
    created = await adapter.deliver_live(client, ticket)
    assert created == {"key": "VOY-42"}

    transitioned = await adapter.transition_issue(client, "VOY-42", "31")
    assert transitioned is True
    assert "/rest/api/3/issue" in seen
    assert "/rest/api/3/issue/VOY-42/transitions" in seen
