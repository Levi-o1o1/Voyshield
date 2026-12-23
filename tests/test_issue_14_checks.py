from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from agent.app.executors.auth_session import AuthSessionExecutor
from agent.app.executors.business_logic import BusinessLogicExecutor
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.planners.tier0_rules import Tier0Task
from agent.app.planners.tier2_bizlogic import FlowMutationPlan
from agent.app.safety.audit import AuditLogger
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import RateLimiter
from agent.app.safety.scope import ScopeGuard
from agent.app.safety.vault import CredentialVault


def _deps(tmp_path: Path, handler):
    scope = ScopeGuard(
        allowed_hosts={"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={80, 443, 8001},
    )
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    limiter = RateLimiter(max_rps=100)
    vault = CredentialVault.from_env()
    for prof in vault.list_handles():
        vault.set_token(prof.handle, f"jwt-{prof.handle}")
    client = SafeHttpClient(
        scope_guard=scope,
        audit_logger=audit,
        rate_limiter=limiter,
        vault=vault,
        transport=httpx.MockTransport(handler),
    )
    store = KnowledgeGraphStore(db_path=str(tmp_path / "kg.db"))
    return client, vault, store


def test_credential_vault_has_4_roles_x_2_agencies() -> None:
    vault = CredentialVault.from_env()
    expected = {
        "tok_agency_a_sub_agent",
        "tok_agency_a_agent",
        "tok_agency_a_admin",
        "tok_agency_a_auditor",
        "tok_agency_b_sub_agent",
        "tok_agency_b_agent",
        "tok_agency_b_admin",
        "tok_agency_b_auditor",
    }
    assert expected.issubset({p.handle for p in vault.list_handles()})


@pytest.mark.asyncio
async def test_auth_session_new_checks(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    client, vault, store = _deps(tmp_path, handler)
    executor = AuthSessionExecutor(client, vault, store, "http://127.0.0.1:8001")

    for attack, expected_param in [
        ("token_reuse", "authorization"),
        ("password_reset", "reset_token"),
        ("step_up_auth", "x-step-up-token"),
    ]:
        task = Tier0Task(
            endpoint_id=f"POST:/v3/{attack}",
            method="POST",
            path_template=f"/v3/{attack}",
            executor_name="auth_session",
            attack_type=attack,
            rule_id=f"TEST-{attack.upper()}",
        )
        hits = await executor.execute(task)
        assert len(hits) == 1
        assert hits[0].vuln_class == "AUTH"
        assert hits[0].root_param == expected_param


@pytest.mark.asyncio
async def test_business_logic_cancel_rebook(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v3/holds":
            return httpx.Response(200, json={"hold_id": "H-1"})
        if request.url.path == "/v3/quotes":
            return httpx.Response(200, json={"quote_id": "Q-1"})
        if request.url.path == "/v3/bookings":
            return httpx.Response(200, json={"booking_id": "B-1", "hold_id": "H-1"})
        if request.url.path == "/v3/bookings/B-1/cancel":
            return httpx.Response(200, json={"status": "CANCELLED"})
        return httpx.Response(404)

    client, vault, store = _deps(tmp_path, handler)
    executor = BusinessLogicExecutor(client, vault, store, "http://127.0.0.1:8001")
    plan = FlowMutationPlan(
        plan_id="plan-cancel-rebook",
        endpoint_id="POST:/v3/bookings",
        path_template="/v3/bookings",
        mutation_type="CANCEL_REBOOK",
        rule_id="T2-CANCEL-REBOOK",
    )
    hits = await executor.execute(plan)
    assert len(hits) == 1
    assert hits[0].vuln_class == "BIZLOGIC"
    assert hits[0].root_param == "booking_id"
