"""Tests for the 4 LLM-driven agents (Deployment, Bundle, Endpoint, Supervisor + HITL)."""

from __future__ import annotations

import json

import httpx
import pytest

from agent.app.graph.models import EndpointNode
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.orchestrator.policy import AutonomyPolicyEngine, PolicyContext, PolicyDecision
from agent.app.planners.llm_client import LLMGateway
from agent.app.planners.tier0_rules import Tier0RulePlanner
from agent.app.recon.js_parser import JSBundleParser, ParsedRoute
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.scope import ScopeGuard
from agent.app.triggers.webhook import ChangeTriggerService, DeployWebhookPayload


def test_llm_gateway_redacts_secrets_and_enforces_budget() -> None:
    captured_prompts: list[str] = []

    def fake_llm(prompt: str, model: str) -> str:
        captured_prompts.append(prompt)
        return '{"ok": true}'

    gw = LLMGateway(max_tokens_per_run=50, llm_generate=fake_llm, use_llm=True)
    res = gw.generate_json("Check token=supersecret123 for alice@example.com")
    assert res == {"ok": True}
    assert "supersecret123" not in captured_prompts[0]
    assert "alice@example.com" not in captured_prompts[0]
    assert gw.tokens_used > 0

    # Exhaust budget and verify fallback to None
    gw.tokens_used = 50
    assert gw.generate("another prompt") is None


def test_bundle_agent_uses_llm_classification_with_fallback() -> None:
    def fake_llm(prompt: str, model: str) -> str:
        return json.dumps(
            [
                {
                    "path_template": "/v3/custom-ledger",
                    "business_domain": "payment",
                    "data_classes": ["MONEY", "CARD"],
                    "auth_expected": True,
                    "owner_team": "ledger-team",
                }
            ]
        )

    gw = LLMGateway(llm_generate=fake_llm, use_llm=True)
    parser = JSBundleParser(llm_gateway=gw)
    nodes = parser.to_endpoint_nodes(
        [ParsedRoute(method="POST", raw_path="/v3/custom-ledger", path_template="/v3/custom-ledger")]
    )
    assert len(nodes) == 1
    assert nodes[0].business_domain == "payment"
    assert nodes[0].owner_team == "ledger-team"
    assert "CARD" in nodes[0].data_classes


def test_endpoint_agent_augments_tier0_with_llm_hypotheses() -> None:
    ep = EndpointNode(
        id="POST:/v3/custom-export",
        method="POST",
        path_template="/v3/custom-export",
        business_domain="general",
    )

    def fake_llm(prompt: str, model: str) -> str:
        return json.dumps(
            [
                {
                    "endpoint_id": "POST:/v3/custom-export",
                    "attack_type": "ssrf",
                    "priority": 95,
                }
            ]
        )

    gw = LLMGateway(llm_generate=fake_llm, use_llm=True)
    planner = Tier0RulePlanner(llm_gateway=gw)
    tasks = planner.plan_all([ep])
    assert any(t.rule_id == "TIER0-INJ-SSRF" and t.priority == 95 for t in tasks)


def test_supervisor_agent_preserves_deterministic_gates_and_can_escalate_hitl() -> None:
    def fake_llm(prompt: str, model: str) -> str:
        # Even if LLM says PROCEED, deterministic STOP/HAND_OVER must win;
        # on borderlines we can test escalation to HAND_OVER.
        if "custom-export" in prompt:
            return json.dumps({"decision": "HAND_OVER", "reason": "Novel export endpoint needs human review"})
        return json.dumps({"decision": "PROCEED", "reason": "Safe"})

    gw = LLMGateway(llm_generate=fake_llm, use_llm=True)
    policy = AutonomyPolicyEngine(llm_gateway=gw)

    # Deterministic STOP cannot be overridden by LLM
    stop_eval = policy.evaluate_with_reason(
        PolicyContext(
            endpoint_id="GET:/v3/bookings",
            method="GET",
            path_template="/v3/bookings",
            attack_type="bola",
            scope_error=True,
        )
    )
    assert stop_eval.decision == PolicyDecision.STOP

    # Deterministic HAND_OVER on payment mutation cannot be overridden by LLM
    pay_eval = policy.evaluate_with_reason(
        PolicyContext(
            endpoint_id="POST:/v3/payments",
            method="POST",
            path_template="/v3/payments",
            attack_type="FARE_TAMPER",
            is_payment_mutation=True,
            flow_template_approved=False,
        )
    )
    assert pay_eval.decision == PolicyDecision.HAND_OVER

    # LLM Supervisor can escalate a PROCEED candidate to HAND_OVER (HITL)
    esc_eval = policy.evaluate_with_reason(
        PolicyContext(
            endpoint_id="POST:/v3/custom-export",
            method="POST",
            path_template="/v3/custom-export",
            attack_type="ssrf",
        )
    )
    assert esc_eval.decision == PolicyDecision.HAND_OVER
    assert "[LLM Supervisor]" in esc_eval.reason


@pytest.mark.asyncio
async def test_deployment_agent_infers_impacted_routes_from_release_notes(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, text="<html><script src='/app.js'></script></html>")
        return httpx.Response(200, text="apiCall('GET', '/v3/bookings/${id}')")

    transport = httpx.MockTransport(handler)
    scope = ScopeGuard(allowed_hosts={"127.0.0.1"}, allow_private_target_hosts={"127.0.0.1"})
    store = KnowledgeGraphStore(str(tmp_path / "kg.db"))

    def fake_llm(prompt: str, model: str) -> str:
        return json.dumps(
            {
                "impacted_routes": ["/v3/payments"],
                "risk_summary": "Checkout refactor may impact /v3/payments",
            }
        )

    gw = LLMGateway(llm_generate=fake_llm, use_llm=True)
    svc = ChangeTriggerService(llm_gateway=gw)
    payload = DeployWebhookPayload(
        deploy_id="dep-llm-1",
        release_notes="Refactored checkout discount calculation",
        changed_files=["app/checkout.py"],
        target_url="http://127.0.0.1:8001",
    )
    async with SafeHttpClient(scope_guard=scope, transport=transport) as client:
        delta = await svc.process_deploy(payload, client, store)

    assert "/v3/payments" in delta.modified_routes
    assert any("[LLM Deploy Agent]" in h for h in delta.release_hints)
    store.close()


def test_llm_gateway_supports_groq_provider(monkeypatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_key")
    monkeypatch.delenv("TIER1_MODEL", raising=False)
    monkeypatch.delenv("TIER2_MODEL", raising=False)

    calls: list[tuple[str, str]] = []

    class _FakeMsg:
        content = '{"status": "groq_ok"}'

    class _FakeChoice:
        message = _FakeMsg()

    class _FakeResp:
        choices = [_FakeChoice()]

    class _FakeCompletions:
        def create(self, *, model: str, messages: list[dict[str, str]]) -> _FakeResp:
            calls.append((model, messages[0]["content"]))
            return _FakeResp()

    class _FakeChat:
        completions = _FakeCompletions()

    class _FakeGroqClient:
        def __init__(self, *, api_key: str) -> None:
            assert api_key == "gsk_test_key"
            self.chat = _FakeChat()

    class _FakeGroqMod:
        Groq = _FakeGroqClient

    import importlib

    real_import = importlib.import_module

    def _fake_import(name: str):
        if name == "groq":
            return _FakeGroqMod
        return real_import(name)

    monkeypatch.setattr(importlib, "import_module", _fake_import)

    gw = LLMGateway()
    assert gw.use_llm is True
    assert gw.tier1_model == "llama-3.1-8b-instant"
    assert gw.tier2_model == "llama-3.3-70b-versatile"
    out = gw.generate_json("hello groq", tier=1)
    assert out == {"status": "groq_ok"}
    assert calls[0][0] == "llama-3.1-8b-instant"
