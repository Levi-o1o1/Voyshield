"""Phase 1 Gate Tests: Inline Safety Layer, Vault, Redactor & Audit Log."""

from __future__ import annotations

import ast
import asyncio
import json
import socket
import time
from pathlib import Path

import httpx
import pytest

from agent.app.safety import (
    AuditLogger,
    CredentialVault,
    HealthMonitor,
    HealthState,
    RateLimiter,
    Redactor,
    SafeHttpClient,
    ScopeGuard,
    ScopeViolationError,
    TargetUnhealthyError,
)


def _mock_dns(ip_str: str):
    def _fake_getaddrinfo(host, port, *args, **kwargs):
        family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip_str, port or 80))]

    return _fake_getaddrinfo


def test_no_direct_http_imports() -> None:
    """Static check: no agent module outside safety/http_client.py may use raw httpx/requests."""
    agent_root = Path(__file__).resolve().parent.parent / "agent" / "app"
    allowed_file = (agent_root / "safety" / "http_client.py").resolve()

    violations: list[str] = []
    for py_file in agent_root.rglob("*.py"):
        if py_file.resolve() == allowed_file:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in {"httpx", "requests", "urllib.request", "aiohttp"}:
                        violations.append(f"{py_file}: imports {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod.split(".")[0] in {"httpx", "requests", "aiohttp"} or mod == "urllib.request":
                    violations.append(f"{py_file}: imports from {mod}")

    assert not violations, f"Direct HTTP imports found outside SafeHttpClient: {violations}"


def test_scope_blocks_out_of_scope_and_bad_schemes() -> None:
    guard = ScopeGuard(allowed_hosts={"staging.travel.test"})

    with pytest.raises(ScopeViolationError, match="ALLOWED_HOSTS"):
        guard.validate("https://evil.com/steal")

    with pytest.raises(ScopeViolationError, match="Disallowed URL scheme"):
        guard.validate("file:///etc/passwd")

    with pytest.raises(ScopeViolationError, match="Disallowed URL scheme"):
        guard.validate("ftp://staging.travel.test/data")

    with pytest.raises(ScopeViolationError, match="Port"):
        guard.validate("https://staging.travel.test:9999/internal")


def test_scope_blocks_metadata_and_private_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = ScopeGuard(allowed_hosts={"mock-travel-app", "rebind.travel.test"})

    # Direct cloud metadata IP
    guard_with_ip = ScopeGuard(
        allowed_hosts={"169.254.169.254", "mock-travel-app", "rebind.travel.test"},
        allow_private_target_hosts={"169.254.169.254", "mock-travel-app"},
    )
    with pytest.raises(ScopeViolationError, match="link-local/metadata"):
        guard_with_ip.validate("http://169.254.169.254/latest/meta-data/")

    # DNS rebinding to metadata IP
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("169.254.169.254"))
    with pytest.raises(ScopeViolationError, match="link-local/metadata"):
        guard.validate("http://rebind.travel.test:8001/v3/search")

    # DNS resolving to private RFC1918 IP when not in allow_private_target_hosts
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("10.0.0.12"))
    with pytest.raises(ScopeViolationError, match="non-public IP"):
        guard.validate("http://rebind.travel.test:8001/v3/search")

    # Loopback blocked when not in allow_private_target_hosts
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("127.0.0.1"))
    with pytest.raises(ScopeViolationError, match="non-public IP"):
        guard.validate("http://rebind.travel.test:8001/v3/search")

    # Explicitly allowlisted local container host succeeds
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("172.20.0.5"))
    assert (
        guard_with_ip.validate("http://mock-travel-app:8001/health")
        == "http://mock-travel-app:8001/health"
    )


def test_safe_http_client_blocks_open_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("93.184.216.34"))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.com/phish"})

    audit = AuditLogger(tmp_path / "audit_log.jsonl")
    guard = ScopeGuard(allowed_hosts={"staging.travel.test"})
    client = SafeHttpClient(
        scope_guard=guard,
        audit_logger=audit,
        transport=httpx.MockTransport(handler),
    )

    async def _run() -> None:
        async with client:
            with pytest.raises(ScopeViolationError, match="ALLOWED_HOSTS"):
                await client.get(
                    "https://staging.travel.test/redirect",
                    run_id="r1",
                    agent_name="recon",
                    rule_id="redirect_check",
                )

    asyncio.run(_run())
    records = audit.read_records()
    assert len(records) == 1
    assert records[0].decision == "BLOCKED_SCOPE"
    assert "Unsafe redirect blocked" in (records[0].reason or "")


def test_rate_limiter_throttling() -> None:
    limiter = RateLimiter(max_rps=20.0, burst=1.0)

    async def _run() -> float:
        start = time.monotonic()
        for _ in range(4):
            await limiter.acquire()
        return time.monotonic() - start

    elapsed = asyncio.run(_run())
    # 1st token immediate from burst=1, next 3 tokens at 20 rps => ~0.15s
    assert elapsed >= 0.10


def test_health_monitor_slow_down_and_stop_circuit_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("93.184.216.34"))
    monitor = HealthMonitor(
        window_size=10,
        slow_down_error_rate=0.25,
        stop_error_rate=0.60,
        min_samples_for_trip=4,
        consecutive_error_limit=3,
    )

    monitor.record(200, 50.0)
    monitor.record(200, 60.0)
    assert monitor.state == HealthState.HEALTHY

    monitor.record(429, 100.0)
    assert monitor.state == HealthState.SLOW_DOWN
    assert monitor.rate_multiplier == 0.5

    monitor.record(503, 120.0)
    monitor.record(503, 120.0)
    assert monitor.state == HealthState.STOP
    assert monitor.rate_multiplier == 0.0

    # SafeHttpClient refuses requests once circuit breaker is open
    audit = AuditLogger(tmp_path / "audit_log.jsonl")
    client = SafeHttpClient(
        scope_guard=ScopeGuard(allowed_hosts={"staging.travel.test"}),
        health_monitor=monitor,
        audit_logger=audit,
        transport=httpx.MockTransport(lambda req: httpx.Response(200)),
    )

    async def _run() -> None:
        async with client:
            with pytest.raises(TargetUnhealthyError, match="Circuit breaker open"):
                await client.get("https://staging.travel.test/v3/search")

    asyncio.run(_run())
    records = audit.read_records()
    assert records[-1].decision == "CIRCUIT_OPEN"


def test_credential_vault_and_pii_redaction_in_audit_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns("93.184.216.34"))

    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZ2VudCJ9.signature123"
    raw_password = "SuperSecretPassword99!"
    raw_passport = "P98765432"
    raw_card = "4111-1111-1111-1234"
    raw_email = "traveller@agency-b.test"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v3/auth/login":
            return httpx.Response(200, json={"access_token": fake_jwt})
        assert request.headers.get("Authorization") == f"Bearer {fake_jwt}"
        return httpx.Response(
            200,
            json={
                "booking_id": 42,
                "email": raw_email,
                "passport_no": raw_passport,
                "card_number": raw_card,
                "token": fake_jwt,
            },
        )

    vault = CredentialVault()
    vault.register(
        handle="tok_agency_a_sub_agent",
        agency_id="agency_a",
        role="sub_agent",
        username="subagent@agency-a.test",
        password=raw_password,
    )

    # Vault public listing never exposes password or JWT
    handles_dump = json.dumps([h.__dict__ for h in vault.list_handles()])
    assert raw_password not in handles_dump
    assert fake_jwt not in handles_dump

    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(audit_path)
    client = SafeHttpClient(
        scope_guard=ScopeGuard(allowed_hosts={"staging.travel.test"}),
        audit_logger=audit,
        vault=vault,
        transport=httpx.MockTransport(handler),
    )

    async def _run() -> None:
        async with client:
            handle = await vault.acquire_token(
                client,
                "tok_agency_a_sub_agent",
                "https://staging.travel.test/v3/auth/login",
            )
            resp = await client.get(
                "https://staging.travel.test/v3/bookings/42",
                token_handle=handle,
                run_id="run-123",
                agent_name="bola_executor",
                rule_id="BOLA-01",
            )
            assert resp.status_code == 200

    asyncio.run(_run())

    raw_log_text = audit_path.read_text(encoding="utf-8")
    assert raw_password not in raw_log_text
    assert fake_jwt not in raw_log_text
    assert raw_passport not in raw_log_text
    assert raw_card not in raw_log_text
    assert raw_email not in raw_log_text
    assert "[REDACTED]" in raw_log_text
    assert "[REDACTED_JWT]" in raw_log_text
    assert "[REDACTED_PASSPORT]" in raw_log_text
    assert "[REDACTED_CARD]" in raw_log_text
    assert "[REDACTED_EMAIL]" in raw_log_text
    # Sanity check Redactor directly on nested structures
    redacted = Redactor.redact_value({"nested": {"password": raw_password, "jwt": fake_jwt}})
    assert redacted == {"nested": {"password": "[REDACTED]", "jwt": "[REDACTED_JWT]"}}
