from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from agent.app.executors.zap_adapter import NucleiTemplateAdapter, ZapScannerAdapter
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.audit import AuditLogger
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import RateLimiter
from agent.app.safety.scope import ScopeGuard, ScopeViolationError
from agent.app.safety.vault import CredentialVault


def _build_deps(tmp_path: Path, allowed_hosts: set[str] | None = None):
    scope = ScopeGuard(
        allowed_hosts=allowed_hosts or {"127.0.0.1"},
        allow_private_target_hosts={"127.0.0.1"},
        allowed_ports={80, 443, 8001},
    )
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    limiter = RateLimiter(max_rps=100)
    http_client = SafeHttpClient(scope_guard=scope, audit_logger=audit, rate_limiter=limiter)
    vault = CredentialVault()
    store = KnowledgeGraphStore(db_path=str(tmp_path / "kg.db"))
    return scope, audit, limiter, http_client, vault, store


@pytest.mark.asyncio
async def test_zap_adapter_disabled_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENABLE_ZAP", raising=False)
    monkeypatch.delenv("ENABLE_NUCLEI", raising=False)
    _, _, _, http_client, vault, store = _build_deps(tmp_path)

    zap = ZapScannerAdapter(http_client, vault, store, "http://127.0.0.1:8001")
    nuclei = NucleiTemplateAdapter(http_client, vault, store, "http://127.0.0.1:8001")

    assert zap.enabled is False
    assert nuclei.enabled is False
    assert await zap.execute() == []
    assert await nuclei.execute() == []


@pytest.mark.asyncio
async def test_zap_adapter_blocks_out_of_scope_target(tmp_path: Path) -> None:
    scope, audit, limiter, http_client, vault, store = _build_deps(tmp_path, allowed_hosts={"allowed.test"})
    zap = ZapScannerAdapter(
        http_client,
        vault,
        store,
        "http://evil.invalid:8001",
        enabled=True,
        scope_guard=scope,
        audit_logger=audit,
        rate_limiter=limiter,
    )

    with pytest.raises(ScopeViolationError):
        await zap.execute()

    records = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(r["decision"] == "BLOCKED_SCOPE" and r["rule_id"] == "ZAP-SCAN-DISPATCH" for r in records)


@pytest.mark.asyncio
async def test_zap_adapter_imports_openapi_and_maps_alerts(tmp_path: Path) -> None:
    scope = ScopeGuard(
        allowed_hosts={"127.0.0.1", "localhost"},
        allow_private_target_hosts={"127.0.0.1", "localhost"},
        allowed_ports={80, 443, 8001, 8090},
    )
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    limiter = RateLimiter(max_rps=100)
    vault = CredentialVault()
    store = KnowledgeGraphStore(db_path=str(tmp_path / "kg.db"))
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/JSON/core/view/alerts/":
            return httpx.Response(
                200,
                json={
                    "alerts": [
                        {
                            "pluginId": "40018",
                            "name": "SQL Injection",
                            "risk": "High",
                            "cweid": "89",
                            "url": "http://127.0.0.1:8001/api/v1/bookings?id=1",
                            "method": "GET",
                            "param": "id",
                            "evidence": "SQL syntax error for user@secret.test",
                        },
                        {
                            "pluginId": "10021",
                            "name": "Out of scope alert",
                            "risk": "Low",
                            "url": "http://other-host.invalid/leak",
                            "method": "GET",
                        },
                    ]
                },
            )
        return httpx.Response(200, json={"Result": "OK"})

    http_client = SafeHttpClient(
        scope_guard=scope,
        audit_logger=audit,
        rate_limiter=limiter,
        transport=httpx.MockTransport(handler),
    )
    zap = ZapScannerAdapter(
        http_client,
        vault,
        store,
        "http://127.0.0.1:8001",
        enabled=True,
        scope_guard=scope,
        audit_logger=audit,
        rate_limiter=limiter,
    )

    hits = await zap.execute()
    assert "/JSON/context/action/newContext/" in seen_paths
    assert "/JSON/openapi/action/importUrl/" in seen_paths
    assert "/JSON/ascan/action/scan/" in seen_paths
    assert "/JSON/core/view/alerts/" in seen_paths

    # Only the in-scope alert is returned as a CandidateHit
    assert len(hits) == 1
    hit = hits[0]
    assert hit.vuln_class == "SQLI"
    assert hit.rule_id == "ZAP-40018"
    assert hit.root_param == "id"
    assert hit.confidence == 0.90
    assert hit.path_template == "/api/v1/bookings"


@pytest.mark.asyncio
async def test_nuclei_adapter_runs_yaml_template_through_safe_client(tmp_path: Path) -> None:
    tpl_dir = tmp_path / "templates"
    tpl_dir.mkdir()
    (tpl_dir / "env-leak.yaml").write_text(
        """
id: env-leak
info:
  name: Exposed .env
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers:
      - type: word
        words:
          - "DB_PASSWORD="
""".strip(),
        encoding="utf-8",
    )

    scope, audit, limiter, _, vault, store = _build_deps(tmp_path, allowed_hosts={"127.0.0.1"})
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="DB_PASSWORD=supersecret"))
    http_client = SafeHttpClient(scope_guard=scope, audit_logger=audit, rate_limiter=limiter, transport=transport)

    nuclei = NucleiTemplateAdapter(
        http_client,
        vault,
        store,
        "http://127.0.0.1:8001",
        enabled=True,
        templates_dir=tpl_dir,
    )
    hits = await nuclei.execute()
    assert len(hits) == 1
    assert hits[0].rule_id == "NUCLEI-env-leak"
    assert hits[0].vuln_class == "NUCLEI_MATCH"
    assert hits[0].confidence == 0.90
