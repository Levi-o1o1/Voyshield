"""Phase 6B Gate Tests: Full Docker Compose stack & end-to-end lifecycle.

The in-process test always runs and exercises the complete lifecycle against
VoyageMock via the FastAPI app. The Docker test builds and starts the real
3-container stack, waits for healthchecks, and drives the same lifecycle over
HTTP on ports 8000/8001/3000. It skips only when a Docker daemon is absent.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from agent.app.main import app as agent_api_app
from mock_target.app import STATE as MOCK_STATE
from mock_target.app import app as mock_app

REPO_ROOT = Path(__file__).resolve().parent.parent
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")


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


def _assert_no_unredacted_secrets(raw_log: str) -> None:
    assert "P-AGB-9901" not in raw_log, "Canary passport leaked in audit log"
    assert "P-AGA-9901" not in raw_log, "Canary passport leaked in audit log"
    assert "TestPassA1!" not in raw_log, "Agency A password leaked in audit log"
    assert "TestAdminA1!" not in raw_log, "Admin password leaked in audit log"
    assert "TestPassB1!" not in raw_log, "Agency B password leaked in audit log"
    assert "subagent@agency-a.test" not in raw_log, "Email leaked in audit log"
    assert not _JWT_RE.search(raw_log), "Raw JWT leaked in audit log"


def _run_lifecycle(client_get, post, *, target_url: str | None = None) -> dict:
    """Drive the full Phase 6 E2E lifecycle against an agent API adapter.

    client_get(path, params=None) and post(path, json=None, params=None) return
    parsed JSON and assert HTTP 200 inside.
    """
    body: dict = {
        "run_id": "e2e-baseline",
        "run_recon": True,
        "run_inventory": True,
        "approve_payment_mutations": False,
    }
    if target_url:
        body["target_url"] = target_url
    baseline = post("/api/scans/baseline", json=body)
    assert baseline["scope_violations"] == 0
    assert baseline["findings"], "Baseline scan must produce verified findings"
    assert len(baseline["approvals_created"]) >= 4

    # 1. Knowledge Graph + OpenAPI 3.0 + Inventory classification
    graph = client_get("/api/graph")
    assert graph["node_count"] > 0
    assert graph["edge_count"] > 0
    inv = client_get("/api/inventory")
    status_by_path = {
        ep["path_template"]: ep["inventory_status"] for ep in inv["endpoints"]
    }
    assert status_by_path.get("/v3/bookings") == "ACTIVE"
    assert status_by_path.get("/v1/bookings/{id}") == "ZOMBIE"
    assert status_by_path.get("/internal/debug/bookings-dump") == "SHADOW"
    assert status_by_path.get("/partner/v2/fare-sync") == "SHADOW"
    assert inv["counts"]["ACTIVE"] >= 1
    assert inv["counts"]["ZOMBIE"] >= 1
    assert inv["counts"]["SHADOW"] >= 1
    openapi = client_get("/api/openapi.json")
    assert openapi["openapi"] == "3.0.3"
    assert "/v3/bookings" in openapi["paths"]
    assert "/v3/bookings/{id}/confirm" in openapi["paths"]

    # 2. Human-in-the-Loop pause + approve flow for a payment-path mutation
    pending = client_get("/api/approvals", params={"status": "PENDING"})["approvals"]
    fare_approval = next(a for a in pending if a["action_type"] == "FARE_TAMPER")
    decision = post(
        f"/api/approvals/{fare_approval['approval_id']}/decision",
        json={"decision": "approve", "reviewer": "e2e-runner"},
    )
    assert decision["executed"] is True
    assert decision["approval"]["status"] == "APPROVED"
    assert decision["findings"], "Approved fare-tamper test must verify a finding"
    fare_finding = decision["findings"][0]
    assert fare_finding["status"] == "OPEN"
    assert fare_finding["proof"]["curl_command"].startswith("curl -X POST")

    # Rejecting another pending approval must not execute it.
    pending_again = client_get(
        "/api/approvals", params={"status": "PENDING"}
    )["approvals"]
    rejectable = next(
        (a for a in pending_again if a["action_type"] != "COUPON_REUSE"), None
    )
    if rejectable is not None:
        rejected = post(
            f"/api/approvals/{rejectable['approval_id']}/decision",
            json={"decision": "reject", "reviewer": "e2e-runner"},
        )
        assert rejected["executed"] is False
        assert rejected["approval"]["status"] == "REJECTED"

    # 3. Simulated vulnerable deploy -> caught & verified within < 90 seconds
    started = time.perf_counter()
    deploy = post(
        "/api/demo/simulate-deploy", json={"enable_coupon_route": True}
    )
    assert "/v3/coupons/redeem" in deploy.get("delta", {}).get("added_routes", [])

    pending_after_deploy = client_get(
        "/api/approvals", params={"status": "PENDING"}
    )["approvals"]
    coupon_approval = next(
        a for a in pending_after_deploy if a["action_type"] == "COUPON_REUSE"
    )
    coupon_decision = post(
        f"/api/approvals/{coupon_approval['approval_id']}/decision",
        json={"decision": "approve", "reviewer": "e2e-runner"},
    )
    assert coupon_decision["executed"] is True
    coupon_finding = next(
        f
        for f in coupon_decision["findings"]
        if f["vuln_class"] == "BUSINESS_LOGIC"
        and "/v3/coupons/redeem" in f["endpoint_id"]
    )
    assert coupon_finding["status"] == "OPEN"
    deploy_to_verified = time.perf_counter() - started
    assert deploy_to_verified < 90.0, (
        f"Deploy -> verified finding took {deploy_to_verified:.1f}s (must be < 90s)"
    )

    # 4. Simulated fix patch -> Auto-Retest closes the finding
    patch = post(
        "/api/demo/simulate-patch", json={"flags": {"coupon_reuse": False}}
    )
    assert patch["flags"]["coupon_reuse"] is False
    findings = client_get("/api/findings")["findings"]
    fixed = next(
        f for f in findings if f["finding_id"] == coupon_finding["finding_id"]
    )
    assert fixed["status"] == "VERIFIED_FIXED"
    assert fixed["retested_at"] is not None

    # Regression check: re-enable the bug and manually retest -> reopens.
    post("/api/demo/simulate-patch", json={"flags": {"coupon_reuse": True}})
    reopened = post(f"/api/findings/{coupon_finding['finding_id']}/retest")
    assert reopened["outcome"]["new_status"] == "OPEN"
    post("/api/demo/simulate-patch", json={"flags": {"coupon_reuse": False}})
    refixed = post(f"/api/findings/{coupon_finding['finding_id']}/retest")
    assert refixed["finding"]["status"] == "VERIFIED_FIXED"

    # 5. Audit log & benchmark metrics
    metrics = client_get("/api/metrics")
    assert metrics["scope_violations"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] > 0.0
    assert metrics["f0_5"] > 0.0
    assert metrics["inventory_counts"]["total"] > 0
    audit = client_get("/api/audit-logs", params={"limit": 10})
    assert audit["total"] > 0
    assert audit["count"] <= 10

    return {
        "deploy_to_verified_seconds": deploy_to_verified,
        "fare_finding_id": fare_finding["finding_id"],
        "coupon_finding_id": coupon_finding["finding_id"],
        "metrics": metrics,
    }


# ----------------------------------------------------------------------
# In-process full lifecycle (always runs)
# ----------------------------------------------------------------------
def test_e2e_full_lifecycle_in_process(
    live_mock_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    MOCK_STATE.reset()
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    port = int(live_mock_target.rsplit(":", 1)[1])
    db_path = tmp_path / "e2e.db"
    audit_path = tmp_path / "e2e_audit.jsonl"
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

    with TestClient(agent_api_app) as api:

        def get_json(path: str, params: dict | None = None):
            resp = api.get(path, params=params)
            assert resp.status_code == 200, f"GET {path} -> {resp.status_code}: {resp.text}"
            return resp.json()

        def post_json(path: str, json: dict | None = None, params: dict | None = None):
            resp = api.post(path, json=json, params=params)
            assert resp.status_code == 200, f"POST {path} -> {resp.status_code}: {resp.text}"
            return resp.json()

        result = _run_lifecycle(get_json, post_json, target_url=live_mock_target)
        assert result["deploy_to_verified_seconds"] < 90.0

        # OpenAPI YAML exporter
        yaml_resp = api.get("/api/openapi.yaml")
        assert yaml_resp.status_code == 200
        assert "openapi: 3.0.3" in yaml_resp.text

        # Audit log file has zero unredacted secrets/PII
        assert audit_path.exists()
        raw_log = audit_path.read_text(encoding="utf-8")
        _assert_no_unredacted_secrets(raw_log)
        assert '"decision":"BLOCKED_SCOPE"' not in raw_log


# ----------------------------------------------------------------------
# Full Docker Compose stack lifecycle
# ----------------------------------------------------------------------
def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=20, check=False
        )
        return proc.returncode == 0
    except Exception:
        return False


@pytest.mark.skipif(
    not _docker_available(), reason="Docker daemon is not available"
)
def test_docker_compose_stack_full_e2e() -> None:
    compose = ["docker", "compose"]
    data_dir = REPO_ROOT / "data" / "db"
    data_dir.mkdir(parents=True, exist_ok=True)
    # Start from a clean generated store so the E2E run is deterministic.
    for name in ("voyshield.db", "dast.db", "audit_log.jsonl"):
        candidate = data_dir / name
        if candidate.exists():
            candidate.unlink()

    agent_client = None
    mock_client = None
    ui_client = None
    try:
        up = subprocess.run(
            [*compose, "up", "-d", "--build", "--wait"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        assert up.returncode == 0, (
            f"docker compose up failed\nSTDOUT:\n{up.stdout}\nSTDERR:\n{up.stderr}"
        )

        # All 3 containers must be healthy.
        for container in (
            "voyage-mock-target",
            "agentic-dast-api",
            "agentic-dast-ui",
        ):
            inspect = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.State.Health.Status}}",
                    container,
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            assert inspect.returncode == 0, inspect.stderr
            assert inspect.stdout.strip() == "healthy", (
                f"{container} health is {inspect.stdout.strip()!r}"
            )

        ui_client = httpx.Client(base_url="http://127.0.0.1:3000", timeout=30.0)
        agent_client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=240.0)
        mock_client = httpx.Client(base_url="http://127.0.0.1:8001", timeout=60.0)

        # UI serves the built dashboard and proxies the agent API.
        ui_root = ui_client.get("/")
        assert ui_root.status_code == 200
        assert "Voyshield" in ui_root.text
        assert ui_client.get("/healthz").status_code == 200
        assert ui_client.get("/api/health").json()["status"] == "ok"

        # Baseline scan runs inside agent-api against the compose service name.
        mock_client.post("/admin/reset")
        assert mock_client.get("/health").json()["status"] == "ok"

        def get_json(path: str, params: dict | None = None):
            resp = agent_client.get(path, params=params)
            assert resp.status_code == 200, (
                f"GET {path} -> {resp.status_code}: {resp.text}"
            )
            return resp.json()

        def post_json(path: str, json: dict | None = None, params: dict | None = None):
            resp = agent_client.post(path, json=json, params=params)
            assert resp.status_code == 200, (
                f"POST {path} -> {resp.status_code}: {resp.text}"
            )
            return resp.json()

        _run_lifecycle(get_json, post_json)

        # Audit log persisted on the ./data/db volume.
        audit_file = data_dir / "audit_log.jsonl"
        assert audit_file.exists()
        _assert_no_unredacted_secrets(audit_file.read_text(encoding="utf-8"))
        assert audit_file.stat().st_size > 0
    finally:
        for client in (ui_client, agent_client, mock_client):
            if client is not None:
                client.close()
        subprocess.run(
            [*compose, "down"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
