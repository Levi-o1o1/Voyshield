from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from agent.app.main import app
from agent.app.safety.audit import AuditLogger


def test_audit_logger_concurrent_writes_and_malformed_line_recovery(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=log_path)

    def write_batch(worker_id: int) -> None:
        for i in range(10):
            logger.log(
                run_id=f"run-{worker_id}",
                agent_name="stress-test",
                rule_id=f"R-{i}",
                method="GET",
                url="http://127.0.0.1:8001/health",
                decision="BLOCKED_SCOPE",
            )

    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(write_batch, range(10)))

    records = logger.read_records()
    assert len(records) == 100
    assert logger.malformed_lines == 0

    # Inject a corrupted JSON fragment and verify read_records() skips it gracefully
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write('{"broken_json": \n')

    recovered = logger.read_records()
    assert len(recovered) == 100
    assert logger.malformed_lines == 1


def test_webhook_deploy_out_of_scope_target_returns_403() -> None:
    client = TestClient(app)
    resp = client.post(
        "/webhook/deploy",
        json={
            "deploy_id": "dep-ssrf-1",
            "target_url": "http://169.254.169.254/latest/meta-data",
        },
    )
    assert resp.status_code == 403


def test_audit_logs_rejects_negative_limit_and_offset() -> None:
    client = TestClient(app)
    resp = client.get("/api/audit-logs?limit=-5&offset=-1")
    assert resp.status_code == 422
