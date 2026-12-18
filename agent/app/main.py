"""Voyshield Agent API FastAPI application."""

from __future__ import annotations

from fastapi import FastAPI

from agent.app.safety import AuditLogger, HealthMonitor

app = FastAPI(title="Voyshield Agentic DAST API", version="0.1.0")

_audit_logger = AuditLogger()
_health_monitor = HealthMonitor()


@app.get("/api/health")
def api_health() -> dict[str, object]:
    """Healthcheck endpoint for Docker & dashboard."""
    return {
        "status": "ok",
        "service": "agent-api",
        "target_health": _health_monitor.metrics(),
    }


@app.get("/api/safety/audit")
def get_audit_records(limit: int = 100) -> dict[str, object]:
    """Return recent redacted audit log records."""
    records = _audit_logger.read_records(limit=limit)
    return {"count": len(records), "records": [r.model_dump() for r in records]}
