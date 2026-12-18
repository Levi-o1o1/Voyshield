"""Voyshield Agent API FastAPI application."""

from __future__ import annotations

from fastapi import FastAPI, Response

from agent.app.graph import KnowledgeGraphStore, build_openapi_spec, export_openapi_yaml
from agent.app.safety import AuditLogger, HealthMonitor
from agent.app.triggers import router as triggers_router

app = FastAPI(title="Voyshield Agentic DAST API", version="0.1.0")
app.include_router(triggers_router)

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


@app.get("/api/openapi.json")
def get_discovered_openapi_json() -> dict[str, object]:
    """Export discovered target API endpoints as an OpenAPI 3.0.3 JSON specification."""
    store = KnowledgeGraphStore()
    try:
        return build_openapi_spec(store)
    finally:
        store.close()


@app.get("/api/openapi.yaml")
def get_discovered_openapi_yaml() -> Response:
    """Export discovered target API endpoints as an OpenAPI 3.0.3 YAML specification."""
    store = KnowledgeGraphStore()
    try:
        return Response(content=export_openapi_yaml(store), media_type="application/yaml")
    finally:
        store.close()
