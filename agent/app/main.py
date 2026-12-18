"""Phase 0 skeleton FastAPI entrypoint for agent-api."""

from fastapi import FastAPI

app = FastAPI(title="Voyshield Agentic DAST API", version="0.1.0")


@app.get("/api/health")
async def health() -> dict[str, str]:
    """Container health endpoint."""
    return {"status": "ok", "service": "agent-api"}
