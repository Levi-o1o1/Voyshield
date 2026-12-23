"""Immutable JSONL audit logger for replayable agent HTTP telemetry."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from .redactor import Redactor

AuditDecision = Literal["ALLOWED", "BLOCKED_SCOPE", "RATE_LIMITED", "CIRCUIT_OPEN"]


class AuditRecord(BaseModel):
    """Single immutable audit event for an outbound HTTP attempt."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    run_id: str = "default"
    agent_name: str = "unknown"
    rule_id: str = "unspecified"
    method: str
    url: str
    status_code: int | None = None
    latency_ms: float = 0.0
    decision: AuditDecision
    reason: str | None = None
    redacted_req: dict[str, Any] = Field(default_factory=dict)
    redacted_resp_preview: str | None = None


class AuditLogger:
    """Append-only JSONL logger that redacts all request/response payloads before disk write."""

    def __init__(self, log_path: str | Path | None = None, preview_limit: int = 512) -> None:
        resolved = log_path or os.getenv("AUDIT_LOG_PATH", "./data/audit_log.jsonl")
        self.log_path = Path(resolved)
        self.preview_limit = preview_limit
        self._lock = threading.Lock()
        self.malformed_lines = 0
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        run_id: str,
        agent_name: str,
        rule_id: str,
        method: str,
        url: str,
        decision: AuditDecision,
        status_code: int | None = None,
        latency_ms: float = 0.0,
        reason: str | None = None,
        req_headers: dict[str, Any] | None = None,
        req_body: Any = None,
        resp_body: str | None = None,
    ) -> AuditRecord:
        """Redact request/response data and append a single JSONL record."""
        redacted_req: dict[str, Any] = {
            "headers": Redactor.redact_headers(req_headers),
        }
        if req_body is not None:
            redacted_req["body"] = Redactor.redact_value(req_body)

        redacted_preview: str | None = None
        if resp_body is not None:
            redacted_full = Redactor.redact_text(resp_body)
            redacted_preview = redacted_full[: self.preview_limit]

        record = AuditRecord(
            run_id=run_id,
            agent_name=agent_name,
            rule_id=rule_id,
            method=method.upper(),
            url=Redactor.redact_text(url),
            status_code=status_code,
            latency_ms=round(latency_ms, 2),
            decision=decision,
            reason=reason,
            redacted_req=redacted_req,
            redacted_resp_preview=redacted_preview,
        )

        line = record.model_dump_json() + "\n"
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

        return record

    def read_records(self, limit: int | None = None) -> list[AuditRecord]:
        """Read logged audit records from disk (newest last), skipping malformed lines."""
        if not self.log_path.exists():
            return []
        records: list[AuditRecord] = []
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        records.append(AuditRecord.model_validate(json.loads(stripped)))
                    except (json.JSONDecodeError, ValueError):
                        self.malformed_lines += 1
                        continue
        if limit is not None and limit > 0:
            return records[-limit:]
        return records
