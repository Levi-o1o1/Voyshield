"""Gateway log parsing and traffic aggregation for API Inventory."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from agent.app.graph.models import make_endpoint_id, parameterize_path

DEFAULT_SCANNER_TAGS: tuple[str, ...] = (
    "masscan",
    "nmap",
    "nikto",
    "sqlmap",
    "nuclei",
    "zgrab",
    "gobuster",
    "dirbuster",
    "ffuf",
    "burp",
    "zap",
    "acunetix",
    "nessus",
    "qualys",
    "voyshield",
    "canary",
    "dast-scanner",
    "test-agent",
    "security-scanner",
)

# Matches Common Log Format / Combined Log Format:
# 127.0.0.1 - client_tag [18/Dec/2026:12:00:00 +0000] "GET /v3/bookings/42 HTTP/1.1" 200 123 "-" "UA"
_CLF_RE = re.compile(
    r'^\S+\s+\S+\s+(?P<client_tag>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[^"]+)?"\s+'
    r'(?P<status>\d{3})\s+\S+'
    r'(?:\s+"[^"]*"\s+"(?P<user_agent>[^"]*)")?'
)


@dataclass
class EndpointTrafficStats:
    """Aggregated traffic statistics for a normalized (method, path_template) endpoint."""

    endpoint_id: str
    method: str
    path_template: str
    traffic_count_90d: int = 0
    last_seen: str | None = None
    status_codes: dict[int, int] = field(default_factory=dict)
    client_tags: set[str] = field(default_factory=set)

    def record_hit(
        self,
        *,
        timestamp: datetime,
        status: int,
        client_tag: str | None = None,
    ) -> None:
        self.traffic_count_90d += 1
        self.status_codes[status] = self.status_codes.get(status, 0) + 1
        if client_tag and client_tag != "-":
            self.client_tags.add(client_tag)
        ts_iso = timestamp.astimezone(timezone.utc).isoformat()
        if self.last_seen is None or ts_iso > self.last_seen:
            self.last_seen = ts_iso


@dataclass
class LogParseResult:
    """Result of parsing gateway access logs."""

    endpoints: dict[str, EndpointTrafficStats] = field(default_factory=dict)
    total_lines: int = 0
    parsed_entries: int = 0
    filtered_scanner_entries: int = 0
    outside_window_entries: int = 0
    malformed_lines: int = 0


def _parse_timestamp(raw_ts: str) -> datetime | None:
    text = raw_ts.strip()
    if not text:
        return None
    # ISO-8601
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    # Common Log Format timestamp: 18/Dec/2026:12:00:00 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _is_scanner_traffic(
    client_tag: str | None,
    user_agent: str | None,
    excluded_tags: tuple[str, ...],
) -> bool:
    haystack = " ".join(
        part.lower() for part in (client_tag, user_agent) if part and part != "-"
    )
    if not haystack:
        return False
    return any(tag.lower() in haystack for tag in excluded_tags)


@dataclass
class _ParsedLogLine:
    method: str
    raw_path: str
    status: int
    timestamp: datetime
    client_tag: str | None
    user_agent: str | None


def _parse_line(line: str) -> _ParsedLogLine | None:
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        method = str(obj.get("method") or "").strip().upper()
        raw_path = str(obj.get("path") or obj.get("raw_path") or obj.get("url") or "").strip()
        ts = _parse_timestamp(str(obj.get("timestamp") or obj.get("ts") or ""))
        if not method or not raw_path or ts is None:
            return None
        try:
            status = int(obj.get("status") if obj.get("status") is not None else obj.get("status_code", 200))
        except (TypeError, ValueError):
            return None
        client_tag = obj.get("client_tag") or obj.get("client_id")
        user_agent = obj.get("user_agent")
        return _ParsedLogLine(
            method=method,
            raw_path=raw_path,
            status=status,
            timestamp=ts,
            client_tag=str(client_tag) if client_tag is not None else None,
            user_agent=str(user_agent) if user_agent is not None else None,
        )

    match = _CLF_RE.match(stripped)
    if not match:
        return None
    ts = _parse_timestamp(match.group("timestamp"))
    if ts is None:
        return None
    return _ParsedLogLine(
        method=match.group("method").upper(),
        raw_path=match.group("path"),
        status=int(match.group("status")),
        timestamp=ts,
        client_tag=match.group("client_tag"),
        user_agent=match.group("user_agent"),
    )


class GatewayLogParser:
    """Parses JSONL and Common Log Format gateway logs into normalized traffic stats."""

    def __init__(
        self,
        *,
        window_days: int = 90,
        excluded_tags: Iterable[str] = DEFAULT_SCANNER_TAGS,
    ) -> None:
        self.window_days = window_days
        self.excluded_tags = tuple(excluded_tags)

    def parse_lines(
        self,
        lines: Iterable[str],
        *,
        reference_time: datetime | None = None,
    ) -> LogParseResult:
        """Parse an iterable of log lines, filtering scanners and aggregating by endpoint."""
        result = LogParseResult()
        valid_entries: list[_ParsedLogLine] = []

        for raw_line in lines:
            if not raw_line.strip():
                continue
            result.total_lines += 1
            entry = _parse_line(raw_line)
            if entry is None:
                result.malformed_lines += 1
                continue

            if _is_scanner_traffic(entry.client_tag, entry.user_agent, self.excluded_tags):
                result.filtered_scanner_entries += 1
                continue

            valid_entries.append(entry)

        if not valid_entries:
            return result

        ref_dt = reference_time
        if ref_dt is None:
            ref_dt = max(e.timestamp for e in valid_entries)
        elif ref_dt.tzinfo is None:
            ref_dt = ref_dt.replace(tzinfo=timezone.utc)

        cutoff = ref_dt - timedelta(days=self.window_days) if self.window_days > 0 else None

        for entry in valid_entries:
            if cutoff is not None and entry.timestamp < cutoff:
                result.outside_window_entries += 1
                continue

            path_template = parameterize_path(entry.raw_path)
            endpoint_id = make_endpoint_id(entry.method, path_template)
            stats = result.endpoints.get(endpoint_id)
            if stats is None:
                stats = EndpointTrafficStats(
                    endpoint_id=endpoint_id,
                    method=entry.method,
                    path_template=path_template,
                )
                result.endpoints[endpoint_id] = stats

            stats.record_hit(
                timestamp=entry.timestamp,
                status=entry.status,
                client_tag=entry.client_tag,
            )
            result.parsed_entries += 1

        return result

    def parse_file(
        self,
        log_path: str | Path,
        *,
        reference_time: datetime | None = None,
    ) -> LogParseResult:
        """Parse a JSONL or CLF gateway log file from disk."""
        path = Path(log_path)
        with path.open("r", encoding="utf-8") as handle:
            return self.parse_lines(handle, reference_time=reference_time)
