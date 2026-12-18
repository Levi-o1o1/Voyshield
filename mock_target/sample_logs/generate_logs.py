"""Deterministic 90-day synthetic gateway log generator for VoyageMock."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUTPUT_PATH = Path(__file__).resolve().parent / "gateway_90d.jsonl"


def generate(total_lines: int = 660) -> list[dict]:
    rng = random.Random(20260401)
    anchor = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)

    active_templates = [
        ("POST", "/v3/auth/login", 200, "agency-portal"),
        ("GET", "/v3/profile", 200, "agency-portal"),
        ("GET", "/v3/search?q=DEL-DXB", 200, "agency-portal"),
        ("POST", "/v3/holds", 200, "agency-portal"),
        ("GET", "/v3/quotes/HLD-{id}", 200, "agency-portal"),
        ("POST", "/v3/bookings", 200, "agency-portal"),
        ("GET", "/v3/bookings/BK-{id}", 200, "agency-portal"),
        ("GET", "/v3/invoices/INV-{id}", 200, "agency-portal"),
        ("POST", "/v3/payments", 200, "agency-portal"),
        ("POST", "/v3/bookings/BK-{id}/confirm", 200, "agency-portal"),
        ("POST", "/v3/bookings/BK-{id}/cancel", 200, "agency-portal"),
        ("POST", "/v3/bookings/BK-{id}/refund", 200, "agency-portal"),
    ]

    records: list[dict] = []
    # 600 active /v3/ requests across past 90 days
    for i in range(600):
        method, tmpl, status, client_tag = rng.choice(active_templates)
        sample_id = rng.randint(1001, 4999)
        path = tmpl.replace("{id}", str(sample_id))
        ts = anchor - timedelta(days=rng.randint(0, 89), seconds=rng.randint(0, 86399))
        records.append(
            {
                "timestamp": ts.isoformat(),
                "method": method,
                "path": path,
                "status": status,
                "latency_ms": round(rng.uniform(8.0, 65.0), 1),
                "user_agent": "Mozilla/5.0 VoyageB2B-Portal/3.0",
                "client_tag": client_tag,
            }
        )

    # 45 shadow partner traffic lines
    for _ in range(45):
        ts = anchor - timedelta(days=rng.randint(0, 45), seconds=rng.randint(0, 86399))
        records.append(
            {
                "timestamp": ts.isoformat(),
                "method": "POST",
                "path": "/partner/v2/fare-sync",
                "status": 200,
                "latency_ms": round(rng.uniform(12.0, 45.0), 1),
                "user_agent": "PartnerSyncWorker/2.1",
                "client_tag": "partner-gateway",
            }
        )

    # 12 shadow internal debug hits
    for _ in range(12):
        ts = anchor - timedelta(days=rng.randint(0, 30), seconds=rng.randint(0, 86399))
        records.append(
            {
                "timestamp": ts.isoformat(),
                "method": "GET",
                "path": "/internal/debug/bookings-dump",
                "status": 200,
                "latency_ms": round(rng.uniform(15.0, 50.0), 1),
                "user_agent": "curl/8.5.0",
                "client_tag": "ops-curl",
            }
        )

    # 3 scanner-tagged hits on zombie /v1/bookings/{id} (must be excluded by scanner filter)
    for idx in range(3):
        ts = anchor - timedelta(days=rng.randint(1, 10), seconds=rng.randint(0, 86399))
        records.append(
            {
                "timestamp": ts.isoformat(),
                "method": "GET",
                "path": f"/v1/bookings/BK-{9000 + idx}",
                "status": 200,
                "latency_ms": 11.2,
                "user_agent": "Voyshield-Scanner/1.0",
                "client_tag": "dast-scanner",
            }
        )

    records.sort(key=lambda r: r["timestamp"])
    return records


def main() -> None:
    rows = generate()
    with OUTPUT_PATH.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    print(f"Wrote {len(rows)} records to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
