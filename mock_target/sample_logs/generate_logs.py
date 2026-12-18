"""Deterministic generator for 90-day synthetic gateway access logs."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT_PATH = Path(__file__).resolve().parent / "gateway_90d.jsonl"


def generate(total_lines: int = 650, seed: int = 42) -> Path:
    rng = random.Random(seed)
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    active_routes = [
        ("POST", "/v3/auth/login", 200),
        ("GET", "/v3/search?q=DEL", 200),
        ("POST", "/v3/holds", 200),
        ("POST", "/v3/quotes", 200),
        ("POST", "/v3/bookings", 200),
        ("GET", "/v3/bookings/{id}", 200),
        ("GET", "/v3/invoices/{id}", 200),
        ("POST", "/v3/payments", 200),
        ("POST", "/v3/bookings/{id}/confirm", 200),
        ("POST", "/v3/bookings/{id}/cancel", 200),
        ("POST", "/v3/bookings/{id}/refund", 200),
        ("GET", "/v3/profile", 200),
    ]
    shadow_routes = [
        ("GET", "/partner/v2/fare-sync", 200),
        ("GET", "/internal/debug/bookings-dump", 200),
    ]

    lines: list[str] = []
    for idx in range(total_lines):
        days_ago = rng.randint(0, 89)
        ts = (now - timedelta(days=days_ago, minutes=rng.randint(0, 1439))).isoformat()

        # ~8% shadow traffic, ~4% known scanner noise (to test scanner filtering), rest active /v3/
        roll = rng.random()
        if roll < 0.08:
            method, template, status = rng.choice(shadow_routes)
            client_tag = "partner-sync-cron" if "partner" in template else "ops-curl"
        elif roll < 0.12:
            method, template, status = ("GET", "/wp-login.php", 404)
            client_tag = "masscan-bot"
        else:
            method, template, status = rng.choice(active_routes)
            client_tag = "portal-web-ui"

        path = template.replace("{id}", str(rng.randint(1001, 2999)))
        record = {
            "timestamp": ts,
            "method": method,
            "path": path,
            "status": status,
            "latency_ms": rng.randint(12, 180),
            "client_tag": client_tag,
        }
        lines.append(json.dumps(record))

    OUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return OUT_PATH


if __name__ == "__main__":
    out = generate()
    print(f"Generated {out}")
