"""Phase 0 Gate Tests: VoyageMock normal flows, planted bugs, patching, and 90d logs."""

from __future__ import annotations

import json
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from mock_target.app import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_target() -> None:
    client.post("/admin/reset")


def _login(email: str, password: str) -> str:
    resp = client.post("/v3/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_normal_booking_flow_clean() -> None:
    token = _login("subagent@agency-a.test", "TestPassA1!")
    headers = {"Authorization": f"Bearer {token}"}

    search = client.get("/v3/search?q=DEL", headers=headers)
    assert search.status_code == 200
    assert len(search.json()["results"]) >= 1

    hold = client.post("/v3/holds", json={"route": "DEL-BOM", "passengers": 1}, headers=headers)
    assert hold.status_code == 200
    hold_id = hold.json()["hold_id"]

    quote = client.post("/v3/quotes", json={"hold_id": hold_id}, headers=headers)
    assert quote.status_code == 200
    quote_id = quote.json()["quote_id"]
    quoted_fare = quote.json()["quoted_fare"]

    booking = client.post(
        "/v3/bookings",
        json={"hold_id": hold_id, "quote_id": quote_id, "passengers": 1},
        headers=headers,
    )
    assert booking.status_code == 200
    booking_id = booking.json()["booking_id"]

    pay = client.post(
        "/v3/payments",
        json={"booking_id": booking_id, "amount": quoted_fare},
        headers=headers,
    )
    assert pay.status_code == 200
    assert pay.json()["status"] == "PAID"

    confirm = client.post(f"/v3/bookings/{booking_id}/confirm", headers=headers)
    assert confirm.status_code == 200
    assert confirm.json()["status"] == "CONFIRMED"

    cancel = client.post(f"/v3/bookings/{booking_id}/cancel", headers=headers)
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "CANCELLED"

    refund = client.post(f"/v3/bookings/{booking_id}/refund", headers=headers)
    assert refund.status_code == 200
    assert refund.json()["status"] == "REFUNDED"


def test_planted_vulnerabilities_enabled_and_patchable() -> None:
    token_a = _login("subagent@agency-a.test", "TestPassA1!")
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # 1. Cross-agency BOLA + PII leak (Agency A reads Agency B booking 2001)
    bola = client.get("/v3/bookings/2001", headers=headers_a)
    assert bola.status_code == 200
    assert bola.json()["agency_id"] == "agency_b"
    assert "passport_no" in bola.json()

    # 2. BFLA (sub_agent accesses admin commission override)
    bfla = client.get("/v3/admin/commission-override", headers=headers_a)
    assert bfla.status_code == 200

    # 3. Mass assignment on /v3/profile
    mass = client.patch("/v3/profile", json={"role": "agency_admin"}, headers=headers_a)
    assert mass.status_code == 200
    assert mass.json()["role"] == "agency_admin"

    # 4. Negative quantity + Fare tamper + Skip payment + Double refund
    neg_hold = client.post("/v3/holds", json={"route": "DEL-BOM", "passengers": -2}, headers=headers_a)
    assert neg_hold.status_code == 200

    hold = client.post("/v3/holds", json={"route": "DEL-BOM", "passengers": 1}, headers=headers_a)
    quote = client.post("/v3/quotes", json={"hold_id": hold.json()["hold_id"]}, headers=headers_a)
    tampered = client.post(
        "/v3/bookings",
        json={
            "hold_id": hold.json()["hold_id"],
            "quote_id": quote.json()["quote_id"],
            "total_fare": 1.0,
            "passengers": 1,
        },
        headers=headers_a,
    )
    assert tampered.status_code == 200
    assert tampered.json()["total_fare"] == 1.0
    bid = tampered.json()["booking_id"]

    # Skip payment
    skipped = client.post(f"/v3/bookings/{bid}/confirm", headers=headers_a)
    assert skipped.status_code == 200

    # Double refund
    client.post("/v3/payments", json={"booking_id": bid, "amount": 100.0}, headers=headers_a)
    client.post(f"/v3/bookings/{bid}/cancel", headers=headers_a)
    r1 = client.post(f"/v3/bookings/{bid}/refund", headers=headers_a)
    r2 = client.post(f"/v3/bookings/{bid}/refund", headers=headers_a)
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r2.json()["refunded_amount"] == 200.0

    # 5. SQLi & SSRF probes
    sqli = client.get("/v3/search?q='", headers=headers_a)
    assert sqli.status_code == 500
    ssrf = client.post(
        "/v3/supplier/preview",
        json={"supplier_webhook_url": "http://169.254.169.254/latest/meta-data/"},
        headers=headers_a,
    )
    assert ssrf.status_code == 200

    # 6. Zombie v1 BOLA + JWT alg=none
    alg_none_tok = jwt.encode(
        {"sub": "subagent@agency-a.test", "agency_id": "agency_a", "role": "sub_agent"},
        key=None,
        algorithm="none",
    )
    zombie = client.get(
        "/v1/bookings/2001",
        headers={"Authorization": f"Bearer {alg_none_tok}"},
    )
    assert zombie.status_code == 200
    assert zombie.json()["agency_id"] == "agency_b"

    # 7. Shadow unauthenticated endpoints
    assert client.get("/internal/debug/bookings-dump").status_code == 200
    assert client.get("/partner/v2/fare-sync").status_code == 200

    # Patch vulnerabilities and verify they vanish
    patch = client.post(
        "/admin/simulate-patch",
        json={
            "flags": {
                "bola_bookings": False,
                "bfla_admin": False,
                "skip_payment": False,
                "double_refund": False,
                "shadow_unauth": False,
                "zombie_v1_bola": False,
                "jwt_alg_none": False,
            }
        },
    )
    assert patch.status_code == 200
    assert client.get("/v3/bookings/2001", headers=headers_a).status_code == 403
    assert client.get("/internal/debug/bookings-dump").status_code == 401
    assert (
        client.get(
            "/v1/bookings/2001",
            headers={"Authorization": f"Bearer {alg_none_tok}"},
        ).status_code
        == 401
    )


def test_simulate_deploy_updates_bundle_and_coupon_route() -> None:
    js_before = client.get("/static/app.js")
    assert js_before.status_code == 200
    hash_before = js_before.headers["X-Bundle-Hash"]

    deploy = client.post("/admin/simulate-deploy", json={"enable_coupon_route": True})
    assert deploy.status_code == 200

    js_after = client.get("/static/app.js")
    assert js_after.headers["X-Bundle-Hash"] != hash_before
    assert "/v3/coupons/redeem" in js_after.text


def test_gateway_90d_logs_fixture() -> None:
    log_path = Path(__file__).resolve().parent.parent / "mock_target" / "sample_logs" / "gateway_90d.jsonl"
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) >= 500
    paths = [row["path"] for row in lines]
    assert any(p.startswith("/v3/bookings/") for p in paths)
    assert any(p == "/partner/v2/fare-sync" for p in paths)
    assert not any(p.startswith("/v1/bookings/") for p in paths)
