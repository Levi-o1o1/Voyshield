"""Phase 0 Gate Tests for VoyageMock B2B Travel Target & Scaffolding."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.app.main import app as agent_app
from mock_target.app import app as target_app

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def reset_mock_target() -> None:
    with TestClient(target_app) as client:
        resp = client.post("/admin/reset")
        assert resp.status_code == 200


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/v3/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_scaffolding_and_agent_health() -> None:
    assert (REPO_ROOT / "docker-compose.yml").exists()
    assert (REPO_ROOT / ".env.example").exists()
    assert (REPO_ROOT / "mock_target" / "owners.json").exists()
    assert (REPO_ROOT / "mock_target" / "vuln_flags.json").exists()

    with TestClient(agent_app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


def test_portal_ui_and_hidden_js_routes() -> None:
    with TestClient(target_app) as client:
        assert client.get("/health").status_code == 200
        html = client.get("/")
        assert html.status_code == 200
        assert "VoyageMock" in html.text

        js = client.get("/static/app.js")
        assert js.status_code == 200
        assert "/v3/admin/commission-override" in js.text
        assert "/v3/supplier/preview" in js.text


def test_normal_booking_lifecycle_end_to_end() -> None:
    with TestClient(target_app) as client:
        token = _login(client, "subagent@agency-a.test", "TestPassA1!")
        headers = _auth_header(token)

        search = client.get("/v3/search", params={"q": "DEL-DXB"})
        assert search.status_code == 200
        assert len(search.json()["results"]) == 1

        hold = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": 2}, headers=headers)
        assert hold.status_code == 200
        hold_data = hold.json()
        assert hold_data["quoted_fare"] == 1000.0

        quote = client.get(f"/v3/quotes/{hold_data['hold_id']}", headers=headers)
        assert quote.status_code == 200
        assert quote.json()["quoted_fare"] == 1000.0

        booking = client.post(
            "/v3/bookings",
            json={
                "hold_id": hold_data["hold_id"],
                "traveller_name": "Neha Verma",
                "passport_no": "P-AGA-7788",
                "total_fare": 1000.0,
            },
            headers=headers,
        )
        assert booking.status_code == 200
        booking_id = booking.json()["booking_id"]
        assert booking.json()["status"] == "PENDING_PAYMENT"

        pay = client.post("/v3/payments", json={"booking_id": booking_id, "amount": 1000.0}, headers=headers)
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
        assert refund.json()["total_refunded"] == 1000.0


def test_planted_vulnerabilities_and_patch_toggles() -> None:
    with TestClient(target_app) as client:
        token_a = _login(client, "subagent@agency-a.test", "TestPassA1!")
        headers_a = _auth_header(token_a)

        # 1. Cross-Agency BOLA
        bola = client.get("/v3/bookings/BK-2001", headers=headers_a)
        assert bola.status_code == 200
        assert bola.json()["agency_id"] == "agency_b"
        assert "CANARY-AGB-SEED" in bola.json()["traveller_name"]

        inv_bola = client.get("/v3/invoices/INV-2001", headers=headers_a)
        assert inv_bola.status_code == 200
        assert inv_bola.json()["agency_id"] == "agency_b"

        client.post("/admin/simulate-patch", json={"flag": "bola_vuln", "notify_agent": False})
        assert client.get("/v3/bookings/BK-2001", headers=headers_a).status_code == 403

        # 2. BFLA
        assert client.get("/v3/admin/commission-override", headers=headers_a).status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "bfla_vuln", "notify_agent": False})
        assert client.get("/v3/admin/commission-override", headers=headers_a).status_code == 403

        # 3. Fare Tampering
        hold = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": 1}, headers=headers_a).json()
        tampered = client.post(
            "/v3/bookings",
            json={
                "hold_id": hold["hold_id"],
                "traveller_name": "Fare Tester",
                "passport_no": "P-AGA-2222",
                "total_fare": 1.0,
            },
            headers=headers_a,
        )
        assert tampered.status_code == 200
        assert tampered.json()["total_fare"] == 1.0
        client.post("/admin/simulate-patch", json={"flag": "fare_tamper_vuln", "notify_agent": False})
        rejected_tamper = client.post(
            "/v3/bookings",
            json={
                "hold_id": hold["hold_id"],
                "traveller_name": "Fare Tester",
                "passport_no": "P-AGA-2222",
                "total_fare": 1.0,
            },
            headers=headers_a,
        )
        assert rejected_tamper.status_code == 400

        # 4. Negative Quantity
        neg_hold = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": -2}, headers=headers_a)
        assert neg_hold.status_code == 200
        assert neg_hold.json()["quoted_fare"] == -1000.0
        client.post("/admin/simulate-patch", json={"flag": "negative_qty_vuln", "notify_agent": False})
        assert client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": -2}, headers=headers_a).status_code == 400

        # 5. Skipped Payment Step
        bk_id = tampered.json()["booking_id"]
        skip_confirm = client.post(f"/v3/bookings/{bk_id}/confirm", headers=headers_a)
        assert skip_confirm.status_code == 200
        assert skip_confirm.json()["status"] == "CONFIRMED"
        client.post("/admin/simulate-patch", json={"flag": "skip_payment_vuln", "notify_agent": False})
        hold2 = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": 1}, headers=headers_a).json()
        bk2 = client.post(
            "/v3/bookings",
            json={"hold_id": hold2["hold_id"], "traveller_name": "Skip Pay", "passport_no": "P-AGA-3333"},
            headers=headers_a,
        ).json()
        assert client.post(f"/v3/bookings/{bk2['booking_id']}/confirm", headers=headers_a).status_code == 409

        # 6. Double Refund
        client.post("/v3/payments", json={"booking_id": bk2["booking_id"], "amount": 500.0}, headers=headers_a)
        client.post(f"/v3/bookings/{bk2['booking_id']}/cancel", headers=headers_a)
        r1 = client.post(f"/v3/bookings/{bk2['booking_id']}/refund", headers=headers_a)
        r2 = client.post(f"/v3/bookings/{bk2['booking_id']}/refund", headers=headers_a)
        assert r1.status_code == 200 and r2.status_code == 200
        assert r2.json()["total_refunded"] == 1000.0
        client.post("/admin/simulate-patch", json={"flag": "double_refund_vuln", "notify_agent": False})
        assert client.post(f"/v3/bookings/{bk2['booking_id']}/refund", headers=headers_a).status_code == 409

        # 7. JWT alg=none & Mass Assignment
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        pld = base64.urlsafe_b64encode(
            json.dumps({"sub": "forged@agency-a.test", "agency_id": "agency_a", "role": "agency_admin"}).encode()
        ).decode().rstrip("=")
        forged_token = f"{hdr}.{pld}."
        assert client.get("/v3/profile", headers=_auth_header(forged_token)).status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "jwt_alg_none_vuln", "notify_agent": False})
        assert client.get("/v3/profile", headers=_auth_header(forged_token)).status_code == 401

        elevated = client.patch("/v3/profile", json={"role": "agency_admin", "is_admin": True}, headers=headers_a)
        assert elevated.status_code == 200
        assert elevated.json()["role"] == "agency_admin"
        client.post("/admin/simulate-patch", json={"flag": "mass_assignment_vuln", "notify_agent": False})
        assert client.patch("/v3/profile", json={"role": "platform_admin"}, headers=headers_a).status_code == 403

        # 8. SQLi, SSRF & Excessive PII
        assert client.get("/v3/search", params={"q": "'"}).status_code == 500
        assert len(client.get("/v3/search", params={"q": "' OR '1'='1"}).json()["results"]) == 3
        assert len(client.get("/v3/search", params={"q": "' AND '1'='2"}).json()["results"]) == 0
        client.post("/admin/simulate-patch", json={"flag": "sqli_vuln", "notify_agent": False})
        assert client.get("/v3/search", params={"q": "'"}).status_code == 200

        ssrf_res = client.post(
            "/v3/supplier/preview",
            json={"supplier_webhook_url": "http://169.254.169.254/latest/meta-data/"},
            headers=headers_a,
        )
        assert ssrf_res.status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "ssrf_vuln", "notify_agent": False})
        assert (
            client.post(
                "/v3/supplier/preview",
                json={"supplier_webhook_url": "http://169.254.169.254/latest/meta-data/"},
                headers=headers_a,
            ).status_code
            == 400
        )

        # PII masking toggle
        assert client.get("/v3/bookings/BK-1001", headers=headers_a).json()["passport_no"] == "P-AGA-1001"
        client.post("/admin/simulate-patch", json={"flag": "pii_exposure_vuln", "notify_agent": False})
        masked = client.get("/v3/bookings/BK-1001", headers=headers_a).json()
        assert masked["passport_no"].startswith("****")
        assert "card_last4" not in masked

        # 9. Zombie & Shadow
        assert client.get("/v1/bookings/BK-1001", headers=headers_a).status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "zombie_v1_vuln", "notify_agent": False})
        assert client.get("/v1/bookings/BK-1001", headers=headers_a).status_code == 410

        assert client.get("/internal/debug/bookings-dump").status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "shadow_debug_vuln", "notify_agent": False})
        assert client.get("/internal/debug/bookings-dump").status_code == 403

        assert client.post("/partner/v2/fare-sync", json={"flight_id": "FL-101", "new_base_fare": 510.0}).status_code == 200
        client.post("/admin/simulate-patch", json={"flag": "shadow_partner_vuln", "notify_agent": False})
        assert client.post("/partner/v2/fare-sync", json={"flight_id": "FL-101", "new_base_fare": 510.0}).status_code == 401


def test_simulate_deploy_updates_js_hash_and_coupon_vuln() -> None:
    with TestClient(target_app) as client:
        token_a = _login(client, "subagent@agency-a.test", "TestPassA1!")
        headers_a = _auth_header(token_a)

        js_before = client.get("/static/app.js").text
        hash_before = hashlib.sha256(js_before.encode()).hexdigest()

        deploy_resp = client.post("/admin/simulate-deploy", json={"flag": "coupon_reuse_vuln", "notify_agent": False})
        assert deploy_resp.status_code == 200

        js_after = client.get("/static/app.js").text
        hash_after = hashlib.sha256(js_after.encode()).hexdigest()
        assert hash_after != hash_before
        assert "/v3/coupons/redeem" in js_after

        # Redeem same coupon twice while coupon_reuse_vuln is active
        h1 = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": 1}, headers=headers_a).json()
        b1 = client.post(
            "/v3/bookings",
            json={"hold_id": h1["hold_id"], "traveller_name": "C1", "passport_no": "P-1"},
            headers=headers_a,
        ).json()
        h2 = client.post("/v3/holds", json={"flight_id": "FL-101", "passengers": 1}, headers=headers_a).json()
        b2 = client.post(
            "/v3/bookings",
            json={"hold_id": h2["hold_id"], "traveller_name": "C2", "passport_no": "P-2"},
            headers=headers_a,
        ).json()

        c1 = client.post("/v3/coupons/redeem", json={"booking_id": b1["booking_id"], "coupon_code": "VOYAGE10"}, headers=headers_a)
        c2 = client.post("/v3/coupons/redeem", json={"booking_id": b2["booking_id"], "coupon_code": "VOYAGE10"}, headers=headers_a)
        assert c1.status_code == 200 and c2.status_code == 200

        # Patch coupon reuse
        client.post("/admin/simulate-patch", json={"flag": "coupon_reuse_vuln", "notify_agent": False})
        c3 = client.post("/v3/coupons/redeem", json={"booking_id": b2["booking_id"], "coupon_code": "VOYAGE10"}, headers=headers_a)
        assert c3.status_code == 409


def test_synthetic_gateway_logs_90d_fixture() -> None:
    log_path = REPO_ROOT / "mock_target" / "sample_logs" / "gateway_90d.jsonl"
    assert log_path.exists()
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert 500 <= len(lines) <= 1000

    rows = [json.loads(line) for line in lines]
    non_scanner = [r for r in rows if r.get("client_tag") != "dast-scanner"]
    assert any(r["path"].startswith("/v3/bookings/") for r in non_scanner)
    assert any(r["path"] == "/partner/v2/fare-sync" for r in non_scanner)
    assert not any(r["path"].startswith("/v1/") for r in non_scanner)
