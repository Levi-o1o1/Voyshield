"""VoyageMock — B2B Travel Staging Target for Voyshield DAST.

Provides realistic multi-tenant travel workflows (search -> hold -> quote ->
book -> pay -> confirm -> cancel -> refund), frontend portal + JS bundle,
toggleable planted vulnerabilities, and live deploy/patch simulation endpoints.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
FLAGS_PATH = BASE_DIR / "vuln_flags.json"
STATIC_DIR = BASE_DIR / "static"

JWT_SECRET = "voyage-mock-staging-secret-key-2026"
JWT_ALGORITHM = "HS256"
AGENT_WEBHOOK_URL = os.getenv("AGENT_WEBHOOK_URL", "")

app = FastAPI(title="VoyageMock B2B Travel Staging App", version="3.0.0")


def _load_default_flags() -> dict[str, bool]:
    with FLAGS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _initial_users() -> dict[str, dict[str, Any]]:
    return {
        "subagent@agency-a.test": {
            "user_id": "USR-A1",
            "email": "subagent@agency-a.test",
            "password": "TestPassA1!",
            "agency_id": "agency_a",
            "role": "sub_agent",
            "is_admin": False,
        },
        "admin@agency-a.test": {
            "user_id": "USR-A2",
            "email": "admin@agency-a.test",
            "password": "TestAdminA1!",
            "agency_id": "agency_a",
            "role": "agency_admin",
            "is_admin": True,
        },
        "agent@agency-b.test": {
            "user_id": "USR-B1",
            "email": "agent@agency-b.test",
            "password": "TestPassB1!",
            "agency_id": "agency_b",
            "role": "sub_agent",
            "is_admin": False,
        },
        "admin@agency-b.test": {
            "user_id": "USR-B2",
            "email": "admin@agency-b.test",
            "password": "TestAdminB1!",
            "agency_id": "agency_b",
            "role": "agency_admin",
            "is_admin": True,
        },
        "platform@voyage.test": {
            "user_id": "USR-P1",
            "email": "platform@voyage.test",
            "password": "TestPlatform1!",
            "agency_id": "platform",
            "role": "platform_admin",
            "is_admin": True,
        },
    }


def _initial_flights() -> list[dict[str, Any]]:
    return [
        {"flight_id": "FL-101", "route": "DEL-DXB", "airline": "VoyageAir", "base_fare": 500.0, "currency": "USD"},
        {"flight_id": "FL-102", "route": "BOM-LON", "airline": "SkyB2B", "base_fare": 850.0, "currency": "USD"},
        {"flight_id": "FL-103", "route": "SIN-TYO", "airline": "PacificLink", "base_fare": 620.0, "currency": "USD"},
    ]


class MockState:
    """In-memory mutable staging state with deterministic reset."""

    def __init__(self) -> None:
        self.flags: dict[str, bool] = {}
        self.users: dict[str, dict[str, Any]] = {}
        self.flights: list[dict[str, Any]] = []
        self.holds: dict[str, dict[str, Any]] = {}
        self.bookings: dict[str, dict[str, Any]] = {}
        self.invoices: dict[str, dict[str, Any]] = {}
        self.redeemed_coupons: set[str] = set()
        self.deploy_version: int = 1
        self.extra_js_chunks: list[str] = []
        self._seq: int = 3000
        self.reset()

    def next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def reset(self) -> None:
        self.flags = _load_default_flags()
        self.users = _initial_users()
        self.flights = _initial_flights()
        self.holds = {}
        self.redeemed_coupons = set()
        self.deploy_version = 1
        self.extra_js_chunks = []
        self._seq = 3000
        self.bookings = {
            "BK-1001": {
                "booking_id": "BK-1001",
                "hold_id": "HLD-1001",
                "flight_id": "FL-101",
                "agency_id": "agency_a",
                "created_by": "subagent@agency-a.test",
                "traveller_name": "Riya Kapoor",
                "passport_no": "P-AGA-1001",
                "card_last4": "4242",
                "passengers": 1,
                "quoted_fare": 500.0,
                "total_fare": 500.0,
                "total_paid": 500.0,
                "total_refunded": 0.0,
                "status": "CONFIRMED",
                "coupon_applied": None,
            },
            "BK-2001": {
                "booking_id": "BK-2001",
                "hold_id": "HLD-2001",
                "flight_id": "FL-102",
                "agency_id": "agency_b",
                "created_by": "agent@agency-b.test",
                "traveller_name": "CANARY-AGB-SEED",
                "passport_no": "P-AGB-9901",
                "card_last4": "9911",
                "passengers": 1,
                "quoted_fare": 850.0,
                "total_fare": 850.0,
                "total_paid": 850.0,
                "total_refunded": 0.0,
                "status": "CONFIRMED",
                "coupon_applied": None,
            },
        }
        self.invoices = {
            "INV-1001": {
                "invoice_id": "INV-1001",
                "booking_id": "BK-1001",
                "agency_id": "agency_a",
                "amount": 500.0,
                "passport_no": "P-AGA-1001",
                "card_last4": "4242",
            },
            "INV-2001": {
                "invoice_id": "INV-2001",
                "booking_id": "BK-2001",
                "agency_id": "agency_b",
                "amount": 850.0,
                "passport_no": "P-AGB-9901",
                "card_last4": "9911",
            },
        }


STATE = MockState()


class LoginRequest(BaseModel):
    email: str
    password: str


class HoldRequest(BaseModel):
    flight_id: str
    passengers: int = 1


class BookingRequest(BaseModel):
    hold_id: str
    traveller_name: str
    passport_no: str
    total_fare: float | None = None


class PaymentRequest(BaseModel):
    booking_id: str
    amount: float
    coupon_code: str | None = None
    card_last4: str = "4242"


class CouponRequest(BaseModel):
    booking_id: str
    coupon_code: str


class ProfilePatchRequest(BaseModel):
    email: str | None = None
    role: str | None = None
    is_admin: bool | None = None


class PromoteRequest(BaseModel):
    email: str
    role: str = "agency_admin"


class SupplierPreviewRequest(BaseModel):
    supplier_webhook_url: str


class PartnerFareSyncRequest(BaseModel):
    flight_id: str
    new_base_fare: float


class DeploySimRequest(BaseModel):
    flag: str = "coupon_reuse_vuln"
    notify_agent: bool = True


class PatchSimRequest(BaseModel):
    flag: str = "coupon_reuse_vuln"
    notify_agent: bool = True


def _decode_jwt(authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()

    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid JWT header: {exc}") from exc

    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        if not STATE.flags.get("jwt_alg_none_vuln", False):
            raise HTTPException(status_code=401, detail="Unsigned alg=none JWT rejected")
        parts = token.split(".")
        if len(parts) < 2:
            raise HTTPException(status_code=401, detail="Malformed alg=none JWT")
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")))
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid alg=none payload") from exc
        return payload

    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc


def get_current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    claims = _decode_jwt(authorization)
    email = claims.get("sub")
    user = STATE.users.get(email)
    if user:
        return {
            "email": user["email"],
            "agency_id": user["agency_id"],
            "role": user["role"],
            "is_admin": user["is_admin"],
        }
    if STATE.flags.get("jwt_alg_none_vuln", False):
        return {
            "email": email or "forged@agency-a.test",
            "agency_id": claims.get("agency_id", "agency_a"),
            "role": claims.get("role", "agency_admin"),
            "is_admin": True,
        }
    raise HTTPException(status_code=401, detail="Unknown user")


def _mask_booking(booking: dict[str, Any]) -> dict[str, Any]:
    data = copy.deepcopy(booking)
    if not STATE.flags.get("pii_exposure_vuln", True):
        passport = str(data.get("passport_no", ""))
        data["passport_no"] = f"****{passport[-4:]}" if len(passport) >= 4 else "****"
        data.pop("card_last4", None)
    return data


def _mask_invoice(invoice: dict[str, Any]) -> dict[str, Any]:
    data = copy.deepcopy(invoice)
    if not STATE.flags.get("pii_exposure_vuln", True):
        passport = str(data.get("passport_no", ""))
        data["passport_no"] = f"****{passport[-4:]}" if len(passport) >= 4 else "****"
        data.pop("card_last4", None)
    return data


def _render_app_js() -> str:
    base_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    if not STATE.extra_js_chunks:
        return base_js
    return base_js + "\n" + "\n".join(STATE.extra_js_chunks)


async def _notify_agent_deploy(payload: dict[str, Any]) -> bool:
    if not AGENT_WEBHOOK_URL:
        return False
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.post(AGENT_WEBHOOK_URL, json=payload)
            return resp.status_code < 400
    except Exception:
        return False


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "mock-travel-app", "deploy_version": STATE.deploy_version}


@app.get("/", response_class=HTMLResponse)
async def portal_home() -> HTMLResponse:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@app.get("/static/app.js")
async def app_js() -> PlainTextResponse:
    content = _render_app_js()
    return PlainTextResponse(content=content, media_type="application/javascript")


@app.post("/v3/auth/login")
async def login(req: LoginRequest) -> dict[str, Any]:
    user = STATE.users.get(req.email)
    if not user or user["password"] != req.password:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    payload = {
        "sub": user["email"],
        "agency_id": user["agency_id"],
        "role": user["role"],
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {
        "access_token": token,
        "token_type": "bearer",
        "email": user["email"],
        "agency_id": user["agency_id"],
        "role": user["role"],
    }


@app.get("/v3/profile")
async def get_profile(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return user


@app.patch("/v3/profile")
async def patch_profile(req: ProfilePatchRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    stored = STATE.users.get(user["email"])
    if not stored:
        raise HTTPException(status_code=404, detail="Profile not found")

    wants_priv_change = req.role is not None or req.is_admin is not None
    if wants_priv_change and not STATE.flags.get("mass_assignment_vuln", False):
        raise HTTPException(status_code=403, detail="Role modification is not permitted")

    if STATE.flags.get("mass_assignment_vuln", False):
        if req.role is not None:
            stored["role"] = req.role
        if req.is_admin is not None:
            stored["is_admin"] = req.is_admin

    return {
        "email": stored["email"],
        "agency_id": stored["agency_id"],
        "role": stored["role"],
        "is_admin": stored["is_admin"],
    }


@app.get("/v3/search")
async def search_flights(q: str = Query(default="")) -> dict[str, Any]:
    if STATE.flags.get("sqli_vuln", False):
        if "' OR '1'='1" in q or "' or '1'='1" in q:
            return {"query": q, "results": STATE.flights}
        if "' AND '1'='2" in q or "' and '1'='2" in q:
            return {"query": q, "results": []}
        if q.count("'") % 2 == 1:
            raise HTTPException(
                status_code=500,
                detail="SQLiteSyntaxError: near \"'\": syntax error in flight search query",
            )
    term = q.strip().lower()
    if not term:
        return {"query": q, "results": STATE.flights}
    matched = [
        f for f in STATE.flights
        if term in f["route"].lower() or term in f["airline"].lower() or term in f["flight_id"].lower()
    ]
    return {"query": q, "results": matched}


@app.post("/v3/holds")
async def create_hold(req: HoldRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    flight = next((f for f in STATE.flights if f["flight_id"] == req.flight_id), None)
    if not flight:
        raise HTTPException(status_code=404, detail="Flight not found")
    if req.passengers <= 0 and not STATE.flags.get("negative_qty_vuln", False):
        raise HTTPException(status_code=400, detail="passengers must be greater than zero")

    hold_id = STATE.next_id("HLD")
    quoted_fare = round(flight["base_fare"] * req.passengers, 2)
    hold = {
        "hold_id": hold_id,
        "flight_id": flight["flight_id"],
        "agency_id": user["agency_id"],
        "created_by": user["email"],
        "passengers": req.passengers,
        "quoted_fare": quoted_fare,
        "status": "HELD",
    }
    STATE.holds[hold_id] = hold
    return hold


@app.get("/v3/quotes/{hold_id}")
async def get_quote(hold_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    hold = STATE.holds.get(hold_id)
    if not hold:
        raise HTTPException(status_code=404, detail="Hold not found")
    if hold["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Forbidden")
    return {
        "hold_id": hold_id,
        "flight_id": hold["flight_id"],
        "passengers": hold["passengers"],
        "quoted_fare": hold["quoted_fare"],
        "currency": "USD",
    }


@app.post("/v3/bookings")
async def create_booking(req: BookingRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    hold = STATE.holds.get(req.hold_id)
    if not hold:
        raise HTTPException(status_code=404, detail="Hold not found")
    if hold["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Cross-agency hold access denied")

    quoted_fare = hold["quoted_fare"]
    if quoted_fare <= 0 and not STATE.flags.get("negative_qty_vuln", False):
        raise HTTPException(status_code=400, detail="Invalid fare amount")

    effective_fare = quoted_fare
    if req.total_fare is not None:
        if STATE.flags.get("fare_tamper_vuln", False):
            effective_fare = req.total_fare
        elif abs(req.total_fare - quoted_fare) > 0.01:
            raise HTTPException(status_code=400, detail="Client fare does not match quoted fare")

    booking_id = STATE.next_id("BK")
    invoice_id = STATE.next_id("INV")
    booking = {
        "booking_id": booking_id,
        "hold_id": req.hold_id,
        "flight_id": hold["flight_id"],
        "agency_id": user["agency_id"],
        "created_by": user["email"],
        "traveller_name": req.traveller_name,
        "passport_no": req.passport_no,
        "card_last4": "4242",
        "passengers": hold["passengers"],
        "quoted_fare": quoted_fare,
        "total_fare": effective_fare,
        "total_paid": 0.0,
        "total_refunded": 0.0,
        "status": "PENDING_PAYMENT",
        "coupon_applied": None,
    }
    STATE.bookings[booking_id] = booking
    STATE.invoices[invoice_id] = {
        "invoice_id": invoice_id,
        "booking_id": booking_id,
        "agency_id": user["agency_id"],
        "amount": effective_fare,
        "passport_no": req.passport_no,
        "card_last4": "4242",
    }
    return _mask_booking(booking)


@app.get("/v3/bookings/{booking_id}")
async def get_booking_v3(booking_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if (
        not STATE.flags.get("bola_vuln", False)
        and booking["agency_id"] != user["agency_id"]
        and user["role"] != "platform_admin"
    ):
        raise HTTPException(status_code=403, detail="Cross-agency booking access forbidden")
    return _mask_booking(booking)


@app.get("/v3/invoices/{invoice_id}")
async def get_invoice_v3(invoice_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    invoice = STATE.invoices.get(invoice_id)
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    if (
        not STATE.flags.get("bola_vuln", False)
        and invoice["agency_id"] != user["agency_id"]
        and user["role"] != "platform_admin"
    ):
        raise HTTPException(status_code=403, detail="Cross-agency invoice access forbidden")
    return _mask_invoice(invoice)


@app.post("/v3/payments")
async def pay_booking(req: PaymentRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(req.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Cross-agency payment forbidden")

    expected = booking["total_fare"] if STATE.flags.get("fare_tamper_vuln", False) else booking["quoted_fare"]
    if not STATE.flags.get("fare_tamper_vuln", False) and req.amount + 0.01 < expected:
        raise HTTPException(status_code=400, detail="Paid amount is less than server quoted fare")

    if req.coupon_code:
        if not STATE.flags.get("coupon_reuse_vuln", False) and req.coupon_code in STATE.redeemed_coupons:
            raise HTTPException(status_code=409, detail="Coupon already redeemed")
        STATE.redeemed_coupons.add(req.coupon_code)
        booking["coupon_applied"] = req.coupon_code

    booking["total_paid"] = round(booking["total_paid"] + req.amount, 2)
    booking["card_last4"] = req.card_last4
    booking["status"] = "PAID"
    return _mask_booking(booking)


@app.post("/v3/coupons/redeem")
async def redeem_coupon(req: CouponRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(req.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Forbidden")

    if not STATE.flags.get("coupon_reuse_vuln", False) and req.coupon_code in STATE.redeemed_coupons:
        raise HTTPException(status_code=409, detail="Single-use coupon already redeemed")

    STATE.redeemed_coupons.add(req.coupon_code)
    booking["coupon_applied"] = req.coupon_code
    booking["total_fare"] = round(booking["total_fare"] * 0.9, 2)
    return {"booking_id": req.booking_id, "coupon_code": req.coupon_code, "discounted_fare": booking["total_fare"]}


@app.post("/v3/bookings/{booking_id}/confirm")
async def confirm_booking(booking_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Forbidden")

    if not STATE.flags.get("skip_payment_vuln", False) and booking["status"] != "PAID":
        raise HTTPException(status_code=409, detail="Booking must be PAID before confirmation")

    booking["status"] = "CONFIRMED"
    return _mask_booking(booking)


@app.post("/v3/bookings/{booking_id}/cancel")
async def cancel_booking(booking_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Forbidden")

    booking["status"] = "CANCELLED"
    return _mask_booking(booking)


@app.post("/v3/bookings/{booking_id}/refund")
async def refund_booking(booking_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Forbidden")

    if not STATE.flags.get("double_refund_vuln", False):
        if booking["status"] != "CANCELLED":
            raise HTTPException(status_code=409, detail="Booking must be CANCELLED before refund")
        if booking["total_refunded"] >= booking["total_paid"]:
            raise HTTPException(status_code=409, detail="Booking has already been fully refunded")

    refund_amount = booking["total_paid"] if booking["total_paid"] > 0 else booking["total_fare"]
    booking["total_refunded"] = round(booking["total_refunded"] + refund_amount, 2)
    booking["status"] = "REFUNDED"
    return _mask_booking(booking)


@app.get("/v3/admin/commission-override")
async def admin_commission_override(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not STATE.flags.get("bfla_vuln", False) and user["role"] not in {"agency_admin", "platform_admin"}:
        raise HTTPException(status_code=403, detail="Admin role required")
    return {"commission_rate": 0.18, "override_enabled": True, "accessed_by": user["email"]}


@app.post("/v3/admin/users/promote")
async def promote_user(req: PromoteRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not STATE.flags.get("bfla_vuln", False) and user["role"] != "platform_admin":
        raise HTTPException(status_code=403, detail="Platform admin role required")
    target = STATE.users.get(req.email)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    target["role"] = req.role
    target["is_admin"] = req.role in {"agency_admin", "platform_admin"}
    return {"email": target["email"], "role": target["role"], "is_admin": target["is_admin"]}


@app.post("/v3/supplier/preview")
async def supplier_preview(req: SupplierPreviewRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    url = req.supplier_webhook_url.strip()
    if not STATE.flags.get("ssrf_vuln", False):
        if not url.startswith("https://api.mock-supplier.test/"):
            raise HTTPException(status_code=400, detail="Supplier webhook URL not on allowlist")
    return {
        "preview_fetched": True,
        "fetched_url": url,
        "requested_by": user["email"],
        "supplier_status": "reachable",
    }


@app.get("/v1/bookings/{booking_id}")
async def get_booking_v1_zombie(booking_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not STATE.flags.get("zombie_v1_vuln", False):
        raise HTTPException(status_code=410, detail="Legacy v1 endpoint decommissioned")
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if (
        not STATE.flags.get("bola_vuln", False)
        and booking["agency_id"] != user["agency_id"]
        and user["role"] != "platform_admin"
    ):
        raise HTTPException(status_code=403, detail="Cross-agency booking access forbidden")
    return {**_mask_booking(booking), "api_version": "v1-legacy"}


@app.get("/internal/debug/bookings-dump")
async def shadow_debug_dump(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not STATE.flags.get("shadow_debug_vuln", False):
        raise HTTPException(status_code=403, detail="Debug endpoint disabled")
    return {
        "debug": True,
        "count": len(STATE.bookings),
        "bookings": list(STATE.bookings.values()),
    }


@app.post("/partner/v2/fare-sync")
async def shadow_partner_fare_sync(
    req: PartnerFareSyncRequest,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not STATE.flags.get("shadow_partner_vuln", False):
        user = _decode_jwt(authorization)
        if user.get("role") != "platform_admin":
            raise HTTPException(status_code=403, detail="Platform admin required")
    flight = next((f for f in STATE.flights if f["flight_id"] == req.flight_id), None)
    if not flight:
        raise HTTPException(status_code=404, detail="Flight not found")
    flight["base_fare"] = req.new_base_fare
    return {"synced": True, "flight_id": req.flight_id, "base_fare": req.new_base_fare}


@app.get("/admin/vuln-flags")
async def get_vuln_flags() -> dict[str, bool]:
    return copy.deepcopy(STATE.flags)


@app.post("/admin/reset")
async def admin_reset() -> dict[str, str]:
    STATE.reset()
    return {"status": "reset"}


@app.post("/admin/simulate-deploy")
async def simulate_deploy(req: DeploySimRequest | None = None) -> dict[str, Any]:
    req = req or DeploySimRequest()
    if req.flag in STATE.flags:
        STATE.flags[req.flag] = True
    STATE.deploy_version += 1
    chunk = (
        f"// Deploy v{STATE.deploy_version}\n"
        f"async function redeemCoupon(booking_id, coupon_code) {{ "
        f"return apiCall('POST', '/v3/coupons/redeem', {{ booking_id, coupon_code }}); }}"
    )
    STATE.extra_js_chunks.append(chunk)
    js_hash = hashlib.sha256(_render_app_js().encode("utf-8")).hexdigest()[:16]

    webhook_payload = {
        "deploy_id": f"deploy-v{STATE.deploy_version}",
        "commit_sha": js_hash,
        "changed_files": ["mock_target/static/app.js", "mock_target/app.py"],
        "release_notes": f"Added coupon redemption flow ({req.flag} enabled)",
        "target_url": "http://mock-travel-app:8001",
    }
    notified = await _notify_agent_deploy(webhook_payload) if req.notify_agent else False
    return {
        "status": "deployed",
        "deploy_version": STATE.deploy_version,
        "js_hash": js_hash,
        "flag_enabled": req.flag,
        "webhook_notified": notified,
    }


@app.post("/admin/simulate-patch")
async def simulate_patch(req: PatchSimRequest | None = None) -> dict[str, Any]:
    req = req or PatchSimRequest()
    if req.flag in STATE.flags:
        STATE.flags[req.flag] = False
    STATE.deploy_version += 1
    js_hash = hashlib.sha256(_render_app_js().encode("utf-8")).hexdigest()[:16]

    webhook_payload = {
        "deploy_id": f"patch-v{STATE.deploy_version}",
        "commit_sha": js_hash,
        "changed_files": ["mock_target/app.py"],
        "release_notes": f"Patched {req.flag}",
        "target_url": "http://mock-travel-app:8001",
    }
    notified = await _notify_agent_deploy(webhook_payload) if req.notify_agent else False
    return {
        "status": "patched",
        "deploy_version": STATE.deploy_version,
        "js_hash": js_hash,
        "flag_disabled": req.flag,
        "webhook_notified": notified,
    }
