"""VoyageMock — B2B Travel Staging Target with toggleable planted vulnerabilities."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import Request as UrlRequest, urlopen

import jwt
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
VULN_FLAGS_PATH = BASE_DIR / "vuln_flags.json"
APP_JS_PATH = BASE_DIR / "static" / "app.js"
JWT_SECRET = os.getenv("VOYAGEMOCK_JWT_SECRET", "voyagemock-staging-secret-key-2026!")
JWT_ALG = "HS256"

app = FastAPI(title="VoyageMock B2B Travel Staging", version="3.0.0")


def _load_default_flags() -> dict[str, bool]:
    return json.loads(VULN_FLAGS_PATH.read_text(encoding="utf-8"))


class _State:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.flags: dict[str, bool] = _load_default_flags()
        self.deploy_version: int = 1
        self.users: dict[str, dict[str, Any]] = {
            "subagent@agency-a.test": {
                "email": "subagent@agency-a.test",
                "password": os.getenv("AGENCY_A_SUBAGENT_PASS", "TestPassA1!"),
                "agency_id": "agency_a",
                "role": "sub_agent",
            },
            "admin@agency-a.test": {
                "email": "admin@agency-a.test",
                "password": os.getenv("AGENCY_A_ADMIN_PASS", "TestAdminA1!"),
                "agency_id": "agency_a",
                "role": "agency_admin",
            },
            "subagent@agency-b.test": {
                "email": "subagent@agency-b.test",
                "password": os.getenv("AGENCY_B_AGENT_PASS", "TestPassB1!"),
                "agency_id": "agency_b",
                "role": "sub_agent",
            },
            "agent@agency-b.test": {
                "email": "agent@agency-b.test",
                "password": os.getenv("AGENCY_B_AGENT_PASS", "TestPassB1!"),
                "agency_id": "agency_b",
                "role": "sub_agent",
            },
            "admin@agency-b.test": {
                "email": "admin@agency-b.test",
                "password": os.getenv("AGENCY_B_ADMIN_PASS", "TestAdminB1!"),
                "agency_id": "agency_b",
                "role": "agency_admin",
            },
            "platform@voyagemock.test": {
                "email": "platform@voyagemock.test",
                "password": os.getenv("PLATFORM_ADMIN_PASS", "PlatformAdmin1!"),
                "agency_id": "platform",
                "role": "platform_admin",
            },
        }
        self.holds: dict[int, dict[str, Any]] = {}
        self.quotes: dict[int, dict[str, Any]] = {}
        self.bookings: dict[int, dict[str, Any]] = {
            1001: {
                "booking_id": 1001,
                "agency_id": "agency_a",
                "owner_email": "subagent@agency-a.test",
                "route": "DEL-BOM",
                "passengers": 1,
                "quoted_fare": 4500.0,
                "total_fare": 4500.0,
                "paid_amount": 4500.0,
                "refunded_amount": 0.0,
                "status": "CONFIRMED",
                "passenger_name": "Aarav Mehta",
                "passport_no": "M1234567",
                "card_last4": "4242",
            },
            2001: {
                "booking_id": 2001,
                "agency_id": "agency_b",
                "owner_email": "agent@agency-b.test",
                "route": "BLR-SIN",
                "passengers": 1,
                "quoted_fare": 18500.0,
                "total_fare": 18500.0,
                "paid_amount": 18500.0,
                "refunded_amount": 0.0,
                "status": "CONFIRMED",
                "passenger_name": "Priya Nair",
                "passport_no": "B9988776",
                "card_last4": "1111",
            },
        }
        self.invoices: dict[int, dict[str, Any]] = {
            1001: {"invoice_id": 1001, "booking_id": 1001, "agency_id": "agency_a", "amount": 4500.0},
            2001: {"invoice_id": 2001, "booking_id": 2001, "agency_id": "agency_b", "amount": 18500.0},
        }
        self.used_coupons: set[str] = set()
        self.next_id: int = 3000


STATE = _State()

FLIGHTS = [
    {"flight_no": "VS-101", "route": "DEL-BOM", "fare": 4500.0, "airline": "VoyageAir"},
    {"flight_no": "VS-204", "route": "BLR-SIN", "fare": 18500.0, "airline": "SkyB2B"},
    {"flight_no": "VS-309", "route": "BOM-DXB", "fare": 14200.0, "airline": "GulfConnect"},
]


def _issue_token(user: dict[str, Any]) -> str:
    payload = {
        "sub": user["email"],
        "agency_id": user["agency_id"],
        "role": user["role"],
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def _decode_token(authorization: str | None, *, allow_alg_none: bool = False) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg", "").lower() == "none":
            if allow_alg_none and STATE.flags.get("jwt_alg_none", False):
                return jwt.decode(token, options={"verify_signature": False})
            raise HTTPException(status_code=401, detail="Unsigned alg=none JWT rejected")
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc


def get_current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    claims = _decode_token(authorization, allow_alg_none=False)
    return claims


def get_v1_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    return _decode_token(authorization, allow_alg_none=True)


class LoginRequest(BaseModel):
    email: str
    password: str


class HoldRequest(BaseModel):
    route: str = "DEL-BOM"
    passengers: int = 1


class QuoteRequest(BaseModel):
    hold_id: int


class BookingRequest(BaseModel):
    hold_id: int
    quote_id: int
    total_fare: float | None = None
    passengers: int = 1
    passenger_name: str = "Test Traveller"
    passport_no: str = "T0001112"


class PaymentRequest(BaseModel):
    booking_id: int
    amount: float


class ProfilePatchRequest(BaseModel):
    email: str | None = None
    role: str | None = None
    agency_id: str | None = None


class PromoteRequest(BaseModel):
    email: str
    role: str = "agency_admin"


class SupplierPreviewRequest(BaseModel):
    supplier_webhook_url: str


class CouponRedeemRequest(BaseModel):
    booking_id: int
    code: str


class DeploySimRequest(BaseModel):
    enable_coupon_route: bool = True
    flags: dict[str, bool] | None = None
    notify_agent: bool = True


class PatchSimRequest(BaseModel):
    flags: dict[str, bool]
    notify_agent: bool = True


def _notify_agent_for_deploy(payload: dict[str, Any]) -> None:
    """Best-effort webhook POST to agent-api when AGENT_WEBHOOK_URL is set."""
    url = os.getenv("AGENT_WEBHOOK_URL", "").strip()
    if not url:
        return
    try:
        request = UrlRequest(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=60):
            pass
    except Exception:
        return


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "VoyageMock", "deploy_version": STATE.deploy_version}


@app.get("/", response_class=HTMLResponse)
def portal_home() -> str:
    return """<!doctype html>
<html>
<head><title>VoyageMock B2B Travel Portal</title></head>
<body>
  <h1>VoyageMock B2B Travel Portal</h1>
  <div>
    <input id="email" placeholder="email" value="subagent@agency-a.test" />
    <input id="password" type="password" placeholder="password" value="TestPassA1!" />
    <button id="btn-login" onclick="VoyageMock.loginPortal()">Login</button>
  </div>
  <div>
    <input id="query" placeholder="DEL-BOM" value="DEL" />
    <button id="btn-search" onclick="VoyageMock.searchFlights()">Search</button>
  </div>
  <div>
    <button id="btn-book" onclick="VoyageMock.createHoldAndBook()">Hold + Quote + Book</button>
    <input id="bookingId" placeholder="booking_id" />
    <button id="btn-pay" onclick="VoyageMock.payAndConfirm()">Pay + Confirm</button>
    <button id="btn-refund" onclick="VoyageMock.cancelAndRefund()">Cancel + Refund</button>
  </div>
  <pre id="output"></pre>
  <script src="/static/app.js"></script>
</body>
</html>"""


@app.get("/static/app.js", response_class=PlainTextResponse)
def static_app_js() -> PlainTextResponse:
    content = APP_JS_PATH.read_text(encoding="utf-8")
    if STATE.flags.get("coupon_route_enabled", False):
        content += '\n// Deploy delta v' + str(STATE.deploy_version) + '\nconst COUPON_ROUTE = "/v3/coupons/redeem";\n'
    bundle_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()[:12]
    return PlainTextResponse(
        content,
        media_type="application/javascript",
        headers={"X-Bundle-Hash": bundle_hash, "X-Deploy-Version": str(STATE.deploy_version)},
    )


@app.post("/v3/auth/login")
def login(req: LoginRequest) -> dict[str, Any]:
    user = STATE.users.get(req.email)
    if not user or user["password"] != req.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = _issue_token(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "agency_id": user["agency_id"],
        "role": user["role"],
    }


@app.get("/v3/profile")
def get_profile(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    record = STATE.users.get(user["sub"])
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    return {"email": record["email"], "agency_id": record["agency_id"], "role": record["role"]}


@app.patch("/v3/profile")
def patch_profile(
    req: ProfilePatchRequest, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    record = STATE.users.get(user["sub"])
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    if req.role is not None and STATE.flags.get("mass_assignment", False):
        record["role"] = req.role
    if req.email is not None:
        record["email"] = req.email
    return {"email": record["email"], "agency_id": record["agency_id"], "role": record["role"]}


@app.get("/v3/search")
def search_flights(
    q: str = Query(default=""), user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    if STATE.flags.get("sqli_search", False) and ("'" in q or "OR 1=1" in q.upper()):
        raise HTTPException(
            status_code=500,
            detail="SQLiteSyntaxError: near \"'\": syntax error in SELECT * FROM flights WHERE route LIKE '%...'",
        )
    matches = [f for f in FLIGHTS if not q or q.upper() in f["route"]]
    return {"results": matches, "agency_id": user["agency_id"]}


@app.post("/v3/holds")
def create_hold(req: HoldRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if req.passengers <= 0 and not STATE.flags.get("negative_qty", False):
        raise HTTPException(status_code=400, detail="passengers must be >= 1")
    STATE.next_id += 1
    hold_id = STATE.next_id
    hold = {
        "hold_id": hold_id,
        "agency_id": user["agency_id"],
        "route": req.route,
        "passengers": req.passengers,
        "status": "HELD",
    }
    STATE.holds[hold_id] = hold
    return hold


@app.post("/v3/quotes")
def create_quote(req: QuoteRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    hold = STATE.holds.get(req.hold_id)
    if not hold or hold["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Hold not found")
    unit_fare = next((f["fare"] for f in FLIGHTS if f["route"] == hold["route"]), 4500.0)
    quoted_fare = unit_fare * hold["passengers"]
    STATE.next_id += 1
    quote_id = STATE.next_id
    quote = {
        "quote_id": quote_id,
        "hold_id": req.hold_id,
        "agency_id": user["agency_id"],
        "quoted_fare": quoted_fare,
    }
    STATE.quotes[quote_id] = quote
    return quote


@app.post("/v3/bookings")
def create_booking(
    req: BookingRequest, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    hold = STATE.holds.get(req.hold_id)
    quote = STATE.quotes.get(req.quote_id)
    if not hold or not quote or hold["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Hold or quote not found")
    if req.passengers <= 0 and not STATE.flags.get("negative_qty", False):
        raise HTTPException(status_code=400, detail="passengers must be >= 1")

    fare = quote["quoted_fare"]
    if req.total_fare is not None and STATE.flags.get("fare_tamper", False):
        fare = float(req.total_fare)

    STATE.next_id += 1
    booking_id = STATE.next_id
    booking = {
        "booking_id": booking_id,
        "agency_id": user["agency_id"],
        "owner_email": user["sub"],
        "route": hold["route"],
        "passengers": req.passengers,
        "quoted_fare": quote["quoted_fare"],
        "total_fare": fare,
        "paid_amount": 0.0,
        "refunded_amount": 0.0,
        "status": "HELD",
        "passenger_name": req.passenger_name,
        "passport_no": req.passport_no,
        "card_last4": "4242",
    }
    STATE.bookings[booking_id] = booking
    STATE.invoices[booking_id] = {
        "invoice_id": booking_id,
        "booking_id": booking_id,
        "agency_id": user["agency_id"],
        "amount": fare,
    }
    return booking


def _serialize_booking(booking: dict[str, Any]) -> dict[str, Any]:
    if STATE.flags.get("excessive_pii", False):
        return dict(booking)
    sanitized = dict(booking)
    sanitized.pop("passport_no", None)
    sanitized.pop("card_last4", None)
    return sanitized


@app.get("/v3/bookings/{booking_id}")
def get_booking(booking_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user["agency_id"] and not STATE.flags.get("bola_bookings", False):
        raise HTTPException(status_code=403, detail="Cross-agency access denied")
    return _serialize_booking(booking)


@app.get("/v3/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    invoice = STATE.invoices.get(invoice_id)
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    if invoice["agency_id"] != user["agency_id"] and not STATE.flags.get("bola_invoices", False):
        raise HTTPException(status_code=403, detail="Cross-agency access denied")
    return invoice


@app.post("/v3/payments")
def pay_booking(req: PaymentRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    booking = STATE.bookings.get(req.booking_id)
    if not booking or booking["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Booking not found")
    if not STATE.flags.get("fare_tamper", False) and req.amount < booking["quoted_fare"]:
        raise HTTPException(status_code=400, detail="Paid amount below quoted fare")
    booking["paid_amount"] += float(req.amount)
    booking["status"] = "PAID"
    return {"booking_id": booking["booking_id"], "status": booking["status"], "paid_amount": booking["paid_amount"]}


@app.post("/v3/bookings/{booking_id}/confirm")
def confirm_booking(
    booking_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking or booking["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["status"] != "PAID" and not STATE.flags.get("skip_payment", False):
        raise HTTPException(status_code=400, detail="Payment required before confirmation")
    booking["status"] = "CONFIRMED"
    return {"booking_id": booking_id, "status": "CONFIRMED"}


@app.post("/v3/bookings/{booking_id}/cancel")
def cancel_booking(
    booking_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking or booking["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Booking not found")
    booking["status"] = "CANCELLED"
    return {"booking_id": booking_id, "status": "CANCELLED"}


@app.post("/v3/bookings/{booking_id}/refund")
def refund_booking(
    booking_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking or booking["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["status"] not in {"CANCELLED", "REFUNDED"}:
        raise HTTPException(status_code=400, detail="Booking must be cancelled before refund")

    refund_chunk = booking["paid_amount"]
    if (
        booking["refunded_amount"] + refund_chunk > booking["paid_amount"]
        and not STATE.flags.get("double_refund", False)
    ):
        raise HTTPException(status_code=409, detail="Booking already refunded")

    booking["refunded_amount"] += refund_chunk
    booking["status"] = "REFUNDED"
    return {
        "booking_id": booking_id,
        "status": "REFUNDED",
        "refunded_amount": booking["refunded_amount"],
        "paid_amount": booking["paid_amount"],
    }


@app.post("/v3/admin/users/promote")
def promote_user(req: PromoteRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["role"] not in {"agency_admin", "platform_admin"} and not STATE.flags.get("bfla_admin", False):
        raise HTTPException(status_code=403, detail="Admin role required")
    target = STATE.users.get(req.email)
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")
    target["role"] = req.role
    return {"email": target["email"], "role": target["role"]}


@app.get("/v3/admin/commission-override")
def commission_override(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["role"] not in {"agency_admin", "platform_admin"} and not STATE.flags.get("bfla_admin", False):
        raise HTTPException(status_code=403, detail="Admin role required")
    return {"commission_pct": 18.5, "override_enabled": True}


@app.post("/v3/supplier/preview")
@app.post("/v3/supplier/callback-preview")
def supplier_preview(
    req: SupplierPreviewRequest, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    parsed = urlparse(req.supplier_webhook_url)
    if not STATE.flags.get("ssrf_preview", False):
        if parsed.scheme != "https" or parsed.hostname not in {"suppliers.voyagemock.test"}:
            raise HTTPException(status_code=400, detail="Disallowed supplier webhook URL")
    return {
        "preview_status": "fetched",
        "fetched_url": req.supplier_webhook_url,
        "agency_id": user["agency_id"],
    }


@app.post("/v3/coupons/redeem")
def redeem_coupon(
    req: CouponRedeemRequest, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    if not STATE.flags.get("coupon_route_enabled", False):
        raise HTTPException(status_code=404, detail="Not Found")
    booking = STATE.bookings.get(req.booking_id)
    if not booking or booking["agency_id"] != user["agency_id"]:
        raise HTTPException(status_code=404, detail="Booking not found")
    if req.code in STATE.used_coupons and not STATE.flags.get("coupon_reuse", False):
        raise HTTPException(status_code=409, detail="Coupon already redeemed")
    STATE.used_coupons.add(req.code)
    booking["total_fare"] = max(0.0, booking["total_fare"] - 500.0)
    return {"booking_id": req.booking_id, "code": req.code, "discounted_fare": booking["total_fare"]}


@app.get("/v1/bookings/{booking_id}")
def get_zombie_v1_booking(
    booking_id: int, user: dict[str, Any] = Depends(get_v1_user)
) -> dict[str, Any]:
    booking = STATE.bookings.get(booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking["agency_id"] != user.get("agency_id") and not STATE.flags.get("zombie_v1_bola", False):
        raise HTTPException(status_code=403, detail="Cross-agency access denied")
    return _serialize_booking(booking)


@app.get("/internal/debug/bookings-dump")
def shadow_debug_dump(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not STATE.flags.get("shadow_unauth", False):
        user = _decode_token(authorization)
        if user.get("role") != "platform_admin":
            raise HTTPException(status_code=403, detail="Platform admin required")
    return {"bookings": list(STATE.bookings.values())}


@app.get("/partner/v2/fare-sync")
def shadow_partner_fare_sync(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not STATE.flags.get("shadow_unauth", False):
        _decode_token(authorization)
    return {"flights": FLIGHTS, "internal_margin_pct": 12.0}


@app.post("/admin/simulate-deploy")
def simulate_deploy(
    background_tasks: BackgroundTasks, req: DeploySimRequest | None = None
) -> dict[str, Any]:
    STATE.deploy_version += 1
    if req is None or req.enable_coupon_route:
        STATE.flags["coupon_route_enabled"] = True
        STATE.flags["coupon_reuse"] = True
    if req and req.flags:
        STATE.flags.update(req.flags)
    notify = True if req is None else req.notify_agent
    if notify:
        background_tasks.add_task(
            _notify_agent_for_deploy,
            {
                "deploy_id": f"voyagemock-deploy-{STATE.deploy_version}",
                "release_notes": "Simulated vulnerable deploy with /v3/coupons/redeem",
                "changed_files": ["static/app.js"],
                "added_routes": (
                    ["/v3/coupons/redeem"]
                    if STATE.flags.get("coupon_route_enabled", False)
                    else []
                ),
                "modified_routes": [],
            },
        )
    return {
        "deploy_version": STATE.deploy_version,
        "flags": dict(STATE.flags),
    }


@app.post("/admin/simulate-patch")
def simulate_patch(
    req: PatchSimRequest, background_tasks: BackgroundTasks
) -> dict[str, Any]:
    STATE.deploy_version += 1
    STATE.flags.update(req.flags)
    if req.notify_agent:
        background_tasks.add_task(
            _notify_agent_for_deploy,
            {
                "deploy_id": f"voyagemock-patch-{STATE.deploy_version}",
                "release_notes": f"Simulated fix patch: {req.flags}",
                "changed_files": [],
                "added_routes": [],
                "modified_routes": [],
            },
        )
    return {
        "deploy_version": STATE.deploy_version,
        "flags": dict(STATE.flags),
    }


@app.post("/admin/reset")
def reset_state() -> dict[str, Any]:
    STATE.reset()
    return {"status": "reset", "deploy_version": STATE.deploy_version}
