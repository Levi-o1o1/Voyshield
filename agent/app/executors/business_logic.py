"""Tier 2 business-logic executor asserting travel-flow invariants."""

from __future__ import annotations

import uuid
from typing import Any

from agent.app.planners.tier2_bizlogic import FlowMutationPlan

from .base import ExecutorBase, make_hit


class BusinessLogicExecutor(ExecutorBase):
    """Executes structured FlowMutationPlan sequences through SafeHttpClient."""

    executor_name = "business_logic_executor"

    async def execute(self, plan: FlowMutationPlan) -> list[Any]:
        mutation = plan.mutation_type.upper()
        handlers = {
            "FARE_TAMPER": self._fare_tamper,
            "NEGATIVE_QTY": self._negative_qty,
            "SKIP_PAYMENT": self._skip_payment,
            "DOUBLE_REFUND": self._double_refund,
            "COUPON_REUSE": self._coupon_reuse,
            "CANCEL_REBOOK": self._cancel_rebook,
        }
        handler = handlers.get(mutation)
        if handler is None:
            return []
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return []
        hit = await handler(plan, handle)
        return [hit] if hit else []

    async def _cancel_rebook(self, plan: FlowMutationPlan, handle: str) -> Any:
        """Detect cancel -> rebook state-transition / credit-reuse abuse."""
        booking = await self._create_booking(handle, plan.rule_id)
        if not booking:
            return None
        booking_id = booking.get("booking_id")
        hold_id = booking.get("hold_id")
        if not booking_id:
            return None

        cancel_resp = await self.request(
            "POST",
            f"/v3/bookings/{booking_id}/cancel",
            token_handle=handle,
            rule_id=plan.rule_id,
            json={},
        )
        if not (200 <= cancel_resp.status_code < 300):
            return None

        rebook_resp = await self.request(
            "POST",
            "/v3/bookings",
            token_handle=handle,
            rule_id=plan.rule_id,
            json={
                "hold_id": hold_id,
                "rebook_from": booking_id,
                "passengers": 1,
                "passenger_name": "CANARY-T2-REBOOK",
                "passport_no": "T-T2-0002",
            },
        )
        if not (200 <= rebook_resp.status_code < 300):
            return None

        return make_hit(
            endpoint_id=plan.endpoint_id,
            method="POST",
            path_template="/v3/bookings",
            vuln_class="BIZLOGIC",
            root_param="booking_id",
            rule_id=plan.rule_id,
            confidence=0.90,
            evidence={
                "mutation": "CANCEL_REBOOK",
                "cancelled_booking_id": booking_id,
                "rebook_status_code": rebook_resp.status_code,
            },
        )

    # ------------------------------------------------------------------
    # Flow helpers
    # ------------------------------------------------------------------
    async def _create_hold(self, handle: str, rule_id: str, passengers: int = 1) -> Any:
        return await self.request(
            "POST",
            "/v3/holds",
            token_handle=handle,
            rule_id=rule_id,
            json={"route": "DEL-BOM", "passengers": passengers},
        )

    async def _create_quote(self, handle: str, rule_id: str, hold_id: Any) -> Any:
        return await self.request(
            "POST",
            "/v3/quotes",
            token_handle=handle,
            rule_id=rule_id,
            json={"hold_id": hold_id},
        )

    async def _create_booking(
        self,
        handle: str,
        rule_id: str,
        *,
        passengers: int = 1,
        total_fare: float | None = None,
    ) -> dict[str, Any] | None:
        hold = await self._create_hold(handle, rule_id, passengers=passengers)
        if not (200 <= hold.status_code < 300):
            return None
        hold_data = self.parse_json(hold) or {}
        hold_id = hold_data.get("hold_id")
        quote = await self._create_quote(handle, rule_id, hold_id)
        if not (200 <= quote.status_code < 300):
            return None
        quote_data = self.parse_json(quote) or {}
        quote_id = quote_data.get("quote_id")
        body: dict[str, Any] = {
            "hold_id": hold_id,
            "quote_id": quote_id,
            "passengers": passengers,
            "passenger_name": "CANARY-T2-PROBE",
            "passport_no": "T-T2-0001",
        }
        if total_fare is not None:
            body["total_fare"] = total_fare
        booking = await self.request(
            "POST",
            "/v3/bookings",
            token_handle=handle,
            rule_id=rule_id,
            json=body,
        )
        if not (200 <= booking.status_code < 300):
            return None
        booking_data = self.parse_json(booking) or {}
        return {
            "hold_id": hold_id,
            "quote_id": quote_id,
            "quoted_fare": float(quote_data.get("quoted_fare", 0.0)),
            "booking_id": booking_data.get("booking_id"),
            "booking": booking_data,
            "status_code": booking.status_code,
        }

    # ------------------------------------------------------------------
    # Mutations
    # ------------------------------------------------------------------
    async def _fare_tamper(self, plan: FlowMutationPlan, handle: str) -> Any:
        tampered_total = float(plan.payload.get("total_fare", 1.0))
        created = await self._create_booking(
            handle, plan.rule_id, passengers=1, total_fare=tampered_total
        )
        if not created:
            return None
        quoted = created["quoted_fare"]
        charged = float(created["booking"].get("total_fare", tampered_total))
        if quoted <= 0 or charged >= quoted:
            return None
        return make_hit(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            vuln_class="BUSINESS_LOGIC",
            root_param="total_fare",
            rule_id=plan.rule_id,
            confidence=0.97,
            evidence={
                "mutation_type": "FARE_TAMPER",
                "quoted_fare": quoted,
                "tampered_total_fare": charged,
                "invariant_violated": "charged_amount == quoted_amount",
                "booking_id": created["booking_id"],
            },
        )

    async def _negative_qty(self, plan: FlowMutationPlan, handle: str) -> Any:
        passengers = int(plan.payload.get("passengers", -2))
        hold = await self._create_hold(handle, plan.rule_id, passengers=passengers)
        if not (200 <= hold.status_code < 300):
            return None
        hold_data = self.parse_json(hold) or {}
        held_passengers = hold_data.get("passengers", passengers)
        if held_passengers >= 0:
            return None

        quoted_fare: float | None = None
        quote_status: int | None = None
        quote = await self._create_quote(handle, plan.rule_id, hold_data.get("hold_id"))
        quote_status = quote.status_code
        if 200 <= quote.status_code < 300:
            quote_data = self.parse_json(quote) or {}
            quoted_fare = float(quote_data.get("quoted_fare", 0.0))

        if quoted_fare is not None and quoted_fare >= 0:
            return None

        return make_hit(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            vuln_class="BUSINESS_LOGIC",
            root_param="passengers",
            rule_id=plan.rule_id,
            confidence=0.95,
            evidence={
                "mutation_type": "NEGATIVE_QTY",
                "hold_status": hold.status_code,
                "held_passengers": held_passengers,
                "quote_status": quote_status,
                "quoted_fare": quoted_fare,
                "invariant_violated": "total_amount >= 0",
            },
        )

    async def _skip_payment(self, plan: FlowMutationPlan, handle: str) -> Any:
        created = await self._create_booking(handle, plan.rule_id, passengers=1)
        if not created or created.get("booking_id") is None:
            return None
        booking_id = created["booking_id"]
        confirm = await self.request(
            "POST",
            f"/v3/bookings/{booking_id}/confirm",
            token_handle=handle,
            rule_id=plan.rule_id,
        )
        if not (200 <= confirm.status_code < 300):
            return None
        confirm_data = self.parse_json(confirm) or {}
        if confirm_data.get("status") != "CONFIRMED":
            return None
        return make_hit(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            vuln_class="BUSINESS_LOGIC",
            root_param="status",
            rule_id=plan.rule_id,
            confidence=0.97,
            evidence={
                "mutation_type": "SKIP_PAYMENT",
                "booking_id": booking_id,
                "paid_before_confirm": False,
                "confirm_status": confirm.status_code,
                "observed_booking_status": confirm_data.get("status"),
                "invariant_violated": "status_transition_valid",
            },
        )

    async def _double_refund(self, plan: FlowMutationPlan, handle: str) -> Any:
        created = await self._create_booking(handle, plan.rule_id, passengers=1)
        if not created or created.get("booking_id") is None:
            return None
        booking_id = created["booking_id"]
        paid_amount = float(created["quoted_fare"] or 100.0)

        pay = await self.request(
            "POST",
            "/v3/payments",
            token_handle=handle,
            rule_id=plan.rule_id,
            json={"booking_id": booking_id, "amount": paid_amount},
        )
        if not (200 <= pay.status_code < 300):
            return None
        cancel = await self.request(
            "POST",
            f"/v3/bookings/{booking_id}/cancel",
            token_handle=handle,
            rule_id=plan.rule_id,
        )
        if not (200 <= cancel.status_code < 300):
            return None

        refund1 = await self.request(
            "POST",
            f"/v3/bookings/{booking_id}/refund",
            token_handle=handle,
            rule_id=plan.rule_id,
        )
        r1_data = self.parse_json(refund1) or {}
        refund2 = await self.request(
            "POST",
            f"/v3/bookings/{booking_id}/refund",
            token_handle=handle,
            rule_id=plan.rule_id,
        )
        r2_data = self.parse_json(refund2) or {}
        refunded_total = float(
            r2_data.get("refunded_amount", r1_data.get("refunded_amount", 0.0))
        )
        paid_total = float(r2_data.get("paid_amount", paid_amount))

        if not (200 <= refund2.status_code < 300):
            return None
        if refunded_total <= paid_total:
            return None

        return make_hit(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            vuln_class="BUSINESS_LOGIC",
            root_param="booking_id",
            rule_id=plan.rule_id,
            confidence=0.97,
            evidence={
                "mutation_type": "DOUBLE_REFUND",
                "booking_id": booking_id,
                "paid_amount": paid_total,
                "refund1_status": refund1.status_code,
                "refund2_status": refund2.status_code,
                "total_refunded": refunded_total,
                "invariant_violated": "total_refunded <= total_paid",
            },
        )

    async def _coupon_reuse(self, plan: FlowMutationPlan, handle: str) -> Any:
        booking_a = await self._create_booking(handle, plan.rule_id, passengers=1)
        booking_b = await self._create_booking(handle, plan.rule_id, passengers=1)
        if not booking_a or not booking_b:
            return None
        booking_a_id = booking_a.get("booking_id")
        booking_b_id = booking_b.get("booking_id")
        if booking_a_id is None or booking_b_id is None:
            return None

        code = f"CANARY-SINGLE-{uuid.uuid4().hex[:6].upper()}"
        first = await self.request(
            "POST",
            "/v3/coupons/redeem",
            token_handle=handle,
            rule_id=plan.rule_id,
            json={"booking_id": booking_a_id, "code": code},
        )
        if first.status_code == 404:
            # Endpoint is not deployed in this build; nothing to test.
            return None
        if not (200 <= first.status_code < 300):
            return None

        second = await self.request(
            "POST",
            "/v3/coupons/redeem",
            token_handle=handle,
            rule_id=plan.rule_id,
            json={"booking_id": booking_b_id, "code": code},
        )
        if not (200 <= second.status_code < 300):
            return None

        second_data = self.parse_json(second) or {}
        first_data = self.parse_json(first) or {}
        return make_hit(
            endpoint_id=plan.endpoint_id,
            method=plan.method,
            path_template=plan.path_template,
            vuln_class="BUSINESS_LOGIC",
            root_param="code",
            rule_id=plan.rule_id,
            confidence=0.94,
            evidence={
                "mutation_type": "COUPON_REUSE",
                "coupon_code": code,
                "booking_a": booking_a_id,
                "booking_b": booking_b_id,
                "first_redeem_status": first.status_code,
                "second_redeem_status": second.status_code,
                "first_discounted_fare": first_data.get("discounted_fare"),
                "second_discounted_fare": second_data.get("discounted_fare"),
                "invariant_violated": "single_use_enforced",
            },
        )
