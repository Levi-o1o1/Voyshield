"""Deterministic Autonomy Policy Engine (PROCEED / SLOW_DOWN / STOP / HAND_OVER)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel

_PAYMENT_PATHS = ("/payments", "/refund", "/cancel", "/confirm", "/coupons/redeem")
_DESTRUCTIVE_ADMIN_PATHS = ("/admin/users/promote", "/admin/reset", "/admin/delete")


class PolicyDecision(str, Enum):
    """Autonomy state machine outcomes."""

    PROCEED = "PROCEED"
    SLOW_DOWN = "SLOW_DOWN"
    STOP = "STOP"
    HAND_OVER = "HAND_OVER"


class PolicyContext(BaseModel):
    """Input signals evaluated deterministically before executing an attack task."""

    endpoint_id: str
    method: str
    path_template: str
    attack_type: str
    business_domain: str = "general"
    health_state: str = "NORMAL"
    scope_error: bool = False
    confidence: float = 1.0
    is_payment_mutation: bool = False
    is_destructive_admin: bool = False
    is_high_severity: bool = False
    flow_template_approved: bool = False


class PolicyEvaluation(BaseModel):
    """Decision paired with a human-readable rationale."""

    decision: PolicyDecision
    reason: str


def detect_payment_mutation(method: str, path_template: str, attack_type: str) -> bool:
    """Return True if the action mutates a payment, refund, or booking confirmation path."""
    m = method.strip().upper()
    p = path_template.lower()
    if m in {"POST", "PUT", "PATCH", "DELETE"} and any(tok in p for tok in _PAYMENT_PATHS):
        return True
    return attack_type.upper() in {"FARE_TAMPER", "DOUBLE_REFUND", "SKIP_PAYMENT", "COUPON_REUSE"}


def detect_destructive_admin(method: str, path_template: str, attack_type: str) -> bool:
    """Return True if the action performs a destructive or privilege-changing admin mutation."""
    m = method.strip().upper()
    p = path_template.lower()
    if m in {"POST", "PUT", "PATCH", "DELETE"} and any(tok in p for tok in _DESTRUCTIVE_ADMIN_PATHS):
        return True
    return attack_type.lower() in {"bfla_promote", "destructive_admin"}


class AutonomyPolicyEngine:
    """Deterministic state machine governing safe autonomous DAST execution."""

    def evaluate_with_reason(self, ctx: PolicyContext) -> PolicyEvaluation:
        """Evaluate PolicyContext and return both decision and rationale."""
        health = str(ctx.health_state).upper()
        if ctx.scope_error or health == "STOP":
            reason = "Scope violation detected" if ctx.scope_error else "Target health circuit breaker is STOP"
            return PolicyEvaluation(decision=PolicyDecision.STOP, reason=reason)

        if health == "SLOW_DOWN":
            return PolicyEvaluation(
                decision=PolicyDecision.SLOW_DOWN,
                reason="Target health monitor is in SLOW_DOWN state; throttling execution",
            )

        if ctx.is_payment_mutation and not ctx.flow_template_approved:
            return PolicyEvaluation(
                decision=PolicyDecision.HAND_OVER,
                reason=f"First-time payment-path mutation on {ctx.endpoint_id} requires human approval",
            )

        if ctx.is_destructive_admin and not ctx.flow_template_approved:
            return PolicyEvaluation(
                decision=PolicyDecision.HAND_OVER,
                reason=f"Destructive admin mutation on {ctx.endpoint_id} requires human approval",
            )

        if ctx.is_high_severity and ctx.confidence < 0.70:
            return PolicyEvaluation(
                decision=PolicyDecision.HAND_OVER,
                reason=f"Low-confidence ({ctx.confidence:.2f} < 0.70) high-severity action requires review",
            )

        return PolicyEvaluation(
            decision=PolicyDecision.PROCEED,
            reason="Safe read-only, canary-scoped, or approved test operation",
        )

    def evaluate(self, ctx: PolicyContext) -> PolicyDecision:
        """Return only the PolicyDecision for the given context."""
        return self.evaluate_with_reason(ctx).decision
