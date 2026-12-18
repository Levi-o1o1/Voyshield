"""PoCVerifier: "No replay, no finding" clean minimal reproduction and redacted curl PoC.

The verifier never trusts a raw executor hit. It rebuilds the smallest possible
attack task/plan, re-runs it through the same SafeHttpClient-backed executor,
and checks the rule-specific oracle on the fresh response. Unconfirmed or
inconclusive hits are dropped.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from agent.app.executors import TIER0_EXECUTORS, BusinessLogicExecutor
from agent.app.graph.models import CandidateHit
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.planners.tier0_rules import Tier0Task
from agent.app.planners.tier2_bizlogic import FlowMutationPlan
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import TargetUnhealthyError
from agent.app.safety.redactor import Redactor
from agent.app.safety.scope import ScopeViolationError
from agent.app.safety.vault import CredentialVault

_RULE_TO_TIER0: dict[str, tuple[str, str]] = {
    "TIER0-BOLA": ("access_control", "bola"),
    "TIER0-BFLA": ("access_control", "bfla"),
    "TIER0-BOPLA": ("access_control", "bopla"),
    "TIER0-AUTH-UNAUTH": ("auth_session", "unauth_access"),
    "TIER0-AUTH-JWT-NONE": ("auth_session", "jwt_alg_none"),
    "TIER0-AUTH-JWT-EXPIRED": ("auth_session", "expired_token"),
    "TIER0-DATA-PII": ("data_exposure", "pii_exposure"),
    "TIER0-INJ-SQLI": ("injection_ssrf", "sqli_error_boolean"),
    "TIER0-INJ-SSTI": ("injection_ssrf", "ssti"),
    "TIER0-INJ-SSRF": ("injection_ssrf", "ssrf"),
}

_RULE_TO_TIER2: dict[str, tuple[str, list[str], dict[str, Any]]] = {
    "TIER2-FARE-TAMPER": (
        "FARE_TAMPER",
        ["charged_amount == quoted_amount"],
        {"total_fare": 1.0},
    ),
    "TIER2-NEGATIVE-QTY": (
        "NEGATIVE_QTY",
        ["total_amount >= 0", "http_4xx_on_invalid_quantity"],
        {"passengers": -2},
    ),
    "TIER2-SKIP-PAYMENT": ("SKIP_PAYMENT", ["status_transition_valid"], {}),
    "TIER2-DOUBLE-REFUND": ("DOUBLE_REFUND", ["total_refunded <= total_paid"], {}),
    "TIER2-COUPON-REUSE": ("COUPON_REUSE", ["single_use_enforced"], {"code": "CANARY-SINGLE"}),
}


class VerificationResult(BaseModel):
    """Outcome of a clean PoC replay."""

    verified: bool
    hit: CandidateHit | None = None
    proof: dict[str, Any] = Field(default_factory=dict)
    reason: str = ""
    inconclusive: bool = False


class PoCVerifier:
    """Replays candidate hits with minimal requests and generates a redacted curl PoC."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        store: KnowledgeGraphStore,
        target_url: str,
        *,
        run_id: str = "verifier",
    ) -> None:
        self.http_client = http_client
        self.vault = vault
        self.store = store
        self.target_url = target_url.rstrip("/")
        self.run_id = run_id

    async def verify(self, hit: CandidateHit) -> VerificationResult:
        """Replay a candidate hit and evaluate its exact oracle."""
        rule_id = (hit.rule_id or "").strip().upper()
        if rule_id not in _RULE_TO_TIER0 and rule_id not in _RULE_TO_TIER2:
            return VerificationResult(
                verified=False,
                inconclusive=True,
                reason=f"No replay handler for rule_id '{hit.rule_id}'",
            )

        try:
            fresh_hits = await self._replay(hit, rule_id)
        except ScopeViolationError as exc:
            return VerificationResult(
                verified=False,
                inconclusive=True,
                reason=f"Scope violation during replay: {exc}",
            )
        except TargetUnhealthyError as exc:
            return VerificationResult(
                verified=False,
                inconclusive=True,
                reason=f"Target unhealthy during replay: {exc}",
            )
        except Exception as exc:  # pragma: no cover - defensive network guard
            return VerificationResult(
                verified=False,
                inconclusive=True,
                reason=f"Replay failed: {exc}",
            )

        if not fresh_hits:
            return VerificationResult(
                verified=False,
                reason="Replay did not reproduce the candidate hit",
            )

        fresh = fresh_hits[0]
        if not self._oracle_holds(fresh):
            return VerificationResult(
                verified=False,
                reason="Replay response did not satisfy the exact oracle",
            )

        fresh = fresh.model_copy(update={"hit_id": hit.hit_id})
        proof = self._build_proof(fresh)
        return VerificationResult(
            verified=True,
            hit=fresh,
            proof=proof,
            reason="Replay confirmed the exact oracle",
        )

    async def verify_many(self, hits: list[CandidateHit]) -> list[VerificationResult]:
        """Verify a batch of candidate hits in order."""
        results: list[VerificationResult] = []
        for hit in hits:
            results.append(await self.verify(hit))
        return results

    # ------------------------------------------------------------------
    # Replay
    # ------------------------------------------------------------------
    async def _replay(self, hit: CandidateHit, rule_id: str) -> list[CandidateHit]:
        evidence = hit.evidence if isinstance(hit.evidence, dict) else {}

        if rule_id in _RULE_TO_TIER0:
            executor_name, attack_type = _RULE_TO_TIER0[rule_id]
            executor_cls = TIER0_EXECUTORS.get(executor_name)
            if executor_cls is None:
                return []
            task = Tier0Task(
                endpoint_id=hit.endpoint_id,
                method=hit.method,
                path_template=hit.path_template,
                executor_name=executor_name,
                attack_type=attack_type,
                rule_id=rule_id,
                params=dict(evidence.get("params") or {}),
                confidence=hit.confidence,
            )
            executor = executor_cls(
                self.http_client,
                self.vault,
                self.store,
                self.target_url,
                run_id=self.run_id,
            )
            return list(await executor.execute(task))

        mutation_type, invariants, default_payload = _RULE_TO_TIER2[rule_id]
        plan_payload = dict(default_payload)
        if isinstance(evidence.get("plan_payload"), dict):
            plan_payload.update(evidence["plan_payload"])
        plan = FlowMutationPlan(
            flow_name="replay_flow",
            mutation_type=mutation_type,
            endpoint_id=hit.endpoint_id,
            method=hit.method,
            path_template=hit.path_template,
            rule_id=rule_id,
            invariants=list(invariants),
            payload=plan_payload,
            confidence=hit.confidence,
        )
        executor = BusinessLogicExecutor(
            self.http_client,
            self.vault,
            self.store,
            self.target_url,
            run_id=self.run_id,
        )
        return list(await executor.execute(plan))

    # ------------------------------------------------------------------
    # Oracles
    # ------------------------------------------------------------------
    @staticmethod
    def _oracle_holds(fresh: CandidateHit) -> bool:
        ev = fresh.evidence if isinstance(fresh.evidence, dict) else {}
        vc = fresh.vuln_class.upper()
        rule = fresh.rule_id.upper()

        if vc == "BOLA":
            return ev.get("status_code") == 200 and bool(
                ev.get("canary_marker_leaked") or ev.get("cross_agency_data_exposed")
            )
        if vc == "BFLA":
            return 200 <= int(ev.get("status_code") or 0) < 300
        if vc == "BOPLA":
            return ev.get("observed_role") == "agency_admin"
        if vc == "AUTH":
            if "UNAUTH" in rule:
                return ev.get("status_code") == 200 and bool(
                    ev.get("route_accessible_unauthenticated")
                )
            if "JWT-NONE" in rule:
                return ev.get("status_code") == 200 and bool(
                    ev.get("unsigned_token_accepted")
                )
            if "EXPIRED" in rule:
                return ev.get("status_code") == 200 and bool(
                    ev.get("expired_token_accepted")
                )
            return ev.get("status_code") == 200
        if vc == "DATA_EXPOSURE":
            return bool(ev.get("leaked_fields"))
        if vc == "INJECTION":
            if "SQLI" in rule:
                return bool(ev.get("error_based_sqli"))
            if "SSTI" in rule:
                return ev.get("evaluated_to") == "49"
            return bool(ev.get("error_based_sqli") or ev.get("evaluated_to") == "49")
        if vc == "SSRF":
            return bool(ev.get("metadata_url_accepted"))
        if vc == "BUSINESS_LOGIC":
            return bool(ev.get("invariant_violated"))
        return False

    @staticmethod
    def _oracle_label(fresh: CandidateHit) -> str:
        ev = fresh.evidence if isinstance(fresh.evidence, dict) else {}
        vc = fresh.vuln_class.upper()
        rule = fresh.rule_id.upper()
        if vc == "BOLA":
            return "HTTP 200 with cross-agency canary data"
        if vc == "BFLA":
            return "HTTP 2xx from admin endpoint with sub_agent token"
        if vc == "BOPLA":
            return "Profile role escalated to agency_admin"
        if vc == "AUTH":
            if "UNAUTH" in rule:
                return "Protected endpoint returned HTTP 200 without Authorization header"
            if "JWT-NONE" in rule:
                return "Protected endpoint accepted unsigned alg=none JWT"
            if "EXPIRED" in rule:
                return "Protected endpoint accepted expired JWT"
            return "Authentication bypass confirmed"
        if vc == "DATA_EXPOSURE":
            fields = ev.get("leaked_fields") or []
            if isinstance(fields, list):
                return f"Response leaked sensitive fields: {', '.join(str(f) for f in fields)}"
            return "Response leaked sensitive fields"
        if vc == "INJECTION":
            if "SQLI" in rule:
                return "SQL error marker reflected in response"
            if "SSTI" in rule:
                return "Template payload evaluated to 49"
            return "Injection oracle confirmed"
        if vc == "SSRF":
            return "Metadata URL accepted by supplier preview endpoint"
        if vc == "BUSINESS_LOGIC":
            return f"Business invariant violated: {ev.get('invariant_violated', 'unknown')}"
        return "Oracle confirmed"

    # ------------------------------------------------------------------
    # Proof and curl generation
    # ------------------------------------------------------------------
    def _build_proof(self, hit: CandidateHit) -> dict[str, Any]:
        ev = hit.evidence if isinstance(hit.evidence, dict) else {}
        redacted_evidence = Redactor.redact_value(ev)
        redacted_resp = ev.get("redacted_response_preview")
        if isinstance(redacted_resp, str):
            redacted_resp = Redactor.redact_text(redacted_resp)
        return {
            "steps_replayed": self._steps_for(hit),
            "curl_command": self._build_curl(hit),
            "redacted_req": {
                "method": hit.method.upper(),
                "path_template": hit.path_template,
                "root_param": hit.root_param,
                "evidence": redacted_evidence,
            },
            "redacted_resp": redacted_resp,
            "oracle_match": self._oracle_label(hit),
            "redacted_evidence": redacted_evidence,
            "replay": {
                "rule_id": hit.rule_id,
                "vuln_class": hit.vuln_class,
                "endpoint_id": hit.endpoint_id,
                "method": hit.method.upper(),
                "path_template": hit.path_template,
                "root_param": hit.root_param,
                "confidence": hit.confidence,
                "evidence": redacted_evidence,
            },
        }

    def _build_curl(self, hit: CandidateHit) -> str:
        ev = hit.evidence if isinstance(hit.evidence, dict) else {}
        rule = (hit.rule_id or "").upper()
        raw_id = (
            ev.get("resource_id")
            or ev.get("booking_id")
            or ev.get("booking_a")
            or "1001"
        )
        path = hit.path_template.replace("{id}", str(raw_id))
        if "INJ-SQLI" in rule:
            path += "?q=%27"
        elif "INJ-SSTI" in rule:
            path += "?q=%7B%7B7*7%7D%7D"
        url = f"{self.target_url}{path}"

        parts = ["curl", "-X", hit.method.upper(), f"'{url}'"]
        if "UNAUTH" not in rule:
            parts += ["-H", "'Authorization: Bearer [REDACTED_TOKEN]'"]
        body = self._curl_body(hit)
        if body is not None:
            parts += [
                "-H",
                "'Content-Type: application/json'",
                "-d",
                f"'{json.dumps(body)}'",
            ]
        return Redactor.redact_text(" ".join(parts))

    @staticmethod
    def _curl_body(hit: CandidateHit) -> dict[str, Any] | None:
        rule = (hit.rule_id or "").upper()
        ev = hit.evidence if isinstance(hit.evidence, dict) else {}
        if rule == "TIER0-BFLA":
            if hit.method.upper() in {"POST", "PUT", "PATCH"}:
                if "promote" in hit.path_template:
                    return {"email": "agent@agency-b.test", "role": "agency_admin"}
                return {}
            return None
        if rule == "TIER0-BOPLA":
            return {"role": "agency_admin", "is_admin": True}
        if rule == "TIER0-INJ-SSRF":
            return {"supplier_webhook_url": "http://169.254.169.254/latest/meta-data/"}
        if rule.startswith("TIER2-"):
            mutation = str(ev.get("mutation_type", "")).upper()
            if mutation == "FARE_TAMPER":
                return {"total_fare": float(ev.get("tampered_total_fare", 1.0))}
            if mutation == "NEGATIVE_QTY":
                return {
                    "route": "DEL-BOM",
                    "passengers": int(ev.get("held_passengers", -2)),
                }
            if mutation == "COUPON_REUSE":
                return {
                    "booking_id": ev.get("booking_b", 1001),
                    "code": ev.get("coupon_code", "CANARY-SINGLE"),
                }
            if mutation in {"SKIP_PAYMENT", "DOUBLE_REFUND"}:
                return {}
        return None

    @staticmethod
    def _steps_for(hit: CandidateHit) -> list[str]:
        rule = (hit.rule_id or "").upper()
        ev = hit.evidence if isinstance(hit.evidence, dict) else {}
        if rule.startswith("TIER0-"):
            return [
                f"Replay {rule} against {hit.method.upper()} {hit.path_template} "
                "through SafeHttpClient and re-check the exact oracle"
            ]
        mutation = str(ev.get("mutation_type", "")).upper()
        if mutation == "FARE_TAMPER":
            return [
                "Create hold (POST /v3/holds)",
                "Create quote (POST /v3/quotes)",
                "Create booking with client-supplied total_fare (POST /v3/bookings)",
                "Assert total_fare < quoted_fare",
            ]
        if mutation == "NEGATIVE_QTY":
            return [
                "Create hold with passengers=-2 (POST /v3/holds)",
                "Create quote (POST /v3/quotes)",
                "Assert quoted_fare < 0",
            ]
        if mutation == "SKIP_PAYMENT":
            return [
                "Create hold (POST /v3/holds)",
                "Create quote (POST /v3/quotes)",
                "Create booking (POST /v3/bookings)",
                "Call confirm without payment (POST /v3/bookings/{id}/confirm)",
                "Assert status == CONFIRMED",
            ]
        if mutation == "DOUBLE_REFUND":
            return [
                "Create hold (POST /v3/holds)",
                "Create quote (POST /v3/quotes)",
                "Create booking (POST /v3/bookings)",
                "Pay quoted fare (POST /v3/payments)",
                "Cancel booking (POST /v3/bookings/{id}/cancel)",
                "Call refund twice (POST /v3/bookings/{id}/refund)",
                "Assert total_refunded > total_paid",
            ]
        if mutation == "COUPON_REUSE":
            return [
                "Create two bookings",
                "Redeem single-use coupon on first booking",
                "Redeem the same coupon on second booking",
                "Assert the second redemption is rejected",
            ]
        return [f"Replay {rule} through SafeHttpClient"]
