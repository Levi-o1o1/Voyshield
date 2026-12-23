"""Tier 2 business-logic planner (LLM hypotheses + deterministic fallback)."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from typing import Any, Callable, Literal

from pydantic import BaseModel, Field

from agent.app.graph.models import BusinessFlow, EndpointNode, make_endpoint_id
from agent.app.planners.llm_client import LLMGateway, extract_json

MutationType = Literal[
    "FARE_TAMPER",
    "NEGATIVE_QTY",
    "SKIP_PAYMENT",
    "DOUBLE_REFUND",
    "COUPON_REUSE",
    "CANCEL_REBOOK",
]

_MUTATION_TEMPLATES: list[dict[str, Any]] = [
    {
        "mutation_type": "FARE_TAMPER",
        "method": "POST",
        "path_template": "/v3/bookings",
        "rule_id": "TIER2-FARE-TAMPER",
        "invariants": ["charged_amount == quoted_amount"],
        "description": "Submit client-supplied total_fare below the quoted fare and assert billing invariant.",
        "payload": {"total_fare": 1.0},
    },
    {
        "mutation_type": "NEGATIVE_QTY",
        "method": "POST",
        "path_template": "/v3/holds",
        "rule_id": "TIER2-NEGATIVE-QTY",
        "invariants": ["total_amount >= 0", "http_4xx_on_invalid_quantity"],
        "description": "Submit negative passengers quantity and assert rejection or non-negative total.",
        "payload": {"passengers": -2},
    },
    {
        "mutation_type": "SKIP_PAYMENT",
        "method": "POST",
        "path_template": "/v3/bookings/{id}/confirm",
        "rule_id": "TIER2-SKIP-PAYMENT",
        "invariants": ["status_transition_valid"],
        "description": "Confirm a HELD booking without payment and assert it never becomes CONFIRMED.",
        "payload": {},
    },
    {
        "mutation_type": "DOUBLE_REFUND",
        "method": "POST",
        "path_template": "/v3/bookings/{id}/refund",
        "rule_id": "TIER2-DOUBLE-REFUND",
        "invariants": ["total_refunded <= total_paid"],
        "description": "Cancel then call refund twice and assert total refunded never exceeds amount paid.",
        "payload": {},
    },
    {
        "mutation_type": "COUPON_REUSE",
        "method": "POST",
        "path_template": "/v3/coupons/redeem",
        "rule_id": "TIER2-COUPON-REUSE",
        "invariants": ["single_use_enforced"],
        "description": "Redeem one single-use coupon across two bookings and assert the second use is rejected.",
        "payload": {"code": "CANARY-SINGLE"},
    },
]

_TEMPLATE_BY_TYPE: dict[str, dict[str, Any]] = {
    t["mutation_type"]: t for t in _MUTATION_TEMPLATES
}


class FlowMutationPlan(BaseModel):
    """Structured business-logic abuse test derived from a BusinessFlow."""

    plan_id: str = Field(default_factory=lambda: f"t2-{uuid.uuid4().hex[:8]}")
    flow_name: str = "travel_flow"
    mutation_type: MutationType
    endpoint_id: str
    method: str = "POST"
    path_template: str
    rule_id: str
    description: str = ""
    invariants: list[str] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)
    confidence: float = 0.85
    source: Literal["llm", "deterministic"] = "deterministic"


def compress_flow(
    flow: BusinessFlow,
    endpoints_by_id: dict[str, EndpointNode] | None = None,
) -> dict[str, Any]:
    """Compress a BusinessFlow into a small LLM-safe JSON structure (no secrets/PII)."""
    endpoints_by_id = endpoints_by_id or {}
    edges = sorted(flow.edges, key=lambda e: (e.step_order, e.id or 0))
    invariants: dict[str, Any] = {}
    for edge in edges:
        if edge.invariants:
            invariants.update(edge.invariants)

    steps: list[dict[str, Any]] = []
    for idx, ep_id in enumerate(flow.endpoints, start=1):
        ep = endpoints_by_id.get(ep_id)
        steps.append(
            {
                "order": idx,
                "endpoint_id": ep_id,
                "method": ep.method if ep else ep_id.split(":", 1)[0],
                "path_template": ep.path_template if ep else ep_id.split(":", 1)[-1],
                "business_domain": ep.business_domain if ep else "general",
                "data_classes": ep.data_classes if ep else [],
            }
        )
    return {
        "flow_name": flow.flow_name,
        "steps": steps,
        "invariants": sorted(str(k) for k in invariants.keys()),
        "edge_count": len(edges),
    }


def flow_fingerprint(compressed_flow: dict[str, Any]) -> str:
    """Stable SHA-256 fingerprint used to cache Tier 2 LLM output."""
    blob = json.dumps(compressed_flow, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class Tier2BizLogicPlanner:
    """Generates FlowMutationPlan items from Knowledge Graph flows.

    When an LLM key is configured, the compressed flow is sent to the Tier 2
    model and responses are cached by flow fingerprint while respecting
    ``LLM_MAX_TOKENS_PER_RUN``. When no key is set (or the LLM call fails), a
    full deterministic rule set is returned so offline runs and tests never break.
    """

    def __init__(
        self,
        store: Any = None,
        *,
        llm_generate: Callable[[str, str], str] | None = None,
        model: str | None = None,
        max_tokens_per_run: int | None = None,
        use_llm: bool | None = None,
        llm_gateway: LLMGateway | None = None,
    ) -> None:
        self.store = store
        self.llm_generate = llm_generate
        default_t2 = "llama-3.3-70b-versatile" if (os.getenv("LLM_PROVIDER", "").strip().lower() == "groq" or os.getenv("GROQ_API_KEY")) else "gemini-2.5-flash"
        self.model = model or os.getenv("TIER2_MODEL") or default_t2
        raw_cap = (
            max_tokens_per_run
            if max_tokens_per_run is not None
            else int(os.getenv("LLM_MAX_TOKENS_PER_RUN", "4000"))
        )
        self.max_tokens_per_run = max(0, int(raw_cap))
        if use_llm is None:
            use_llm = bool(
                llm_generate is not None
                or (llm_gateway is not None and llm_gateway.use_llm)
                or os.getenv("GROQ_API_KEY")
                or os.getenv("GEMINI_API_KEY")
                or os.getenv("OPENAI_API_KEY")
            )
        self.use_llm = use_llm
        self.llm_gateway = llm_gateway or LLMGateway(
            tier2_model=self.model,
            max_tokens_per_run=self.max_tokens_per_run,
            llm_generate=llm_generate,
            use_llm=use_llm,
        )
        self._cache: dict[str, list[FlowMutationPlan]] = {}

    @property
    def tokens_used(self) -> int:
        return self.llm_gateway.tokens_used

    @tokens_used.setter
    def tokens_used(self, value: int) -> None:
        self.llm_gateway.tokens_used = value

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    def plan(
        self,
        flows: list[BusinessFlow],
        endpoints: list[EndpointNode],
        *,
        use_llm: bool = True,
    ) -> list[FlowMutationPlan]:
        """Return deduplicated FlowMutationPlans for all flows/endpoints."""
        endpoints_by_id = {ep.id: ep for ep in endpoints}
        effective_flows = list(flows) if flows else self._derive_flows(endpoints)
        if not effective_flows:
            return []

        results: list[FlowMutationPlan] = []
        seen_keys: set[tuple[str, str]] = set()

        for flow in effective_flows:
            compressed = compress_flow(flow, endpoints_by_id)
            fingerprint = flow_fingerprint(compressed)
            cached = self._cache.get(fingerprint)
            if cached is None:
                plans: list[FlowMutationPlan] | None = None
                if (
                    use_llm
                    and self.use_llm
                    and self.tokens_used < self.max_tokens_per_run
                ):
                    plans = self._try_llm_plans(compressed, endpoints)
                if not plans:
                    plans = self._deterministic_plans(flow.flow_name, endpoints)
                self._cache[fingerprint] = plans
                cached = plans

            for plan in cached:
                key = (plan.rule_id, plan.path_template)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                results.append(
                    plan.model_copy(update={"flow_name": flow.flow_name})
                )

        return results

    # ------------------------------------------------------------------
    # Flow derivation
    # ------------------------------------------------------------------
    @staticmethod
    def _derive_flows(endpoints: list[EndpointNode]) -> list[BusinessFlow]:
        if not endpoints:
            return []
        ordered_ids = [ep.id for ep in endpoints]
        return [
            BusinessFlow(
                flow_name="derived_travel_flow",
                edges=[],
                endpoints=ordered_ids,
            )
        ]

    # ------------------------------------------------------------------
    # Deterministic fallback
    # ------------------------------------------------------------------
    def _deterministic_plans(
        self, flow_name: str, endpoints: list[EndpointNode]
    ) -> list[FlowMutationPlan]:
        by_path: dict[str, EndpointNode] = {}
        for ep in endpoints:
            by_path.setdefault(ep.path_template, ep)

        plans: list[FlowMutationPlan] = []
        for tpl in _MUTATION_TEMPLATES:
            ep = by_path.get(tpl["path_template"])
            endpoint_id = (
                ep.id
                if ep is not None
                else make_endpoint_id(tpl["method"], tpl["path_template"])
            )
            plans.append(
                FlowMutationPlan(
                    flow_name=flow_name,
                    mutation_type=tpl["mutation_type"],
                    endpoint_id=endpoint_id,
                    method=tpl["method"],
                    path_template=tpl["path_template"],
                    rule_id=tpl["rule_id"],
                    description=tpl["description"],
                    invariants=list(tpl["invariants"]),
                    payload=dict(tpl["payload"]),
                    confidence=0.85,
                    source="deterministic",
                )
            )
        return plans

    # ------------------------------------------------------------------
    # Optional Tier 2 LLM path
    # ------------------------------------------------------------------
    def _try_llm_plans(
        self,
        compressed_flow: dict[str, Any],
        endpoints: list[EndpointNode],
    ) -> list[FlowMutationPlan] | None:
        prompt = (
            "You are a security business-logic planner. Given this compressed travel "
            "API flow, return ONLY a JSON array of objects with keys mutation_type "
            "(one of FARE_TAMPER, NEGATIVE_QTY, SKIP_PAYMENT, DOUBLE_REFUND, COUPON_REUSE), "
            "endpoint_id, method, path_template, rule_id, description, invariants, payload. "
            "Flow:\n"
            + json.dumps(compressed_flow, separators=(",", ":"))
        )
        text = self.llm_gateway.generate(prompt, model=self.model, tier=2)
        if not text:
            return None

        return self._parse_llm_response(text, endpoints)

    def _parse_llm_response(
        self, text: str, endpoints: list[EndpointNode]
    ) -> list[FlowMutationPlan] | None:
        payload = extract_json(text)
        if payload is None:
            return None
        if isinstance(payload, dict):
            payload = payload.get("plans") or payload.get("mutations") or []
        if not isinstance(payload, list):
            return None

        by_path = {ep.path_template: ep for ep in endpoints}
        plans: list[FlowMutationPlan] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            mutation_type = str(item.get("mutation_type", "")).upper()
            template = _TEMPLATE_BY_TYPE.get(mutation_type)
            if template is None:
                continue
            path_template = str(item.get("path_template") or template["path_template"])
            method = str(item.get("method") or template["method"]).upper()
            ep = by_path.get(path_template)
            endpoint_id = (
                str(item.get("endpoint_id"))
                if item.get("endpoint_id")
                else (ep.id if ep else make_endpoint_id(method, path_template))
            )
            merged_payload = dict(template["payload"])
            if isinstance(item.get("payload"), dict):
                merged_payload.update(item["payload"])
            invariants = item.get("invariants")
            if not isinstance(invariants, list) or not invariants:
                invariants = list(template["invariants"])
            plans.append(
                FlowMutationPlan(
                    mutation_type=mutation_type,
                    endpoint_id=endpoint_id,
                    method=method,
                    path_template=path_template,
                    rule_id=str(item.get("rule_id") or template["rule_id"]),
                    description=str(item.get("description") or template["description"]),
                    invariants=[str(i) for i in invariants],
                    payload=merged_payload,
                    confidence=0.8,
                    source="llm",
                )
            )
        return plans or None
