"""Deterministic Tier 0 rule planner selecting targeted checks per endpoint."""

from __future__ import annotations

import json
import uuid
from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import EndpointNode
from agent.app.planners.llm_client import LLMGateway

_SKIP_PREFIXES = ("/health", "/static", "/admin/simulate-", "/admin/reset")


class Tier0Task(BaseModel):
    """A single deterministic Tier 0 security test scheduled for an endpoint."""

    task_id: str = Field(default_factory=lambda: f"t0-{uuid.uuid4().hex[:8]}")
    endpoint_id: str
    method: str
    path_template: str
    executor_name: str
    attack_type: str
    rule_id: str
    priority: int = 50
    is_delta: bool = False
    is_zombie_inherited: bool = False
    confidence: float = 0.90
    params: dict[str, Any] = Field(default_factory=dict)


class Tier0RulePlanner:
    """Selects Tier 0 security tests using deterministic rules + optional Tier 1 LLM."""

    _ALLOWED_CHECKS: dict[str, tuple[str, str]] = {
        "bola": ("access_control", "TIER0-BOLA"),
        "bfla": ("access_control", "TIER0-BFLA"),
        "bopla": ("access_control", "TIER0-BOPLA"),
        "unauth_access": ("auth_session", "TIER0-AUTH-UNAUTH"),
        "jwt_alg_none": ("auth_session", "TIER0-AUTH-JWT-NONE"),
        "expired_token": ("auth_session", "TIER0-AUTH-JWT-EXPIRED"),
        "pii_exposure": ("data_exposure", "TIER0-DATA-PII"),
        "sqli_error_boolean": ("injection_ssrf", "TIER0-INJ-SQLI"),
        "ssti": ("injection_ssrf", "TIER0-INJ-SSTI"),
        "ssrf": ("injection_ssrf", "TIER0-INJ-SSRF"),
    }

    def __init__(self, *, llm_gateway: LLMGateway | None = None) -> None:
        self.llm_gateway = llm_gateway or LLMGateway()

    def _plan_with_llm(self, endpoints: list[EndpointNode]) -> list[Tier0Task]:
        """Ask Tier 1 LLM for extra endpoint checks missed by static keyword rules."""
        if not endpoints or not self.llm_gateway.has_budget:
            return []

        compact = [
            {
                "endpoint_id": ep.id,
                "method": ep.method,
                "path_template": ep.path_template,
                "business_domain": ep.business_domain,
                "params": ep.params,
                "roles_allowed": ep.roles_allowed,
            }
            for ep in endpoints[:30]
            if not any(ep.path_template.startswith(p) for p in _SKIP_PREFIXES)
            and ep.path_template != "/"
        ]
        if not compact:
            return []

        prompt = (
            "You are the Voyshield Endpoint Verification Planner (Tier 1). "
            "Given these API endpoints, suggest any additional security checks from: "
            + ", ".join(sorted(self._ALLOWED_CHECKS.keys()))
            + ". Return ONLY a JSON array of objects with keys: endpoint_id, attack_type, priority (1-100).\n"
            + json.dumps(compact, separators=(",", ":"))
        )
        parsed = self.llm_gateway.generate_json(prompt, tier=1)
        if not isinstance(parsed, list):
            return []

        by_id = {ep.id: ep for ep in endpoints}
        tasks: list[Tier0Task] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            ep_id = str(item.get("endpoint_id") or "")
            attack_type = str(item.get("attack_type") or "").lower()
            ep = by_id.get(ep_id)
            mapping = self._ALLOWED_CHECKS.get(attack_type)
            if ep is None or mapping is None:
                continue
            executor_name, rule_id = mapping
            raw_prio = item.get("priority", 65)
            prio = int(raw_prio) if isinstance(raw_prio, (int, float)) else 65
            tasks.append(
                Tier0Task(
                    endpoint_id=ep.id,
                    method=ep.method.upper(),
                    path_template=ep.path_template,
                    executor_name=executor_name,
                    attack_type=attack_type,
                    rule_id=rule_id,
                    priority=max(1, min(200, prio)),
                    confidence=0.80,
                    params=dict(ep.params),
                )
            )
        return tasks

    def plan_for_endpoint(
        self,
        endpoint: EndpointNode,
        *,
        is_delta: bool = False,
        is_zombie_inherited: bool = False,
    ) -> list[Tier0Task]:
        """Return all applicable Tier 0 tasks for a single EndpointNode."""
        path = endpoint.path_template
        method = endpoint.method.upper()

        if any(path.startswith(prefix) for prefix in _SKIP_PREFIXES) or path == "/":
            return []

        is_login = path.endswith("/auth/login")
        base_boost = 100 if is_delta else (80 if is_zombie_inherited else 0)
        tasks: list[Tier0Task] = []

        def _add(executor_name: str, attack_type: str, rule_id: str, prio: int) -> None:
            tasks.append(
                Tier0Task(
                    endpoint_id=endpoint.id,
                    method=method,
                    path_template=path,
                    executor_name=executor_name,
                    attack_type=attack_type,
                    rule_id=rule_id,
                    priority=prio + base_boost,
                    is_delta=is_delta,
                    is_zombie_inherited=is_zombie_inherited,
                    params=dict(endpoint.params),
                )
            )

        # 1. Access Control: BOLA / BFLA / BOPLA
        if "{id}" in path and method == "GET":
            _add("access_control", "bola", "TIER0-BOLA", 85)

        if (
            "/admin/" in path
            or endpoint.business_domain == "admin"
            or any(r in {"agency_admin", "platform_admin"} for r in endpoint.roles_allowed)
        ):
            _add("access_control", "bfla", "TIER0-BFLA", 85)

        if method in {"PATCH", "PUT"} and ("/profile" in path or "role" in str(endpoint.params).lower()):
            _add("access_control", "bopla", "TIER0-BOPLA", 80)

        # 2. Auth & Session: Unauth access, JWT alg=none, expired token
        if not is_login:
            _add("auth_session", "unauth_access", "TIER0-AUTH-UNAUTH", 75)
            _add("auth_session", "jwt_alg_none", "TIER0-AUTH-JWT-NONE", 75)
            _add("auth_session", "expired_token", "TIER0-AUTH-JWT-EXPIRED", 70)

        # 3. Data Exposure: PII / Debug dumps
        if method == "GET" and not is_login:
            _add("data_exposure", "pii_exposure", "TIER0-DATA-PII", 65)

        # 4. Injection & SSRF
        param_blob = str(endpoint.params).lower()
        if "/search" in path or any(k in param_blob for k in ("'q'", '"q"', "query", "search")):
            _add("injection_ssrf", "sqli_error_boolean", "TIER0-INJ-SQLI", 70)
            _add("injection_ssrf", "ssti", "TIER0-INJ-SSTI", 60)

        if (
            "/supplier/" in path
            or "preview" in path
            or "webhook" in path
            or "supplier_webhook_url" in param_blob
        ):
            _add("injection_ssrf", "ssrf", "TIER0-INJ-SSRF", 80)

        return tasks

    def plan_all(
        self,
        endpoints: list[EndpointNode],
        *,
        delta_routes: set[str] | None = None,
        blast_radius_routes: set[str] | None = None,
        zombie_routes: set[str] | None = None,
        only_delta: bool = False,
    ) -> list[Tier0Task]:
        """Plan and priority-sort Tier 0 tasks across all endpoints (delta-first)."""
        delta_set = delta_routes or set()
        blast_set = blast_radius_routes or set()
        zombie_set = zombie_routes or set()

        all_tasks: list[Tier0Task] = []
        for ep in endpoints:
            in_delta = ep.id in delta_set or ep.path_template in delta_set
            in_blast = ep.id in blast_set or ep.path_template in blast_set
            in_zombie = (
                ep.id in zombie_set
                or ep.path_template in zombie_set
                or (in_blast and ep.inventory_status == "ZOMBIE")
            )
            if only_delta and not (in_delta or in_blast or in_zombie):
                continue
            ep_tasks = self.plan_for_endpoint(
                ep, is_delta=in_delta, is_zombie_inherited=in_zombie
            )
            if in_blast and not in_delta:
                for t in ep_tasks:
                    t.priority += 40
            all_tasks.extend(ep_tasks)

        seen = {(t.endpoint_id, t.executor_name, t.attack_type) for t in all_tasks}
        for llm_task in self._plan_with_llm(endpoints):
            key = (llm_task.endpoint_id, llm_task.executor_name, llm_task.attack_type)
            if key not in seen:
                if only_delta and llm_task.endpoint_id not in delta_set and llm_task.endpoint_id not in blast_set:
                    continue
                seen.add(key)
                all_tasks.append(llm_task)

        all_tasks.sort(key=lambda t: t.priority, reverse=True)
        return all_tasks
