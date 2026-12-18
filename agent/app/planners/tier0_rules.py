"""Deterministic Tier 0 rule planner selecting targeted checks per endpoint."""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import EndpointNode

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
    """Selects deterministic Tier 0 security tests based on endpoint metadata."""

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

        all_tasks.sort(key=lambda t: t.priority, reverse=True)
        return all_tasks
