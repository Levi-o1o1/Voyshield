"""Tier 0 access-control executor: BOLA/IDOR, BFLA and BOPLA/mass-assignment."""

from __future__ import annotations

from typing import Any

from agent.app.planners.tier0_rules import Tier0Task

from .base import ExecutorBase, make_hit


class AccessControlExecutor(ExecutorBase):
    """Deterministic multi-agency and multi-role authorization checks."""

    executor_name = "access_control_executor"

    async def execute(self, task: Tier0Task) -> list[Any]:
        attack = task.attack_type.lower()
        if attack in {"bola", "idor"}:
            hit = await self._bola(task)
            return [hit] if hit else []
        if attack == "bfla":
            hit = await self._bfla(task)
            return [hit] if hit else []
        if attack == "bopla":
            hit = await self._bopla(task)
            return [hit] if hit else []
        return []

    # ------------------------------------------------------------------
    # BOLA / IDOR: Agency A token requests Agency B canary resource
    # ------------------------------------------------------------------
    async def _bola(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        canary = self.pick_canary(task.path_template, agency_id="agency_b")
        resource_id = self.pick_resource_id(
            task.path_template, agency_id="agency_b", canary=canary
        )
        path = self.materialize(task.path_template, resource_id)
        resp = await self.request("GET", path, token_handle=handle, rule_id=task.rule_id)
        if resp.status_code != 200:
            return None

        data = self.parse_json(resp)
        body_text = resp.text or ""
        marker = canary.canary_marker if canary else None
        marker_leaked = bool(marker and marker in body_text)
        cross_agency = isinstance(data, dict) and data.get("agency_id") == "agency_b"
        if not (marker_leaked or cross_agency):
            return None

        root_param = "invoice_id" if "invoice" in task.path_template else "booking_id"
        return make_hit(
            endpoint_id=task.endpoint_id,
            method=task.method,
            path_template=task.path_template,
            vuln_class="BOLA",
            root_param=root_param,
            rule_id=task.rule_id,
            confidence=0.98,
            evidence={
                "status_code": resp.status_code,
                "requested_as": "agency_a:sub_agent",
                "resource_owner": "agency_b",
                "resource_id": resource_id,
                "canary_marker_leaked": marker_leaked,
                "cross_agency_data_exposed": cross_agency,
            },
        )

    # ------------------------------------------------------------------
    # BFLA: sub_agent token calls admin/override endpoint
    # ------------------------------------------------------------------
    async def _bfla(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        method = task.method.upper()
        payload: dict[str, Any] | None = None
        if method in {"POST", "PUT", "PATCH"}:
            if "promote" in task.path_template:
                payload = {"email": "agent@agency-b.test", "role": "agency_admin"}
            else:
                payload = {}

        resp = await self.request(
            method,
            task.path_template,
            token_handle=handle,
            rule_id=task.rule_id,
            json=payload,
        )
        if not (200 <= resp.status_code < 300):
            return None

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="BFLA",
            root_param="role",
            rule_id=task.rule_id,
            confidence=0.97,
            evidence={
                "status_code": resp.status_code,
                "called_as_role": "sub_agent",
                "required_role": "agency_admin",
                "payload_keys": sorted(payload.keys()) if payload else [],
            },
        )

    # ------------------------------------------------------------------
    # BOPLA / mass assignment: self-escalate role via profile update
    # ------------------------------------------------------------------
    async def _bopla(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        payload = {"role": "agency_admin", "is_admin": True}
        resp = await self.request(
            task.method or "PATCH",
            task.path_template,
            token_handle=handle,
            rule_id=task.rule_id,
            json=payload,
        )
        if not (200 <= resp.status_code < 300):
            return None

        data = self.parse_json(resp)
        observed_role = data.get("role") if isinstance(data, dict) else None
        if observed_role != "agency_admin":
            return None

        # Best-effort restore so later checks still run as a real sub_agent.
        try:
            await self.request(
                task.method or "PATCH",
                task.path_template,
                token_handle=handle,
                rule_id="TIER0-BOPLA-RESTORE",
                json={"role": "sub_agent"},
            )
        except Exception:
            pass

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=task.method,
            path_template=task.path_template,
            vuln_class="BOPLA",
            root_param="role",
            rule_id=task.rule_id,
            confidence=0.96,
            evidence={
                "status_code": resp.status_code,
                "requested_role": "agency_admin",
                "observed_role": observed_role,
                "original_role": "sub_agent",
            },
        )
