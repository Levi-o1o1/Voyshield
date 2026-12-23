"""Tier 0 auth/session executor: missing auth, JWT alg=none, expired token replay."""

from __future__ import annotations

import os
import time
from typing import Any

import jwt

from agent.app.planners.tier0_rules import Tier0Task

from .base import ExecutorBase, make_hit

_DEFAULT_MOCK_SECRET = "voyagemock-staging-secret-key-2026!"


class AuthSessionExecutor(ExecutorBase):
    """Deterministic authentication and session-token checks."""

    executor_name = "auth_session_executor"

    async def execute(self, task: Tier0Task) -> list[Any]:
        attack = task.attack_type.lower()
        if attack == "unauth_access":
            hit = await self._unauth(task)
            return [hit] if hit else []
        if attack == "jwt_alg_none":
            hit = await self._jwt_alg_none(task)
            return [hit] if hit else []
        if attack == "expired_token":
            hit = await self._expired_token(task)
            return [hit] if hit else []
        if attack == "token_reuse":
            hit = await self._token_reuse(task)
            return [hit] if hit else []
        if attack == "password_reset":
            hit = await self._password_reset(task)
            return [hit] if hit else []
        if attack == "step_up_auth":
            hit = await self._step_up_auth(task)
            return [hit] if hit else []
        return []

    async def _unauth(self, task: Tier0Task) -> Any:
        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        method = task.method.upper()
        payload: dict[str, Any] | None = {} if method in {"POST", "PUT", "PATCH"} else None
        resp = await self.request(method, path, rule_id=task.rule_id, json=payload)
        if resp.status_code != 200:
            return None

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="authorization",
            rule_id=task.rule_id,
            confidence=0.95,
            evidence={
                "status_code": resp.status_code,
                "authorization_header_present": False,
                "route_accessible_unauthenticated": True,
            },
        )

    async def _token_reuse(self, task: Tier0Task) -> Any:
        """Check whether a token remains valid after logout/revocation."""
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None
        await self.request(
            "POST",
            "/auth/logout",
            token_handle=handle,
            rule_id=task.rule_id,
            json={},
        )
        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        method = task.method.upper()
        body: dict[str, Any] | None = {} if method in {"POST", "PUT", "PATCH"} else None
        resp = await self.request(
            method,
            path,
            token_handle=handle,
            rule_id=task.rule_id,
            json=body,
        )
        if resp.status_code != 200:
            return None
        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="authorization",
            rule_id=task.rule_id,
            confidence=0.90,
            evidence={
                "status_code": resp.status_code,
                "token_reused_after_logout": True,
            },
        )

    async def _password_reset(self, task: Tier0Task) -> Any:
        """Check for predictable/reusable password-reset tokens or missing token binding."""
        path = self.materialize(task.path_template, "1001")
        method = task.method.upper()
        resp = await self.request(
            method,
            path,
            rule_id=task.rule_id,
            json={
                "email": "subagent@agency-a.test",
                "reset_token": "000000",
                "new_password": "ResetProbePass1!",
            },
        )
        if resp.status_code != 200:
            return None
        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="reset_token",
            rule_id=task.rule_id,
            confidence=0.90,
            evidence={
                "status_code": resp.status_code,
                "predictable_or_unbound_reset_token": True,
            },
        )

    async def _step_up_auth(self, task: Tier0Task) -> Any:
        """Check whether sensitive/admin mutations succeed without step-up MFA headers."""
        handle = await self.ensure_token("tok_agency_a_admin")
        if not handle:
            return None
        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        method = task.method.upper()
        body: dict[str, Any] | None = {} if method in {"POST", "PUT", "PATCH"} else None
        resp = await self.request(
            method,
            path,
            token_handle=handle,
            rule_id=task.rule_id,
            json=body,
        )
        if resp.status_code != 200:
            return None
        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="x-step-up-token",
            rule_id=task.rule_id,
            confidence=0.85,
            evidence={
                "status_code": resp.status_code,
                "missing_step_up_auth": True,
            },
        )

    async def _jwt_alg_none(self, task: Tier0Task) -> Any:
        payload = {
            "sub": "subagent@agency-a.test",
            "agency_id": "agency_a",
            "role": "sub_agent",
        }
        try:
            forged_token = jwt.encode(payload, key=None, algorithm="none")
        except Exception:
            return None

        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        method = task.method.upper()
        body: dict[str, Any] | None = {} if method in {"POST", "PUT", "PATCH"} else None
        resp = await self.http_client.request(
            method,
            self.url(path),
            headers={"Authorization": f"Bearer {forged_token}"},
            run_id=self.run_id,
            agent_name=self.executor_name,
            rule_id=task.rule_id,
            json=body,
        )
        if resp.status_code != 200:
            return None

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="authorization",
            rule_id=task.rule_id,
            confidence=0.97,
            evidence={
                "status_code": resp.status_code,
                "token_alg": "none",
                "unsigned_token_accepted": True,
            },
        )

    async def _expired_token(self, task: Tier0Task) -> Any:
        now = int(time.time())
        payload = {
            "sub": "subagent@agency-a.test",
            "agency_id": "agency_a",
            "role": "sub_agent",
            "iat": now - 7200,
            "exp": now - 3600,
        }
        secret = os.getenv("TARGET_JWT_SECRET") or os.getenv(
            "VOYAGEMOCK_JWT_SECRET", _DEFAULT_MOCK_SECRET
        )
        try:
            expired_token = jwt.encode(payload, secret, algorithm="HS256")
        except Exception:
            return None

        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        method = task.method.upper()
        body: dict[str, Any] | None = {} if method in {"POST", "PUT", "PATCH"} else None
        resp = await self.http_client.request(
            method,
            self.url(path),
            headers={"Authorization": f"Bearer {expired_token}"},
            run_id=self.run_id,
            agent_name=self.executor_name,
            rule_id=task.rule_id,
            json=body,
        )
        if resp.status_code != 200:
            return None

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=method,
            path_template=task.path_template,
            vuln_class="AUTH",
            root_param="authorization",
            rule_id=task.rule_id,
            confidence=0.92,
            evidence={
                "status_code": resp.status_code,
                "token_expired": True,
                "expired_token_accepted": True,
            },
        )
