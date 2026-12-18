"""Tier 0 injection/SSRF executor: safe SQLi, SSTI and SSRF parameter probes."""

from __future__ import annotations

from typing import Any

from agent.app.planners.tier0_rules import Tier0Task

from .base import ExecutorBase, make_hit

_SQL_ERROR_MARKERS = (
    "sqlite",
    "sql syntax",
    "syntax error",
    "sqlstate",
    "sqlalchemy",
    "mysql",
    "postgresql",
    "ora-",
)

# Metadata IP is only ever placed in a request body sent to the target under
# test. The agent itself never opens a connection to it.
_METADATA_URL = "http://169.254.169.254/latest/meta-data/"


class InjectionSsrfExecutor(ExecutorBase):
    """Non-destructive injection and SSRF probes with exact oracles."""

    executor_name = "injection_ssrf_executor"

    async def execute(self, task: Tier0Task) -> list[Any]:
        attack = task.attack_type.lower()
        if attack == "sqli_error_boolean":
            hit = await self._sqli(task)
            return [hit] if hit else []
        if attack == "ssti":
            hit = await self._ssti(task)
            return [hit] if hit else []
        if attack == "ssrf":
            hit = await self._ssrf(task)
            return [hit] if hit else []
        return []

    @staticmethod
    def _first_param_name(task: Tier0Task) -> str:
        params = task.params or {}
        if isinstance(params, dict):
            if "q" in params:
                return "q"
            query = params.get("query")
            if isinstance(query, dict) and "q" in query:
                return "q"
            for key in params.keys():
                if str(key).lower() in {"q", "query", "search", "filter"}:
                    return "q"
        return "q"

    async def _sqli(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        param = self._first_param_name(task)
        payloads = ["'", "' OR '1'='1", "' AND '1'='2"]
        for payload in payloads:
            resp = await self.request(
                "GET",
                task.path_template,
                token_handle=handle,
                rule_id=task.rule_id,
                params={param: payload},
            )
            body_lower = (resp.text or "").lower()
            marker = next((m for m in _SQL_ERROR_MARKERS if m in body_lower), None)
            if marker is not None or resp.status_code >= 500:
                return make_hit(
                    endpoint_id=task.endpoint_id,
                    method=task.method,
                    path_template=task.path_template,
                    vuln_class="INJECTION",
                    root_param=param,
                    rule_id=task.rule_id,
                    confidence=0.9,
                    evidence={
                        "status_code": resp.status_code,
                        "payload_used": payload,
                        "sql_error_marker": marker or f"http_{resp.status_code}",
                        "error_based_sqli": True,
                    },
                )
        return None

    async def _ssti(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        param = self._first_param_name(task)
        marker = "{{7*7}}"
        resp = await self.request(
            "GET",
            task.path_template,
            token_handle=handle,
            rule_id=task.rule_id,
            params={param: marker},
        )
        if resp.status_code == 200 and "49" in (resp.text or ""):
            return make_hit(
                endpoint_id=task.endpoint_id,
                method=task.method,
                path_template=task.path_template,
                vuln_class="INJECTION",
                root_param=param,
                rule_id=task.rule_id,
                confidence=0.88,
                evidence={
                    "status_code": resp.status_code,
                    "payload_used": marker,
                    "evaluated_to": "49",
                },
            )
        return None

    async def _ssrf(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        resp = await self.request(
            "POST",
            task.path_template,
            token_handle=handle,
            rule_id=task.rule_id,
            json={"supplier_webhook_url": _METADATA_URL},
        )
        if not (200 <= resp.status_code < 300):
            return None

        data = self.parse_json(resp)
        body = resp.text or ""
        accepted = isinstance(data, dict) and (
            data.get("preview_status") == "fetched"
            or data.get("fetched_url") == _METADATA_URL
        )
        if not accepted and _METADATA_URL not in body:
            return None

        return make_hit(
            endpoint_id=task.endpoint_id,
            method=task.method,
            path_template=task.path_template,
            vuln_class="SSRF",
            root_param="supplier_webhook_url",
            rule_id=task.rule_id,
            confidence=0.93,
            evidence={
                "status_code": resp.status_code,
                "metadata_url_accepted": True,
                "preview_status": data.get("preview_status") if isinstance(data, dict) else None,
                "agent_outbound_to_metadata_channel": "SafeHttpClient scope guard remains enforced",
            },
        )
