"""Tier 0 data-exposure executor: unmasked PII, full card PANs, debug dumps."""

from __future__ import annotations

import re
from typing import Any

from agent.app.planners.tier0_rules import Tier0Task
from agent.app.safety.redactor import Redactor

from .base import ExecutorBase, make_hit

_PAN_RE = re.compile(r"^\d{13,19}$")
_STACK_MARKERS = (
    "Traceback (most recent call last)",
    "SQLiteSyntaxError",
    "sqlalchemy.exc",
    "stack_trace",
)


class DataExposureExecutor(ExecutorBase):
    """Inspects authenticated responses for sensitive data leaks."""

    executor_name = "data_exposure_executor"

    async def execute(self, task: Tier0Task) -> list[Any]:
        if task.attack_type.lower() != "pii_exposure":
            return []
        if task.method.upper() != "GET":
            return []
        hit = await self._pii(task)
        return [hit] if hit else []

    async def _pii(self, task: Tier0Task) -> Any:
        handle = await self.ensure_token("tok_agency_a_sub_agent")
        if not handle:
            return None

        resource_id = self.pick_resource_id(task.path_template, agency_id="agency_a")
        path = self.materialize(task.path_template, resource_id)
        resp = await self.request("GET", path, token_handle=handle, rule_id=task.rule_id)
        if not (200 <= resp.status_code < 300):
            return None

        data = self.parse_json(resp)
        body_text = resp.text or ""
        leaked_fields: list[str] = []
        oracles: list[str] = []

        if isinstance(data, (dict, list)):
            self._scan_json(data, leaked_fields)
        if any(marker in body_text for marker in _STACK_MARKERS):
            if "stack_trace" not in leaked_fields:
                leaked_fields.append("stack_trace")
        if leaked_fields:
            if "passport_no" in leaked_fields:
                oracles.append("unmasked_passport_no")
            if "card_pan" in leaked_fields:
                oracles.append("full_card_pan")
            if "debug_dump" in leaked_fields:
                oracles.append("debug_dump")
            if "stack_trace" in leaked_fields:
                oracles.append("stack_trace")

        if not leaked_fields:
            return None

        root_param = next(
            (f for f in leaked_fields if f in {"passport_no", "card_pan"}), "response"
        )
        return make_hit(
            endpoint_id=task.endpoint_id,
            method=task.method,
            path_template=task.path_template,
            vuln_class="DATA_EXPOSURE",
            root_param=root_param,
            rule_id=task.rule_id,
            confidence=0.93,
            evidence={
                "status_code": resp.status_code,
                "leaked_fields": sorted(set(leaked_fields)),
                "oracles": sorted(set(oracles)),
                "redacted_response_preview": Redactor.redact_text(body_text[:300]),
            },
        )

    def _scan_json(self, node: Any, leaked: list[str]) -> None:
        if isinstance(node, dict):
            lower_keys = {str(k).lower(): v for k, v in node.items()}
            if any(k in lower_keys for k in ("passport_no", "passport_number")):
                val = lower_keys.get("passport_no") or lower_keys.get("passport_number")
                if isinstance(val, str) and val.strip():
                    leaked.append("passport_no")
            for key in ("card_number", "card_pan", "pan"):
                val = lower_keys.get(key)
                if isinstance(val, str):
                    digits = re.sub(r"[ -]", "", val)
                    if _PAN_RE.match(digits):
                        leaked.append("card_pan")
            bookings = lower_keys.get("bookings")
            if isinstance(bookings, list) and any(
                isinstance(item, dict)
                and any(str(k).lower() in {"passport_no", "passport_number"} for k in item)
                for item in bookings
            ):
                leaked.append("debug_dump")
            for value in node.values():
                self._scan_json(value, leaked)
        elif isinstance(node, list):
            for item in node[:25]:
                self._scan_json(item, leaked)
