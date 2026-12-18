"""Shared helpers for Tier 0 and Tier 2 security executors.

All outbound traffic goes through SafeHttpClient; raw credentials stay inside
CredentialVault behind opaque token handles.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from agent.app.graph.models import CanaryRecord, CandidateHit
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.vault import CredentialVault

_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")


def make_hit(
    *,
    endpoint_id: str,
    method: str,
    path_template: str,
    vuln_class: str,
    root_param: str = "",
    rule_id: str = "unspecified",
    confidence: float = 0.9,
    evidence: dict[str, Any] | None = None,
) -> CandidateHit:
    """Build a CandidateHit with a unique hit_id."""
    return CandidateHit(
        hit_id=f"hit-{uuid.uuid4().hex[:10]}",
        endpoint_id=endpoint_id,
        method=method.upper(),
        path_template=path_template,
        vuln_class=vuln_class,
        root_param=root_param,
        rule_id=rule_id,
        confidence=confidence,
        evidence=evidence or {},
    )


def _json_or_none(resp: Any) -> Any:
    try:
        return resp.json()
    except Exception:
        return None


class ExecutorBase:
    """Base class with scope-safe request helpers shared by all executors."""

    executor_name: str = "executor"

    def __init__(
        self,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        store: KnowledgeGraphStore,
        target_url: str,
        *,
        run_id: str = "executor",
    ) -> None:
        self.http_client = http_client
        self.vault = vault
        self.store = store
        self.target_url = target_url.rstrip("/")
        self.run_id = run_id

    # ------------------------------------------------------------------
    # URL & path helpers
    # ------------------------------------------------------------------
    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.target_url}{path}"

    @staticmethod
    def materialize(path_template: str, resource_id: str = "1001") -> str:
        """Replace path template parameters (e.g. {id}) with a concrete value."""
        return _PATH_PARAM_RE.sub(str(resource_id), path_template)

    # ------------------------------------------------------------------
    # Credential helpers
    # ------------------------------------------------------------------
    async def ensure_token(self, token_handle: str) -> str | None:
        """Return handle after ensuring a JWT is acquired; None if handle is absent."""
        try:
            self.vault.get_profile(token_handle)
        except KeyError:
            return None
        try:
            self.vault.get_auth_header(token_handle)
            return token_handle
        except RuntimeError:
            pass
        try:
            await self.vault.acquire_token(
                self.http_client,
                token_handle,
                self.url("/v3/auth/login"),
                run_id=self.run_id,
                agent_name=self.executor_name,
            )
        except Exception:
            return None
        return token_handle

    # ------------------------------------------------------------------
    # Canary helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _resource_type_for_path(path_template: str) -> str | None:
        lower = path_template.lower()
        if "invoice" in lower:
            return "invoice"
        if "booking" in lower:
            return "booking"
        return None

    def pick_canary(
        self,
        path_template: str,
        *,
        agency_id: str | None = None,
    ) -> CanaryRecord | None:
        """Pick a seeded canary matching the endpoint resource type and agency."""
        resource_type = self._resource_type_for_path(path_template)
        canaries = self.store.list_canaries(agency_id=agency_id, resource_type=resource_type)
        if not canaries:
            return None
        return canaries[0]

    def pick_resource_id(
        self,
        path_template: str,
        *,
        agency_id: str | None = None,
        canary: CanaryRecord | None = None,
    ) -> str:
        """Return a concrete resource_id from a canary, or a safe fallback."""
        chosen = canary or self.pick_canary(path_template, agency_id=agency_id)
        if chosen is not None and chosen.resource_id:
            return str(chosen.resource_id)
        lower = path_template.lower()
        if "invoice" in lower or "booking" in lower:
            return "2001" if agency_id == "agency_b" else "1001"
        return "1001"

    # ------------------------------------------------------------------
    # HTTP helper (always through SafeHttpClient)
    # ------------------------------------------------------------------
    async def request(
        self,
        method: str,
        path: str,
        *,
        rule_id: str,
        token_handle: str | None = None,
        run_id: str | None = None,
        json: Any = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        return await self.http_client.request(
            method.upper(),
            self.url(path),
            token_handle=token_handle,
            run_id=run_id or self.run_id,
            agent_name=self.executor_name,
            rule_id=rule_id,
            json=json,
            params=params,
        )

    @staticmethod
    def parse_json(resp: Any) -> Any:
        return _json_or_none(resp)
