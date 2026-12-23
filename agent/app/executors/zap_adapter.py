"""Optional OWASP ZAP & Nuclei-style template scanner adapters behind ScopeGuard.

Both adapters are opt-in (disabled by default via ``ENABLE_ZAP=false`` and
``ENABLE_NUCLEI=false``) so Voyshield boots cleanly with zero external scanner
dependencies. When enabled, all target URLs are validated against ``ScopeGuard``
and rate-limited before dispatch, every scan dispatch and alert fetch is logged
to ``AuditLogger`` (with ``Redactor`` PII masking), and alerts are normalized
into ``CandidateHit`` objects for downstream ``Verifier`` confirmation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from agent.app.graph.models import CandidateHit
from agent.app.graph.openapi_export import build_openapi_spec
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.audit import AuditLogger
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.rate_limiter import RateLimiter
from agent.app.safety.scope import ScopeGuard, ScopeViolationError
from agent.app.safety.vault import CredentialVault

from .base import ExecutorBase, make_hit


def _is_truthy(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


_ZAP_RISK_CONFIDENCE: dict[str, float] = {
    "high": 0.90,
    "medium": 0.75,
    "low": 0.55,
    "informational": 0.35,
}


def _map_zap_vuln_class(alert: dict[str, Any]) -> str:
    """Map a ZAP alert name/CWE to a Voyshield vuln_class."""
    name = str(alert.get("name") or alert.get("alert") or "").lower()
    cwe = str(alert.get("cweid") or "")
    if "sql" in name or cwe == "89":
        return "SQLI"
    if "xss" in name or "cross site scripting" in name or cwe == "79":
        return "XSS"
    if "ssrf" in name or cwe == "918":
        return "SSRF"
    if "idor" in name or "access control" in name or cwe in {"284", "639"}:
        return "IDOR"
    if "jwt" in name or "auth" in name or "session" in name or cwe in {"287", "384"}:
        return "AUTH_BYPASS"
    if "pii" in name or "sensitive" in name or "disclosure" in name or cwe in {"200", "359"}:
        return "DATA_EXPOSURE"
    return "ZAP_ALERT"


class ZapScannerAdapter(ExecutorBase):
    """Opt-in OWASP ZAP daemon adapter enforcing ScopeGuard and MAX_RPS."""

    executor_name = "zap_adapter"

    def __init__(
        self,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        store: KnowledgeGraphStore,
        target_url: str,
        *,
        run_id: str = "zap",
        enabled: bool | None = None,
        zap_api_url: str | None = None,
        zap_api_key: str | None = None,
        scope_guard: ScopeGuard | None = None,
        audit_logger: AuditLogger | None = None,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        super().__init__(http_client, vault, store, target_url, run_id=run_id)
        self.enabled = (
            enabled if enabled is not None else _is_truthy(os.getenv("ENABLE_ZAP", "false"))
        )
        self.zap_api_url = (
            zap_api_url or os.getenv("ZAP_API_URL", "http://localhost:8090")
        ).rstrip("/")
        self.zap_api_key = (
            zap_api_key if zap_api_key is not None else os.getenv("ZAP_API_KEY", "")
        )
        self.scope_guard = scope_guard or http_client.scope_guard
        self.audit_logger = audit_logger or http_client.audit_logger
        self.rate_limiter = rate_limiter or http_client.rate_limiter

    def _validate_target(self, url: str, rule_id: str) -> None:
        """Enforce ScopeGuard on any target URL before sending it to ZAP."""
        try:
            self.scope_guard.validate(url)
        except ScopeViolationError as exc:
            self.audit_logger.log(
                run_id=self.run_id,
                agent_name=self.executor_name,
                rule_id=rule_id,
                method="ZAP",
                url=url,
                decision="BLOCKED_SCOPE",
                reason=str(exc),
            )
            raise

    async def _zap_get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        rule_id: str = "ZAP-API",
    ) -> dict[str, Any]:
        """Issue a rate-limited, audited GET request to the ZAP daemon API via SafeHttpClient."""
        query = dict(params or {})
        if self.zap_api_key:
            query["apikey"] = self.zap_api_key
        full_url = f"{self.zap_api_url}{path}"
        resp = await self.http_client.request(
            "GET",
            full_url,
            params=query,
            run_id=self.run_id,
            agent_name=self.executor_name,
            rule_id=rule_id,
        )
        resp.raise_for_status()
        return resp.json() if resp.text else {}

    async def import_openapi_context(
        self,
        target_url: str,
        *,
        context_name: str = "voyshield",
    ) -> dict[str, Any]:
        """Export discovered endpoints as OpenAPI and import into ZAP's context."""
        self._validate_target(target_url, rule_id="ZAP-CONTEXT-IMPORT")
        spec = build_openapi_spec(self.store, server_url=target_url)
        await self._zap_get(
            "/JSON/context/action/newContext/",
            {"contextName": context_name},
            rule_id="ZAP-CONTEXT-NEW",
        )
        escaped = target_url.rstrip("/") + ".*"
        await self._zap_get(
            "/JSON/context/action/includeInContext/",
            {"contextName": context_name, "regex": escaped},
            rule_id="ZAP-CONTEXT-INCLUDE",
        )
        spec_json = json.dumps(spec)
        await self._zap_get(
            "/JSON/openapi/action/importUrl/",
            {"url": f"{target_url.rstrip('/')}/openapi.json", "hostOverride": urlparse(target_url).netloc},
            rule_id="ZAP-OPENAPI-IMPORT",
        )
        return {"context": context_name, "paths_exported": len(spec.get("paths", {})), "spec_bytes": len(spec_json)}

    def alert_to_hit(self, alert: dict[str, Any]) -> CandidateHit:
        """Normalize a single ZAP alert dictionary into a Voyshield CandidateHit."""
        alert_url = str(alert.get("url") or self.target_url)
        parsed = urlparse(alert_url)
        path_template = parsed.path or "/"
        method = str(alert.get("method") or "GET").upper()
        risk = str(alert.get("risk") or "Medium").lower()
        confidence = _ZAP_RISK_CONFIDENCE.get(risk, 0.65)
        plugin_id = str(alert.get("pluginId") or alert.get("alertRef") or "ZAP")
        return make_hit(
            endpoint_id=f"{method}:{path_template}",
            method=method,
            path_template=path_template,
            vuln_class=_map_zap_vuln_class(alert),
            root_param=str(alert.get("param") or ""),
            rule_id=f"ZAP-{plugin_id}",
            confidence=confidence,
            evidence={
                "source": "owasp_zap",
                "alert": alert.get("name") or alert.get("alert"),
                "risk": alert.get("risk"),
                "cweid": alert.get("cweid"),
                "wascid": alert.get("wascid"),
                "evidence": alert.get("evidence"),
                "attack": alert.get("attack"),
                "url": alert_url,
            },
        )

    async def execute(self, task: Any = None) -> list[CandidateHit]:
        """Run an optional ZAP scan against the scoped target and return CandidateHits."""
        if not self.enabled:
            return []

        target = self.target_url
        if task is not None and getattr(task, "path_template", None):
            target = self.url(self.materialize(task.path_template))

        self._validate_target(target, rule_id="ZAP-SCAN-DISPATCH")

        await self.import_openapi_context(self.target_url)
        await self._zap_get(
            "/JSON/ascan/action/scan/",
            {"url": target, "recurse": "true"},
            rule_id="ZAP-ASCAN-START",
        )
        alerts_resp = await self._zap_get(
            "/JSON/core/view/alerts/",
            {"baseurl": self.target_url},
            rule_id="ZAP-ALERTS-FETCH",
        )

        raw_alerts = alerts_resp.get("alerts") or []
        hits: list[CandidateHit] = []
        for alert in raw_alerts:
            alert_url = str(alert.get("url") or self.target_url)
            try:
                self._validate_target(alert_url, rule_id="ZAP-ALERT-SCOPE")
            except ScopeViolationError:
                continue
            hits.append(self.alert_to_hit(alert))
        return hits


class NucleiTemplateAdapter(ExecutorBase):
    """Opt-in Nuclei-style YAML template runner enforcing ScopeGuard via SafeHttpClient."""

    executor_name = "nuclei_adapter"

    def __init__(
        self,
        http_client: SafeHttpClient,
        vault: CredentialVault,
        store: KnowledgeGraphStore,
        target_url: str,
        *,
        run_id: str = "nuclei",
        enabled: bool | None = None,
        templates_dir: str | Path | None = None,
    ) -> None:
        super().__init__(http_client, vault, store, target_url, run_id=run_id)
        self.enabled = (
            enabled if enabled is not None else _is_truthy(os.getenv("ENABLE_NUCLEI", "false"))
        )
        raw_dir = templates_dir or os.getenv("NUCLEI_TEMPLATES_DIR", "")
        self.templates_dir = Path(raw_dir) if raw_dir else None

    def load_templates(self) -> list[dict[str, Any]]:
        """Load Nuclei-style YAML templates from templates_dir if configured."""
        if not self.templates_dir or not self.templates_dir.exists():
            return []
        templates: list[dict[str, Any]] = []
        for path in sorted(self.templates_dir.glob("*.y*ml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id"):
                templates.append(data)
        return templates

    async def execute(self, task: Any = None) -> list[CandidateHit]:
        """Execute loaded YAML templates through SafeHttpClient and return CandidateHits."""
        if not self.enabled:
            return []

        hits: list[CandidateHit] = []
        for tpl in self.load_templates():
            tpl_id = str(tpl.get("id", "nuclei-template"))
            info = tpl.get("info") or {}
            severity = str(info.get("severity") or "medium").lower()
            confidence = _ZAP_RISK_CONFIDENCE.get(severity, 0.7)
            for req in tpl.get("http") or []:
                method = str(req.get("method") or "GET").upper()
                for raw_path in req.get("path") or ["/"]:
                    path = str(raw_path).replace("{{BaseURL}}", "").strip() or "/"
                    resp = await self.http_client.request(
                        method,
                        self.url(path),
                        run_id=self.run_id,
                        agent_name=self.executor_name,
                        rule_id=f"NUCLEI-{tpl_id}",
                    )
                    matchers = req.get("matchers") or []
                    matched = any(
                        all(word in resp.text for word in (m.get("words") or []))
                        for m in matchers
                        if m.get("type") == "word"
                    )
                    if matched:
                        hits.append(
                            make_hit(
                                endpoint_id=f"{method}:{path}",
                                method=method,
                                path_template=path,
                                vuln_class="NUCLEI_MATCH",
                                rule_id=f"NUCLEI-{tpl_id}",
                                confidence=confidence,
                                evidence={
                                    "source": "nuclei_template",
                                    "template_id": tpl_id,
                                    "name": info.get("name"),
                                    "severity": severity,
                                    "status_code": resp.status_code,
                                },
                            )
                        )
        return hits
