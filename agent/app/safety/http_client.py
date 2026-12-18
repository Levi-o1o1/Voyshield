"""Mandatory inline SafeHttpClient wrapping httpx.AsyncClient."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from .audit import AuditLogger
from .rate_limiter import HealthMonitor, RateLimiter, TargetUnhealthyError
from .scope import ScopeGuard, ScopeViolationError
from .vault import CredentialVault


class SafeHttpClient:
    """Single allowed outbound HTTP client across all DAST agents.

    Enforces:
    1. ScopeGuard (scheme, host allowlist, port allowlist, post-DNS IP check).
    2. HealthMonitor circuit breaker (auto SLOW_DOWN / STOP).
    3. Token-bucket RateLimiter.
    4. CredentialVault opaque token_handle resolution.
    5. follow_redirects=False + manual redirect Location scope validation.
    6. PII/credential redaction + immutable JSONL AuditLogger.
    """

    def __init__(
        self,
        *,
        scope_guard: ScopeGuard | None = None,
        rate_limiter: RateLimiter | None = None,
        health_monitor: HealthMonitor | None = None,
        audit_logger: AuditLogger | None = None,
        vault: CredentialVault | None = None,
        timeout_seconds: float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.scope_guard = scope_guard or ScopeGuard.from_env()
        max_rps = float(os.getenv("MAX_RPS", "10"))
        self.rate_limiter = rate_limiter or RateLimiter(max_rps=max_rps)
        self.health_monitor = health_monitor or HealthMonitor()
        self.audit_logger = audit_logger or AuditLogger()
        self.vault = vault
        timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else float(os.getenv("REQUEST_TIMEOUT_SECONDS", "8.0"))
        )
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            transport=transport,
        )

    async def __aenter__(self) -> "SafeHttpClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json: Any = None,
        data: Any = None,
        content: bytes | str | None = None,
        token_handle: str | None = None,
        run_id: str = "default",
        agent_name: str = "unknown",
        rule_id: str = "unspecified",
    ) -> httpx.Response:
        """Execute a scope-checked, rate-limited, audited HTTP request."""
        merged_headers = dict(headers or {})
        req_body_for_audit = json if json is not None else (data if data is not None else content)

        # 1. Scope validation (scheme, host, port, post-DNS IP)
        try:
            validated_url = self.scope_guard.validate(url)
        except ScopeViolationError as exc:
            self.audit_logger.log(
                run_id=run_id,
                agent_name=agent_name,
                rule_id=rule_id,
                method=method,
                url=url,
                decision="BLOCKED_SCOPE",
                reason=str(exc),
                req_headers=merged_headers,
                req_body=req_body_for_audit,
            )
            raise

        # 2. HealthMonitor circuit breaker check
        try:
            self.health_monitor.check_allowed()
        except TargetUnhealthyError as exc:
            self.audit_logger.log(
                run_id=run_id,
                agent_name=agent_name,
                rule_id=rule_id,
                method=method,
                url=validated_url,
                decision="CIRCUIT_OPEN",
                reason=str(exc),
                req_headers=merged_headers,
                req_body=req_body_for_audit,
            )
            raise

        # 3. Token-bucket rate limiting (scaled by HealthMonitor)
        await self.rate_limiter.acquire(multiplier=self.health_monitor.rate_multiplier)

        # 4. Resolve opaque token_handle if provided
        if token_handle is not None:
            if self.vault is None:
                raise RuntimeError("token_handle provided but CredentialVault is not configured")
            merged_headers.update(self.vault.get_auth_header(token_handle))

        # 5. Execute request with follow_redirects=False
        started = time.perf_counter()
        try:
            response = await self._client.request(
                method=method.upper(),
                url=validated_url,
                headers=merged_headers,
                params=params,
                json=json,
                data=data,
                content=content,
            )
        except httpx.HTTPError as exc:
            latency_ms = (time.perf_counter() - started) * 1000.0
            self.health_monitor.record(status_code=599, latency_ms=latency_ms, transport_error=True)
            self.audit_logger.log(
                run_id=run_id,
                agent_name=agent_name,
                rule_id=rule_id,
                method=method,
                url=validated_url,
                status_code=None,
                latency_ms=latency_ms,
                decision="ALLOWED",
                reason=f"Transport error: {exc}",
                req_headers=merged_headers,
                req_body=req_body_for_audit,
            )
            raise

        latency_ms = (time.perf_counter() - started) * 1000.0
        self.health_monitor.record(status_code=response.status_code, latency_ms=latency_ms)

        # 6. Validate redirect Location before caller ever inspects a 3xx redirect target
        if 300 <= response.status_code < 400:
            location = response.headers.get("location")
            if location:
                try:
                    self.scope_guard.validate_redirect(validated_url, location)
                except ScopeViolationError as exc:
                    self.audit_logger.log(
                        run_id=run_id,
                        agent_name=agent_name,
                        rule_id=rule_id,
                        method=method,
                        url=validated_url,
                        status_code=response.status_code,
                        latency_ms=latency_ms,
                        decision="BLOCKED_SCOPE",
                        reason=f"Unsafe redirect blocked: {exc}",
                        req_headers=merged_headers,
                        req_body=req_body_for_audit,
                        resp_body=response.text,
                    )
                    raise

        # 7. Redact & write immutable audit log
        self.audit_logger.log(
            run_id=run_id,
            agent_name=agent_name,
            rule_id=rule_id,
            method=method,
            url=str(response.url),
            status_code=response.status_code,
            latency_ms=latency_ms,
            decision="ALLOWED",
            req_headers=merged_headers,
            req_body=req_body_for_audit,
            resp_body=response.text,
        )
        return response

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("DELETE", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("OPTIONS", url, **kwargs)
