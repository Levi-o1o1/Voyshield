"""Scope-filtered passive shadow-route discovery (CT logs, Wayback, DNS)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from agent.app.graph.models import parameterize_path
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.scope import ScopeGuard, ScopeViolationError


class PassiveShadowDiscoverer:
    """Discovers candidate shadow hosts/routes while strictly enforcing ScopeGuard."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        scope_guard: ScopeGuard | None = None,
    ) -> None:
        self.http_client = http_client
        self.scope_guard = scope_guard or http_client.scope_guard

    def _is_in_scope(self, url: str) -> bool:
        try:
            self.scope_guard.validate(url)
            return True
        except ScopeViolationError:
            return False

    def filter_ct_entries(
        self,
        entries: list[dict[str, Any]],
        *,
        scheme: str = "https",
    ) -> list[str]:
        """Extract unique in-scope host URLs from Certificate Transparency log entries."""
        discovered: set[str] = set()
        for entry in entries:
            raw_names = str(entry.get("name_value") or entry.get("common_name") or "")
            for name in raw_names.splitlines():
                host = name.strip().lstrip("*.").lower()
                if not host:
                    continue
                candidate_url = f"{scheme}://{host}/"
                if self._is_in_scope(candidate_url):
                    discovered.add(candidate_url.rstrip("/"))
        return sorted(discovered)

    def filter_wayback_urls(self, urls: list[str]) -> list[str]:
        """Filter Wayback/archive URLs through ScopeGuard and return parameterized paths."""
        paths: set[str] = set()
        for raw_url in urls:
            if not self._is_in_scope(raw_url):
                continue
            parsed = urlparse(raw_url)
            if parsed.path:
                paths.add(parameterize_path(parsed.path))
        return sorted(paths)

    def filter_dns_subdomains(
        self,
        domain: str,
        wordlist: list[str] | None = None,
        *,
        scheme: str = "https",
    ) -> list[str]:
        """Return only subdomain URLs that pass ScopeGuard."""
        prefixes = wordlist or ["api", "staging", "dev", "internal", "v1", "v2"]
        in_scope: list[str] = []
        for sub in prefixes:
            candidate = f"{scheme}://{sub.strip().lower()}.{domain.strip().lower()}"
            if self._is_in_scope(candidate):
                in_scope.append(candidate)
        return sorted(set(in_scope))
