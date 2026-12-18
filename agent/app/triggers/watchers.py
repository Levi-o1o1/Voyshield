"""JS bundle hash & route diff watchers and unseen gateway log route checks."""

from __future__ import annotations

from dataclasses import dataclass, field

from agent.app.graph.models import EndpointNode, parameterize_path
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.recon.js_parser import JSBundleParser
from agent.app.safety.http_client import SafeHttpClient


@dataclass
class BundleSnapshot:
    """Point-in-time snapshot of target JS bundles and discovered routes."""

    bundle_hash: str
    bundle_urls: list[str] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    endpoints: list[EndpointNode] = field(default_factory=list)


class BundleWatcher:
    """Tracks JS bundle hashes & routes across deploys to emit minimal deltas."""

    def __init__(self) -> None:
        self._parser = JSBundleParser()
        self._last_snapshot: BundleSnapshot | None = None

    @property
    def last_snapshot(self) -> BundleSnapshot | None:
        return self._last_snapshot

    async def capture_snapshot(
        self,
        client: SafeHttpClient,
        target_url: str,
        *,
        run_id: str = "trigger",
    ) -> BundleSnapshot:
        """Fetch target HTML + JS bundles via SafeHttpClient and build a BundleSnapshot."""
        bundle_hash, bundle_urls, endpoints = await self._parser.discover_from_target(
            client, target_url, store=None, run_id=run_id
        )
        routes = sorted({ep.path_template for ep in endpoints})
        return BundleSnapshot(
            bundle_hash=bundle_hash,
            bundle_urls=bundle_urls,
            routes=routes,
            endpoints=endpoints,
        )

    def diff_and_update(
        self,
        current: BundleSnapshot,
    ) -> tuple[str | None, list[str], list[str]]:
        """Compare current snapshot with previous and advance stored state."""
        prev = self._last_snapshot
        self._last_snapshot = current

        if prev is None:
            return None, list(current.routes), list(current.bundle_urls)

        prev_routes = set(prev.routes)
        curr_routes = set(current.routes)
        added_routes = sorted(curr_routes - prev_routes)

        prev_urls = set(prev.bundle_urls)
        curr_urls = set(current.bundle_urls)
        new_chunks = sorted(curr_urls - prev_urls)

        return prev.bundle_hash, added_routes, new_chunks

    @staticmethod
    def find_unseen_log_routes(
        store: KnowledgeGraphStore,
        log_routes: list[str] | None = None,
    ) -> list[str]:
        """Return normalized routes observed in gateway logs that are missing from the graph."""
        if not log_routes:
            return []
        known_paths = {ep.path_template for ep in store.list_endpoints()}
        unseen = {
            parameterize_path(raw)
            for raw in log_routes
            if parameterize_path(raw) not in known_paths
        }
        return sorted(unseen)
