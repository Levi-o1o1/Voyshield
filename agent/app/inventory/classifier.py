"""API Inventory Classifier (ACTIVE / ZOMBIE / SHADOW) & Zombie Inheritance."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import (
    EndpointNode,
    InventoryStatus,
    VerifiedFinding,
    make_endpoint_id,
    parameterize_path,
    utc_now_iso,
)
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.http_client import SafeHttpClient

from .log_parser import EndpointTrafficStats, LogParseResult

DEFAULT_LEGACY_PREFIXES: tuple[str, ...] = (
    "/v1/",
    "/v2/",
    "/old/",
    "/internal/",
    "/test/",
    "/beta/",
    "/debug/",
)

_VERSIONED_PREFIX_RE = re.compile(r"^/(v\d+)/(.+)$", re.IGNORECASE)
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")

_DISCOVERY_SOURCES = {"playwright", "js_bundle", "crawler", "openapi", "manual"}


class InventoryRecord(BaseModel):
    """Enriched API inventory entry for an endpoint."""

    endpoint_id: str
    method: str
    path_template: str
    inventory_status: InventoryStatus
    in_knowledge_graph: bool
    traffic_count_90d: int = 0
    last_seen: str | None = None
    unauth_reachable: bool = False
    probe_status_code: int | None = None
    data_classes: list[str] = Field(default_factory=list)
    likely_owner: str = "platform"
    recommended_action: str | None = None


class InventoryReport(BaseModel):
    """Summary of an inventory classification run."""

    records: list[InventoryRecord] = Field(default_factory=list)
    active_count: int = 0
    zombie_count: int = 0
    shadow_count: int = 0
    probed_candidates_count: int = 0
    generated_at: str = Field(default_factory=utc_now_iso)

    def get_by_path(self, path_template: str, *, method: str | None = None) -> InventoryRecord | None:
        normalized = parameterize_path(path_template)
        for rec in self.records:
            if rec.path_template == normalized and (method is None or rec.method == method.upper()):
                return rec
        return None


class ZombieVerificationTask(BaseModel):
    """Targeted replay task queued for a live ZOMBIE sibling when a /v3/ bug is verified."""

    task_id: str = Field(default_factory=lambda: f"zomb-{uuid.uuid4().hex[:10]}")
    source_finding_id: str
    source_endpoint_id: str
    target_endpoint_id: str
    target_method: str
    target_path_template: str
    vuln_class: str
    root_param: str = ""
    rule_id: str
    reason: str
    queued_at: str = Field(default_factory=utc_now_iso)


class ZombieInheritanceQueue:
    """Hooks into VerifiedFindings to auto-queue verification on live ZOMBIE siblings."""

    def __init__(self, store: KnowledgeGraphStore) -> None:
        self.store = store
        self._queue: list[ZombieVerificationTask] = []
        self._seen_keys: set[tuple[str, str]] = set()

    def on_verified_finding(self, finding: VerifiedFinding) -> list[ZombieVerificationTask]:
        """Queue verification on live /v1/ or /v2/ ZOMBIE siblings of a verified finding."""
        siblings = self.store.find_version_siblings(finding.endpoint_id)
        created: list[ZombieVerificationTask] = []
        for sibling in siblings:
            if sibling.inventory_status != "ZOMBIE":
                continue
            dedup = (finding.dedup_key, sibling.id)
            if dedup in self._seen_keys:
                continue
            self._seen_keys.add(dedup)
            task = ZombieVerificationTask(
                source_finding_id=finding.finding_id,
                source_endpoint_id=finding.endpoint_id,
                target_endpoint_id=sibling.id,
                target_method=sibling.method,
                target_path_template=sibling.path_template,
                vuln_class=finding.vuln_class,
                root_param=finding.root_param,
                rule_id=f"ZOMBIE-INHERIT-{finding.vuln_class}",
                reason=(
                    f"Verified {finding.vuln_class} on {finding.endpoint_id}; "
                    f"inherited check queued for live ZOMBIE sibling {sibling.id}."
                ),
            )
            self._queue.append(task)
            created.append(task)
        return created

    def list_pending(self) -> list[ZombieVerificationTask]:
        return list(self._queue)

    def drain(self) -> list[ZombieVerificationTask]:
        items = list(self._queue)
        self._queue.clear()
        return items


def _load_owners_map(
    owners_path: str | Path | None = None,
    owners_map: dict[str, str] | None = None,
) -> dict[str, str]:
    merged: dict[str, str] = {}
    if owners_path is not None:
        candidate_path = Path(owners_path)
    else:
        cwd_candidate = Path("mock_target/owners.json")
        repo_candidate = Path(__file__).resolve().parents[3] / "mock_target" / "owners.json"
        candidate_path = cwd_candidate if cwd_candidate.exists() else repo_candidate
    if candidate_path.exists():
        data = json.loads(candidate_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            merged.update({str(k): str(v) for k, v in data.items()})
    if owners_map:
        merged.update({str(k): str(v) for k, v in owners_map.items()})
    return merged


def _infer_owner(
    method: str,
    path_template: str,
    owners_map: dict[str, str],
    existing_owner: str | None = None,
) -> str:
    ep_id = make_endpoint_id(method, path_template)
    if ep_id in owners_map:
        return owners_map[ep_id]
    if path_template in owners_map:
        return owners_map[path_template]

    lower = path_template.lower()
    if lower.startswith("/internal/") or lower.startswith("/debug/"):
        return "platform-sre-team"
    if lower.startswith("/partner/"):
        return "partner-integrations-team"
    if lower.startswith("/v1/") or lower.startswith("/old/"):
        return "legacy-booking-team" if "booking" in lower else "legacy-platform-team"
    if existing_owner and existing_owner != "platform":
        return existing_owner
    return "platform"


def _collect_json_keys(payload: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(payload, dict):
        for k, v in payload.items():
            keys.add(str(k).lower())
            keys.update(_collect_json_keys(v))
    elif isinstance(payload, list):
        for item in payload[:5]:
            keys.update(_collect_json_keys(item))
    return keys


def _infer_data_classes(path_template: str, body_json: Any = None, existing: list[str] | None = None) -> list[str]:
    classes: set[str] = set(existing or [])
    lower = path_template.lower()
    if "booking" in lower:
        classes.add("BOOKING_DATA")
    if "invoice" in lower or "payment" in lower or "fare" in lower:
        classes.add("FINANCIAL")
    if "profile" in lower or "user" in lower:
        classes.add("PII")

    keys = _collect_json_keys(body_json)
    if keys & {"passport_no", "passport", "ssn"}:
        classes.add("PASSPORT")
        classes.add("PII")
    if keys & {"card_last4", "card_number", "pan", "cvv"}:
        classes.add("CARD")
        classes.add("FINANCIAL")
    if keys & {"email", "passenger_name", "phone", "address"}:
        classes.add("PII")
    if keys & {"total_fare", "quoted_fare", "internal_margin_pct", "paid_amount"}:
        classes.add("FINANCIAL")
    if keys & {"bookings", "booking_id"}:
        classes.add("BOOKING_DATA")
    return sorted(classes)


def _recommend_action(
    status: InventoryStatus,
    path_template: str,
    unauth_reachable: bool,
) -> str | None:
    if status == "ZOMBIE":
        return "decommission"
    if status == "SHADOW":
        lower = path_template.lower()
        if unauth_reachable or lower.startswith("/internal/") or lower.startswith("/debug/"):
            return "restrict"
        return "bring_up_to_date"
    return None


class InventoryClassifier:
    """Probes legacy/hidden prefixes and classifies endpoints as ACTIVE, ZOMBIE, or SHADOW."""

    def __init__(
        self,
        store: KnowledgeGraphStore,
        http_client: SafeHttpClient,
        *,
        owners_path: str | Path | None = None,
        owners_map: dict[str, str] | None = None,
        legacy_prefixes: tuple[str, ...] = DEFAULT_LEGACY_PREFIXES,
    ) -> None:
        self.store = store
        self.http_client = http_client
        self.owners_map = _load_owners_map(owners_path=owners_path, owners_map=owners_map)
        self.legacy_prefixes = legacy_prefixes
        self.zombie_queue = ZombieInheritanceQueue(store)

    def _pick_sample_id(self) -> str:
        canaries = self.store.list_canaries()
        for canary in canaries:
            if canary.resource_id:
                return str(canary.resource_id)
        return "1001"

    def _materialize_probe_path(self, path_template: str, sample_id: str) -> str:
        return _PATH_PARAM_RE.sub(sample_id, path_template)

    async def _probe_unauth(
        self,
        target_url: str,
        path_template: str,
        *,
        sample_id: str,
        run_id: str,
    ) -> tuple[int, Any]:
        concrete_path = self._materialize_probe_path(path_template, sample_id)
        url = f"{target_url.rstrip('/')}{concrete_path}"
        resp = await self.http_client.request(
            "GET",
            url,
            run_id=run_id,
            agent_name="inventory_classifier",
            rule_id="INVENTORY-PROBE",
        )
        body_json: Any = None
        if 200 <= resp.status_code < 300:
            try:
                body_json = resp.json()
            except ValueError:
                body_json = None
        return resp.status_code, body_json

    async def classify(
        self,
        target_url: str,
        log_result: LogParseResult,
        *,
        run_id: str = "inventory",
    ) -> InventoryReport:
        """Classify all discovered, logged, and probed endpoints and persist into KnowledgeGraph."""
        sample_id = self._pick_sample_id()
        existing_nodes = self.store.list_endpoints()
        discovery_nodes: dict[str, EndpointNode] = {
            ep.id: ep
            for ep in existing_nodes
            if ep.discovered_via in _DISCOVERY_SOURCES or ep.inventory_status == "ACTIVE"
        }

        traffic_by_id: dict[str, EndpointTrafficStats] = dict(log_result.endpoints)
        records_by_id: dict[str, InventoryRecord] = {}

        # 1. Classify endpoints already in the UI/JS Knowledge Graph
        for ep_id, ep in discovery_nodes.items():
            stats = traffic_by_id.get(ep_id)
            hits = stats.traffic_count_90d if stats else 0
            last_seen = stats.last_seen if stats else None

            if hits > 0:
                status: InventoryStatus = "ACTIVE"
                probe_code: int | None = None
                unauth_reachable = ep.unauth_reachable
                body_json: Any = None
            else:
                probe_code, body_json = await self._probe_unauth(
                    target_url, ep.path_template, sample_id=sample_id, run_id=run_id
                )
                if probe_code == 404:
                    continue
                status = "ZOMBIE"
                unauth_reachable = 200 <= probe_code < 300

            data_classes = _infer_data_classes(ep.path_template, body_json, ep.data_classes)
            owner = _infer_owner(ep.method, ep.path_template, self.owners_map, ep.owner_team)
            action = _recommend_action(status, ep.path_template, unauth_reachable)

            self.store.upsert_endpoint(
                ep.model_copy(
                    update={
                        "inventory_status": status,
                        "last_seen_traffic": last_seen,
                        "unauth_reachable": unauth_reachable,
                        "recommended_action": action,
                        "data_classes": data_classes,
                        "owner_team": owner,
                    }
                ),
                merge=True,
            )
            records_by_id[ep_id] = InventoryRecord(
                endpoint_id=ep_id,
                method=ep.method,
                path_template=ep.path_template,
                inventory_status=status,
                in_knowledge_graph=True,
                traffic_count_90d=hits,
                last_seen=last_seen,
                unauth_reachable=unauth_reachable,
                probe_status_code=probe_code,
                data_classes=data_classes,
                likely_owner=owner,
                recommended_action=action,
            )

        # 2. Classify SHADOW endpoints from gateway logs not in UI/JS Knowledge Graph
        for ep_id, stats in traffic_by_id.items():
            if ep_id in discovery_nodes:
                continue
            probe_code, body_json = await self._probe_unauth(
                target_url, stats.path_template, sample_id=sample_id, run_id=run_id
            )
            unauth_reachable = 200 <= probe_code < 300
            data_classes = _infer_data_classes(stats.path_template, body_json)
            owner = _infer_owner(stats.method, stats.path_template, self.owners_map)
            action = _recommend_action("SHADOW", stats.path_template, unauth_reachable)

            self.store.upsert_endpoint(
                EndpointNode(
                    method=stats.method,
                    path_template=stats.path_template,
                    owner_team=owner,
                    inventory_status="SHADOW",
                    last_seen_traffic=stats.last_seen,
                    unauth_reachable=unauth_reachable,
                    recommended_action=action,
                    data_classes=data_classes,
                    discovered_via="gateway_logs",
                ),
                merge=True,
            )
            records_by_id[ep_id] = InventoryRecord(
                endpoint_id=ep_id,
                method=stats.method,
                path_template=stats.path_template,
                inventory_status="SHADOW",
                in_knowledge_graph=False,
                traffic_count_90d=stats.traffic_count_90d,
                last_seen=stats.last_seen,
                unauth_reachable=unauth_reachable,
                probe_status_code=probe_code,
                data_classes=data_classes,
                likely_owner=owner,
                recommended_action=action,
            )

        # 3. Probe legacy & hidden prefixes derived from known versioned (/v3/) endpoints
        probed_candidates = 0
        seen_probe_paths: set[tuple[str, str]] = {
            (ep.method, ep.path_template) for ep in discovery_nodes.values()
        } | {(s.method, s.path_template) for s in traffic_by_id.values()}

        probe_sources: dict[str, EndpointNode] = dict(discovery_nodes)
        for ep_id, stats in traffic_by_id.items():
            if ep_id in probe_sources:
                continue
            probe_sources[ep_id] = EndpointNode(
                method=stats.method,
                path_template=stats.path_template,
                discovered_via="gateway_logs",
            )

        for ep in probe_sources.values():
            match = _VERSIONED_PREFIX_RE.match(ep.path_template)
            if not match:
                continue
            current_ver = f"/{match.group(1).lower()}/"
            rest = match.group(2)

            for prefix in self.legacy_prefixes:
                if prefix == current_ver:
                    continue
                candidate_path = parameterize_path(f"{prefix}{rest}")
                candidate_key = (ep.method, candidate_path)
                if candidate_key in seen_probe_paths:
                    continue
                seen_probe_paths.add(candidate_key)
                probed_candidates += 1

                probe_code, body_json = await self._probe_unauth(
                    target_url, candidate_path, sample_id=sample_id, run_id=run_id
                )
                if probe_code == 404:
                    continue

                candidate_id = make_endpoint_id(ep.method, candidate_path)
                unauth_reachable = 200 <= probe_code < 300
                data_classes = _infer_data_classes(candidate_path, body_json, ep.data_classes)
                owner = _infer_owner(ep.method, candidate_path, self.owners_map)
                action = _recommend_action("ZOMBIE", candidate_path, unauth_reachable)

                self.store.upsert_endpoint(
                    EndpointNode(
                        method=ep.method,
                        path_template=candidate_path,
                        params=ep.params,
                        roles_allowed=ep.roles_allowed,
                        business_domain=ep.business_domain,
                        data_classes=data_classes,
                        owner_team=owner,
                        inventory_status="ZOMBIE",
                        last_seen_traffic=None,
                        unauth_reachable=unauth_reachable,
                        recommended_action=action,
                        discovered_via="inventory_probe",
                    ),
                    merge=True,
                )
                records_by_id[candidate_id] = InventoryRecord(
                    endpoint_id=candidate_id,
                    method=ep.method,
                    path_template=candidate_path,
                    inventory_status="ZOMBIE",
                    in_knowledge_graph=False,
                    traffic_count_90d=0,
                    last_seen=None,
                    unauth_reachable=unauth_reachable,
                    probe_status_code=probe_code,
                    data_classes=data_classes,
                    likely_owner=owner,
                    recommended_action=action,
                )

        records = sorted(records_by_id.values(), key=lambda r: (r.inventory_status, r.endpoint_id))
        return InventoryReport(
            records=records,
            active_count=sum(1 for r in records if r.inventory_status == "ACTIVE"),
            zombie_count=sum(1 for r in records if r.inventory_status == "ZOMBIE"),
            shadow_count=sum(1 for r in records if r.inventory_status == "SHADOW"),
            probed_candidates_count=probed_candidates,
        )

    def plan_zombie_inheritance(self, finding: VerifiedFinding) -> list[ZombieVerificationTask]:
        """Convenience wrapper for ZombieInheritanceQueue.on_verified_finding."""
        return self.zombie_queue.on_verified_finding(finding)
