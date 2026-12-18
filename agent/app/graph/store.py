"""SQLite + NetworkX Knowledge Graph store for Voyshield."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

import networkx as nx

from .models import (
    ApprovalRequest,
    BusinessFlow,
    CanaryRecord,
    DeployRun,
    EndpointNode,
    FlowEdge,
    VerifiedFinding,
    parameterize_path,
    utc_now_iso,
)

_VERSION_SEGMENT_RE = re.compile(r"/(v\d+)(/|$)", re.IGNORECASE)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    method TEXT NOT NULL,
    path_template TEXT NOT NULL,
    params_json TEXT NOT NULL,
    roles_allowed_json TEXT NOT NULL,
    business_domain TEXT NOT NULL,
    data_classes_json TEXT NOT NULL,
    owner_team TEXT NOT NULL,
    inventory_status TEXT NOT NULL,
    last_seen_traffic TEXT,
    unauth_reachable INTEGER DEFAULT 0,
    recommended_action TEXT,
    discovered_via TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_name TEXT NOT NULL,
    step_order INTEGER NOT NULL,
    from_endpoint_id TEXT NOT NULL,
    to_endpoint_id TEXT NOT NULL,
    invariants_json TEXT NOT NULL,
    UNIQUE(flow_name, step_order, from_endpoint_id, to_endpoint_id)
);

CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY,
    agency_id TEXT NOT NULL,
    role TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    canary_marker TEXT NOT NULL,
    extra_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    dedup_key TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    owasp_api_category TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    method TEXT NOT NULL,
    root_param TEXT NOT NULL,
    severity TEXT NOT NULL,
    business_impact_score REAL NOT NULL,
    business_context_reason TEXT NOT NULL,
    confidence REAL NOT NULL,
    owner_team TEXT NOT NULL,
    proof_json TEXT NOT NULL,
    suggested_fix TEXT NOT NULL,
    status TEXT NOT NULL,
    deploy_id TEXT,
    detected_at TEXT NOT NULL,
    verified_at TEXT,
    retested_at TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    description TEXT NOT NULL,
    planned_payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS deploy_runs (
    run_id TEXT PRIMARY KEY,
    deploy_id TEXT,
    trigger_type TEXT NOT NULL,
    started_at TEXT NOT NULL,
    first_verified_at TEXT,
    finished_at TEXT,
    raw_hits_count INTEGER DEFAULT 0,
    verified_count INTEGER DEFAULT 0,
    scope_violations INTEGER DEFAULT 0,
    llm_tokens_used INTEGER DEFAULT 0,
    status TEXT NOT NULL
);
"""


def _merge_dict_deep(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in incoming.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(val, dict):
            merged[key] = _merge_dict_deep(merged[key], val)
        else:
            merged[key] = val
    return merged


def _strip_version_prefix(path_template: str) -> tuple[str | None, str]:
    """Extract version segment (e.g. 'v3') and normalized versionless path key."""
    normalized = parameterize_path(path_template)
    match = _VERSION_SEGMENT_RE.search(normalized)
    if not match:
        return None, normalized
    version = match.group(1).lower()
    stripped = _VERSION_SEGMENT_RE.sub("/", normalized, count=1).replace("//", "/")
    return version, stripped


class KnowledgeGraphStore:
    """SQLite-backed Knowledge Graph with in-memory NetworkX directed graph hydration."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        raw_path = db_path or os.getenv("KNOWLEDGE_GRAPH_DB", "data/voyshield.db")
        self.db_path = Path(raw_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._nx_graph: nx.DiGraph | None = None

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Endpoints CRUD
    # ------------------------------------------------------------------
    def upsert_endpoint(self, node: EndpointNode, *, merge: bool = True) -> EndpointNode:
        """Insert or update an EndpointNode, optionally merging roles/params/data_classes."""
        existing = self.get_endpoint(node.id) if merge else None
        if existing is not None:
            merged_roles = sorted(set(existing.roles_allowed) | set(node.roles_allowed))
            merged_classes = sorted(set(existing.data_classes) | set(node.data_classes))
            merged_params = _merge_dict_deep(existing.params, node.params)
            node = existing.model_copy(
                update={
                    "params": merged_params,
                    "roles_allowed": merged_roles,
                    "business_domain": (
                        node.business_domain
                        if node.business_domain != "general"
                        else existing.business_domain
                    ),
                    "data_classes": merged_classes,
                    "owner_team": (
                        node.owner_team if node.owner_team != "platform" else existing.owner_team
                    ),
                    "inventory_status": node.inventory_status or existing.inventory_status,
                    "last_seen_traffic": node.last_seen_traffic or existing.last_seen_traffic,
                    "unauth_reachable": existing.unauth_reachable or node.unauth_reachable,
                    "recommended_action": node.recommended_action or existing.recommended_action,
                    "discovered_via": existing.discovered_via or node.discovered_via,
                    "updated_at": utc_now_iso(),
                }
            )

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO endpoints (
                    id, method, path_template, params_json, roles_allowed_json,
                    business_domain, data_classes_json, owner_team, inventory_status,
                    last_seen_traffic, unauth_reachable, recommended_action,
                    discovered_via, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    method = excluded.method,
                    path_template = excluded.path_template,
                    params_json = excluded.params_json,
                    roles_allowed_json = excluded.roles_allowed_json,
                    business_domain = excluded.business_domain,
                    data_classes_json = excluded.data_classes_json,
                    owner_team = excluded.owner_team,
                    inventory_status = excluded.inventory_status,
                    last_seen_traffic = excluded.last_seen_traffic,
                    unauth_reachable = excluded.unauth_reachable,
                    recommended_action = excluded.recommended_action,
                    discovered_via = excluded.discovered_via,
                    updated_at = excluded.updated_at
                """,
                (
                    node.id,
                    node.method,
                    node.path_template,
                    json.dumps(node.params),
                    json.dumps(node.roles_allowed),
                    node.business_domain,
                    json.dumps(node.data_classes),
                    node.owner_team,
                    node.inventory_status,
                    node.last_seen_traffic,
                    1 if node.unauth_reachable else 0,
                    node.recommended_action,
                    node.discovered_via,
                    node.updated_at,
                ),
            )
            self._conn.commit()
            self._nx_graph = None
        return node

    def _row_to_endpoint(self, row: sqlite3.Row) -> EndpointNode:
        return EndpointNode(
            id=row["id"],
            method=row["method"],
            path_template=row["path_template"],
            params=json.loads(row["params_json"]),
            roles_allowed=json.loads(row["roles_allowed_json"]),
            business_domain=row["business_domain"],
            data_classes=json.loads(row["data_classes_json"]),
            owner_team=row["owner_team"],
            inventory_status=row["inventory_status"],
            last_seen_traffic=row["last_seen_traffic"],
            unauth_reachable=bool(row["unauth_reachable"]),
            recommended_action=row["recommended_action"],
            discovered_via=row["discovered_via"],
            updated_at=row["updated_at"],
        )

    def get_endpoint(self, endpoint_id: str) -> EndpointNode | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)
            ).fetchone()
        return self._row_to_endpoint(row) if row else None

    def list_endpoints(
        self,
        *,
        inventory_status: str | None = None,
        business_domain: str | None = None,
    ) -> list[EndpointNode]:
        clauses: list[str] = []
        args: list[Any] = []
        if inventory_status:
            clauses.append("inventory_status = ?")
            args.append(inventory_status)
        if business_domain:
            clauses.append("business_domain = ?")
            args.append(business_domain)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM endpoints {where} ORDER BY path_template, method", args
            ).fetchall()
        return [self._row_to_endpoint(r) for r in rows]

    def delete_endpoint(self, endpoint_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
            self._conn.commit()
            self._nx_graph = None
            return cur.rowcount > 0

    def is_empty(self) -> bool:
        """Return True when no endpoints have been discovered yet (cold start)."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM endpoints").fetchone()
        return int(row["cnt"]) == 0

    # ------------------------------------------------------------------
    # FlowEdges CRUD
    # ------------------------------------------------------------------
    def add_flow_edge(self, edge: FlowEdge) -> FlowEdge:
        """Insert a directed FlowEdge (idempotent on flow/step/from/to)."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO flow_edges (
                    flow_name, step_order, from_endpoint_id, to_endpoint_id, invariants_json
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(flow_name, step_order, from_endpoint_id, to_endpoint_id)
                DO UPDATE SET invariants_json = excluded.invariants_json
                """,
                (
                    edge.flow_name,
                    edge.step_order,
                    edge.from_endpoint_id,
                    edge.to_endpoint_id,
                    json.dumps(edge.invariants),
                ),
            )
            row = self._conn.execute(
                """
                SELECT id FROM flow_edges
                WHERE flow_name = ? AND step_order = ? AND from_endpoint_id = ? AND to_endpoint_id = ?
                """,
                (edge.flow_name, edge.step_order, edge.from_endpoint_id, edge.to_endpoint_id),
            ).fetchone()
            self._conn.commit()
            self._nx_graph = None
        return edge.model_copy(update={"id": int(row["id"]) if row else edge.id})

    def list_flow_edges(self, flow_name: str | None = None) -> list[FlowEdge]:
        with self._lock:
            if flow_name:
                rows = self._conn.execute(
                    "SELECT * FROM flow_edges WHERE flow_name = ? ORDER BY step_order, id",
                    (flow_name,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM flow_edges ORDER BY flow_name, step_order, id"
                ).fetchall()
        return [
            FlowEdge(
                id=int(r["id"]),
                flow_name=r["flow_name"],
                step_order=int(r["step_order"]),
                from_endpoint_id=r["from_endpoint_id"],
                to_endpoint_id=r["to_endpoint_id"],
                invariants=json.loads(r["invariants_json"]),
            )
            for r in rows
        ]

    def get_business_flows(self) -> list[BusinessFlow]:
        """Group stored flow edges into ordered BusinessFlow objects."""
        grouped: dict[str, list[FlowEdge]] = {}
        for edge in self.list_flow_edges():
            grouped.setdefault(edge.flow_name, []).append(edge)

        flows: list[BusinessFlow] = []
        for flow_name, edges in grouped.items():
            ordered_endpoints: list[str] = []
            for e in edges:
                if e.from_endpoint_id not in ordered_endpoints:
                    ordered_endpoints.append(e.from_endpoint_id)
                if e.to_endpoint_id not in ordered_endpoints:
                    ordered_endpoints.append(e.to_endpoint_id)
            flows.append(
                BusinessFlow(flow_name=flow_name, edges=edges, endpoints=ordered_endpoints)
            )
        return flows

    # ------------------------------------------------------------------
    # Canaries CRUD
    # ------------------------------------------------------------------
    def upsert_canary(self, canary: CanaryRecord) -> CanaryRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO canaries (
                    id, agency_id, role, resource_type, resource_id,
                    canary_marker, extra_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    agency_id = excluded.agency_id,
                    role = excluded.role,
                    resource_type = excluded.resource_type,
                    resource_id = excluded.resource_id,
                    canary_marker = excluded.canary_marker,
                    extra_json = excluded.extra_json
                """,
                (
                    canary.id,
                    canary.agency_id,
                    canary.role,
                    canary.resource_type,
                    canary.resource_id,
                    canary.canary_marker,
                    json.dumps(canary.extra),
                    canary.created_at,
                ),
            )
            self._conn.commit()
        return canary

    def _row_to_canary(self, row: sqlite3.Row) -> CanaryRecord:
        return CanaryRecord(
            id=row["id"],
            agency_id=row["agency_id"],
            role=row["role"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            canary_marker=row["canary_marker"],
            extra=json.loads(row["extra_json"]),
            created_at=row["created_at"],
        )

    def get_canary(self, canary_id: str) -> CanaryRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM canaries WHERE id = ?", (canary_id,)
            ).fetchone()
        return self._row_to_canary(row) if row else None

    def list_canaries(
        self,
        *,
        agency_id: str | None = None,
        resource_type: str | None = None,
    ) -> list[CanaryRecord]:
        clauses: list[str] = []
        args: list[Any] = []
        if agency_id:
            clauses.append("agency_id = ?")
            args.append(agency_id)
        if resource_type:
            clauses.append("resource_type = ?")
            args.append(resource_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM canaries {where} ORDER BY created_at, id", args
            ).fetchall()
        return [self._row_to_canary(r) for r in rows]

    # ------------------------------------------------------------------
    # Findings CRUD
    # ------------------------------------------------------------------
    def upsert_finding(self, finding: VerifiedFinding) -> VerifiedFinding:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO findings (
                    finding_id, dedup_key, title, vuln_class, owasp_api_category,
                    endpoint_id, method, root_param, severity, business_impact_score,
                    business_context_reason, confidence, owner_team, proof_json,
                    suggested_fix, status, deploy_id, detected_at, verified_at, retested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dedup_key) DO UPDATE SET
                    title = excluded.title,
                    severity = excluded.severity,
                    business_impact_score = excluded.business_impact_score,
                    business_context_reason = excluded.business_context_reason,
                    confidence = excluded.confidence,
                    proof_json = excluded.proof_json,
                    suggested_fix = excluded.suggested_fix,
                    status = excluded.status,
                    deploy_id = excluded.deploy_id,
                    verified_at = excluded.verified_at,
                    retested_at = excluded.retested_at
                """,
                (
                    finding.finding_id,
                    finding.dedup_key,
                    finding.title,
                    finding.vuln_class,
                    finding.owasp_api_category,
                    finding.endpoint_id,
                    finding.method,
                    finding.root_param,
                    finding.severity,
                    finding.business_impact_score,
                    finding.business_context_reason,
                    finding.confidence,
                    finding.owner_team,
                    json.dumps(finding.proof),
                    finding.suggested_fix,
                    finding.status,
                    finding.deploy_id,
                    finding.detected_at,
                    finding.verified_at,
                    finding.retested_at,
                ),
            )
            self._conn.commit()
        return finding

    def _row_to_finding(self, row: sqlite3.Row) -> VerifiedFinding:
        return VerifiedFinding(
            finding_id=row["finding_id"],
            dedup_key=row["dedup_key"],
            title=row["title"],
            vuln_class=row["vuln_class"],
            owasp_api_category=row["owasp_api_category"],
            endpoint_id=row["endpoint_id"],
            method=row["method"],
            root_param=row["root_param"],
            severity=row["severity"],
            business_impact_score=float(row["business_impact_score"]),
            business_context_reason=row["business_context_reason"],
            confidence=float(row["confidence"]),
            owner_team=row["owner_team"],
            proof=json.loads(row["proof_json"]),
            suggested_fix=row["suggested_fix"],
            status=row["status"],
            deploy_id=row["deploy_id"],
            detected_at=row["detected_at"],
            verified_at=row["verified_at"],
            retested_at=row["retested_at"],
        )

    def get_finding(self, finding_id: str) -> VerifiedFinding | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return self._row_to_finding(row) if row else None

    def list_findings(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[VerifiedFinding]:
        clauses: list[str] = []
        args: list[Any] = []
        if status:
            clauses.append("status = ?")
            args.append(status)
        if severity:
            clauses.append("severity = ?")
            args.append(severity)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM findings {where} ORDER BY business_impact_score DESC, detected_at DESC",
                args,
            ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    # ------------------------------------------------------------------
    # Approvals CRUD
    # ------------------------------------------------------------------
    def upsert_approval(self, approval: ApprovalRequest) -> ApprovalRequest:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, run_id, action_type, endpoint_id, description,
                    planned_payload_json, status, decided_by, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(approval_id) DO UPDATE SET
                    status = excluded.status,
                    decided_by = excluded.decided_by,
                    decided_at = excluded.decided_at
                """,
                (
                    approval.approval_id,
                    approval.run_id,
                    approval.action_type,
                    approval.endpoint_id,
                    approval.description,
                    json.dumps(approval.planned_payload),
                    approval.status,
                    approval.decided_by,
                    approval.created_at,
                    approval.decided_at,
                ),
            )
            self._conn.commit()
        return approval

    def _row_to_approval(self, row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            approval_id=row["approval_id"],
            run_id=row["run_id"],
            action_type=row["action_type"],
            endpoint_id=row["endpoint_id"],
            description=row["description"],
            planned_payload=json.loads(row["planned_payload_json"]),
            status=row["status"],
            decided_by=row["decided_by"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
        )

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_approval(row) if row else None

    def list_approvals(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
    ) -> list[ApprovalRequest]:
        clauses: list[str] = []
        args: list[Any] = []
        if status:
            clauses.append("status = ?")
            args.append(status)
        if run_id:
            clauses.append("run_id = ?")
            args.append(run_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM approvals {where} ORDER BY created_at DESC", args
            ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    # ------------------------------------------------------------------
    # DeployRuns CRUD
    # ------------------------------------------------------------------
    def upsert_deploy_run(self, run: DeployRun) -> DeployRun:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO deploy_runs (
                    run_id, deploy_id, trigger_type, started_at, first_verified_at,
                    finished_at, raw_hits_count, verified_count, scope_violations,
                    llm_tokens_used, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    deploy_id = excluded.deploy_id,
                    first_verified_at = excluded.first_verified_at,
                    finished_at = excluded.finished_at,
                    raw_hits_count = excluded.raw_hits_count,
                    verified_count = excluded.verified_count,
                    scope_violations = excluded.scope_violations,
                    llm_tokens_used = excluded.llm_tokens_used,
                    status = excluded.status
                """,
                (
                    run.run_id,
                    run.deploy_id,
                    run.trigger_type,
                    run.started_at,
                    run.first_verified_at,
                    run.finished_at,
                    run.raw_hits_count,
                    run.verified_count,
                    run.scope_violations,
                    run.llm_tokens_used,
                    run.status,
                ),
            )
            self._conn.commit()
        return run

    def _row_to_deploy_run(self, row: sqlite3.Row) -> DeployRun:
        return DeployRun(
            run_id=row["run_id"],
            deploy_id=row["deploy_id"],
            trigger_type=row["trigger_type"],
            started_at=row["started_at"],
            first_verified_at=row["first_verified_at"],
            finished_at=row["finished_at"],
            raw_hits_count=int(row["raw_hits_count"]),
            verified_count=int(row["verified_count"]),
            scope_violations=int(row["scope_violations"]),
            llm_tokens_used=int(row["llm_tokens_used"]),
            status=row["status"],
        )

    def get_deploy_run(self, run_id: str) -> DeployRun | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM deploy_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        return self._row_to_deploy_run(row) if row else None

    def list_deploy_runs(self) -> list[DeployRun]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM deploy_runs ORDER BY started_at DESC"
            ).fetchall()
        return [self._row_to_deploy_run(r) for r in rows]

    # ------------------------------------------------------------------
    # NetworkX Graph Hydration & Traversal
    # ------------------------------------------------------------------
    def hydrate_nx_graph(self, *, force: bool = False) -> nx.DiGraph:
        """Build or return cached NetworkX DiGraph from endpoints and flow_edges."""
        if self._nx_graph is not None and not force:
            return self._nx_graph

        graph = nx.DiGraph()
        for ep in self.list_endpoints():
            graph.add_node(
                ep.id,
                method=ep.method,
                path_template=ep.path_template,
                business_domain=ep.business_domain,
                inventory_status=ep.inventory_status,
                owner_team=ep.owner_team,
                data_classes=ep.data_classes,
            )

        for edge in self.list_flow_edges():
            if edge.from_endpoint_id not in graph:
                graph.add_node(edge.from_endpoint_id)
            if edge.to_endpoint_id not in graph:
                graph.add_node(edge.to_endpoint_id)
            graph.add_edge(
                edge.from_endpoint_id,
                edge.to_endpoint_id,
                flow_name=edge.flow_name,
                step_order=edge.step_order,
                invariants=edge.invariants,
            )

        self._nx_graph = graph
        return graph

    def get_connected_neighbors(self, endpoint_id: str, *, max_hops: int = 2) -> list[str]:
        """Return upstream and downstream connected endpoint IDs within max_hops."""
        graph = self.hydrate_nx_graph()
        if endpoint_id not in graph:
            return []

        visited: set[str] = {endpoint_id}
        frontier: set[str] = {endpoint_id}
        for _ in range(max_hops):
            next_frontier: set[str] = set()
            for node in frontier:
                neighbors = set(graph.successors(node)) | set(graph.predecessors(node))
                for nbr in neighbors:
                    if nbr not in visited:
                        visited.add(nbr)
                        next_frontier.add(nbr)
            frontier = next_frontier
            if not frontier:
                break
        visited.discard(endpoint_id)
        return sorted(visited)

    def get_blast_radius(self, seed_routes: list[str], *, max_hops: int = 2) -> list[str]:
        """Compute delta-first blast radius of endpoint IDs from changed route templates."""
        normalized_seeds = {parameterize_path(r) for r in seed_routes}
        endpoints = self.list_endpoints()
        matched_ids = [
            ep.id
            for ep in endpoints
            if ep.path_template in normalized_seeds or ep.id in seed_routes
        ]
        blast: set[str] = set(matched_ids)
        for ep_id in matched_ids:
            blast.update(self.get_connected_neighbors(ep_id, max_hops=max_hops))
            for sibling in self.find_version_siblings(ep_id):
                blast.add(sibling.id)
        return sorted(blast)

    def find_version_siblings(self, endpoint_id_or_path: str) -> list[EndpointNode]:
        """Find v3 <-> v1/v2 sibling endpoints sharing the same method & resource path."""
        target_method: str | None = None
        target_path = endpoint_id_or_path
        if ":" in endpoint_id_or_path and not endpoint_id_or_path.startswith("/"):
            target_method, target_path = endpoint_id_or_path.split(":", 1)
            target_method = target_method.upper()

        target_ver, target_stripped = _strip_version_prefix(target_path)
        siblings: list[EndpointNode] = []
        for ep in self.list_endpoints():
            if target_method and ep.method != target_method:
                continue
            ep_ver, ep_stripped = _strip_version_prefix(ep.path_template)
            if ep_stripped == target_stripped and ep_ver != target_ver:
                siblings.append(ep)
        return siblings
