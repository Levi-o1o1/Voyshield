"""Shared Pydantic v2 data contracts for the Voyshield Knowledge Graph and pipeline."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

InventoryStatus = Literal["ACTIVE", "ZOMBIE", "SHADOW"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
FindingStatus = Literal["OPEN", "PENDING_APPROVAL", "VERIFIED_FIXED", "DISMISSED"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED"]
DeployRunStatus = Literal["RUNNING", "PAUSED_APPROVAL", "COMPLETED", "STOPPED_SAFETY"]
TriggerType = Literal["baseline", "webhook", "manual"]

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{12,}$")
_INT_RE = re.compile(r"^\d+$")
_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)
_BOOKING_CODE_RE = re.compile(r"^[A-Z]{2,10}[-_][A-Z0-9_-]*\d[A-Z0-9_-]*$")
_ALNUM_ID_RE = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{4,}$")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def parameterize_path(raw_path: str) -> str:
    """Deterministically normalize raw URL paths into parameterized templates.

    Examples:
        /v3/bookings/9812 -> /v3/bookings/{id}
        /v3/users/550e8400-e29b-41d4-a716-446655440000 -> /v3/users/{id}
        /v3/bookings/BK-9912A -> /v3/bookings/{id}
        /v1/bookings/42?foo=bar -> /v1/bookings/{id}
    """
    clean = (raw_path or "/").split("?", 1)[0].split("#", 1)[0].strip()
    if not clean.startswith("/"):
        clean = "/" + clean
    if clean == "/":
        return "/"

    segments = [seg for seg in clean.split("/") if seg]
    normalized: list[str] = []
    for seg in segments:
        if _VERSION_RE.match(seg):
            normalized.append(seg.lower())
        elif (
            _INT_RE.match(seg)
            or _UUID_RE.match(seg)
            or _HEX_ID_RE.match(seg)
            or _BOOKING_CODE_RE.match(seg)
            or _ALNUM_ID_RE.match(seg)
        ):
            normalized.append("{id}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def make_endpoint_id(method: str, path_template: str) -> str:
    """Build canonical endpoint ID such as 'GET:/v3/bookings/{id}'."""
    return f"{method.strip().upper()}:{parameterize_path(path_template)}"


class EndpointNode(BaseModel):
    """Canonical representation of a discovered API endpoint."""

    id: str = ""
    method: str
    path_template: str
    params: dict[str, Any] = Field(default_factory=dict)
    roles_allowed: list[str] = Field(default_factory=list)
    business_domain: str = "general"
    data_classes: list[str] = Field(default_factory=list)
    owner_team: str = "platform"
    inventory_status: InventoryStatus = "ACTIVE"
    last_seen_traffic: str | None = None
    unauth_reachable: bool = False
    recommended_action: str | None = None
    discovered_via: str = "playwright"
    updated_at: str = Field(default_factory=utc_now_iso)

    @model_validator(mode="after")
    def _normalize_fields(self) -> "EndpointNode":
        self.method = self.method.strip().upper()
        self.path_template = parameterize_path(self.path_template)
        if not self.id:
            self.id = make_endpoint_id(self.method, self.path_template)
        return self


class FlowEdge(BaseModel):
    """Directed transition between two endpoints in a business flow."""

    id: int | None = None
    flow_name: str
    step_order: int
    from_endpoint_id: str
    to_endpoint_id: str
    invariants: dict[str, Any] = Field(default_factory=dict)


class BusinessFlow(BaseModel):
    """Ordered sequence of FlowEdges forming a multi-step business workflow."""

    flow_name: str
    edges: list[FlowEdge] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)


class CanaryRecord(BaseModel):
    """Deterministic cross-tenant canary resource seeded for BOLA/IDOR checks."""

    id: str
    agency_id: str
    role: str
    resource_type: str
    resource_id: str
    canary_marker: str
    extra: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)


class CandidateHit(BaseModel):
    """Unverified raw finding emitted by a deterministic or LLM executor."""

    hit_id: str
    endpoint_id: str
    method: str
    path_template: str
    vuln_class: str
    root_param: str = ""
    rule_id: str = "unspecified"
    confidence: float = 0.5
    evidence: dict[str, Any] = Field(default_factory=dict)
    detected_at: str = Field(default_factory=utc_now_iso)


class VerifiedFinding(BaseModel):
    """Replayed and oracle-verified security finding persisted in the store."""

    finding_id: str
    dedup_key: str
    title: str
    vuln_class: str
    owasp_api_category: str
    endpoint_id: str
    method: str
    root_param: str = ""
    severity: Severity
    business_impact_score: float
    business_context_reason: str
    confidence: float
    owner_team: str
    proof: dict[str, Any] = Field(default_factory=dict)
    suggested_fix: str
    status: FindingStatus = "OPEN"
    deploy_id: str | None = None
    detected_at: str = Field(default_factory=utc_now_iso)
    verified_at: str | None = None
    retested_at: str | None = None


class ApprovalRequest(BaseModel):
    """Human-in-the-loop approval gate record for high-risk or low-confidence actions."""

    approval_id: str
    run_id: str
    action_type: str
    endpoint_id: str
    description: str
    planned_payload: dict[str, Any] = Field(default_factory=dict)
    status: ApprovalStatus = "PENDING"
    decided_by: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    decided_at: str | None = None


class DeployRun(BaseModel):
    """Execution run metadata and metrics for a baseline or deploy-triggered scan."""

    run_id: str
    deploy_id: str | None = None
    trigger_type: TriggerType = "manual"
    started_at: str = Field(default_factory=utc_now_iso)
    first_verified_at: str | None = None
    finished_at: str | None = None
    raw_hits_count: int = 0
    verified_count: int = 0
    scope_violations: int = 0
    llm_tokens_used: int = 0
    status: DeployRunStatus = "RUNNING"


class ChangeDelta(BaseModel):
    """Diff emitted by ChangeTriggerService when a deploy or JS bundle changes."""

    deploy_id: str
    js_bundle_hash_prev: str | None = None
    js_bundle_hash_curr: str
    added_routes: list[str] = Field(default_factory=list)
    modified_routes: list[str] = Field(default_factory=list)
    unseen_log_routes: list[str] = Field(default_factory=list)
    new_js_chunks: list[str] = Field(default_factory=list)
    release_hints: list[str] = Field(default_factory=list)
    requires_full_recon: bool = False
