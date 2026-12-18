"""BusinessTriageEngine: dedup, business-weighted severity, and owner assignment."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from agent.app.graph.models import (
    CandidateHit,
    VerifiedFinding,
    make_endpoint_id,
    utc_now_iso,
)
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.inventory.classifier import _infer_owner, _load_owners_map
from agent.app.safety.redactor import Redactor

_BASE_WEIGHTS: dict[str, float] = {
    "BOLA": 8.5,
    "BUSINESS_LOGIC": 9.0,
    "BFLA": 8.5,
    "BOPLA": 8.5,
    "SSRF": 8.0,
    "AUTH": 8.5,
    "DATA_EXPOSURE": 7.5,
    "INJECTION": 8.0,
}

_BOOST_DOMAINS = {"payment", "refund", "booking", "admin"}
_BOOST_DATA_CLASSES = {"PASSPORT", "CARD"}

_OWASP_CATEGORY: dict[str, str] = {
    "BOLA": "API1:2023 - Broken Object Level Authorization",
    "AUTH": "API2:2023 - Broken Authentication",
    "BOPLA": "API3:2023 - Broken Object Property Level Authorization",
    "DATA_EXPOSURE": "API3:2023 - Broken Object Property Level Authorization",
    "BFLA": "API5:2023 - Broken Function Level Authorization",
    "BUSINESS_LOGIC": "API6:2023 - Unrestricted Access to Sensitive Business Flows",
    "SSRF": "API7:2023 - Server Side Request Forgery",
    "INJECTION": "API8:2023 - Security Misconfiguration",
}


class TriageResult(BaseModel):
    """Summary of deduplication and business-severity triage."""

    raw_hits_count: int = 0
    deduped_findings_count: int = 0
    duplicate_reduction: float = 0.0
    dropped_duplicate_hits: int = 0
    findings: list[VerifiedFinding] = Field(default_factory=list)


class BusinessTriageEngine:
    """Deduplicates candidate hits and scores them by travel business impact."""

    def __init__(
        self,
        store: KnowledgeGraphStore,
        *,
        owners_path: str | Path | None = None,
        owners_map: dict[str, str] | None = None,
    ) -> None:
        self.store = store
        self.owners_map = _load_owners_map(
            owners_path=owners_path, owners_map=owners_map
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def triage(
        self,
        hits: list[CandidateHit],
        *,
        proofs_by_hit_id: dict[str, dict[str, Any]] | None = None,
        deploy_id: str | None = None,
    ) -> TriageResult:
        """Deduplicate hits, compute business severity, and persist VerifiedFindings."""
        proofs = proofs_by_hit_id or {}
        existing_by_key = {
            f.dedup_key: f for f in self.store.list_findings()
        }

        grouped: dict[str, list[CandidateHit]] = {}
        for hit in hits:
            key = self.dedup_key(hit)
            grouped.setdefault(key, []).append(hit)

        findings: list[VerifiedFinding] = []
        now = utc_now_iso()
        for key, group in grouped.items():
            representative = max(group, key=lambda h: h.confidence)
            endpoint = self.store.get_endpoint(representative.endpoint_id)
            domain = endpoint.business_domain if endpoint else "general"
            data_classes = list(endpoint.data_classes) if endpoint else []
            score, score_reason = self._score(representative, domain, data_classes)
            severity = self._severity(score)
            owner = self._owner(representative, endpoint)
            context_reason = self._context_reason(
                representative, domain, data_classes, score, score_reason
            )
            existing = existing_by_key.get(key)
            proof = self._proof_for(representative, proofs)
            finding = VerifiedFinding(
                finding_id=existing.finding_id if existing else f"fnd-{uuid.uuid4().hex[:10]}",
                dedup_key=key,
                title=self._title(representative),
                vuln_class=representative.vuln_class.upper(),
                owasp_api_category=self._owasp(representative.vuln_class),
                endpoint_id=representative.endpoint_id,
                method=representative.method.upper(),
                root_param=representative.root_param,
                severity=severity,
                business_impact_score=score,
                business_context_reason=context_reason,
                confidence=representative.confidence,
                owner_team=owner,
                proof=proof,
                suggested_fix=self._suggested_fix(representative),
                status="OPEN",
                deploy_id=deploy_id,
                detected_at=existing.detected_at if existing else representative.detected_at,
                verified_at=now,
                retested_at=existing.retested_at if existing else None,
            )
            self.store.upsert_finding(finding)
            findings.append(finding)

        findings.sort(key=lambda f: (-f.business_impact_score, f.dedup_key))
        raw_count = len(hits)
        deduped_count = len(findings)
        reduction = (
            round((raw_count - deduped_count) / raw_count, 4)
            if raw_count > 0
            else 0.0
        )
        return TriageResult(
            raw_hits_count=raw_count,
            deduped_findings_count=deduped_count,
            duplicate_reduction=reduction,
            dropped_duplicate_hits=max(0, raw_count - deduped_count),
            findings=findings,
        )

    @staticmethod
    def dedup_key(hit: CandidateHit) -> str:
        """Canonical dedup key: path_template|vuln_class|root_param."""
        return f"{hit.path_template}|{hit.vuln_class.upper()}|{hit.root_param}"

    # ------------------------------------------------------------------
    # Scoring & metadata helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _score(
        hit: CandidateHit, domain: str, data_classes: list[str]
    ) -> tuple[float, str]:
        vc = hit.vuln_class.upper()
        base = _BASE_WEIGHTS.get(vc, 5.0)
        reasons = [f"base {vc} weight {base:.1f}"]
        sensitive = sorted(set(data_classes) & _BOOST_DATA_CLASSES)
        boosted = domain in _BOOST_DOMAINS or bool(sensitive)
        boost = 1.5 if boosted else 0.0
        if domain in _BOOST_DOMAINS:
            reasons.append(f"business domain '{domain}' +1.5")
        if sensitive:
            reasons.append(f"sensitive data classes {sensitive} +1.5")
        if not boosted:
            reasons.append("no business boost")
        score = min(10.0, round(base + boost, 2))
        return score, "; ".join(reasons)

    @staticmethod
    def _severity(score: float) -> str:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"

    def _owner(self, hit: CandidateHit, endpoint: Any) -> str:
        ep_id = make_endpoint_id(hit.method, hit.path_template)
        if ep_id in self.owners_map:
            return self.owners_map[ep_id]
        if hit.path_template in self.owners_map:
            return self.owners_map[hit.path_template]
        if endpoint is not None and endpoint.owner_team and endpoint.owner_team != "platform":
            return endpoint.owner_team
        return _infer_owner(
            hit.method,
            hit.path_template,
            self.owners_map,
            endpoint.owner_team if endpoint is not None else None,
        )

    @staticmethod
    def _owasp(vuln_class: str) -> str:
        return _OWASP_CATEGORY.get(
            vuln_class.upper(), "API10:2023 - Unsafe Consumption of APIs"
        )

    @staticmethod
    def _title(hit: CandidateHit) -> str:
        path = hit.path_template
        vc = hit.vuln_class.upper()
        if vc == "BUSINESS_LOGIC":
            mutation = str(
                (hit.evidence or {}).get("mutation_type", "BUSINESS_LOGIC")
            )
            label = mutation.replace("_", " ").title()
            return f"Business Logic Flaw ({label}) on {hit.method.upper()} {path}"
        names = {
            "BOLA": "Cross-Agency BOLA",
            "BFLA": "Broken Function Level Authorization",
            "BOPLA": "Mass Assignment / BOPLA",
            "AUTH": "Authentication Bypass",
            "DATA_EXPOSURE": "Excessive Data Exposure",
            "INJECTION": "Injection Vulnerability",
            "SSRF": "Server-Side Request Forgery",
        }
        return f"{names.get(vc, vc)} on {hit.method.upper()} {path}"

    @staticmethod
    def _context_reason(
        hit: CandidateHit,
        domain: str,
        data_classes: list[str],
        score: float,
        score_reason: str,
    ) -> str:
        parts = [
            f"Endpoint {hit.method.upper()} {hit.path_template} operates in business domain '{domain}'."
        ]
        if data_classes:
            parts.append(
                f"Endpoint handles data classes: {', '.join(sorted(set(data_classes)))}."
            )
        parts.append(f"Business impact score {score:.1f} ({score_reason}).")
        return " ".join(parts)

    @staticmethod
    def _suggested_fix(hit: CandidateHit) -> str:
        rule = (hit.rule_id or "").upper()
        vc = hit.vuln_class.upper()
        if vc == "BOLA" or "BOLA" in rule:
            return (
                "Enforce object ownership: verify the resource agency_id matches the "
                "authenticated user agency_id before returning or mutating data."
            )
        if vc == "BFLA" or "BFLA" in rule:
            return (
                "Enforce server-side role authorization (agency_admin or platform_admin) "
                "on admin-only endpoints."
            )
        if vc == "BOPLA" or "BOPLA" in rule:
            return (
                "Use an explicit allowlist of client-writable profile fields and reject "
                "role or is_admin changes from untrusted input."
            )
        if "JWT" in rule:
            return (
                "Reject alg=none and unsigned JWTs; enforce a strict algorithm allowlist "
                "and verify signatures on every protected endpoint."
            )
        if vc == "AUTH":
            return (
                "Require a valid authenticated session on all protected endpoints and "
                "reject expired tokens."
            )
        if vc == "DATA_EXPOSURE":
            return (
                "Return only necessary fields and mask passport numbers, card data, "
                "and internal debug details in API responses."
            )
        if "SQLI" in rule:
            return (
                "Use parameterized queries and return generic error messages without "
                "SQL syntax or database details."
            )
        if "SSTI" in rule:
            return (
                "Render user input as data, not template code; use context-aware "
                "escaping and template sandboxing."
            )
        if vc == "SSRF" or "SSRF" in rule:
            return (
                "Validate supplier URLs against an allowlist and block private, loopback, "
                "link-local, and cloud metadata IP ranges."
            )
        if vc == "BUSINESS_LOGIC":
            mutation = str((hit.evidence or {}).get("mutation_type", "")).upper()
            mapping = {
                "FARE_TAMPER": (
                    "Compute fares server-side from the quoted fare and ignore "
                    "client-supplied total_fare values."
                ),
                "NEGATIVE_QTY": (
                    "Validate passenger and room quantities as positive integers and "
                    "reject negative values with HTTP 400."
                ),
                "SKIP_PAYMENT": (
                    "Require booking status PAID before allowing confirmation or ticketing."
                ),
                "DOUBLE_REFUND": (
                    "Track refunded_amount and reject refunds that exceed paid_amount or "
                    "repeat on an already refunded booking."
                ),
                "COUPON_REUSE": (
                    "Enforce single-use coupons atomically and reject a second redemption "
                    "with HTTP 409."
                ),
            }
            return mapping.get(
                mutation,
                "Enforce the business invariant server-side and reject invalid state transitions.",
            )
        return "Validate and authorize all inputs server-side and enforce least privilege."

    @staticmethod
    def _proof_for(
        hit: CandidateHit, proofs_by_hit_id: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        proof = proofs_by_hit_id.get(hit.hit_id)
        if proof:
            return Redactor.redact_value(proof)
        evidence = Redactor.redact_value(hit.evidence or {})
        return {
            "oracle_match": "executor_oracle",
            "redacted_evidence": evidence,
            "replay": {
                "rule_id": hit.rule_id,
                "vuln_class": hit.vuln_class,
                "endpoint_id": hit.endpoint_id,
                "method": hit.method.upper(),
                "path_template": hit.path_template,
                "root_param": hit.root_param,
                "confidence": hit.confidence,
                "evidence": evidence,
            },
        }
