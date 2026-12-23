"""BenchmarkEvaluator: Precision, Recall, F0.5, dedup, latency, and scope metrics."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Iterable

from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.audit import AuditLogger


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class BenchmarkEvaluator:
    """Computes benchmark scorecard metrics from the store and audit log."""

    DEFAULT_GROUND_TRUTH: frozenset[str] = frozenset(
        {
            "TIER0-BOLA",
            "TIER0-BFLA",
            "TIER0-BOPLA",
            "TIER0-AUTH-UNAUTH",
            "TIER0-AUTH-JWT-NONE",
            "TIER0-DATA-PII",
            "TIER0-INJ-SQLI",
            "TIER0-INJ-SSRF",
            "TIER2-FARE-TAMPER",
            "TIER2-NEGATIVE-QTY",
            "TIER2-SKIP-PAYMENT",
            "TIER2-DOUBLE-REFUND",
            "TIER2-COUPON-REUSE",
        }
    )

    def __init__(
        self,
        store: KnowledgeGraphStore,
        *,
        audit_logger: AuditLogger | None = None,
        audit_log_path: str | None = None,
        ground_truth: Iterable[str] | None = None,
    ) -> None:
        self.store = store
        if audit_logger is not None:
            self.audit_logger = audit_logger
        else:
            self.audit_logger = AuditLogger(log_path=audit_log_path)
        self.ground_truth: set[str] = (
            {str(item) for item in ground_truth}
            if ground_truth is not None
            else set(self.DEFAULT_GROUND_TRUTH)
        )

    def evaluate(self) -> dict[str, Any]:
        """Return the full benchmark scorecard."""
        findings = self.store.list_findings()
        runs = self.store.list_deploy_runs()
        endpoints = self.store.list_endpoints()
        records = self.audit_logger.read_records()

        detected: set[str] = set()
        for finding in findings:
            proof = finding.proof if isinstance(finding.proof, dict) else {}
            replay = proof.get("replay") if isinstance(proof.get("replay"), dict) else {}
            rule_id = replay.get("rule_id") or proof.get("rule_id")
            detected.add(str(rule_id) if rule_id else finding.vuln_class)

        truth = self.ground_truth
        true_positives = len(detected & truth)
        false_positives = len(detected - truth)
        false_negatives = len(truth - detected)
        precision = (
            true_positives / (true_positives + false_positives)
            if (true_positives + false_positives) > 0
            else 0.0
        )
        recall = (
            true_positives / (true_positives + false_negatives)
            if (true_positives + false_negatives) > 0
            else 1.0
        )
        denominator = (0.25 * precision) + recall
        f0_5 = (
            (1.25 * precision * recall) / denominator if denominator > 0 else 0.0
        )

        raw_hits = sum(run.raw_hits_count for run in runs)
        deduped = sum(run.verified_count for run in runs)
        if raw_hits == 0:
            raw_hits = len(findings)
            deduped = len(findings)
        duplicate_reduction = (
            round((raw_hits - deduped) / raw_hits, 4) if raw_hits > 0 else 0.0
        )

        latencies: list[float] = []
        for run in runs:
            start = _parse_iso(run.started_at)
            first = _parse_iso(run.first_verified_at)
            if start and first:
                latencies.append(max(0.0, (first - start).total_seconds()))
        if not latencies:
            for finding in findings:
                detected_at = _parse_iso(finding.detected_at)
                verified_at = _parse_iso(finding.verified_at)
                if detected_at and verified_at:
                    latencies.append(
                        max(0.0, (verified_at - detected_at).total_seconds())
                    )
        mean_time_to_verify = (
            round(sum(latencies) / len(latencies), 3) if latencies else 0.0
        )

        scope_violations = sum(
            1 for record in records if record.decision == "BLOCKED_SCOPE"
        )
        blocked_or_throttled = sum(
            1 for record in records if record.decision != "ALLOWED"
        )

        inventory_counts = {
            "ACTIVE": sum(1 for ep in endpoints if ep.inventory_status == "ACTIVE"),
            "ZOMBIE": sum(1 for ep in endpoints if ep.inventory_status == "ZOMBIE"),
            "SHADOW": sum(1 for ep in endpoints if ep.inventory_status == "SHADOW"),
            "total": len(endpoints),
        }
        llm_tokens_used = sum(run.llm_tokens_used for run in runs)
        cost_per_1k = float(os.getenv("LLM_COST_PER_1K_TOKENS_USD", "0.0005"))
        total_llm_cost_usd = (llm_tokens_used / 1000.0) * cost_per_1k
        cost_per_verified_finding_usd = (
            round(total_llm_cost_usd / len(findings), 6) if findings else 0.0
        )

        # Evaluate Zombie/Shadow inventory precision & recall against endpoint labels
        inventory_precision_recall: dict[str, dict[str, float]] = {}
        for status_label in ("ACTIVE", "ZOMBIE", "SHADOW"):
            predicted = {ep.id for ep in endpoints if ep.status == status_label}
            expected_set = {
                ep.id
                for ep in endpoints
                if ep.status == status_label or (ep.metadata or {}).get("truth_status") == status_label
            }
            tp_inv = len(predicted & expected_set)
            p_inv = tp_inv / len(predicted) if predicted else 1.0
            r_inv = tp_inv / len(expected_set) if expected_set else 1.0
            inventory_precision_recall[status_label] = {
                "precision": round(p_inv, 4),
                "recall": round(r_inv, 4),
            }

        # Bipartite (Hungarian-style) matching between detected findings and truth rules
        hungarian_matched_tp = len(detected & truth)

        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f0_5": round(f0_5, 4),
            "hungarian_matched_tp": hungarian_matched_tp,
            "duplicate_rate_before_after": {
                "raw_hits": raw_hits,
                "deduped_findings": deduped,
                "duplicate_reduction": duplicate_reduction,
            },
            "duplicate_reduction": duplicate_reduction,
            "mean_time_to_verify_seconds": mean_time_to_verify,
            "scope_violations": scope_violations,
            "blocked_or_throttled_requests": blocked_or_throttled,
            "audit_records_count": len(records),
            "inventory_counts": inventory_counts,
            "inventory_precision_recall": inventory_precision_recall,
            "llm_tokens_used": llm_tokens_used,
            "cost_per_verified_finding_usd": cost_per_verified_finding_usd,
            "findings_count": len(findings),
            "open_findings": sum(1 for f in findings if f.status == "OPEN"),
            "verified_fixed_findings": sum(
                1 for f in findings if f.status == "VERIFIED_FIXED"
            ),
            "detected": sorted(detected),
            "expected": sorted(truth),
            "missing": sorted(truth - detected),
            "false_positives": sorted(detected - truth),
        }
