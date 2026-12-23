"""Reporter: ticket-ready JSON/Markdown payloads and optional Jira/Webhook adapters."""

from __future__ import annotations

import inspect
import json
import os
from typing import Any

from agent.app.graph.models import VerifiedFinding
from agent.app.safety.redactor import Redactor


class Reporter:
    """Builds ticket-ready reports from verified findings."""

    def build_ticket(self, finding: VerifiedFinding) -> dict[str, Any]:
        """Return a JSON-serializable ticket with all required fields."""
        proof = finding.proof if isinstance(finding.proof, dict) else {}
        curl = str(proof.get("curl_command") or "")
        redacted_evidence = proof.get("redacted_evidence")
        if redacted_evidence is None:
            replay = proof.get("replay") if isinstance(proof.get("replay"), dict) else {}
            redacted_evidence = {
                "evidence": replay.get("evidence", {}),
                "redacted_resp": proof.get("redacted_resp"),
                "oracle_match": proof.get("oracle_match"),
            }
        redacted_evidence = Redactor.redact_value(redacted_evidence)
        path = finding.endpoint_id.split(":", 1)[-1] if ":" in finding.endpoint_id else finding.endpoint_id
        return {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "severity": finding.severity,
            "business_impact_score": finding.business_impact_score,
            "owasp_api_category": finding.owasp_api_category,
            "owner_team": finding.owner_team,
            "endpoint": f"{finding.method.upper()} {path}",
            "endpoint_id": finding.endpoint_id,
            "method": finding.method.upper(),
            "vuln_class": finding.vuln_class,
            "root_param": finding.root_param,
            "impact": self._impact_text(finding),
            "curl": Redactor.redact_text(curl),
            "redacted_evidence": redacted_evidence,
            "suggested_fix": finding.suggested_fix,
            "status": finding.status,
            "confidence": finding.confidence,
            "business_context_reason": finding.business_context_reason,
            "deploy_id": finding.deploy_id,
            "detected_at": finding.detected_at,
            "verified_at": finding.verified_at,
            "retested_at": finding.retested_at,
        }

    def build_tickets(self, findings: list[VerifiedFinding]) -> list[dict[str, Any]]:
        """Build tickets for a list of findings."""
        return [self.build_ticket(f) for f in findings]

    def build_report(self, finding: VerifiedFinding) -> dict[str, Any]:
        """Return both JSON ticket and Markdown body for a finding."""
        ticket = self.build_ticket(finding)
        return {"json": ticket, "markdown": self.to_markdown(ticket)}

    def build_reports(self, findings: list[VerifiedFinding]) -> list[dict[str, Any]]:
        return [self.build_report(f) for f in findings]

    @staticmethod
    def _impact_text(finding: VerifiedFinding) -> str:
        return (
            f"{finding.vuln_class} on {finding.method.upper()} "
            f"{finding.endpoint_id.split(':', 1)[-1]}: {finding.business_context_reason}"
        )

    @staticmethod
    def to_markdown(ticket: dict[str, Any]) -> str:
        """Render a ticket as a Markdown report."""
        evidence_json = json.dumps(
            ticket.get("redacted_evidence", {}), indent=2, sort_keys=True
        )
        curl = ticket.get("curl", "")
        return (
            f"# [{ticket.get('severity')}] {ticket.get('title')}\n\n"
            f"- **Finding ID:** {ticket.get('finding_id')}\n"
            f"- **OWASP API Category:** {ticket.get('owasp_api_category')}\n"
            f"- **Owner Team:** {ticket.get('owner_team')}\n"
            f"- **Endpoint:** {ticket.get('endpoint')}\n"
            f"- **Vulnerability Class:** {ticket.get('vuln_class')}\n"
            f"- **Root Parameter:** {ticket.get('root_param') or 'n/a'}\n"
            f"- **Status:** {ticket.get('status')}\n"
            f"- **Severity:** {ticket.get('severity')} "
            f"({ticket.get('business_impact_score')}/10)\n"
            f"- **Confidence:** {ticket.get('confidence')}\n"
            f"- **Detected At:** {ticket.get('detected_at')}\n"
            f"- **Verified At:** {ticket.get('verified_at')}\n"
            f"- **Retested At:** {ticket.get('retested_at')}\n\n"
            f"## Impact\n\n{ticket.get('impact')}\n\n"
            f"## PoC Replay (curl)\n\n```bash\n{curl}\n```\n\n"
            f"## Redacted Evidence\n\n```json\n{evidence_json}\n```\n\n"
            f"## Suggested Fix\n\n{ticket.get('suggested_fix')}\n"
        )

    async def deliver(
        self,
        ticket: dict[str, Any],
        adapter: Any,
        *,
        client: Any = None,
        url: str | None = None,
        run_id: str = "reporter",
    ) -> bool:
        """Deliver a ticket through a callable or Jira/Webhook adapter."""
        if hasattr(adapter, "deliver"):
            result = adapter.deliver(client, url, ticket, run_id=run_id)
            if inspect.isawaitable(result):
                result = await result
            return bool(result)
        if callable(adapter):
            result = adapter(ticket)
            if inspect.isawaitable(result):
                result = await result
            return bool(result) if result is not None else True
        raise TypeError("adapter must be callable or provide deliver()")


class JiraAdapter:
    """Builds Jira issue payloads and optionally delivers them via SafeHttpClient."""

    _PRIORITY = {
        "CRITICAL": "Highest",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
    }

    def build_payload(self, ticket: dict[str, Any]) -> dict[str, Any]:
        priority = self._PRIORITY.get(str(ticket.get("severity", "")).upper(), "Medium")
        return {
            "fields": {
                "summary": f"[{ticket.get('severity')}] {ticket.get('title')}",
                "description": Reporter.to_markdown(ticket),
                "priority": {"name": priority},
                "labels": [
                    "voyshield",
                    str(ticket.get("vuln_class", "")).lower(),
                    str(ticket.get("owner_team", "")),
                ],
                "customfield_owner_team": ticket.get("owner_team"),
            }
        }

    @staticmethod
    def is_live_configured() -> bool:
        return all(
            bool(os.getenv(k, "").strip())
            for k in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY")
        )

    async def deliver(
        self,
        client: Any,
        url: str | None,
        ticket: dict[str, Any],
        *,
        run_id: str = "reporter",
    ) -> bool:
        if client is None or not url:
            raise ValueError("JiraAdapter.deliver requires a SafeHttpClient and URL")
        resp = await client.request(
            "POST",
            url,
            json=self.build_payload(ticket),
            run_id=run_id,
            agent_name="reporter",
            rule_id="REPORT-JIRA",
        )
        return 200 <= resp.status_code < 300

    async def deliver_live(
        self,
        client: Any,
        ticket: dict[str, Any],
        *,
        run_id: str = "reporter",
    ) -> dict[str, Any] | None:
        """Create a Jira issue via REST API v3 when JIRA_* env vars are configured."""
        if not self.is_live_configured():
            return None
        import base64

        base_url = os.getenv("JIRA_BASE_URL", "").rstrip("/")
        email = os.getenv("JIRA_EMAIL", "")
        token = os.getenv("JIRA_API_TOKEN", "")
        project_key = os.getenv("JIRA_PROJECT_KEY", "")
        auth_b64 = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")

        payload = self.build_payload(ticket)
        payload["fields"]["project"] = {"key": project_key}
        sanitized = Redactor.redact_value(payload)

        resp = await client.request(
            "POST",
            f"{base_url}/rest/api/3/issue",
            headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "application/json"},
            json=sanitized,
            run_id=run_id,
            agent_name="reporter",
            rule_id="REPORT-JIRA-LIVE",
        )
        if 200 <= resp.status_code < 300:
            return resp.json() if resp.text else {"status": resp.status_code}
        return None

    async def transition_issue(
        self,
        client: Any,
        issue_key: str,
        transition_id: str,
        *,
        run_id: str = "retest",
    ) -> bool:
        """Transition a Jira issue (e.g. OPEN -> VERIFIED_FIXED) via REST API v3."""
        if not self.is_live_configured():
            return False
        import base64

        base_url = os.getenv("JIRA_BASE_URL", "").rstrip("/")
        email = os.getenv("JIRA_EMAIL", "")
        token = os.getenv("JIRA_API_TOKEN", "")
        auth_b64 = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")

        resp = await client.request(
            "POST",
            f"{base_url}/rest/api/3/issue/{issue_key}/transitions",
            headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "application/json"},
            json={"transition": {"id": transition_id}},
            run_id=run_id,
            agent_name="retest",
            rule_id="REPORT-JIRA-TRANSITION",
        )
        return 200 <= resp.status_code < 300


class WebhookAdapter:
    """Posts raw ticket JSON to a webhook through SafeHttpClient."""

    def build_payload(self, ticket: dict[str, Any]) -> dict[str, Any]:
        return dict(ticket)

    async def deliver(
        self,
        client: Any,
        url: str | None,
        ticket: dict[str, Any],
        *,
        run_id: str = "reporter",
    ) -> bool:
        if client is None or not url:
            raise ValueError("WebhookAdapter.deliver requires a SafeHttpClient and URL")
        resp = await client.request(
            "POST",
            url,
            json=self.build_payload(ticket),
            run_id=run_id,
            agent_name="reporter",
            rule_id="REPORT-WEBHOOK",
        )
        return 200 <= resp.status_code < 300
