"""Multi-role Playwright crawler with ScopeGuard route interception and XHR capture."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from playwright.async_api import Page, Request, Response, Route, async_playwright

from agent.app.graph.models import EndpointNode, FlowEdge, make_endpoint_id, parameterize_path
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.audit import AuditLogger
from agent.app.safety.scope import ScopeGuard, ScopeViolationError
from agent.app.safety.vault import CredentialVault

from .js_parser import JSBundleParser

_STATIC_EXTS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")


@dataclass
class ObservedRequest:
    """Single XHR/Fetch request-response pair captured during browser crawl."""

    role_label: str
    method: str
    url: str
    path_template: str
    status: int
    req_body: dict[str, Any] = field(default_factory=dict)
    query_keys: list[str] = field(default_factory=list)
    resp_body: Any = None


def _infer_param_types(payload: dict[str, Any]) -> dict[str, str]:
    inferred: dict[str, str] = {}
    for k, v in payload.items():
        if isinstance(v, bool):
            inferred[str(k)] = "boolean"
        elif isinstance(v, int):
            inferred[str(k)] = "integer"
        elif isinstance(v, float):
            inferred[str(k)] = "number"
        else:
            inferred[str(k)] = "string"
    return inferred


def _is_api_request(req: Request) -> bool:
    if req.resource_type in {"xhr", "fetch"}:
        return True
    parsed = urlparse(req.url)
    path_lower = parsed.path.lower()
    if path_lower.endswith(_STATIC_EXTS) or path_lower == "/":
        return False
    return True


class PlaywrightCrawler:
    """Launches headless Chromium, enforces ScopeGuard, and maps multi-role flows."""

    def __init__(
        self,
        *,
        scope_guard: ScopeGuard | None = None,
        audit_logger: AuditLogger | None = None,
        vault: CredentialVault | None = None,
    ) -> None:
        self.scope_guard = scope_guard or ScopeGuard.from_env()
        self.audit_logger = audit_logger or AuditLogger()
        self.vault = vault or CredentialVault.from_env()
        self._parser = JSBundleParser()

    async def _attach_scope_guard(self, page: Page, *, run_id: str) -> list[str]:
        blocked_urls: list[str] = []

        async def _handle_route(route: Route) -> None:
            url = route.request.url
            try:
                self.scope_guard.validate(url)
                await route.continue_()
            except ScopeViolationError as exc:
                blocked_urls.append(url)
                self.audit_logger.log(
                    run_id=run_id,
                    agent_name="playwright_crawler",
                    rule_id="PW-SCOPE-GUARD",
                    method=route.request.method,
                    url=url,
                    decision="BLOCKED_SCOPE",
                    reason=str(exc),
                )
                await route.abort()

        await page.route("**/*", _handle_route)
        return blocked_urls

    async def _click_and_wait_output(self, page: Page, selector: str, timeout_ms: int = 3000) -> None:
        locator = page.locator(selector)
        if await locator.count() == 0:
            return
        prev_text = ""
        output_loc = page.locator("#output")
        if await output_loc.count() > 0:
            prev_text = await output_loc.inner_text()
        await locator.first.click()
        if await output_loc.count() > 0:
            try:
                await page.wait_for_function(
                    "(prev) => { const el = document.getElementById('output'); return el && el.textContent !== prev; }",
                    arg=prev_text,
                    timeout=timeout_ms,
                )
            except Exception:
                await page.wait_for_timeout(150)
        else:
            await page.wait_for_timeout(150)

    async def _exercise_role_flows(
        self,
        page: Page,
        target_url: str,
        token_handle: str,
    ) -> None:
        creds = self.vault.get_login_credentials(token_handle)
        await page.goto(target_url, wait_until="domcontentloaded")

        # Login via VoyageMock or generic login form
        email_input = page.locator("#email, input[type='email'], input[name='email']")
        pass_input = page.locator("#password, input[type='password'], input[name='password']")
        if await email_input.count() > 0 and await pass_input.count() > 0:
            await email_input.first.fill(creds["email"])
            await pass_input.first.fill(creds["password"])
            await self._click_and_wait_output(page, "#btn-login, button[type='submit']")

        # Exercise VoyageMock deterministic UI flow
        await self._click_and_wait_output(page, "#btn-search")
        await self._click_and_wait_output(page, "#btn-book")
        await self._click_and_wait_output(page, "#btn-pay")
        await self._click_and_wait_output(page, "#btn-refund")

    async def crawl(
        self,
        target_url: str,
        *,
        store: KnowledgeGraphStore | None = None,
        token_handles: list[str] | None = None,
        run_id: str = "recon",
    ) -> dict[str, Any]:
        """Crawl target_url sequentially across roles and persist endpoints + flows."""
        self.scope_guard.validate(target_url)

        handles = token_handles or [
            p.handle
            for p in self.vault.list_handles()
            if p.handle in {"tok_agency_a_sub_agent", "tok_agency_a_admin", "tok_agency_b_agent"}
        ]
        if not handles:
            handles = [p.handle for p in self.vault.list_handles()]

        observations: list[ObservedRequest] = []
        blocked_urls: list[str] = []
        flows_by_role: dict[str, list[str]] = {}

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                for handle in handles:
                    profile = self.vault.get_profile(handle)
                    role_label = f"{profile.agency_id}:{profile.role}"
                    context = await browser.new_context()
                    page = await context.new_page()
                    role_blocked = await self._attach_scope_guard(page, run_id=run_id)
                    role_sequence: list[str] = []

                    async def _on_response(resp: Response, _role: str = role_label, _seq: list[str] = role_sequence) -> None:
                        req = resp.request
                        if not _is_api_request(req):
                            return
                        parsed = urlparse(req.url)
                        path_tpl = parameterize_path(parsed.path)
                        ep_id = make_endpoint_id(req.method, path_tpl)
                        _seq.append(ep_id)

                        req_body: dict[str, Any] = {}
                        if req.post_data:
                            try:
                                loaded = json.loads(req.post_data)
                                if isinstance(loaded, dict):
                                    req_body = loaded
                            except Exception:
                                pass

                        resp_body: Any = None
                        try:
                            resp_body = await resp.json()
                        except Exception:
                            pass

                        query_keys = sorted(parse_qs(parsed.query).keys())
                        observations.append(
                            ObservedRequest(
                                role_label=_role,
                                method=req.method.upper(),
                                url=req.url,
                                path_template=path_tpl,
                                status=resp.status,
                                req_body=req_body,
                                query_keys=query_keys,
                                resp_body=resp_body,
                            )
                        )

                    page.on("response", _on_response)
                    await self._exercise_role_flows(page, target_url, handle)
                    await page.wait_for_timeout(150)
                    blocked_urls.extend(role_blocked)
                    flows_by_role[role_label] = role_sequence
                    await context.close()
            finally:
                await browser.close()

        discovered_nodes: dict[str, EndpointNode] = {}
        for obs in observations:
            ep_id = make_endpoint_id(obs.method, obs.path_template)
            domain, data_classes, auth_expected, owner_team = self._parser.classify_route(
                obs.path_template
            )
            params: dict[str, Any] = {}
            if obs.query_keys:
                params["query"] = {k: "string" for k in obs.query_keys}
            if obs.req_body:
                params["body"] = _infer_param_types(obs.req_body)

            node = EndpointNode(
                id=ep_id,
                method=obs.method,
                path_template=obs.path_template,
                params=params,
                roles_allowed=[obs.role_label] if obs.status < 400 else [],
                business_domain=domain,
                data_classes=data_classes,
                owner_team=owner_team,
                unauth_reachable=not auth_expected,
                discovered_via="playwright",
            )
            if store is not None:
                node = store.upsert_endpoint(node)
            discovered_nodes[ep_id] = node

        flow_edges: list[FlowEdge] = []
        if flows_by_role:
            # Use the longest observed sequence to record the canonical booking_payment_refund flow
            longest_seq = max(flows_by_role.values(), key=len)
            deduped_seq: list[str] = []
            for ep_id in longest_seq:
                if not deduped_seq or deduped_seq[-1] != ep_id:
                    deduped_seq.append(ep_id)

            for idx in range(len(deduped_seq) - 1):
                edge = FlowEdge(
                    flow_name="booking_payment_refund",
                    step_order=idx + 1,
                    from_endpoint_id=deduped_seq[idx],
                    to_endpoint_id=deduped_seq[idx + 1],
                    invariants={"sequential": True},
                )
                if store is not None:
                    edge = store.add_flow_edge(edge)
                flow_edges.append(edge)

        return {
            "observations_count": len(observations),
            "endpoints": list(discovered_nodes.values()),
            "flow_edges": flow_edges,
            "blocked_urls": blocked_urls,
        }


def export_har(observations: list[ObservedRequest], output_path: str | Any) -> str:
    """Export captured ObservedRequest records to a HAR 1.2 JSON file."""
    from pathlib import Path

    entries = []
    for obs in observations:
        entries.append(
            {
                "request": {
                    "method": obs.method.upper(),
                    "url": obs.url,
                    "queryString": [{"name": k, "value": ""} for k in obs.query_keys],
                    "postData": {"text": json.dumps(obs.req_body)} if obs.req_body else {},
                },
                "response": {
                    "status": obs.status,
                    "content": {
                        "text": json.dumps(obs.resp_body) if obs.resp_body is not None else "",
                    },
                },
            }
        )
    har_doc = {"log": {"version": "1.2", "creator": {"name": "Voyshield", "version": "1.0"}, "entries": entries}}
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(har_doc, indent=2), encoding="utf-8")
    return str(out)


def ingest_har(
    har_path: str | Any,
    store: KnowledgeGraphStore,
    *,
    scope_guard: ScopeGuard | None = None,
    flow_name: str = "har_replay",
) -> dict[str, Any]:
    """Ingest a HAR 1.2 file into KnowledgeGraphStore as EndpointNodes and FlowEdges."""
    from pathlib import Path

    data = json.loads(Path(har_path).read_text(encoding="utf-8"))
    entries = (data.get("log") or {}).get("entries") or []
    endpoints: dict[str, EndpointNode] = {}
    seq: list[str] = []
    blocked: list[str] = []

    for entry in entries:
        req = entry.get("request") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        if not url:
            continue
        if scope_guard is not None:
            try:
                scope_guard.validate(url)
            except ScopeViolationError:
                blocked.append(url)
                continue
        parsed = urlparse(url)
        path_template = parameterize_path(parsed.path or "/")
        ep_id = make_endpoint_id(method, path_template)
        if ep_id not in endpoints:
            node = EndpointNode(
                id=ep_id,
                method=method,
                path_template=path_template,
                discovered_by=["har_ingest"],
            )
            store.upsert_endpoint(node)
            endpoints[ep_id] = node
        if not seq or seq[-1] != ep_id:
            seq.append(ep_id)

    edges: list[FlowEdge] = []
    for idx in range(len(seq) - 1):
        edge = store.add_flow_edge(
            FlowEdge(
                flow_name=flow_name,
                step_order=idx + 1,
                from_endpoint_id=seq[idx],
                to_endpoint_id=seq[idx + 1],
                invariants={"source": "har"},
            )
        )
        edges.append(edge)

    return {"endpoints": list(endpoints.values()), "flow_edges": edges, "blocked_urls": blocked}
