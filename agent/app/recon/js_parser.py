"""Static JS bundle parser and endpoint classifier for Voyshield Recon."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from agent.app.graph.models import EndpointNode, make_endpoint_id, parameterize_path
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.planners.llm_client import LLMGateway
from agent.app.safety.http_client import SafeHttpClient

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_ROUTE_RE = re.compile(
    r"""(?P<quote>["'`])(/(?:v\d+|api|internal|partner|admin)/[a-zA-Z0-9_/${}.:-]+)(?P=quote)"""
)
_TEMPLATE_VAR_RE = re.compile(r"\$\{[^}]+\}")
_API_CALL_RE = re.compile(
    r"""apiCall\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["'`]([^"'`]+)["'`](?:\s*,\s*(\{[^}]*\}))?""",
    re.IGNORECASE | re.DOTALL,
)
_FETCH_RE = re.compile(
    r"""fetch\(\s*["'`]([^"'`]+)["'`]\s*(?:,\s*\{([^}]*)\})?""",
    re.IGNORECASE | re.DOTALL,
)
_METHOD_IN_OBJ_RE = re.compile(r"""method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']""", re.IGNORECASE)
_OBJ_KEY_RE = re.compile(r"""([a-zA-Z_][a-zA-Z0-9_]*)\s*:""")


@dataclass
class ParsedRoute:
    """Intermediate representation of a route extracted from a JS bundle."""

    method: str
    raw_path: str
    path_template: str
    body_keys: list[str] = field(default_factory=list)
    query_keys: list[str] = field(default_factory=list)


def _normalize_template_vars(raw_path: str) -> str:
    """Convert JS template literals like /v3/bookings/${id}/confirm -> /v3/bookings/{id}/confirm."""
    replaced = _TEMPLATE_VAR_RE.sub("{id}", raw_path)
    path_only = replaced.split("?", 1)[0].split("#", 1)[0]
    return parameterize_path(path_only)


def _extract_query_keys(raw_path: str) -> list[str]:
    if "?" not in raw_path:
        return []
    query_str = raw_path.split("?", 1)[1].split("#", 1)[0]
    keys: list[str] = []
    for part in query_str.split("&"):
        key = part.split("=", 1)[0].strip()
        if key and "${" not in key:
            keys.append(key)
    return keys


class JSBundleParser:
    """Extracts API routes, HTTP verbs, and payload keys from JS bundles."""

    def __init__(self, *, llm_gateway: LLMGateway | None = None) -> None:
        self.llm_gateway = llm_gateway or LLMGateway()
        self._classification_cache: dict[str, tuple[str, list[str], bool, str]] = {}

    def classify_routes_with_llm(
        self, parsed_routes: list[ParsedRoute]
    ) -> dict[str, tuple[str, list[str], bool, str]]:
        """Batch-classify routes using Tier 1 LLM, caching by path_template."""
        results: dict[str, tuple[str, list[str], bool, str]] = {}
        missing: list[dict[str, Any]] = []
        for route in parsed_routes:
            if route.path_template in self._classification_cache:
                results[route.path_template] = self._classification_cache[route.path_template]
            elif route.path_template not in results:
                results[route.path_template] = self.classify_route(route.path_template)
                missing.append(
                    {
                        "method": route.method,
                        "path_template": route.path_template,
                        "query_keys": route.query_keys,
                        "body_keys": route.body_keys,
                    }
                )

        if not missing or not self.llm_gateway.has_budget:
            return results

        prompt = (
            "You are the Voyshield JS/JSON Bundle Classifier Agent (Tier 1). "
            "For each API route below, return ONLY a JSON array of objects with keys: "
            "path_template, business_domain (auth|payment|refund|booking|admin|supplier|search|debug|general), "
            "data_classes (array from PII, PASSPORT, CARD, MONEY, FARE, TOKEN, ADMIN), "
            "auth_expected (boolean), owner_team (string).\nRoutes:\n"
            + json.dumps(missing[:40], separators=(",", ":"))
        )
        parsed = self.llm_gateway.generate_json(prompt, tier=1)
        if not isinstance(parsed, list):
            return results

        for item in parsed:
            if not isinstance(item, dict):
                continue
            path_tpl = str(item.get("path_template") or "").strip()
            if not path_tpl:
                continue
            fallback = self.classify_route(path_tpl)
            domain = str(item.get("business_domain") or fallback[0]).lower()
            raw_classes = item.get("data_classes")
            data_classes = (
                sorted({str(c).upper() for c in raw_classes if str(c).strip()})
                if isinstance(raw_classes, list)
                else fallback[1]
            )
            auth_expected = (
                bool(item["auth_expected"])
                if isinstance(item.get("auth_expected"), bool)
                else fallback[2]
            )
            owner_team = str(item.get("owner_team") or fallback[3])
            classified = (domain, data_classes, auth_expected, owner_team)
            self._classification_cache[path_tpl] = classified
            results[path_tpl] = classified
        return results

    @staticmethod
    def classify_route(path_template: str) -> tuple[str, list[str], bool, str]:
        """Classify (business_domain, data_classes, auth_expected, owner_team).

        Uses deterministic keyword rules (and serves as offline/unkeyed fallback
        when Tier 1 LLM classification is unavailable).
        """
        lower = path_template.lower()
        data_classes: list[str] = []
        auth_expected = True
        business_domain = "general"
        owner_team = "platform"

        if "/auth" in lower or "/login" in lower:
            business_domain = "auth"
            data_classes.append("TOKEN")
            auth_expected = False
            owner_team = "identity"
        elif any(tok in lower for tok in ("/refund", "/cancel")):
            business_domain = "refund"
            data_classes.extend(["MONEY", "FARE"])
            owner_team = "payments"
        elif any(tok in lower for tok in ("/pay", "/payment", "/coupon", "/fare")):
            business_domain = "payment"
            data_classes.extend(["MONEY", "FARE"])
            owner_team = "payments"
        elif any(tok in lower for tok in ("/admin", "/promote", "/override")):
            business_domain = "admin"
            data_classes.append("ADMIN")
            owner_team = "platform"
        elif "/supplier" in lower:
            business_domain = "supplier"
            data_classes.append("PII")
            owner_team = "integrations"
        elif any(tok in lower for tok in ("/booking", "/hold", "/quote", "/invoice")):
            business_domain = "booking"
            data_classes.extend(["PII", "FARE"])
            owner_team = "bookings"
        elif "/search" in lower:
            business_domain = "search"
            owner_team = "search"
        elif any(tok in lower for tok in ("/debug", "/internal")):
            business_domain = "debug"
            data_classes.append("PII")
            owner_team = "platform"

        if any(tok in lower for tok in ("/passport", "/traveller", "/profile")):
            if "PII" not in data_classes:
                data_classes.append("PII")
            if "/passport" in lower or "/profile" in lower:
                data_classes.append("PASSPORT")
            if business_domain == "general":
                business_domain = "auth"
                owner_team = "identity"

        return business_domain, sorted(set(data_classes)), auth_expected, owner_team

    def parse_js_content(self, js_text: str) -> list[ParsedRoute]:
        """Extract routes, HTTP methods, query keys, and body keys from JS source."""
        by_key: dict[tuple[str, str], ParsedRoute] = {}

        # 1. Explicit apiCall("METHOD", "/path", { ... })
        for match in _API_CALL_RE.finditer(js_text):
            method = match.group(1).upper()
            raw_path = match.group(2)
            obj_literal = match.group(3) or ""
            path_tpl = _normalize_template_vars(raw_path)
            query_keys = _extract_query_keys(raw_path)
            body_keys = _OBJ_KEY_RE.findall(obj_literal) if obj_literal else []
            key = (method, path_tpl)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = ParsedRoute(
                    method=method,
                    raw_path=raw_path,
                    path_template=path_tpl,
                    body_keys=sorted(set(body_keys)),
                    query_keys=sorted(set(query_keys)),
                )
            else:
                existing.body_keys = sorted(set(existing.body_keys) | set(body_keys))
                existing.query_keys = sorted(set(existing.query_keys) | set(query_keys))

        # 2. Explicit fetch("/path", { method: "POST", ... })
        for match in _FETCH_RE.finditer(js_text):
            raw_path = match.group(1)
            if not raw_path.startswith("/") or "${API_BASE}" in raw_path:
                # Handle `${API_BASE}/v3/...` if present
                if "${API_BASE}" in raw_path:
                    raw_path = raw_path.replace("${API_BASE}", "")
                else:
                    continue
            opts = match.group(2) or ""
            m_match = _METHOD_IN_OBJ_RE.search(opts)
            method = m_match.group(1).upper() if m_match else "GET"
            path_tpl = _normalize_template_vars(raw_path)
            key = (method, path_tpl)
            if key not in by_key:
                by_key[key] = ParsedRoute(
                    method=method,
                    raw_path=raw_path,
                    path_template=path_tpl,
                    query_keys=_extract_query_keys(raw_path),
                )

        # 3. Any remaining route string literals (e.g., HIDDEN_ROUTES, const COUPON_ROUTE)
        known_paths = {tpl for (_, tpl) in by_key}
        for match in _ROUTE_RE.finditer(js_text):
            raw_path = match.group(2)
            path_tpl = _normalize_template_vars(raw_path)
            if path_tpl in known_paths:
                continue
            # Heuristic: action routes like /promote, /redeem, /preview default to POST
            lower = path_tpl.lower()
            method = (
                "POST"
                if any(
                    tok in lower
                    for tok in ("/promote", "/redeem", "/preview", "/cancel", "/refund", "/confirm")
                )
                else "GET"
            )
            by_key[(method, path_tpl)] = ParsedRoute(
                method=method,
                raw_path=raw_path,
                path_template=path_tpl,
                query_keys=_extract_query_keys(raw_path),
            )
            known_paths.add(path_tpl)

        return list(by_key.values())

    def to_endpoint_nodes(self, parsed_routes: list[ParsedRoute]) -> list[EndpointNode]:
        """Convert ParsedRoute items into classified EndpointNode models."""
        classifications = self.classify_routes_with_llm(parsed_routes)
        nodes: list[EndpointNode] = []
        for route in parsed_routes:
            domain, data_classes, auth_expected, owner_team = classifications.get(
                route.path_template, self.classify_route(route.path_template)
            )
            params: dict[str, Any] = {}
            if route.query_keys:
                params["query"] = {k: "string" for k in route.query_keys}
            if route.body_keys:
                params["body"] = {k: "string" for k in route.body_keys}
            nodes.append(
                EndpointNode(
                    id=make_endpoint_id(route.method, route.path_template),
                    method=route.method,
                    path_template=route.path_template,
                    params=params,
                    business_domain=domain,
                    data_classes=data_classes,
                    owner_team=owner_team,
                    unauth_reachable=not auth_expected,
                    discovered_via="js_bundle",
                )
            )
        return nodes

    async def discover_from_target(
        self,
        client: SafeHttpClient,
        target_url: str,
        *,
        store: KnowledgeGraphStore | None = None,
        run_id: str = "recon",
    ) -> tuple[str, list[str], list[EndpointNode]]:
        """Fetch target HTML and <script src> bundles via SafeHttpClient and parse endpoints."""
        html_resp = await client.request(
            "GET",
            target_url,
            run_id=run_id,
            agent_name="js_parser",
            rule_id="RECON-HTML-FETCH",
        )
        html_text = html_resp.text
        script_srcs = _SCRIPT_SRC_RE.findall(html_text)
        bundle_urls = [urljoin(target_url.rstrip("/") + "/", src) for src in script_srcs]

        hasher = hashlib.sha256()
        all_parsed: list[ParsedRoute] = []
        for bundle_url in bundle_urls:
            js_resp = await client.request(
                "GET",
                bundle_url,
                run_id=run_id,
                agent_name="js_parser",
                rule_id="RECON-JS-FETCH",
            )
            js_text = js_resp.text
            hasher.update(js_text.encode("utf-8"))
            all_parsed.extend(self.parse_js_content(js_text))

        bundle_hash = hasher.hexdigest()[:12]
        nodes = self.to_endpoint_nodes(all_parsed)
        if store is not None:
            nodes = [store.upsert_endpoint(node) for node in nodes]
        return bundle_hash, bundle_urls, nodes
