"""OpenAPI 3.0.3 JSON/YAML exporter from Knowledge Graph EndpointNodes."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from .models import EndpointNode
from .store import KnowledgeGraphStore

_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")


def _infer_schema(value_hint: Any) -> dict[str, Any]:
    if isinstance(value_hint, dict) and "type" in value_hint:
        return dict(value_hint)
    if isinstance(value_hint, bool):
        return {"type": "boolean"}
    if isinstance(value_hint, int):
        return {"type": "integer"}
    if isinstance(value_hint, float):
        return {"type": "number"}
    if isinstance(value_hint, list):
        return {"type": "array", "items": {"type": "string"}}
    if isinstance(value_hint, str):
        lowered = value_hint.lower()
        if lowered in {"int", "integer"}:
            return {"type": "integer"}
        if lowered in {"float", "number"}:
            return {"type": "number"}
        if lowered in {"bool", "boolean"}:
            return {"type": "boolean"}
    return {"type": "string"}


def _operation_id(method: str, path_template: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", path_template.strip("/")) or "root"
    return f"{method.lower()}_{slug}".strip("_")


def build_openapi_spec(
    source: KnowledgeGraphStore | list[EndpointNode],
    *,
    title: str = "Voyshield Discovered Target API",
    version: str = "1.0.0",
    server_url: str = "http://localhost:8001",
) -> dict[str, Any]:
    """Generate an OpenAPI 3.0.3 dictionary from discovered EndpointNodes."""
    endpoints = source.list_endpoints() if isinstance(source, KnowledgeGraphStore) else list(source)

    paths: dict[str, dict[str, Any]] = {}
    for ep in endpoints:
        path_item = paths.setdefault(ep.path_template, {})
        method_lower = ep.method.lower()

        parameters: list[dict[str, Any]] = []
        path_param_hints = ep.params.get("path", {}) if isinstance(ep.params, dict) else {}
        for param_name in _PATH_PARAM_RE.findall(ep.path_template):
            hint = path_param_hints.get(param_name, "string") if isinstance(path_param_hints, dict) else "string"
            parameters.append(
                {
                    "name": param_name,
                    "in": "path",
                    "required": True,
                    "schema": _infer_schema(hint),
                }
            )

        query_params = ep.params.get("query", {}) if isinstance(ep.params, dict) else {}
        if isinstance(query_params, dict):
            for q_name, q_hint in sorted(query_params.items()):
                parameters.append(
                    {
                        "name": str(q_name),
                        "in": "query",
                        "required": False,
                        "schema": _infer_schema(q_hint),
                    }
                )

        operation: dict[str, Any] = {
            "operationId": _operation_id(ep.method, ep.path_template),
            "summary": f"{ep.method} {ep.path_template}",
            "tags": [ep.business_domain or "general"],
            "responses": {
                "200": {"description": "Successful response"},
                "401": {"description": "Unauthorized"},
                "403": {"description": "Forbidden"},
            },
            "x-inventory-status": ep.inventory_status,
            "x-owner-team": ep.owner_team,
            "x-business-domain": ep.business_domain,
            "x-data-classes": list(ep.data_classes),
        }

        if parameters:
            operation["parameters"] = parameters

        body_params = ep.params.get("body", {}) if isinstance(ep.params, dict) else {}
        if method_lower in {"post", "put", "patch"} and isinstance(body_params, dict) and body_params:
            operation["requestBody"] = {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                str(k): _infer_schema(v) for k, v in sorted(body_params.items())
                            },
                        }
                    }
                },
            }

        if not ep.unauth_reachable and "/auth/login" not in ep.path_template:
            operation["security"] = [{"bearerAuth": []}]

        path_item[method_lower] = operation

    return {
        "openapi": "3.0.3",
        "info": {
            "title": title,
            "version": version,
            "description": "Auto-generated OpenAPI 3.0.3 specification from Voyshield Knowledge Graph.",
        },
        "servers": [{"url": server_url}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            }
        },
        "paths": paths,
    }


def export_openapi_json(
    source: KnowledgeGraphStore | list[EndpointNode],
    **kwargs: Any,
) -> str:
    """Serialize discovered endpoints as formatted OpenAPI 3.0.3 JSON."""
    spec = build_openapi_spec(source, **kwargs)
    return json.dumps(spec, indent=2)


def export_openapi_yaml(
    source: KnowledgeGraphStore | list[EndpointNode],
    **kwargs: Any,
) -> str:
    """Serialize discovered endpoints as OpenAPI 3.0.3 YAML."""
    spec = build_openapi_spec(source, **kwargs)
    return yaml.safe_dump(spec, sort_keys=False)
