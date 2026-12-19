import { useMemo, useState } from "react";
import { InventoryBadge, Panel } from "./Badges";
import { openApiUrl } from "../api";
import type { EndpointNode, GraphResponse, InventoryResponse } from "../types";

type Filter = "ALL" | "ACTIVE" | "ZOMBIE" | "SHADOW";

function pathOf(endpointId: string): string {
  const idx = endpointId.indexOf(":");
  return idx >= 0 ? endpointId.slice(idx + 1) : endpointId;
}

export default function Inventory({
  graph,
  inventory,
}: {
  graph: GraphResponse | null;
  inventory: InventoryResponse | null;
}) {
  const [filter, setFilter] = useState<Filter>("ALL");
  const [search, setSearch] = useState("");

  const endpoints = useMemo(() => {
    const list = inventory?.endpoints ?? graph?.endpoints ?? [];
    const needle = search.trim().toLowerCase();
    return list
      .filter((ep) => filter === "ALL" || ep.inventory_status === filter)
      .filter(
        (ep) =>
          !needle ||
          ep.path_template.toLowerCase().includes(needle) ||
          ep.owner_team.toLowerCase().includes(needle) ||
          ep.business_domain.toLowerCase().includes(needle) ||
          ep.method.toLowerCase().includes(needle),
      )
      .sort((a, b) => a.path_template.localeCompare(b.path_template));
  }, [graph, inventory, filter, search]);

  const flows = useMemo(() => {
    const edges = graph?.flow_edges ?? [];
    const byFlow = new Map<string, typeof edges>();
    for (const edge of edges) {
      const list = byFlow.get(edge.flow_name) ?? [];
      list.push(edge);
      byFlow.set(edge.flow_name, list);
    }
    return Array.from(byFlow.entries()).map(([name, list]) => ({
      name,
      edges: [...list].sort((a, b) => a.step_order - b.step_order),
    }));
  }, [graph]);

  const counts = inventory?.counts ?? {};
  const filters: Filter[] = ["ALL", "ACTIVE", "ZOMBIE", "SHADOW"];

  return (
    <div className="space-y-6">
      <Panel
        title="Business Flow Map"
        subtitle="Watched multi-step travel flows from the Knowledge Graph"
      >
        {flows.length === 0 ? (
          <p className="text-sm text-[#606060]">
            No flow edges yet. Run a baseline scan with recon enabled.
          </p>
        ) : (
          <div className="space-y-4">
            {flows.map((flow) => (
              <div key={flow.name}>
                <p className="mb-2 text-xs font-medium uppercase tracking-[0.08em] text-[#606060]">
                  {flow.name}
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  {flow.edges.map((edge, idx) => (
                    <span
                      key={`${flow.name}-${edge.id ?? idx}`}
                      className="flex items-center gap-2"
                    >
                      <span className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-2.5 py-1.5 font-mono text-[11px] text-[#201f20]">
                        {pathOf(edge.to_endpoint_id)}
                      </span>
                      {idx < flow.edges.length - 1 && (
                        <span className="text-[#606060]">→</span>
                      )}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-[#e0e0df] pt-4">
          <a
            href={openApiUrl("json")}
            target="_blank"
            rel="noreferrer"
            className="rounded-full bg-[#2e5bff] px-4 py-1.5 text-xs font-medium text-[#fcfcfd] transition hover:bg-[#234be0]"
          >
            Download OpenAPI 3.0 JSON
          </a>
          <a
            href={openApiUrl("yaml")}
            target="_blank"
            rel="noreferrer"
            className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-1.5 text-xs font-medium text-[#201f20] transition hover:bg-[#f7f6f6]"
          >
            Download OpenAPI YAML
          </a>
          <span className="ml-auto text-xs text-[#606060]">
            {graph?.node_count ?? 0} endpoints · {graph?.edge_count ?? 0} flow edges
          </span>
        </div>
      </Panel>

      <Panel
        title="API Inventory"
        subtitle="ACTIVE / ZOMBIE / SHADOW classification from 90-day gateway logs"
        action={
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter path, owner, domain…"
            className="w-60 rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-1.5 text-xs text-[#201f20] outline-none placeholder:text-[#606060] focus:border-[#2e5bff]"
          />
        }
      >
        <div className="mb-4 flex flex-wrap gap-2">
          {filters.map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition ${
                filter === key
                  ? "border-[#2e5bff] bg-[#2e5bff] text-[#fcfcfd]"
                  : "border-[#e0e0df] bg-[#ffffff] text-[#494949] hover:bg-[#f7f6f6]"
              }`}
            >
              {key}
              {key !== "ALL" && (
                <span className={`ml-1.5 ${filter === key ? "text-[#fcfcfd]/80" : "text-[#606060]"}`}>
                  {counts[key] ?? 0}
                </span>
              )}
            </button>
          ))}
        </div>
        {endpoints.length === 0 ? (
          <p className="text-sm text-[#606060]">No endpoints match this view.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-xs">
              <thead className="text-[11px] uppercase tracking-wider text-[#606060]">
                <tr className="border-b border-[#e0e0df]">
                  <th className="pb-2.5 pr-4 font-medium">Method</th>
                  <th className="pb-2.5 pr-4 font-medium">Path</th>
                  <th className="pb-2.5 pr-4 font-medium">Status</th>
                  <th className="pb-2.5 pr-4 font-medium">Domain</th>
                  <th className="pb-2.5 pr-4 font-medium">Owner</th>
                  <th className="pb-2.5 pr-4 font-medium">Last seen</th>
                  <th className="pb-2.5 pr-4 font-medium">Unauth</th>
                  <th className="pb-2.5 pr-4 font-medium">Data classes</th>
                  <th className="pb-2.5 font-medium">Recommended action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e0e0df]">
                {endpoints.map((ep: EndpointNode) => (
                  <tr key={ep.id} className="align-top text-[#494949]">
                    <td className="py-2.5 pr-4">
                      <span className="rounded bg-[#f7f6f6] border border-[#e0e0df] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#201f20]">
                        {ep.method}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-[#201f20]">
                      {ep.path_template}
                    </td>
                    <td className="py-2.5 pr-4">
                      <InventoryBadge status={ep.inventory_status} />
                    </td>
                    <td className="py-2.5 pr-4">{ep.business_domain}</td>
                    <td className="py-2.5 pr-4">{ep.owner_team}</td>
                    <td className="py-2.5 pr-4 tabular-nums text-[#606060]">
                      {ep.last_seen_traffic ?? "—"}
                    </td>
                    <td className="py-2.5 pr-4">
                      {ep.unauth_reachable ? (
                        <span className="font-medium text-[#991b1b]">yes</span>
                      ) : (
                        <span className="text-[#606060]">no</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {ep.data_classes.length === 0 ? (
                          <span className="text-[#606060]">—</span>
                        ) : (
                          ep.data_classes.map((dc) => (
                            <span
                              key={dc}
                              className="rounded border border-[#e0e0df] bg-[#f7f6f6] px-1.5 py-0.5 text-[10px] text-[#494949]"
                            >
                              {dc}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 text-[#494949]">
                      {ep.recommended_action ? (
                        <span className="rounded border border-[#e0e0df] bg-[#f7f6f6] px-2 py-0.5 font-mono text-[10px] text-[#201f20]">
                          {ep.recommended_action}
                        </span>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
