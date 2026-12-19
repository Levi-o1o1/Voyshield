import { useMemo, useState } from "react";
import {
  Panel,
  SeverityBadge,
  StatusBadge,
  formatTime,
} from "./Badges";
import type { Finding, Ticket } from "../types";

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function proofCurl(finding: Finding, ticket?: Ticket): string {
  return ticket?.curl || String(finding.proof?.curl_command ?? "");
}

export default function Findings({
  findings,
  tickets,
  busy,
  onRetest,
}: {
  findings: Finding[];
  tickets: Ticket[];
  busy: string | null;
  onRetest: (findingId: string) => void;
}) {
  const [statusFilter, setStatusFilter] = useState<"ALL" | "OPEN" | "VERIFIED_FIXED">(
    "ALL",
  );
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [copied, setCopied] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  const ticketById = useMemo(
    () => new Map(tickets.map((ticket) => [ticket.finding_id, ticket])),
    [tickets],
  );

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return findings
      .filter((f) => statusFilter === "ALL" || f.status === statusFilter)
      .filter((f) => severityFilter === "ALL" || f.severity === severityFilter)
      .filter(
        (f) =>
          !needle ||
          f.title.toLowerCase().includes(needle) ||
          f.vuln_class.toLowerCase().includes(needle) ||
          f.endpoint_id.toLowerCase().includes(needle) ||
          f.owner_team.toLowerCase().includes(needle),
      )
      .sort((a, b) => {
        const rank =
          (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
        if (rank !== 0) return rank;
        return b.business_impact_score - a.business_impact_score;
      });
  }, [findings, statusFilter, severityFilter, search]);

  const copy = async (findingId: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(findingId);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setCopied(null);
    }
  };

  return (
    <Panel
      title="Verified Findings & PoC Replay"
      subtitle="Severity-ranked, replay-verified findings with copyable curl PoC"
      action={
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search findings…"
            className="w-48 rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-1.5 text-xs text-[#201f20] outline-none placeholder:text-[#606060] focus:border-[#2e5bff]"
          />
          <select
            value={statusFilter}
            onChange={(e) =>
              setStatusFilter(
                e.target.value as "ALL" | "OPEN" | "VERIFIED_FIXED",
              )
            }
            className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-3 py-1.5 text-xs text-[#201f20] outline-none focus:border-[#2e5bff]"
          >
            <option value="ALL">All statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="VERIFIED_FIXED">VERIFIED_FIXED</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-3 py-1.5 text-xs text-[#201f20] outline-none focus:border-[#2e5bff]"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      }
    >
      {visible.length === 0 ? (
        <p className="text-sm text-[#606060]">
          No verified findings yet. Approve a pending action or run a scan.
        </p>
      ) : (
        <div className="space-y-4">
          {visible.map((finding) => {
            const ticket = ticketById.get(finding.finding_id);
            const curl = proofCurl(finding, ticket);
            const isExpanded = expanded === finding.finding_id;
            return (
              <article
                key={finding.finding_id}
                className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6]"
              >
                <div className="flex flex-col gap-3 p-4 lg:flex-row lg:items-start lg:justify-between">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <StatusBadge status={finding.status} />
                      <span className="rounded border border-[#e0e0df] bg-[#ffffff] px-2 py-0.5 font-mono text-[10px] text-[#494949]">
                        {finding.vuln_class}
                      </span>
                      <span className="rounded-full bg-[#2e5bff]/10 px-2.5 py-0.5 text-[10px] font-medium text-[#2e5bff]">
                        business impact {finding.business_impact_score.toFixed(1)}/10
                      </span>
                    </div>
                    <h3 className="mt-2.5 text-sm font-medium text-[#201f20]">
                      {finding.title}
                    </h3>
                    <p className="mt-1 font-mono text-[11px] text-[#2e5bff]">
                      {finding.method.toUpperCase()} {finding.endpoint_id}
                    </p>
                    <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-[#494949]">
                      <span>
                        <span className="text-[#606060]">OWASP:</span>{" "}
                        {finding.owasp_api_category}
                      </span>
                      <span>
                        <span className="text-[#606060]">Owner:</span>{" "}
                        {finding.owner_team}
                      </span>
                      <span>
                        <span className="text-[#606060]">Root param:</span>{" "}
                        {finding.root_param || "n/a"}
                      </span>
                      <span>
                        <span className="text-[#606060]">Verified:</span>{" "}
                        {formatTime(finding.verified_at)}
                      </span>
                      {finding.retested_at && (
                        <span>
                          <span className="text-[#606060]">Retested:</span>{" "}
                          {formatTime(finding.retested_at)}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        setExpanded(isExpanded ? null : finding.finding_id)
                      }
                      className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-1.5 text-xs font-medium text-[#201f20] transition hover:bg-[#f7f6f6]"
                    >
                      {isExpanded ? "Hide details" : "Details & PoC"}
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => onRetest(finding.finding_id)}
                      className="rounded-full bg-[#2e5bff] px-4 py-1.5 text-xs font-medium text-[#fcfcfd] transition hover:bg-[#234be0] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      Retest Now
                    </button>
                  </div>
                </div>

                <div className="border-t border-[#e0e0df] bg-[#ffffff] px-4 py-3">
                  <p className="text-xs text-[#494949]">
                    {finding.business_context_reason}
                  </p>
                  {ticket && (
                    <p className="mt-1 text-[11px] text-[#606060]">
                      {ticket.impact}
                    </p>
                  )}
                  {finding.status === "VERIFIED_FIXED" ? (
                    <p className="mt-2 inline-flex rounded-full border border-[#047857]/30 bg-[#047857]/10 px-2.5 py-0.5 text-[11px] font-medium text-[#065f46]">
                      Auto-Retest confirmed the fix at {formatTime(finding.retested_at)}
                    </p>
                  ) : null}
                </div>

                {isExpanded && (
                  <div className="space-y-4 border-t border-[#e0e0df] bg-[#ffffff] p-4 rounded-b-lg">
                    <div>
                      <div className="mb-1.5 flex items-center justify-between">
                        <h4 className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#606060]">
                          Replayable curl PoC
                        </h4>
                        <button
                          type="button"
                          onClick={() => copy(finding.finding_id, curl)}
                          className="rounded-full border border-[#e0e0df] px-3 py-0.5 text-[11px] font-medium text-[#201f20] transition hover:bg-[#f7f6f6]"
                        >
                          {copied === finding.finding_id ? "Copied!" : "Copy curl"}
                        </button>
                      </div>
                      <pre className="overflow-x-auto rounded-lg border border-[#e0e0df] bg-[#141314] p-3.5 font-mono text-[11px] leading-relaxed text-[#fcfcfd]">
{curl || "No curl captured"}
                      </pre>
                    </div>
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div>
                        <h4 className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-[#606060]">
                          PII-redacted evidence
                        </h4>
                        <pre className="max-h-56 overflow-auto rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3 font-mono text-[11px] text-[#201f20]">
{JSON.stringify(
  ticket?.redacted_evidence ?? finding.proof?.redacted_evidence ?? {
    oracle_match: finding.proof?.oracle_match,
    redacted_resp: finding.proof?.redacted_resp,
  },
  null,
  2,
)}
                        </pre>
                      </div>
                      <div>
                        <h4 className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.08em] text-[#606060]">
                          Suggested fix
                        </h4>
                        <p className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3 text-xs leading-relaxed text-[#494949]">
                          {finding.suggested_fix}
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </Panel>
  );
}
