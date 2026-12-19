import { useState } from "react";
import { Panel, StatusBadge, formatTime } from "./Badges";
import type { AuditRecord, AuditResponse } from "../types";

function decisionTone(decision: string): string {
  if (decision === "ALLOWED")
    return "bg-[#047857]/10 text-[#065f46] border-[#047857]/30";
  if (decision === "BLOCKED_SCOPE")
    return "bg-[#b91c1c]/10 text-[#991b1b] border-[#b91c1c]/30";
  return "bg-[#b45309]/10 text-[#92400e] border-[#b45309]/30";
}

export default function AuditDemo({
  audit,
  pageSize,
  onPage,
  busy,
  patchFlag,
  onPatchFlagChange,
  onBaseline,
  onSimulateDeploy,
  onSimulatePatch,
}: {
  audit: AuditResponse | null;
  pageSize: number;
  onPage: (offset: number) => void;
  busy: string | null;
  patchFlag: string;
  onPatchFlagChange: (flag: string) => void;
  onBaseline: () => void;
  onSimulateDeploy: () => void;
  onSimulatePatch: () => void;
}) {
  const [selected, setSelected] = useState<AuditRecord | null>(null);
  const records = audit?.records ?? [];
  const total = audit?.total ?? 0;
  const offset = audit?.offset ?? 0;

  return (
    <div className="space-y-6">
      <Panel
        title="Demo Controls"
        subtitle="Drive the live VoyageMock target and watch findings update"
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <button
            type="button"
            disabled={busy !== null}
            onClick={onBaseline}
            className="rounded-lg border border-[#2e5bff]/40 bg-[#2e5bff]/5 px-4 py-3.5 text-left transition hover:bg-[#2e5bff]/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <p className="text-sm font-medium text-[#2e5bff]">
              {busy === "baseline" ? "Running Baseline Scan…" : "Trigger Baseline Scan"}
            </p>
            <p className="mt-1 text-xs text-[#494949]">
              Recon → Knowledge Graph → Inventory → Executors → Verify
            </p>
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={onSimulateDeploy}
            className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-4 py-3.5 text-left transition hover:border-[#201f20]/30 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <p className="text-sm font-medium text-[#201f20]">
              {busy === "deploy"
                ? "Simulating Deploy…"
                : "Simulate Vulnerable Deploy"}
            </p>
            <p className="mt-1 text-xs text-[#494949]">
              Enables /v3/coupons/redeem and fires the deploy webhook
            </p>
          </button>
          <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3.5">
            <div className="flex items-center gap-2">
              <select
                value={patchFlag}
                onChange={(e) => onPatchFlagChange(e.target.value)}
                disabled={busy !== null}
                className="min-w-0 flex-1 rounded-full border border-[#e0e0df] bg-[#ffffff] px-3 py-1.5 text-xs text-[#201f20] outline-none focus:border-[#2e5bff]"
              >
                <option value="coupon_reuse">coupon_reuse</option>
                <option value="fare_tamper">fare_tamper</option>
                <option value="bola_bookings">bola_bookings</option>
                <option value="bfla_admin">bfla_admin</option>
                <option value="double_refund">double_refund</option>
                <option value="skip_payment">skip_payment</option>
                <option value="ssrf_preview">ssrf_preview</option>
                <option value="negative_qty">negative_qty</option>
                <option value="mass_assignment">mass_assignment</option>
                <option value="sqli_search">sqli_search</option>
                <option value="excessive_pii">excessive_pii</option>
                <option value="zombie_v1_bola">zombie_v1_bola</option>
              </select>
              <button
                type="button"
                disabled={busy !== null}
                onClick={onSimulatePatch}
                className="rounded-full bg-[#2e5bff] px-4 py-1.5 text-xs font-medium text-[#fcfcfd] transition hover:bg-[#234be0] disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy === "patch" ? "Patching…" : "Simulate Fix Patch"}
              </button>
            </div>
            <p className="mt-2 text-[11px] text-[#606060]">
              Disables the selected bug and triggers auto-retest.
            </p>
          </div>
        </div>
      </Panel>

      <Panel
        title="Replayable Audit Log"
        subtitle="Every outbound request through SafeHttpClient — PII-redacted"
        action={
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              disabled={offset <= 0}
              onClick={() => onPage(Math.max(0, offset - pageSize))}
              className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-3 py-1 text-[#201f20] transition hover:bg-[#f7f6f6] disabled:cursor-not-allowed disabled:opacity-40"
            >
              Newer
            </button>
            <span className="tabular-nums text-[#606060]">
              {total === 0 ? "0" : `${offset + 1}–${Math.min(offset + pageSize, total)}`} of {total}
            </span>
            <button
              type="button"
              disabled={offset + pageSize >= total}
              onClick={() => onPage(offset + pageSize)}
              className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-3 py-1 text-[#201f20] transition hover:bg-[#f7f6f6] disabled:cursor-not-allowed disabled:opacity-40"
            >
              Older
            </button>
          </div>
        }
      >
        {records.length === 0 ? (
          <p className="text-sm text-[#606060]">No audit records yet.</p>
        ) : (
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
            <div className="overflow-x-auto xl:col-span-2">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead className="text-[11px] uppercase tracking-wider text-[#606060]">
                  <tr className="border-b border-[#e0e0df]">
                    <th className="pb-2.5 pr-3 font-medium">Time</th>
                    <th className="pb-2.5 pr-3 font-medium">Agent</th>
                    <th className="pb-2.5 pr-3 font-medium">Rule</th>
                    <th className="pb-2.5 pr-3 font-medium">Request</th>
                    <th className="pb-2.5 pr-3 font-medium">Status</th>
                    <th className="pb-2.5 pr-3 font-medium">Latency</th>
                    <th className="pb-2.5 font-medium">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e0e0df]">
                  {[...records].reverse().map((record, idx) => (
                    <tr
                      key={`${record.timestamp}-${idx}`}
                      onClick={() => setSelected(record)}
                      className={`cursor-pointer transition hover:bg-[#f7f6f6] ${
                        selected === record ? "bg-[#f7f6f6]" : ""
                      }`}
                    >
                      <td className="py-2.5 pr-3 tabular-nums text-[#606060]">
                        {formatTime(record.timestamp)}
                      </td>
                      <td className="py-2.5 pr-3 text-[#201f20]">
                        {record.agent_name}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[10px] text-[#606060]">
                        {record.rule_id}
                      </td>
                      <td className="max-w-[260px] truncate py-2.5 pr-3 font-mono text-[10px] text-[#2e5bff]">
                        {record.method} {record.url}
                      </td>
                      <td className="py-2.5 pr-3 tabular-nums text-[#201f20]">
                        {record.status_code ?? "—"}
                      </td>
                      <td className="py-2.5 pr-3 tabular-nums text-[#606060]">
                        {record.latency_ms.toFixed(1)} ms
                      </td>
                      <td className="py-2.5">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-medium ${decisionTone(record.decision)}`}
                        >
                          {record.decision}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-4">
              <h3 className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#606060]">
                Record Detail
              </h3>
              {selected ? (
                <div className="mt-3 space-y-3 text-xs">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={selected.decision} />
                    <span className="font-mono text-[11px] text-[#606060]">
                      {selected.run_id}
                    </span>
                  </div>
                  <p className="break-all font-mono text-[11px] text-[#2e5bff]">
                    {selected.method} {selected.url}
                  </p>
                  {selected.reason && (
                    <p className="text-[11px] text-[#92400e]">
                      {selected.reason}
                    </p>
                  )}
                  <div>
                    <p className="mb-1 text-[11px] uppercase tracking-wider text-[#606060]">
                      Redacted request
                    </p>
                    <pre className="max-h-40 overflow-auto rounded-lg border border-[#e0e0df] bg-[#ffffff] p-2.5 font-mono text-[10px] text-[#201f20]">
{JSON.stringify(selected.redacted_req, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-[11px] uppercase tracking-wider text-[#606060]">
                      Redacted response preview
                    </p>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-[#e0e0df] bg-[#ffffff] p-2.5 font-mono text-[10px] text-[#201f20]">
{selected.redacted_resp_preview ?? "—"}
                    </pre>
                  </div>
                </div>
              ) : (
                <p className="mt-3 text-xs text-[#606060]">
                  Select an audit row to inspect the redacted request and response
                  preview.
                </p>
              )}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
