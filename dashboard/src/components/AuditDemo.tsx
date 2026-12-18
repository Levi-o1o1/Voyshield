import { useState } from "react";
import { Panel, StatusBadge, formatTime } from "./Badges";
import type { AuditRecord, AuditResponse } from "../types";

function decisionTone(decision: string): string {
  if (decision === "ALLOWED")
    return "bg-emerald-500/10 text-emerald-300 border-emerald-500/30";
  if (decision === "BLOCKED_SCOPE")
    return "bg-rose-500/10 text-rose-300 border-rose-500/30";
  return "bg-amber-500/10 text-amber-200 border-amber-500/30";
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
    <div className="space-y-5">
      <Panel
        title="Demo Controls"
        subtitle="Drive the live VoyageMock target and watch findings update"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <button
            type="button"
            disabled={busy !== null}
            onClick={onBaseline}
            className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-left transition hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <p className="text-sm font-bold text-cyan-200">
              {busy === "baseline" ? "Running Baseline Scan…" : "Trigger Baseline Scan"}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              Recon → Knowledge Graph → Inventory → Executors → Verify
            </p>
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={onSimulateDeploy}
            className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-left transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <p className="text-sm font-bold text-rose-200">
              {busy === "deploy"
                ? "Simulating Deploy…"
                : "Simulate Vulnerable Deploy"}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              Enables /v3/coupons/redeem and fires the deploy webhook
            </p>
          </button>
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3">
            <div className="flex items-center gap-2">
              <select
                value={patchFlag}
                onChange={(e) => onPatchFlagChange(e.target.value)}
                disabled={busy !== null}
                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 outline-none focus:border-emerald-400"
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
                className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy === "patch" ? "Patching…" : "Simulate Fix Patch"}
              </button>
            </div>
            <p className="mt-2 text-[11px] text-slate-400">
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
              className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-200 transition hover:border-slate-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Newer
            </button>
            <span className="tabular-nums text-slate-400">
              {total === 0 ? "0" : `${offset + 1}–${Math.min(offset + pageSize, total)}`} of {total}
            </span>
            <button
              type="button"
              disabled={offset + pageSize >= total}
              onClick={() => onPage(offset + pageSize)}
              className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-200 transition hover:border-slate-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Older
            </button>
          </div>
        }
      >
        {records.length === 0 ? (
          <p className="text-sm text-slate-400">No audit records yet.</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="overflow-x-auto xl:col-span-2">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead className="text-[11px] uppercase tracking-wider text-slate-400">
                  <tr className="border-b border-slate-800">
                    <th className="pb-2 pr-3 font-medium">Time</th>
                    <th className="pb-2 pr-3 font-medium">Agent</th>
                    <th className="pb-2 pr-3 font-medium">Rule</th>
                    <th className="pb-2 pr-3 font-medium">Request</th>
                    <th className="pb-2 pr-3 font-medium">Status</th>
                    <th className="pb-2 pr-3 font-medium">Latency</th>
                    <th className="pb-2 font-medium">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {[...records].reverse().map((record, idx) => (
                    <tr
                      key={`${record.timestamp}-${idx}`}
                      onClick={() => setSelected(record)}
                      className={`cursor-pointer transition hover:bg-slate-800/40 ${
                        selected === record ? "bg-slate-800/60" : ""
                      }`}
                    >
                      <td className="py-2 pr-3 tabular-nums text-slate-400">
                        {formatTime(record.timestamp)}
                      </td>
                      <td className="py-2 pr-3 text-slate-300">
                        {record.agent_name}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[10px] text-slate-400">
                        {record.rule_id}
                      </td>
                      <td className="max-w-[260px] truncate py-2 pr-3 font-mono text-[10px] text-cyan-200">
                        {record.method} {record.url}
                      </td>
                      <td className="py-2 pr-3 tabular-nums">
                        {record.status_code ?? "—"}
                      </td>
                      <td className="py-2 pr-3 tabular-nums text-slate-400">
                        {record.latency_ms.toFixed(1)} ms
                      </td>
                      <td className="py-2">
                        <span
                          className={`inline-flex rounded-md border px-1.5 py-0.5 text-[10px] font-semibold ${decisionTone(record.decision)}`}
                        >
                          {record.decision}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <h3 className="text-[11px] font-semibold uppercase tracking-widest text-slate-400">
                Record Detail
              </h3>
              {selected ? (
                <div className="mt-3 space-y-3 text-xs">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={selected.decision} />
                    <span className="font-mono text-[11px] text-slate-400">
                      {selected.run_id}
                    </span>
                  </div>
                  <p className="break-all font-mono text-[11px] text-cyan-200">
                    {selected.method} {selected.url}
                  </p>
                  {selected.reason && (
                    <p className="text-[11px] text-amber-200">
                      {selected.reason}
                    </p>
                  )}
                  <div>
                    <p className="mb-1 text-[11px] uppercase tracking-widest text-slate-500">
                      Redacted request
                    </p>
                    <pre className="max-h-40 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
{JSON.stringify(selected.redacted_req, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-[11px] uppercase tracking-widest text-slate-500">
                      Redacted response preview
                    </p>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
{selected.redacted_resp_preview ?? "—"}
                    </pre>
                  </div>
                </div>
              ) : (
                <p className="mt-3 text-xs text-slate-500">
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
