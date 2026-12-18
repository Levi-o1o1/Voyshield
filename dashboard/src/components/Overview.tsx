import {
  Panel,
  StatusBadge,
  formatNumber,
  formatPercent,
  formatTime,
} from "./Badges";
import type {
  HealthResponse,
  InventoryResponse,
  Metrics,
  Run,
} from "../types";

function MetricCard({
  label,
  value,
  hint,
  accent = "text-slate-100",
}: {
  label: string;
  value: string;
  hint?: string;
  accent?: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 shadow-lg shadow-black/20">
      <p className="text-[11px] font-semibold uppercase tracking-widest text-slate-400">
        {label}
      </p>
      <p className={`mt-2 text-2xl font-bold tabular-nums ${accent}`}>{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

function ScoreBar({ label, value }: { label: string; value: number }) {
  const pct = Math.max(0, Math.min(100, value * 100));
  return (
    <div>
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-slate-300">{label}</span>
        <span className="tabular-nums text-slate-100">
          {formatPercent(value)}
        </span>
      </div>
      <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-800">
        <div
          className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

export default function Overview({
  metrics,
  health,
  inventory,
  runs,
}: {
  metrics: Metrics | null;
  health: HealthResponse | null;
  inventory: InventoryResponse | null;
  runs: Run[];
}) {
  const counts = inventory?.counts ?? metrics?.inventory_counts ?? {};
  const dedup = metrics?.duplicate_rate_before_after;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MetricCard
          label="Deploy → Verified"
          value={
            metrics
              ? `${formatNumber(metrics.mean_time_to_verify_seconds, 2)}s`
              : "—"
          }
          hint="Mean time to verify a finding"
          accent="text-cyan-300"
        />
        <MetricCard
          label="Scope Violations"
          value={metrics ? String(metrics.scope_violations) : "—"}
          hint={
            metrics && metrics.scope_violations === 0
              ? "SafeHttpClient enforced — clean run"
              : "Review audit log"
          }
          accent={
            metrics && metrics.scope_violations === 0
              ? "text-emerald-300"
              : "text-rose-300"
          }
        />
        <MetricCard
          label="Precision / Recall / F0.5"
          value={
            metrics
              ? `${formatNumber(metrics.precision, 2)} / ${formatNumber(metrics.recall, 2)} / ${formatNumber(metrics.f0_5, 2)}`
              : "—"
          }
          hint="Benchmark scorecard against VoyageMock"
          accent="text-violet-300"
        />
        <MetricCard
          label="Deduplicated Findings"
          value={metrics ? String(metrics.findings_count) : "—"}
          hint={
            metrics
              ? `${metrics.open_findings} open · ${metrics.verified_fixed_findings} verified fixed`
              : undefined
          }
          accent="text-amber-300"
        />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Panel title="API Inventory" subtitle="Knowledge Graph classification">
          <div className="grid grid-cols-3 gap-3 text-center">
            {(["ACTIVE", "ZOMBIE", "SHADOW"] as const).map((key) => (
              <div
                key={key}
                className="rounded-lg border border-slate-800 bg-slate-950/50 p-3"
              >
                <p className="text-[11px] font-semibold tracking-widest text-slate-400">
                  {key}
                </p>
                <p className="mt-1 text-2xl font-bold tabular-nums text-slate-100">
                  {counts[key] ?? 0}
                </p>
              </div>
            ))}
          </div>
          <div className="mt-4 space-y-3">
            <ScoreBar label="Precision" value={metrics?.precision ?? 0} />
            <ScoreBar label="Recall" value={metrics?.recall ?? 0} />
            <ScoreBar label="F0.5" value={metrics?.f0_5 ?? 0} />
          </div>
        </Panel>

        <Panel
          title="Duplicate Reduction"
          subtitle="Raw hits collapsed by triage deduplication"
        >
          <div className="flex items-end gap-4">
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Raw hits
              </p>
              <p className="text-3xl font-bold tabular-nums text-slate-100">
                {dedup?.raw_hits ?? 0}
              </p>
            </div>
            <div className="pb-1 text-2xl text-slate-500">→</div>
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Deduped
              </p>
              <p className="text-3xl font-bold tabular-nums text-emerald-300">
                {dedup?.deduped_findings ?? 0}
              </p>
            </div>
            <div className="ml-auto pb-1 text-right">
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Reduction
              </p>
              <p className="text-2xl font-bold tabular-nums text-cyan-300">
                {formatPercent(metrics?.duplicate_reduction ?? 0)}
              </p>
            </div>
          </div>
          <dl className="mt-5 grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <dt className="text-slate-400">Audit records</dt>
              <dd className="mt-1 text-base font-semibold text-slate-100">
                {metrics?.audit_records_count ?? 0}
              </dd>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <dt className="text-slate-400">Blocked / throttled</dt>
              <dd className="mt-1 text-base font-semibold text-slate-100">
                {metrics?.blocked_or_throttled_requests ?? 0}
              </dd>
            </div>
          </dl>
        </Panel>

        <Panel title="Safety & Target Health" subtitle="Live SafeHttpClient telemetry">
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 p-3">
            <span className="text-xs text-slate-400">Target health</span>
            <StatusBadge status={health?.target_health.state ?? "UNKNOWN"} />
          </div>
          <dl className="mt-3 grid grid-cols-2 gap-3 text-xs">
            <div>
              <dt className="text-slate-400">Avg latency</dt>
              <dd className="mt-0.5 text-lg font-semibold tabular-nums text-slate-100">
                {formatNumber(health?.target_health.avg_latency_ms, 1)} ms
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">Error rate</dt>
              <dd className="mt-0.5 text-lg font-semibold tabular-nums text-slate-100">
                {formatPercent(health?.target_health.error_rate ?? 0)}
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">Rate multiplier</dt>
              <dd className="mt-0.5 text-lg font-semibold tabular-nums text-slate-100">
                {formatNumber(health?.target_health.rate_multiplier, 2)}x
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">Samples</dt>
              <dd className="mt-0.5 text-lg font-semibold tabular-nums text-slate-100">
                {health?.target_health.samples ?? 0}
              </dd>
            </div>
          </dl>
        </Panel>
      </div>

      <Panel
        title="Scan & Deploy Runs"
        subtitle="Baseline and webhook-triggered runs"
      >
        {runs.length === 0 ? (
          <p className="text-sm text-slate-400">
            No runs yet. Trigger a baseline scan to populate the Knowledge Graph.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] uppercase tracking-wider text-slate-400">
                <tr className="border-b border-slate-800">
                  <th className="pb-2 pr-4 font-medium">Run</th>
                  <th className="pb-2 pr-4 font-medium">Trigger</th>
                  <th className="pb-2 pr-4 font-medium">Status</th>
                  <th className="pb-2 pr-4 font-medium">Deploy</th>
                  <th className="pb-2 pr-4 font-medium">Started</th>
                  <th className="pb-2 pr-4 font-medium">First verified</th>
                  <th className="pb-2 pr-4 font-medium">Raw → Verified</th>
                  <th className="pb-2 font-medium">Scope viol.</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {[...runs].reverse().map((run) => (
                  <tr key={run.run_id} className="text-slate-300">
                    <td className="py-2 pr-4 font-mono text-[11px] text-slate-100">
                      {run.run_id}
                    </td>
                    <td className="py-2 pr-4">{run.trigger_type}</td>
                    <td className="py-2 pr-4">
                      <StatusBadge status={run.status} />
                    </td>
                    <td className="py-2 pr-4 font-mono text-[11px]">
                      {run.deploy_id ?? "—"}
                    </td>
                    <td className="py-2 pr-4 tabular-nums">
                      {formatTime(run.started_at)}
                    </td>
                    <td className="py-2 pr-4 tabular-nums">
                      {formatTime(run.first_verified_at)}
                    </td>
                    <td className="py-2 pr-4 tabular-nums">
                      {run.raw_hits_count} → {run.verified_count}
                    </td>
                    <td className="py-2 tabular-nums">{run.scope_violations}</td>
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
