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
  accent = "text-[#201f20]",
}: {
  label: string;
  value: string;
  hint?: string;
  accent?: string;
}) {
  return (
    <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-5">
      <p className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#606060]">
        {label}
      </p>
      <p className={`mt-2 text-2xl font-medium tabular-nums ${accent}`}>{value}</p>
      {hint && <p className="mt-1 text-xs text-[#606060]">{hint}</p>}
    </div>
  );
}

function ScoreBar({ label, value }: { label: string; value: number }) {
  const pct = Math.max(0, Math.min(100, value * 100));
  return (
    <div>
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-[#494949]">{label}</span>
        <span className="tabular-nums font-medium text-[#201f20]">
          {formatPercent(value)}
        </span>
      </div>
      <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-[#f7f6f6] border border-[#e0e0df]">
        <div
          className="h-full rounded-full bg-[#2e5bff]"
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
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Deploy → Verified"
          value={
            metrics
              ? `${formatNumber(metrics.mean_time_to_verify_seconds, 2)}s`
              : "—"
          }
          hint="Mean time to verify a finding"
          accent="text-[#2e5bff]"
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
              ? "text-[#065f46]"
              : "text-[#991b1b]"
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
        />
        <MetricCard
          label="Deduplicated Findings"
          value={metrics ? String(metrics.findings_count) : "—"}
          hint={
            metrics
              ? `${metrics.open_findings} open · ${metrics.verified_fixed_findings} verified fixed`
              : undefined
          }
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Panel title="API Inventory" subtitle="Knowledge Graph classification">
          <div className="grid grid-cols-3 gap-3 text-center">
            {(["ACTIVE", "ZOMBIE", "SHADOW"] as const).map((key) => (
              <div
                key={key}
                className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3"
              >
                <p className="text-[11px] font-medium tracking-[0.08em] text-[#606060]">
                  {key}
                </p>
                <p className="mt-1 text-2xl font-medium tabular-nums text-[#201f20]">
                  {counts[key] ?? 0}
                </p>
              </div>
            ))}
          </div>
          <div className="mt-5 space-y-3">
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
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Raw hits
              </p>
              <p className="text-3xl font-medium tabular-nums text-[#201f20]">
                {dedup?.raw_hits ?? 0}
              </p>
            </div>
            <div className="pb-1 text-2xl text-[#606060]">→</div>
            <div>
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Deduped
              </p>
              <p className="text-3xl font-medium tabular-nums text-[#065f46]">
                {dedup?.deduped_findings ?? 0}
              </p>
            </div>
            <div className="ml-auto pb-1 text-right">
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Reduction
              </p>
              <p className="text-2xl font-medium tabular-nums text-[#2e5bff]">
                {formatPercent(metrics?.duplicate_reduction ?? 0)}
              </p>
            </div>
          </div>
          <dl className="mt-5 grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3">
              <dt className="text-[#606060]">Audit records</dt>
              <dd className="mt-1 text-base font-medium text-[#201f20]">
                {metrics?.audit_records_count ?? 0}
              </dd>
            </div>
            <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3">
              <dt className="text-[#606060]">Blocked / throttled</dt>
              <dd className="mt-1 text-base font-medium text-[#201f20]">
                {metrics?.blocked_or_throttled_requests ?? 0}
              </dd>
            </div>
          </dl>
        </Panel>

        <Panel title="Safety & Target Health" subtitle="Live SafeHttpClient telemetry">
          <div className="flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3">
            <span className="text-xs text-[#494949]">Target health</span>
            <StatusBadge status={health?.target_health.state ?? "UNKNOWN"} />
          </div>
          <dl className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div>
              <dt className="text-[#606060]">Avg latency</dt>
              <dd className="mt-0.5 text-lg font-medium tabular-nums text-[#201f20]">
                {formatNumber(health?.target_health.avg_latency_ms, 1)} ms
              </dd>
            </div>
            <div>
              <dt className="text-[#606060]">Error rate</dt>
              <dd className="mt-0.5 text-lg font-medium tabular-nums text-[#201f20]">
                {formatPercent(health?.target_health.error_rate ?? 0)}
              </dd>
            </div>
            <div>
              <dt className="text-[#606060]">Rate multiplier</dt>
              <dd className="mt-0.5 text-lg font-medium tabular-nums text-[#201f20]">
                {formatNumber(health?.target_health.rate_multiplier, 2)}x
              </dd>
            </div>
            <div>
              <dt className="text-[#606060]">Samples</dt>
              <dd className="mt-0.5 text-lg font-medium tabular-nums text-[#201f20]">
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
          <p className="text-sm text-[#606060]">
            No runs yet. Trigger a baseline scan in Audit &amp; Demo to populate the Knowledge Graph.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] uppercase tracking-wider text-[#606060]">
                <tr className="border-b border-[#e0e0df]">
                  <th className="pb-2.5 pr-4 font-medium">Run</th>
                  <th className="pb-2.5 pr-4 font-medium">Trigger</th>
                  <th className="pb-2.5 pr-4 font-medium">Status</th>
                  <th className="pb-2.5 pr-4 font-medium">Deploy</th>
                  <th className="pb-2.5 pr-4 font-medium">Started</th>
                  <th className="pb-2.5 pr-4 font-medium">First verified</th>
                  <th className="pb-2.5 pr-4 font-medium">Raw → Verified</th>
                  <th className="pb-2.5 font-medium">Scope viol.</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e0e0df]">
                {[...runs].reverse().map((run) => (
                  <tr key={run.run_id} className="text-[#494949]">
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-[#201f20]">
                      {run.run_id}
                    </td>
                    <td className="py-2.5 pr-4">{run.trigger_type}</td>
                    <td className="py-2.5 pr-4">
                      <StatusBadge status={run.status} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px]">
                      {run.deploy_id ?? "—"}
                    </td>
                    <td className="py-2.5 pr-4 tabular-nums">
                      {formatTime(run.started_at)}
                    </td>
                    <td className="py-2.5 pr-4 tabular-nums">
                      {formatTime(run.first_verified_at)}
                    </td>
                    <td className="py-2.5 pr-4 tabular-nums text-[#201f20]">
                      {run.raw_hits_count} → {run.verified_count}
                    </td>
                    <td className="py-2.5 tabular-nums">{run.scope_violations}</td>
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
