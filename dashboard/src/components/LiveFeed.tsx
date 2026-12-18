import {
  Panel,
  StatusBadge,
  formatNumber,
  formatPercent,
  formatTime,
} from "./Badges";
import type {
  ActivityItem,
  Approval,
  HealthResponse,
  LiveEvent,
} from "../types";

const STAGES = [
  "Change Trigger",
  "Recon",
  "Policy",
  "Executor",
  "Verifier",
  "Retest",
];

export default function LiveFeed({
  health,
  approvals,
  events,
  activity,
  busy,
  onApprove,
  onReject,
}: {
  health: HealthResponse | null;
  approvals: Approval[];
  events: LiveEvent[];
  activity: ActivityItem[];
  busy: string | null;
  onApprove: (id: string) => void;
  onReject: (id: string) => void;
}) {
  const pending = approvals.filter((a) => a.status === "PENDING");
  const timeline = [...activity, ...events.map(eventToActivity)]
    .sort((a, b) => (a.at < b.at ? 1 : -1))
    .slice(0, 40);

  return (
    <div className="space-y-5">
      {pending.length > 0 && (
        <section className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 shadow-lg shadow-amber-950/20">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-widest text-amber-200">
                Human-in-the-Loop Approval Required
              </h2>
              <p className="mt-1 text-xs text-amber-100/80">
                Payment-path and high-risk actions are paused in{" "}
                <code className="font-mono">PENDING_APPROVAL</code> until a
                reviewer decides.
              </p>
            </div>
            <span className="rounded-full border border-amber-400/40 bg-amber-400/10 px-3 py-1 text-xs font-semibold text-amber-100">
              {pending.length} pending
            </span>
          </div>
          <div className="mt-4 space-y-3">
            {pending.map((approval) => (
              <div
                key={approval.approval_id}
                className="flex flex-col gap-3 rounded-lg border border-amber-500/25 bg-slate-950/60 p-4 md:flex-row md:items-center md:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-amber-200">
                      {approval.action_type}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {approval.endpoint_id}
                    </span>
                    <StatusBadge status={approval.status} />
                  </div>
                  <p className="mt-1 text-xs text-slate-300">
                    {approval.description}
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500">
                    approval {approval.approval_id} · run {approval.run_id} ·{" "}
                    {formatTime(approval.created_at)}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => onReject(approval.approval_id)}
                    className="rounded-lg border border-slate-600 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-slate-400 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Reject
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => onApprove(approval.approval_id)}
                    className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Approve
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Panel
          title="Safety Telemetry"
          subtitle="Scope, rate limiting, and target health"
          className="lg:col-span-1"
        >
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 p-3">
            <span className="text-xs text-slate-400">Target health</span>
            <StatusBadge status={health?.target_health.state ?? "UNKNOWN"} />
          </div>
          <div className="mt-4 grid grid-cols-2 gap-4">
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Scope violations
              </p>
              <p className="mt-1 text-2xl font-bold tabular-nums text-emerald-300">
                0
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Current RPS
              </p>
              <p className="mt-1 text-2xl font-bold tabular-nums text-cyan-300">
                {formatNumber(
                  (health?.target_health.rate_multiplier ?? 0) *
                    (health?.max_rps ?? 0),
                  1,
                )}
              </p>
              <p className="text-[11px] text-slate-500">
                cap {formatNumber(health?.max_rps ?? 0, 0)} req/s
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Avg latency
              </p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-slate-100">
                {formatNumber(health?.target_health.avg_latency_ms, 1)} ms
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-widest text-slate-400">
                Error rate
              </p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-slate-100">
                {formatPercent(health?.target_health.error_rate ?? 0)}
              </p>
            </div>
          </div>
          <p className="mt-4 rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-[11px] text-slate-400">
            {health?.target_health.reason ?? "Waiting for telemetry…"}
          </p>
        </Panel>

        <Panel
          title="Agent Pipeline Stages"
          subtitle="Change Trigger → Recon → Policy → Executor → Verifier → Retest"
          className="lg:col-span-2"
        >
          <ol className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {STAGES.map((stage, idx) => (
              <li
                key={stage}
                className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-300"
              >
                <span className="flex h-5 w-5 items-center justify-center rounded-full bg-cyan-500/15 text-[10px] font-bold text-cyan-300">
                  {idx + 1}
                </span>
                {stage}
              </li>
            ))}
          </ol>
          <p className="mt-4 text-xs text-slate-400">
            Live events arrive over WebSocket <code className="font-mono">/ws/stream</code>.
            The feed refreshes automatically on every deploy, approval, and retest
            event.
          </p>
        </Panel>
      </div>

      <Panel
        title="Live Timeline"
        subtitle="Real-time agent and safety events"
      >
        {timeline.length === 0 ? (
          <p className="text-sm text-slate-400">
            No live events yet. Run a baseline scan or simulate a deploy.
          </p>
        ) : (
          <ul className="max-h-[28rem] space-y-2 overflow-y-auto pr-1">
            {timeline.map((item) => (
              <li
                key={item.id}
                className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2"
              >
                <span
                  className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                    item.tone === "ok"
                      ? "bg-emerald-400"
                      : item.tone === "warn"
                        ? "bg-amber-400"
                        : item.tone === "error"
                          ? "bg-rose-400"
                          : "bg-cyan-400"
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-200">
                      {item.stage}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {formatTime(item.at)}
                    </span>
                  </div>
                  <p className="mt-0.5 break-words text-xs text-slate-400">
                    {item.message}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

const EVENT_STAGE: Record<string, string> = {
  scan_started: "Scan",
  scan_completed: "Verifier",
  deploy_received: "Change Trigger",
  retest_completed: "Retest",
  retest_error: "Retest",
  approval_decided: "Human Approval",
  finding_retested: "Retest",
  demo_simulate_deploy: "Change Trigger",
  demo_simulate_patch: "Change Trigger",
  connected: "Live Stream",
  heartbeat: "Live Stream",
};

function eventToActivity(event: LiveEvent): ActivityItem {
  const payload = event.payload;
  const stage = EVENT_STAGE[event.type] ?? "Event";
  let message = event.type;
  if (event.type === "deploy_received") {
    message = `deploy ${payload.deploy_id ?? ""} — added: ${JSON.stringify(payload.added_routes ?? [])}, modified: ${JSON.stringify(payload.modified_routes ?? [])}`;
  } else if (event.type === "retest_completed") {
    message = `deploy ${payload.deploy_id ?? ""}: checked ${payload.total_checked ?? 0}, fixed ${payload.verified_fixed ?? 0}, open ${payload.still_open ?? 0}, reopened ${payload.reopened ?? 0}`;
  } else if (event.type === "scan_completed") {
    message = `${payload.mode ?? "scan"} run ${payload.run_id ?? ""}: verified ${payload.verified_hits ?? 0}, findings ${payload.findings ?? 0}, approvals ${payload.approvals_created ?? 0}`;
  } else if (event.type === "scan_started") {
    message = `${payload.mode ?? "scan"} run ${payload.run_id ?? ""} started`;
  } else if (event.type === "approval_decided") {
    message = `${payload.decision ?? ""} ${payload.approval_id ?? ""} — executed=${String(payload.executed ?? false)}, findings=${payload.findings ?? 0}`;
  } else if (event.type === "finding_retested") {
    message = `${payload.finding_id ?? ""} → ${payload.outcome ?? ""} (${payload.new_status ?? ""})`;
  } else if (event.type === "demo_simulate_deploy") {
    message = "Vulnerable deploy simulated on VoyageMock";
  } else if (event.type === "demo_simulate_patch") {
    message = `Fix patch simulated: ${JSON.stringify(payload.flags ?? {})}`;
  } else if (event.type === "connected") {
    message = "Connected to agent-api live event stream";
  } else if (event.type === "heartbeat") {
    return {
      id: event.id,
      at: event.receivedAt,
      stage,
      message: "heartbeat",
      tone: "info",
    };
  }
  return {
    id: event.id,
    at: event.receivedAt,
    stage,
    message,
    tone:
      event.type === "retest_error" ? "error" : event.type === "connected" ? "info" : "ok",
  };
}
