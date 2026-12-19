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
    <div className="space-y-6">
      {pending.length > 0 && (
        <section className="rounded-lg border border-[#b45309]/40 bg-[#b45309]/5 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-medium uppercase tracking-[0.06em] text-[#92400e]">
                Human-in-the-Loop Approval Required
              </h2>
              <p className="mt-1 text-xs text-[#494949]">
                Payment-path and high-risk actions are paused in{" "}
                <code className="font-mono text-[#201f20]">PENDING_APPROVAL</code> until a
                reviewer decides.
              </p>
            </div>
            <span className="rounded-full border border-[#b45309]/30 bg-[#ffffff] px-3 py-1 text-xs font-medium text-[#92400e]">
              {pending.length} pending
            </span>
          </div>
          <div className="mt-4 space-y-3">
            {pending.map((approval) => (
              <div
                key={approval.approval_id}
                className="flex flex-col gap-3 rounded-lg border border-[#e0e0df] bg-[#ffffff] p-4 md:flex-row md:items-center md:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-medium text-[#201f20]">
                      {approval.action_type}
                    </span>
                    <span className="font-mono text-[11px] text-[#606060]">
                      {approval.endpoint_id}
                    </span>
                    <StatusBadge status={approval.status} />
                  </div>
                  <p className="mt-1 text-xs text-[#494949]">
                    {approval.description}
                  </p>
                  <p className="mt-1 text-[11px] text-[#606060]">
                    approval {approval.approval_id} · run {approval.run_id} ·{" "}
                    {formatTime(approval.created_at)}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => onReject(approval.approval_id)}
                    className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-1.5 text-xs font-medium text-[#201f20] transition hover:bg-[#f7f6f6] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Reject
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => onApprove(approval.approval_id)}
                    className="rounded-full bg-[#2e5bff] px-4 py-1.5 text-xs font-medium text-[#fcfcfd] transition hover:bg-[#234be0] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Approve
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Panel
          title="Safety Telemetry"
          subtitle="Scope, rate limiting, and target health"
          className="lg:col-span-1"
        >
          <div className="flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3">
            <span className="text-xs text-[#494949]">Target health</span>
            <StatusBadge status={health?.target_health.state ?? "UNKNOWN"} />
          </div>
          <div className="mt-4 grid grid-cols-2 gap-4">
            <div>
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Scope violations
              </p>
              <p className="mt-1 text-2xl font-medium tabular-nums text-[#065f46]">
                0
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Current RPS
              </p>
              <p className="mt-1 text-2xl font-medium tabular-nums text-[#2e5bff]">
                {formatNumber(
                  (health?.target_health.rate_multiplier ?? 0) *
                    (health?.max_rps ?? 0),
                  1,
                )}
              </p>
              <p className="text-[11px] text-[#606060]">
                cap {formatNumber(health?.max_rps ?? 0, 0)} req/s
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Avg latency
              </p>
              <p className="mt-1 text-lg font-medium tabular-nums text-[#201f20]">
                {formatNumber(health?.target_health.avg_latency_ms, 1)} ms
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-[0.08em] text-[#606060]">
                Error rate
              </p>
              <p className="mt-1 text-lg font-medium tabular-nums text-[#201f20]">
                {formatPercent(health?.target_health.error_rate ?? 0)}
              </p>
            </div>
          </div>
          <p className="mt-4 rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3 text-[11px] text-[#494949]">
            {health?.target_health.reason ?? "Waiting for telemetry…"}
          </p>
        </Panel>

        <Panel
          title="Agent Pipeline Stages"
          subtitle="Change Trigger → Recon → Policy → Executor → Verifier → Retest"
          className="lg:col-span-2"
        >
          <ol className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
            {STAGES.map((stage, idx) => (
              <li
                key={stage}
                className="flex items-center gap-2.5 rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-3 py-2.5 text-xs font-medium text-[#201f20]"
              >
                <span className="flex h-5 w-5 items-center justify-center rounded-full bg-[#2e5bff] text-[10px] font-medium text-[#fcfcfd]">
                  {idx + 1}
                </span>
                {stage}
              </li>
            ))}
          </ol>
          <p className="mt-4 text-xs text-[#606060]">
            Live events arrive over WebSocket <code className="font-mono text-[#201f20]">/ws/stream</code>.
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
          <p className="text-sm text-[#606060]">
            No live events yet. Run a baseline scan or simulate a deploy.
          </p>
        ) : (
          <ul className="max-h-[28rem] space-y-2 overflow-y-auto pr-1">
            {timeline.map((item) => (
              <li
                key={item.id}
                className="flex items-start gap-3 rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-3.5 py-2.5"
              >
                <span
                  className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                    item.tone === "ok"
                      ? "bg-[#047857]"
                      : item.tone === "warn"
                        ? "bg-[#b45309]"
                        : item.tone === "error"
                          ? "bg-[#b91c1c]"
                          : "bg-[#2e5bff]"
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#201f20]">
                      {item.stage}
                    </span>
                    <span className="font-mono text-[11px] text-[#606060]">
                      {formatTime(item.at)}
                    </span>
                  </div>
                  <p className="mt-0.5 break-words text-xs text-[#494949]">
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
