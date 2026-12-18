import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiGet, apiPost, streamUrl } from "./api";
import AuditDemo from "./components/AuditDemo";
import Findings from "./components/Findings";
import Inventory from "./components/Inventory";
import LiveFeed from "./components/LiveFeed";
import Overview from "./components/Overview";
import type {
  ActivityItem,
  Approval,
  ApprovalsResponse,
  AuditResponse,
  Finding,
  FindingsResponse,
  GraphResponse,
  HealthResponse,
  InventoryResponse,
  LiveEvent,
  Metrics,
  Run,
  RunsResponse,
  Ticket,
} from "./types";

type TabId = "overview" | "live" | "inventory" | "findings" | "audit";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "live", label: "Live Feed & Approvals" },
  { id: "inventory", label: "Inventory & Graph" },
  { id: "findings", label: "Findings & PoC" },
  { id: "audit", label: "Audit & Demo" },
];

const AUDIT_PAGE_SIZE = 25;

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [inventory, setInventory] = useState<InventoryResponse | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [auditOffset, setAuditOffset] = useState(0);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);
  const [patchFlag, setPatchFlag] = useState("coupon_reuse");
  const auditOffsetRef = useRef(auditOffset);
  auditOffsetRef.current = auditOffset;

  const logActivity = useCallback(
    (stage: string, message: string, tone: ActivityItem["tone"] = "info") => {
      setActivity((prev) => [
        {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          at: new Date().toISOString(),
          stage,
          message,
          tone,
        },
        ...prev,
      ].slice(0, 50));
    },
    [],
  );

  const refresh = useCallback(async () => {
    const offset = auditOffsetRef.current;
    const results = await Promise.allSettled([
      apiGet<HealthResponse>("/api/health"),
      apiGet<Metrics>("/api/metrics"),
      apiGet<GraphResponse>("/api/graph"),
      apiGet<InventoryResponse>("/api/inventory"),
      apiGet<FindingsResponse>("/api/findings"),
      apiGet<ApprovalsResponse>("/api/approvals"),
      apiGet<RunsResponse>("/api/runs"),
      apiGet<AuditResponse>(
        `/api/audit-logs?limit=${AUDIT_PAGE_SIZE}&offset=${offset}`,
      ),
    ]);
    const [
      healthRes,
      metricsRes,
      graphRes,
      inventoryRes,
      findingsRes,
      approvalsRes,
      runsRes,
      auditRes,
    ] = results;
    if (healthRes.status === "fulfilled") setHealth(healthRes.value);
    if (metricsRes.status === "fulfilled") setMetrics(metricsRes.value);
    if (graphRes.status === "fulfilled") setGraph(graphRes.value);
    if (inventoryRes.status === "fulfilled") setInventory(inventoryRes.value);
    if (findingsRes.status === "fulfilled") {
      setFindings(findingsRes.value.findings);
      setTickets(findingsRes.value.tickets);
    }
    if (approvalsRes.status === "fulfilled")
      setApprovals(approvalsRes.value.approvals);
    if (runsRes.status === "fulfilled") setRuns(runsRes.value.runs);
    if (auditRes.status === "fulfilled") setAudit(auditRes.value);

    const failures = results.filter(
      (r): r is PromiseRejectedResult => r.status === "rejected",
    );
    if (failures.length === results.length) {
      setError(
        `Cannot reach agent-api (${String(failures[0].reason?.message ?? failures[0].reason)})`,
      );
    } else {
      setError(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    void refresh();
  }, [auditOffset, refresh]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let retry: number | null = null;
    let closed = false;

    const connect = () => {
      if (closed) return;
      try {
        socket = new WebSocket(streamUrl());
      } catch {
        retry = window.setTimeout(connect, 3000);
        return;
      }
      socket.onopen = () => setConnected(true);
      socket.onmessage = (message) => {
        try {
          const payload = JSON.parse(String(message.data)) as Record<
            string,
            unknown
          >;
          const type = String(payload.type ?? "event");
          if (type === "heartbeat") return;
          setEvents((prev) =>
            [
              {
                id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
                receivedAt: new Date().toISOString(),
                type,
                payload,
              },
              ...prev,
            ].slice(0, 60),
          );
          if (type !== "connected") void refresh();
        } catch {
          // ignore malformed frames
        }
      };
      socket.onclose = () => {
        setConnected(false);
        if (!closed) retry = window.setTimeout(connect, 3000);
      };
      socket.onerror = () => socket?.close();
    };

    connect();
    return () => {
      closed = true;
      if (retry !== null) window.clearTimeout(retry);
      socket?.close();
    };
  }, [refresh]);

  const runAction = async (
    key: string,
    stage: string,
    action: () => Promise<string>,
  ) => {
    setBusy(key);
    setError(null);
    logActivity(stage, `Started: ${key}`, "info");
    try {
      const message = await action();
      logActivity(stage, message, "ok");
    } catch (exc) {
      const message = exc instanceof Error ? exc.message : String(exc);
      setError(message);
      logActivity(stage, `Failed: ${message}`, "error");
    } finally {
      setBusy(null);
      await refresh();
    }
  };

  const handleBaseline = () =>
    runAction("baseline", "Scan", async () => {
      const resp = await apiPost<{
        findings: unknown[];
        verified_hits: number;
        raw_hits: number;
        approvals_created: unknown[];
        scope_violations: number;
      }>("/api/scans/baseline", {
        run_recon: true,
        run_inventory: true,
        approve_payment_mutations: false,
      });
      return `Baseline scan complete: ${resp.raw_hits} raw hits, ${resp.verified_hits} verified, ${resp.findings.length} findings, ${resp.approvals_created.length} approvals, ${resp.scope_violations} scope violations`;
    });

  const handleDeploy = () =>
    runAction("deploy", "Change Trigger", async () => {
      await apiPost("/api/demo/simulate-deploy", { enable_coupon_route: true });
      return "Vulnerable deploy simulated; delta scan and retest triggered.";
    });

  const handlePatch = () =>
    runAction("patch", "Change Trigger", async () => {
      await apiPost("/api/demo/simulate-patch", {
        flags: { [patchFlag]: false },
      });
      return `Fix patch applied (${patchFlag}=false); auto-retest triggered.`;
    });

  const handleDecide = (approvalId: string, decision: "approve" | "reject") =>
    runAction(`decision-${decision}`, "Human Approval", async () => {
      const resp = await apiPost<{
        executed: boolean;
        findings: unknown[];
        approval: { status: string };
      }>(`/api/approvals/${approvalId}/decision`, {
        decision,
        reviewer: "dashboard",
      });
      return `${decision} ${approvalId} → ${resp.approval.status}; executed=${resp.executed}, findings=${resp.findings.length}`;
    });

  const handleRetest = (findingId: string) =>
    runAction(`retest-${findingId}`, "Retest", async () => {
      const resp = await apiPost<{
        outcome: { outcome: string; new_status: string };
      }>(`/api/findings/${findingId}/retest`);
      return `${findingId} → ${resp.outcome.outcome} (${resp.outcome.new_status})`;
    });

  const pendingCount = useMemo(
    () => approvals.filter((a) => a.status === "PENDING").length,
    [approvals],
  );

  return (
    <div className="mx-auto max-w-[1500px] px-4 py-6 sm:px-6 lg:px-8">
      <header className="mb-6 flex flex-col gap-4 border-b border-slate-800 pb-5 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-violet-500 text-lg font-black text-slate-950">
            V
          </div>
          <div>
            <h1 className="text-lg font-black tracking-tight text-slate-50">
              Voyshield
              <span className="ml-2 text-xs font-medium uppercase tracking-[0.2em] text-cyan-300">
                Agentic Real-Time DAST
              </span>
            </h1>
            <p className="text-xs text-slate-400">
              Live security operations dashboard · target{" "}
              <span className="font-mono text-slate-300">VoyageMock</span>
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-semibold ${
              connected
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-slate-700 bg-slate-900 text-slate-400"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-emerald-400" : "bg-slate-500"}`}
            />
            {connected ? "Live stream connected" : "Polling mode"}
          </span>
          <span
            className={`inline-flex rounded-full border px-3 py-1 text-[11px] font-semibold ${
              pendingCount > 0
                ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                : "border-slate-700 bg-slate-900 text-slate-400"
            }`}
          >
            {pendingCount} pending approval{pendingCount === 1 ? "" : "s"}
          </span>
          <button
            type="button"
            onClick={() => void refresh()}
            className="rounded-lg border border-slate-700 px-3 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-cyan-400 hover:text-cyan-200"
          >
            Refresh
          </button>
        </div>
      </header>

      {error && (
        <div className="mb-5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <nav className="mb-6 flex flex-wrap gap-2">
        {TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
              tab === item.id
                ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                : "border-slate-800 bg-slate-900/50 text-slate-300 hover:border-slate-600"
            }`}
          >
            {item.label}
            {item.id === "live" && pendingCount > 0 && (
              <span className="ml-1.5 rounded-full bg-amber-400 px-1.5 text-[10px] font-bold text-slate-950">
                {pendingCount}
              </span>
            )}
          </button>
        ))}
      </nav>

      {tab === "overview" && (
        <Overview
          metrics={metrics}
          health={health}
          inventory={inventory}
          runs={runs}
        />
      )}
      {tab === "live" && (
        <LiveFeed
          health={health}
          approvals={approvals}
          events={events}
          activity={activity}
          busy={busy}
          onApprove={(id) => void handleDecide(id, "approve")}
          onReject={(id) => void handleDecide(id, "reject")}
        />
      )}
      {tab === "inventory" && <Inventory graph={graph} inventory={inventory} />}
      {tab === "findings" && (
        <Findings
          findings={findings}
          tickets={tickets}
          busy={busy}
          onRetest={(id) => void handleRetest(id)}
        />
      )}
      {tab === "audit" && (
        <AuditDemo
          audit={audit}
          pageSize={AUDIT_PAGE_SIZE}
          onPage={setAuditOffset}
          busy={busy}
          patchFlag={patchFlag}
          onPatchFlagChange={setPatchFlag}
          onBaseline={() => void handleBaseline()}
          onSimulateDeploy={() => void handleDeploy()}
          onSimulatePatch={() => void handlePatch()}
        />
      )}

      <footer className="mt-8 border-t border-slate-900 pt-4 text-[11px] text-slate-500">
        All outbound traffic flows through SafeHttpClient · audit records are
        PII-redacted · Human-in-the-Loop gate pauses payment-path mutations.
      </footer>
    </div>
  );
}
