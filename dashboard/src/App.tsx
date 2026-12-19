import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiGet, apiPost, streamUrl } from "./api";
import AuditDemo from "./components/AuditDemo";
import Findings from "./components/Findings";
import Inventory from "./components/Inventory";
import LandingPage, { VoyshieldMark } from "./components/LandingPage";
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
type ViewMode = "landing" | "dashboard";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "live", label: "Live Feed & Approvals" },
  { id: "inventory", label: "Inventory & Graph" },
  { id: "findings", label: "Findings & PoC" },
  { id: "audit", label: "Audit & Demo" },
];

const AUDIT_PAGE_SIZE = 25;

export default function App() {
  const [view, setView] = useState<ViewMode>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("view") === "dashboard" ? "dashboard" : "landing";
  });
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
      setActivity((prev) =>
        [
          {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            at: new Date().toISOString(),
            stage,
            message,
            tone,
          },
          ...prev,
        ].slice(0, 50),
      );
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
    if (view !== "dashboard") return;
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, [refresh, view]);

  useEffect(() => {
    if (view !== "dashboard") return;
    void refresh();
  }, [auditOffset, refresh, view]);

  useEffect(() => {
    if (view !== "dashboard") return;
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
  }, [refresh, view]);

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

  const openDashboard = (targetTab: TabId = "overview") => {
    setTab(targetTab);
    setView("dashboard");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleRunDemoScan = () => {
    setTab("audit");
    setView("dashboard");
    window.scrollTo({ top: 0, behavior: "smooth" });
    void handleBaseline();
  };

  if (view === "landing") {
    return (
      <LandingPage
        onOpenDashboard={openDashboard}
        onRunDemoScan={handleRunDemoScan}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#ffffff] text-[#201f20]">
      <header className="sticky top-0 z-40 border-b border-[#e0e0df] bg-[#ffffff]/95 backdrop-blur-sm">
        <div className="mx-auto flex h-[72px] max-w-[1200px] items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => setView("landing")}
              className="flex items-center gap-2.5 rounded-lg text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff]"
            >
              <VoyshieldMark className="h-7 w-7" />
              <span className="text-[19px] font-medium tracking-[-0.02em] text-[#201f20]">
                Voyshield
              </span>
            </button>
            <span className="hidden border-l border-[#e0e0df] pl-4 text-xs font-medium text-[#606060] sm:inline">
              Live Operations · Target <span className="font-mono text-[#201f20]">VoyageMock</span>
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium ${
                connected
                  ? "border-[#047857]/30 bg-[#047857]/10 text-[#065f46]"
                  : "border-[#e0e0df] bg-[#f7f6f6] text-[#606060]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-[#047857]" : "bg-[#606060]"}`}
              />
              {connected ? "Live stream" : "Polling"}
            </span>
            <span
              className={`hidden rounded-full border px-3 py-1 text-[11px] font-medium sm:inline-flex ${
                pendingCount > 0
                  ? "border-[#b45309]/30 bg-[#b45309]/10 text-[#92400e]"
                  : "border-[#e0e0df] bg-[#f7f6f6] text-[#606060]"
              }`}
            >
              {pendingCount} pending
            </span>
            <button
              type="button"
              onClick={() => void refresh()}
              className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-3.5 py-1.5 text-xs font-medium text-[#201f20] transition hover:bg-[#f7f6f6]"
            >
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setView("landing")}
              className="rounded-full bg-[#2e5bff] px-4 py-1.5 text-xs font-medium text-[#fcfcfd] transition hover:bg-[#234be0]"
            >
              Overview Site
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-[1200px] px-6 py-8">
        {error && (
          <div className="mb-6 rounded-lg border border-[#b91c1c]/30 bg-[#b91c1c]/10 px-4 py-3 text-xs text-[#991b1b]">
            {error}
          </div>
        )}

        <nav className="mb-8 flex flex-wrap gap-2 border-b border-[#e0e0df] pb-5" aria-label="Dashboard sections">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`rounded-full border px-4 py-2 text-xs font-medium transition ${
                tab === item.id
                  ? "border-[#2e5bff] bg-[#2e5bff] text-[#fcfcfd]"
                  : "border-[#e0e0df] bg-[#ffffff] text-[#494949] hover:bg-[#f7f6f6] hover:text-[#201f20]"
              }`}
            >
              {item.label}
              {item.id === "live" && pendingCount > 0 && (
                <span className="ml-1.5 rounded-full bg-[#ffffff] px-1.5 py-0.5 text-[10px] font-semibold text-[#2e5bff]">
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

        <footer className="mt-12 border-t border-[#e0e0df] pt-5 text-xs text-[#606060]">
          All outbound traffic flows through SafeHttpClient · audit records are
          PII-redacted · Human-in-the-Loop gate pauses payment-path mutations.
        </footer>
      </div>
    </div>
  );
}
