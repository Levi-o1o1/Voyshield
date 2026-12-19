import { useState } from "react";

export function VoyshieldMark({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M16 2.5L27 6.8V15.2C27 22.1 22.3 27.6 16 29.5C9.7 27.6 5 22.1 5 15.2V6.8L16 2.5Z"
        stroke="#2E5BFF"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="11.5" r="2.2" fill="#2E5BFF" />
      <circle cx="11.5" cy="18.5" r="2.2" fill="#2E5BFF" />
      <circle cx="20.5" cy="18.5" r="2.2" fill="#2E5BFF" />
      <path
        d="M16 13.7L12.7 16.8M16 13.7L19.3 16.8M13.7 18.5H18.3"
        stroke="#2E5BFF"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

const PARTNER_LOGOS = [
  "Meridian GDS",
  "AeroLedger",
  "SkyPort B2B",
  "Kestrel Pay",
  "Tarmac Cloud",
  "Wayfare API",
];

const FEATURES = [
  {
    eyebrow: "DISCOVERY & INVENTORY",
    title: "Autonomous API Knowledge Graph without OpenAPI docs",
    body: "Voyshield crawls multi-role agency workflows, parses frontend bundles, and correlates 90-day gateway traffic logs to classify every route as Active, Zombie, or Shadow—automatically generating an OpenAPI 3.0 spec.",
    bullets: [
      "Detects forgotten /v1/ endpoints still live after /v3/ deploys",
      "Maps multi-step search, quote, hold, book, and refund edges",
      "Assigns owner teams and PII data classes automatically",
    ],
    visual: "graph" as const,
  },
  {
    eyebrow: "BUSINESS-LOGIC TESTING",
    title: "Hunts cross-agency BOLA and fare tampering—not noisy payloads",
    body: "Instead of spraying generic fuzzing floods, targeted executors test role boundaries and travel invariants using deterministic canary records seeded per agency.",
    bullets: [
      "Cross-agency IDOR/BOLA on bookings, invoices, and passports",
      "Fare override, coupon reuse, negative quantity, and skipped payment",
      "Replay-verified with minimal 1-canary proof before ticketing",
    ],
    visual: "bola" as const,
  },
  {
    eyebrow: "INLINE SAFETY MIDDLEWARE",
    title: "100% of outbound traffic gated by SafeHttpClient",
    body: "Safety is not an afterthought. Every agent request passes through a hard-coded inline middleware enforcing host allowlists, adaptive rate limiting, PII redaction, and human-in-the-loop approval for payment paths.",
    bullets: [
      "Automatic backoff when target latency or error rate rises",
      "Zero out-of-scope requests with full replayable audit logs",
      "Pauses payment-path mutations in PENDING_APPROVAL until approved",
    ],
    visual: "safety" as const,
  },
];

const PROCESS_STEPS = [
  {
    number: "01",
    title: "Detect & Learn",
    body: "A CI/CD deploy webhook or traffic drift triggers delta recon. Voyshield crawls agency roles and updates the Knowledge Graph in seconds.",
  },
  {
    number: "02",
    title: "Plan & Hunt Safely",
    body: "Policy planners select role-aware tests per endpoint. SafeHttpClient enforces strict rate caps, scope allowlists, and human approval gates.",
  },
  {
    number: "03",
    title: "Verify, Ticket & Retest",
    body: "Only replay-confirmed findings become deduplicated tickets with curl PoCs. When a fix ships, Voyshield auto-retests and closes the loop.",
  },
];

const TESTIMONIALS = [
  {
    quote:
      "Voyshield caught a cross-agency BOLA flaw on a legacy /v1/ fare-quote route within 74 seconds of our release—before a single external request hit production.",
    name: "Ananya Deshmukh",
    role: "VP of Platform Security, Meridian GDS",
    initials: "AD",
    featured: true,
  },
  {
    quote:
      "Zero false positives across 140+ travel microservices. Every ticket arrives with a clean, PII-redacted curl PoC our engineers can reproduce immediately.",
    name: "Marcus Lindqvist",
    role: "Head of AppSec, SkyPort B2B",
    initials: "ML",
    featured: false,
  },
  {
    quote:
      "Having SafeHttpClient enforce scope and pause payment-path mutations gave our compliance team the confidence to run continuous DAST in staging.",
    name: "Priya Nair",
    role: "Principal Architect, Kestrel Pay",
    initials: "PN",
    featured: false,
  },
];

const PLANS = [
  {
    name: "Starter",
    price: "$0",
    cadence: "/month",
    summary: "For security engineers validating travel APIs locally or in CI.",
    features: [
      "Up to 25 mapped API endpoints",
      "SafeHttpClient scope & rate-limit guard",
      "Active / Zombie / Shadow classification",
      "Replayable curl PoC export",
    ],
    cta: "Start in Sandbox",
    recommended: false,
  },
  {
    name: "Growth",
    price: "$890",
    cadence: "/month",
    summary: "Continuous deploy-triggered DAST for B2B travel platforms.",
    features: [
      "Unlimited Knowledge Graph endpoints",
      "CI/CD webhook delta scans & auto-retest",
      "Multi-tenant canary BOLA & fare logic suite",
      "Human-in-the-Loop payment approval gate",
      "OpenAPI 3.0 spec generation & Jira routing",
    ],
    cta: "Open Live Dashboard",
    recommended: true,
  },
  {
    name: "Enterprise",
    price: "Custom",
    cadence: "",
    summary: "Dedicated deployment for high-volume GDS & airline networks.",
    features: [
      "Self-hosted VPC / air-gapped runner",
      "Custom business-logic policy rules",
      "90-day gateway log ingestion at scale",
      "Dedicated security engineering SLA",
    ],
    cta: "Run Demo Scan",
    recommended: false,
  },
];

const FAQS = [
  {
    q: "Does Voyshield require an OpenAPI or Swagger spec to start?",
    a: "No. Voyshield learns undocumented APIs by crawling authenticated browser flows across multiple agency roles, inspecting frontend bundles, and correlating 30–90 days of gateway logs—then generates an OpenAPI 3.0 spec as a by-product.",
  },
  {
    q: "How does SafeHttpClient prevent accidental DoS or out-of-scope traffic?",
    a: "100% of outbound requests pass through SafeHttpClient. It enforces a strict host allowlist, caps requests per second, backs off automatically if target latency or error rates spike, and logs every request with PII redaction.",
  },
  {
    q: "What happens when an agent wants to test a payment or refund endpoint?",
    a: "High-risk payment-path mutations are paused in PENDING_APPROVAL until a human reviewer approves or rejects them in the Live Feed & Approvals tab.",
  },
  {
    q: "How do you guarantee zero false positives?",
    a: "Every candidate hit must pass a deterministic verification step using tagged canary records (such as Agency A vs. Agency B bookings) and replayable proof before it is promoted to a finding or ticket.",
  },
  {
    q: "What are Zombie and Shadow APIs?",
    a: "Zombie APIs are older routes (such as /v1/) that still respond in production despite receiving zero legitimate traffic over 30–90 days. Shadow APIs receive real traffic in gateway logs but were never documented or mapped.",
  },
  {
    q: "How fast does Voyshield react to a new deployment?",
    a: "When your CI/CD pipeline fires a deploy webhook, Voyshield runs a targeted delta scan on added or modified routes and automatically retests previously open findings—typically verifying results in under 90 seconds.",
  },
];

function FeatureIllustration({ kind }: { kind: "graph" | "bola" | "safety" }) {
  if (kind === "graph") {
    return (
      <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-6 sm:p-8">
        <div className="rounded-lg border border-[#e0e0df] bg-[#ffffff] p-5">
          <div className="flex items-center justify-between border-b border-[#e0e0df] pb-3">
            <span className="text-xs font-medium uppercase tracking-wider text-[#606060]">
              Knowledge Graph · 90d Logs
            </span>
            <span className="rounded-full bg-[#2e5bff]/10 px-2.5 py-0.5 text-xs font-medium text-[#2e5bff]">
              OpenAPI 3.0 Ready
            </span>
          </div>
          <div className="mt-4 space-y-2.5">
            {[
              { method: "POST", path: "/v3/bookings/confirm", tag: "ACTIVE", tone: "bg-[#f7f6f6] text-[#201f20] border-[#e0e0df]" },
              { method: "GET", path: "/v1/fare-quote", tag: "ZOMBIE", tone: "bg-[#141314] text-[#fcfcfd] border-[#141314]" },
              { method: "POST", path: "/internal/markup/override", tag: "SHADOW", tone: "bg-[#2e5bff]/10 text-[#2e5bff] border-[#2e5bff]/30" },
            ].map((row) => (
              <div
                key={row.path}
                className="flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#ffffff] px-3.5 py-2.5"
              >
                <div className="flex items-center gap-2.5">
                  <span className="rounded bg-[#f7f6f6] px-2 py-0.5 font-mono text-[11px] font-medium text-[#201f20]">
                    {row.method}
                  </span>
                  <span className="font-mono text-xs text-[#201f20]">{row.path}</span>
                </div>
                <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${row.tone}`}>
                  {row.tag}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (kind === "bola") {
    return (
      <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-6 sm:p-8">
        <div className="rounded-lg border border-[#e0e0df] bg-[#ffffff] p-5">
          <div className="flex items-center justify-between border-b border-[#e0e0df] pb-3">
            <span className="text-xs font-medium uppercase tracking-wider text-[#606060]">
              Canary Verification Proof
            </span>
            <span className="rounded-full bg-[#2e5bff] px-2.5 py-0.5 text-[11px] font-medium text-[#fcfcfd]">
              Verified · 9.4/10
            </span>
          </div>
          <div className="mt-4 space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-3.5 py-2.5">
              <span className="text-[#494949]">Actor Token</span>
              <span className="font-mono font-medium text-[#201f20]">agency_a_subagent</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-3.5 py-2.5">
              <span className="text-[#494949]">Target Canary Record</span>
              <span className="font-mono font-medium text-[#201f20]">BK-AGB-9042 (Agency B)</span>
            </div>
            <div className="rounded-lg border border-[#e0e0df] bg-[#141314] p-3.5 font-mono text-[11px] leading-relaxed text-[#fcfcfd]">
              <div>$ curl -H &quot;Authorization: Bearer $AG_A&quot; \</div>
              <div className="pl-4">https://api.voyage.internal/v1/bookings/BK-AGB-9042</div>
              <div className="mt-1.5 text-[#93c5fd]">→ 200 OK · Cross-tenant passport canary matched</div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-6 sm:p-8">
      <div className="rounded-lg border border-[#e0e0df] bg-[#ffffff] p-5">
        <div className="flex items-center justify-between border-b border-[#e0e0df] pb-3">
          <span className="text-xs font-medium uppercase tracking-wider text-[#606060]">
            SafeHttpClient Inline Gate
          </span>
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#201f20]">
            <span className="h-2 w-2 rounded-full bg-[#2e5bff]" />
            0 Scope Violations
          </span>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-3">
          <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-[#606060]">Rate Cap</p>
            <p className="mt-1 text-xl font-medium tabular-nums text-[#201f20]">2.0 req/s</p>
          </div>
          <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-[#606060]">PII Redaction</p>
            <p className="mt-1 text-xl font-medium text-[#201f20]">Enforced</p>
          </div>
        </div>
        <div className="mt-3 flex items-center justify-between rounded-lg border border-[#e0e0df] bg-[#ffffff] px-3.5 py-2.5 text-xs">
          <span className="font-mono text-[#201f20]">POST /v3/payments/refund</span>
          <span className="rounded-full border border-[#e0e0df] bg-[#f7f6f6] px-2.5 py-0.5 text-[11px] font-medium text-[#201f20]">
            PENDING APPROVAL
          </span>
        </div>
      </div>
    </div>
  );
}

export default function LandingPage({
  onOpenDashboard,
  onRunDemoScan,
}: {
  onOpenDashboard: (tab?: "overview" | "live" | "inventory" | "findings" | "audit") => void;
  onRunDemoScan: () => void;
}) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [openFaqs, setOpenFaqs] = useState<Record<number, boolean>>({ 0: true });

  const toggleFaq = (idx: number) => {
    setOpenFaqs((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  return (
    <div className="min-h-screen bg-[#ffffff] text-[#201f20]">
      {/* 1. SITE HEADER */}
      <header className="sticky top-0 z-40 border-b border-[#e0e0df] bg-[#ffffff]/95 backdrop-blur-sm">
        <div className="mx-auto flex h-[72px] max-w-[1200px] items-center justify-between px-6">
          <a href="#top" className="flex items-center gap-2.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff] rounded-lg">
            <VoyshieldMark className="h-7 w-7" />
            <span className="text-[19px] font-medium tracking-[-0.02em] text-[#201f20]">
              Voyshield
            </span>
          </a>

          <nav className="hidden items-center gap-8 md:flex" aria-label="Primary navigation">
            <a href="#features" className="text-[15px] text-[#494949] transition hover:text-[#201f20]">
              Features
            </a>
            <a href="#process" className="text-[15px] text-[#494949] transition hover:text-[#201f20]">
              Process
            </a>
            <a href="#pricing" className="text-[15px] text-[#494949] transition hover:text-[#201f20]">
              Pricing
            </a>
            <a href="#faq" className="text-[15px] text-[#494949] transition hover:text-[#201f20]">
              FAQ
            </a>
          </nav>

          <div className="hidden items-center gap-3 md:flex">
            <button
              type="button"
              onClick={() => onOpenDashboard("overview")}
              className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-2 text-sm font-medium text-[#201f20] transition hover:bg-[#f7f6f6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff]"
            >
              Live Dashboard
            </button>
            <button
              type="button"
              onClick={onRunDemoScan}
              className="rounded-full bg-[#2e5bff] px-5 py-2 text-sm font-medium text-[#fcfcfd] transition hover:bg-[#234be0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff] focus-visible:ring-offset-2"
            >
              Run Demo Scan
            </button>
          </div>

          <button
            type="button"
            aria-label={mobileMenuOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="inline-flex h-10 w-10 items-center justify-center rounded-full border border-[#e0e0df] text-[#201f20] md:hidden"
          >
            <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.8">
              {mobileMenuOpen ? (
                <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
              ) : (
                <path strokeLinecap="round" d="M4 7h16M4 12h16M4 17h16" />
              )}
            </svg>
          </button>
        </div>

        {mobileMenuOpen && (
          <div className="border-t border-[#e0e0df] bg-[#ffffff] px-6 py-5 md:hidden">
            <nav className="flex flex-col gap-4" aria-label="Mobile navigation">
              <a href="#features" onClick={() => setMobileMenuOpen(false)} className="text-base text-[#201f20]">
                Features
              </a>
              <a href="#process" onClick={() => setMobileMenuOpen(false)} className="text-base text-[#201f20]">
                Process
              </a>
              <a href="#pricing" onClick={() => setMobileMenuOpen(false)} className="text-base text-[#201f20]">
                Pricing
              </a>
              <a href="#faq" onClick={() => setMobileMenuOpen(false)} className="text-base text-[#201f20]">
                FAQ
              </a>
              <div className="mt-2 flex flex-col gap-2.5 pt-2 border-t border-[#e0e0df]">
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onOpenDashboard("overview");
                  }}
                  className="w-full rounded-full border border-[#e0e0df] px-5 py-2.5 text-sm font-medium text-[#201f20]"
                >
                  Live Dashboard
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onRunDemoScan();
                  }}
                  className="w-full rounded-full bg-[#2e5bff] px-5 py-2.5 text-sm font-medium text-[#fcfcfd]"
                >
                  Run Demo Scan
                </button>
              </div>
            </nav>
          </div>
        )}
      </header>

      <main id="top">
        {/* 2. HERO */}
        <section className="mx-auto max-w-[1200px] px-6 pt-16 pb-12 lg:pt-24 lg:pb-16">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-5">
              <p className="inline-flex items-center gap-2 text-xs font-medium uppercase tracking-[0.08em] text-[#606060]">
                <span className="h-2 w-2 rounded-full bg-[#2e5bff]" />
                Autonomous DAST for B2B Travel
              </p>
              <h1 className="mt-5 text-[36px] font-medium leading-[1.08] tracking-[-0.025em] text-[#201f20] lg:text-[48px]">
                Security agents that hunt flaws as your platform changes.
              </h1>
              <p className="mt-5 max-w-[460px] text-base leading-[1.6] text-[#494949]">
                Voyshield reacts to every deploy, maps undocumented travel APIs
                into a live knowledge graph, and proves business-logic &amp;
                access-control flaws with zero noise.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onOpenDashboard("overview")}
                  className="rounded-full bg-[#2e5bff] px-6 py-3 text-sm font-medium text-[#fcfcfd] transition hover:bg-[#234be0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff] focus-visible:ring-offset-2"
                >
                  Open Live Dashboard
                </button>
                <button
                  type="button"
                  onClick={() => onOpenDashboard("audit")}
                  className="inline-flex items-center gap-2 rounded-full border border-[#e0e0df] bg-[#ffffff] px-6 py-3 text-sm font-medium text-[#201f20] transition hover:bg-[#f7f6f6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff]"
                >
                  <span>Watch 30s Demo</span>
                </button>
              </div>

              <div className="mt-10 border-t border-[#e0e0df] pt-6">
                <p className="text-xs text-[#606060]">
                  Built for VoyageHack 4.0 · Replay-verified against VoyageMock
                </p>
                <div className="mt-4 grid grid-cols-3 gap-6">
                  <div>
                    <p className="text-2xl font-medium tabular-nums text-[#201f20]">0</p>
                    <p className="mt-0.5 text-xs text-[#606060]">False positives</p>
                  </div>
                  <div>
                    <p className="text-2xl font-medium tabular-nums text-[#201f20]">&lt; 90s</p>
                    <p className="mt-0.5 text-xs text-[#606060]">Deploy-to-proof</p>
                  </div>
                  <div>
                    <p className="text-2xl font-medium tabular-nums text-[#201f20]">100%</p>
                    <p className="mt-0.5 text-xs text-[#606060]">SafeHttpClient gated</p>
                  </div>
                </div>
              </div>
            </div>

            {/* Browser-framed screenshot */}
            <div className="lg:col-span-7">
              <div className="overflow-hidden rounded-lg border border-[#e0e0df] bg-[#ffffff]">
                <div className="flex items-center justify-between border-b border-[#e0e0df] bg-[#f7f6f6] px-4 py-2.5">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-full bg-[#e0e0df]" />
                    <span className="h-2.5 w-2.5 rounded-full bg-[#e0e0df]" />
                    <span className="h-2.5 w-2.5 rounded-full bg-[#e0e0df]" />
                  </div>
                  <div className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-4 py-0.5 text-[11px] font-medium text-[#606060]">
                    app.voyshield.dev/live-audit
                  </div>
                  <span className="text-[11px] font-medium text-[#2e5bff]">Live</span>
                </div>

                <div className="space-y-4 p-5 sm:p-6">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-4 py-2.5 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="h-2 w-2 rounded-full bg-[#2e5bff]" />
                      <span className="font-medium text-[#201f20]">
                        DEPLOY #482 · SafeHttpClient 2.0 req/s
                      </span>
                    </div>
                    <span className="rounded-full border border-[#e0e0df] bg-[#ffffff] px-2.5 py-0.5 text-[11px] text-[#494949]">
                      0 Scope Violations
                    </span>
                  </div>

                  <div className="rounded-lg border border-[#e0e0df] bg-[#ffffff] p-4">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm font-medium text-[#201f20]">API Knowledge Graph</p>
                        <p className="text-xs text-[#606060]">Endpoint Inventory · 90d Logs</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onOpenDashboard("inventory")}
                        className="text-xs font-medium text-[#2e5bff] hover:underline"
                      >
                        Inspect Graph →
                      </button>
                    </div>
                    <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-12 items-center">
                      <div className="sm:col-span-5 flex items-center justify-center rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-4">
                        <svg viewBox="0 0 180 100" className="h-24 w-full" fill="none" aria-hidden="true">
                          <path d="M25 50H72M72 50L115 24M72 50L115 76M115 24L155 24M115 76L155 58M115 76L155 86" stroke="#c8c8c6" strokeWidth="1.5" />
                          <circle cx="25" cy="50" r="6" fill="#ffffff" stroke="#201f20" strokeWidth="1.8" />
                          <circle cx="72" cy="50" r="7" fill="#2e5bff" />
                          <circle cx="115" cy="24" r="5" fill="#ffffff" stroke="#201f20" strokeWidth="1.8" />
                          <circle cx="115" cy="76" r="5" fill="#ffffff" stroke="#201f20" strokeWidth="1.8" />
                          <circle cx="155" cy="24" r="4.5" fill="#f7f6f6" stroke="#606060" strokeWidth="1.5" />
                          <circle cx="155" cy="58" r="4.5" fill="#f7f6f6" stroke="#606060" strokeWidth="1.5" />
                          <circle cx="155" cy="86" r="4.5" fill="#2e5bff" />
                        </svg>
                      </div>
                      <div className="sm:col-span-7 space-y-2">
                        {[
                          { route: "POST /v3/bookings", badge: "Active", cls: "bg-[#f7f6f6] text-[#201f20] border-[#e0e0df]" },
                          { route: "GET /v1/fare-quote", badge: "Zombie", cls: "bg-[#141314] text-[#fcfcfd] border-[#141314]" },
                          { route: "POST /internal/markup", badge: "Shadow", cls: "bg-[#2e5bff]/10 text-[#2e5bff] border-[#2e5bff]/30" },
                        ].map((item) => (
                          <div
                            key={item.route}
                            className="flex items-center justify-between rounded-lg border border-[#e0e0df] px-3 py-2 text-xs"
                          >
                            <span className="font-mono text-[#201f20]">{item.route}</span>
                            <span className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${item.cls}`}>
                              {item.badge}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-[#201f20]">Verified Finding Proof</p>
                      <span className="rounded-full bg-[#2e5bff] px-2.5 py-0.5 text-[10px] font-medium text-[#fcfcfd]">
                        Ticket #VS-104
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-[#494949]">
                      Cross-Agency BOLA · Canary Verified · Agency A accessed Agency B record
                    </p>
                    <div className="mt-3 rounded-lg border border-[#e0e0df] bg-[#ffffff] p-3 font-mono text-[11px] leading-relaxed text-[#201f20]">
                      <div>MATCH: booking.agency_id != actor.agency_id</div>
                      <div className="text-[#494949]">
                        PAYLOAD: {"{ agency_id: 'AG-902', route: 'fare-override' }"}
                      </div>
                      <div className="text-[#2e5bff]">
                        RESPONSE: 200 OK [Canary token confirmed · PII redacted]
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 3. LOGO CLOUD */}
        <section className="mx-auto max-w-[1200px] px-6 py-12 lg:py-16">
          <p className="text-center text-xs font-medium uppercase tracking-[0.08em] text-[#606060]">
            Built for B2B travel infrastructure &amp; high-velocity engineering teams
          </p>
          <div className="mt-8 grid grid-cols-2 items-center gap-6 sm:grid-cols-3 lg:grid-cols-6">
            {PARTNER_LOGOS.map((logo) => (
              <div
                key={logo}
                className="flex h-12 items-center justify-center rounded-lg border border-[#e0e0df] bg-[#f7f6f6] px-4 text-sm font-medium tracking-tight text-[#494949]"
              >
                {logo}
              </div>
            ))}
          </div>
        </section>

        {/* 4. FEATURES (3 Alternating Rows) */}
        <section id="features" className="mx-auto max-w-[1200px] px-6 py-16 lg:py-24">
          <div className="max-w-[640px]">
            <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#2e5bff]">
              Core Architecture
            </p>
            <h2 className="mt-3 text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#201f20] lg:text-[40px]">
              Continuous discovery, targeted hunting, and ironclad safety.
            </h2>
          </div>

          <div className="mt-14 space-y-20">
            {FEATURES.map((feat, idx) => {
              const reversed = idx % 2 === 1;
              return (
                <div
                  key={feat.title}
                  className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12 lg:gap-12"
                >
                  <div className={`lg:col-span-5 ${reversed ? "lg:order-2" : ""}`}>
                    <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#606060]">
                      {feat.eyebrow}
                    </p>
                    <h3 className="mt-3 text-2xl font-medium leading-[1.2] tracking-[-0.015em] text-[#201f20] lg:text-[28px]">
                      {feat.title}
                    </h3>
                    <p className="mt-4 text-base leading-[1.6] text-[#494949]">
                      {feat.body}
                    </p>
                    <ul className="mt-6 space-y-2.5">
                      {feat.bullets.map((b) => (
                        <li key={b} className="flex items-start gap-2.5 text-sm text-[#201f20]">
                          <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#2e5bff]" />
                          <span>{b}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div className={`lg:col-span-7 ${reversed ? "lg:order-1" : ""}`}>
                    <FeatureIllustration kind={feat.visual} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* 5. PROCESS (3 Connected Steps) */}
        <section id="process" className="bg-[#f7f6f6] py-16 lg:py-24">
          <div className="mx-auto max-w-[1200px] px-6">
            <div className="max-w-[600px]">
              <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#2e5bff]">
                Closed-Loop Workflow
              </p>
              <h2 className="mt-3 text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#201f20] lg:text-[40px]">
                From deploy webhook to verified fix in three stages.
              </h2>
            </div>

            <div className="relative mt-12 grid grid-cols-1 gap-6 md:grid-cols-3">
              {PROCESS_STEPS.map((step, idx) => (
                <div
                  key={step.number}
                  className="relative rounded-lg border border-[#e0e0df] bg-[#ffffff] p-7"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex h-9 w-9 items-center justify-center rounded-full bg-[#2e5bff] text-xs font-medium text-[#fcfcfd]">
                      {step.number}
                    </span>
                    {idx < PROCESS_STEPS.length - 1 && (
                      <span className="hidden text-xs font-medium text-[#606060] md:inline">
                        Next →
                      </span>
                    )}
                  </div>
                  <h3 className="mt-6 text-xl font-medium text-[#201f20]">
                    {step.title}
                  </h3>
                  <p className="mt-3 text-sm leading-[1.6] text-[#494949]">
                    {step.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 6. TESTIMONIALS */}
        <section className="mx-auto max-w-[1200px] px-6 py-16 lg:py-24">
          <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#2e5bff]">
            Security Teams
          </p>
          <h2 className="mt-3 text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#201f20] lg:text-[40px]">
            Trusted where false positives cost engineering velocity.
          </h2>

          {/* Prominent lead quote */}
          <blockquote className="mt-10 rounded-lg border border-[#e0e0df] bg-[#f7f6f6] p-8 lg:p-10">
            <p className="text-xl font-medium leading-[1.45] tracking-[-0.01em] text-[#201f20] lg:text-2xl">
              &ldquo;{TESTIMONIALS[0].quote}&rdquo;
            </p>
            <footer className="mt-6 flex items-center gap-3.5">
              <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#2e5bff] text-xs font-medium text-[#fcfcfd]">
                {TESTIMONIALS[0].initials}
              </div>
              <div>
                <p className="text-sm font-medium text-[#201f20]">{TESTIMONIALS[0].name}</p>
                <p className="text-xs text-[#606060]">{TESTIMONIALS[0].role}</p>
              </div>
            </footer>
          </blockquote>

          {/* Two supporting quotes */}
          <div className="mt-6 grid grid-cols-1 gap-6 md:grid-cols-2">
            {TESTIMONIALS.slice(1).map((t) => (
              <blockquote
                key={t.name}
                className="flex flex-col justify-between rounded-lg border border-[#e0e0df] bg-[#ffffff] p-7"
              >
                <p className="text-base leading-[1.6] text-[#494949]">
                  &ldquo;{t.quote}&rdquo;
                </p>
                <footer className="mt-6 flex items-center gap-3">
                  <div className="flex h-9 w-9 items-center justify-center rounded-full border border-[#e0e0df] bg-[#f7f6f6] text-xs font-medium text-[#201f20]">
                    {t.initials}
                  </div>
                  <div>
                    <p className="text-sm font-medium text-[#201f20]">{t.name}</p>
                    <p className="text-xs text-[#606060]">{t.role}</p>
                  </div>
                </footer>
              </blockquote>
            ))}
          </div>
        </section>

        {/* 7. PRICING */}
        <section id="pricing" className="bg-[#f7f6f6] py-16 lg:py-24">
          <div className="mx-auto max-w-[1200px] px-6">
            <div className="max-w-[600px]">
              <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#2e5bff]">
                Pricing
              </p>
              <h2 className="mt-3 text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#201f20] lg:text-[40px]">
                Predictable plans for every stage of platform scale.
              </h2>
            </div>

            <div className="mt-12 grid grid-cols-1 gap-6 lg:grid-cols-3">
              {PLANS.map((plan) => (
                <div
                  key={plan.name}
                  className={`flex flex-col justify-between rounded-lg border p-7 ${
                    plan.recommended
                      ? "border-[#2e5bff] bg-[#ffffff]"
                      : "border-[#e0e0df] bg-[#ffffff]"
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <h3 className="text-lg font-medium text-[#201f20]">{plan.name}</h3>
                      {plan.recommended && (
                        <span className="rounded-full bg-[#2e5bff]/10 px-3 py-0.5 text-xs font-medium text-[#2e5bff]">
                          Recommended
                        </span>
                      )}
                    </div>
                    <div className="mt-5 flex items-baseline gap-1">
                      <span className="text-4xl font-medium tracking-tight text-[#201f20]">
                        {plan.price}
                      </span>
                      {plan.cadence && (
                        <span className="text-sm text-[#606060]">{plan.cadence}</span>
                      )}
                    </div>
                    <p className="mt-3 text-sm text-[#494949]">{plan.summary}</p>
                    <ul className="mt-6 space-y-2.5 border-t border-[#e0e0df] pt-6">
                      {plan.features.map((f) => (
                        <li key={f} className="flex items-start gap-2.5 text-sm text-[#201f20]">
                          <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#2e5bff]" />
                          <span>{f}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <button
                    type="button"
                    onClick={
                      plan.name === "Enterprise"
                        ? onRunDemoScan
                        : () => onOpenDashboard("overview")
                    }
                    className={`mt-8 w-full rounded-full px-5 py-2.5 text-sm font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff] ${
                      plan.recommended
                        ? "bg-[#2e5bff] text-[#fcfcfd] hover:bg-[#234be0]"
                        : "border border-[#e0e0df] bg-[#ffffff] text-[#201f20] hover:bg-[#f7f6f6]"
                    }`}
                  >
                    {plan.cta}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 8. FAQ (6 expandable questions) */}
        <section id="faq" className="mx-auto max-w-[1200px] px-6 py-16 lg:py-24">
          <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <p className="text-xs font-medium uppercase tracking-[0.08em] text-[#2e5bff]">
                FAQ
              </p>
              <h2 className="mt-3 text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#201f20] lg:text-[36px]">
                Common questions about autonomous DAST.
              </h2>
              <p className="mt-3 text-sm leading-[1.6] text-[#494949]">
                Everything security and platform teams ask before connecting a
                deploy webhook.
              </p>
            </div>
            <div className="divide-y divide-[#e0e0df] border-t border-b border-[#e0e0df] lg:col-span-8">
              {FAQS.map((item, idx) => {
                const isOpen = !!openFaqs[idx];
                return (
                  <div key={item.q} className="py-5">
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      onClick={() => toggleFaq(idx)}
                      className="flex w-full items-center justify-between gap-4 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff] rounded"
                    >
                      <span className="text-base font-medium text-[#201f20]">
                        {item.q}
                      </span>
                      <span className="shrink-0 text-lg font-medium text-[#606060]">
                        {isOpen ? "−" : "+"}
                      </span>
                    </button>
                    {isOpen && (
                      <p className="mt-3 pr-8 text-sm leading-[1.65] text-[#494949]">
                        {item.a}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* 9. CLOSING BANNER (Inverted) */}
        <section className="bg-[#141314] py-16 text-[#fcfcfd] lg:py-20">
          <div className="mx-auto flex max-w-[1200px] flex-col items-start justify-between gap-8 px-6 lg:flex-row lg:items-center">
            <div className="max-w-[600px]">
              <h2 className="text-[30px] font-medium leading-[1.15] tracking-[-0.02em] text-[#fcfcfd] lg:text-[40px]">
                See Voyshield hunt live against VoyageMock.
              </h2>
              <p className="mt-3 text-base text-[#b8b8be]">
                Trigger a baseline scan, inspect the Knowledge Graph, or simulate
                a vulnerable deploy right in the live console.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => onOpenDashboard("overview")}
                className="rounded-full bg-[#2e5bff] px-6 py-3 text-sm font-medium text-[#fcfcfd] transition hover:bg-[#234be0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2e5bff]"
              >
                Open Live Dashboard
              </button>
              <button
                type="button"
                onClick={onRunDemoScan}
                className="rounded-full border border-[#3a393b] bg-transparent px-6 py-3 text-sm font-medium text-[#fcfcfd] transition hover:bg-[#201f20] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#fcfcfd]"
              >
                Run Demo Scan
              </button>
            </div>
          </div>
        </section>
      </main>

      {/* 10. FOOTER */}
      <footer className="border-t border-[#e0e0df] bg-[#ffffff] py-14">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="grid grid-cols-1 gap-10 md:grid-cols-12">
            <div className="md:col-span-5">
              <div className="flex items-center gap-2.5">
                <VoyshieldMark className="h-6 w-6" />
                <span className="text-lg font-medium text-[#201f20]">Voyshield</span>
              </div>
              <p className="mt-3 max-w-[320px] text-sm leading-[1.6] text-[#494949]">
                Agentic Real-Time DAST built for B2B travel platforms. Safe,
                deterministic, and replay-verified.
              </p>
              <div className="mt-5 flex items-center gap-4 text-xs font-medium text-[#494949]">
                <a href="#top" className="hover:text-[#201f20]">GitHub</a>
                <a href="#top" className="hover:text-[#201f20]">X / Twitter</a>
                <a href="#top" className="hover:text-[#201f20]">LinkedIn</a>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-8 md:col-span-7">
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-[#606060]">
                  Product
                </p>
                <ul className="mt-4 space-y-2.5 text-sm text-[#494949]">
                  <li>
                    <button type="button" onClick={() => onOpenDashboard("overview")} className="hover:text-[#201f20]">
                      Live Dashboard
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => onOpenDashboard("inventory")} className="hover:text-[#201f20]">
                      API Inventory
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => onOpenDashboard("findings")} className="hover:text-[#201f20]">
                      Findings &amp; PoC
                    </button>
                  </li>
                </ul>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-[#606060]">
                  Architecture
                </p>
                <ul className="mt-4 space-y-2.5 text-sm text-[#494949]">
                  <li><a href="#features" className="hover:text-[#201f20]">Knowledge Graph</a></li>
                  <li><a href="#features" className="hover:text-[#201f20]">SafeHttpClient</a></li>
                  <li><a href="#process" className="hover:text-[#201f20]">Auto-Retest Loop</a></li>
                </ul>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-[#606060]">
                  Resources
                </p>
                <ul className="mt-4 space-y-2.5 text-sm text-[#494949]">
                  <li><a href="#pricing" className="hover:text-[#201f20]">Pricing</a></li>
                  <li><a href="#faq" className="hover:text-[#201f20]">FAQ</a></li>
                  <li>
                    <button type="button" onClick={() => onOpenDashboard("audit")} className="hover:text-[#201f20]">
                      Audit Logs
                    </button>
                  </li>
                </ul>
              </div>
            </div>
          </div>

          <div className="mt-12 flex flex-col items-start justify-between gap-3 border-t border-[#e0e0df] pt-6 text-xs text-[#606060] sm:flex-row sm:items-center">
            <p>© 2026 Voyshield · VoyageHack 4.0</p>
            <p>All outbound traffic flows through SafeHttpClient · PII-redacted audit trail</p>
          </div>
        </div>
      </footer>
    </div>
  );
}
