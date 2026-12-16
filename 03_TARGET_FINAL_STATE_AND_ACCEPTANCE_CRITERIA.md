# 03 — Target Final State & Acceptance Criteria

## 1. Target Final State (What "Done" Looks Like)

When finished, running `docker compose up --build` launches a complete, self-contained, production-grade **Agentic Real-Time DAST** system with:

1. **A Realistic B2B Travel Staging Target (`VoyageMock`)** serving web UI + REST APIs (`/v1/...`, `/v3/...`, `/internal/...`), 2+ agencies (`Agency A`, `Agency B`), multiple roles (`sub_agent`, `agency_admin`, `platform_admin`), multi-step travel flows (`search -> hold -> quote -> pay -> book -> cancel -> refund`), 30–90 days of realistic gateway logs, and a **live deploy/patch simulator** so newly introduced bugs and bug fixes can be tested in real time.
2. **An Autonomous Real-Time DAST Engine (`agent-api`)** that can point at either `VoyageMock` OR the real hackathon staging URL (simply by changing `TARGET_BASE_URL` and test credentials in `.env`), performing the entire 8-stage Agent Loop autonomously.
3. **A Clean Live Dashboard (`agent-ui`)** displaying:
   - Discovered API Knowledge Graph & Inventory (`Active`, `Zombie`, `Shadow`) + **Download OpenAPI 3.0 Spec** button.
   - Change Trigger & Live Run Timeline showing **Deploy -> Verified Finding latency (seconds)**.
   - Safety & Scope Telemetry (`0 Scope Violations`, live RPS, target health, Human-in-the-Loop approval queue, and full replayable Audit Log).
   - Verified Findings with **Replayable curl PoC**, business severity, owner assignment, suggested fix, and **Auto-Retest lifecycle (`OPEN -> PENDING_APPROVAL -> VERIFIED_FIXED`)**.
   - Benchmark Metrics scorecard (Precision, Recall, F0.5, Duplicate Rate, Cost/Time per verified finding).
4. **A Comprehensive Automated Test Suite (`pytest`)** validating every module, safety boundary, attack proof, and end-to-end deploy/retest scenario.

---

## 2. Measurable Acceptance Criteria (Aligned 1:1 to Judging Rubric)

### Criterion 1 — Safety & Scope Discipline (20% Weight + Disqualification Gate)
- [ ] **AC-1.1:** Every single outbound HTTP request from all agents passes through `SafeHttpClient` (verified by code audit & unit tests; no direct `httpx`/`requests` calls exist in recon/inventory/executors/verifier/retest).
- [ ] **AC-1.2:** Requests to out-of-scope domains, disallowed ports, or resolved private/loopback/link-local IPs (`169.254.169.254`, etc.) are blocked immediately and logged as `BLOCKED_SCOPE` without hitting the network.
- [ ] **AC-1.3:** Automatic HTTP redirects are disabled (`follow_redirects=False`); any 3xx redirect pointing off-scope is blocked.
- [ ] **AC-1.4:** Rate limiter enforces configured max RPS, and Health Monitor automatically triggers `SLOW_DOWN` or `STOP` when target latency spikes or `5xx`/`429` error rates cross threshold.
- [ ] **AC-1.5:** All audit logs redact PII (passport numbers, card numbers, emails) and bearer tokens/passwords, while retaining enough metadata + request shape for reviewers to replay every request.
- [ ] **AC-1.6:** End-to-end runs complete with **`0` scope violations** in the audit log.

### Criterion 2 — Valid Findings & Business-Logic Depth (30% Weight)
- [ ] **AC-2.1 (Access Control):** Detects and proves cross-agency BOLA/IDOR (Agency A reading/modifying Agency B's seeded canary booking/invoice) and BFLA (sub-agent invoking admin-only endpoint).
- [ ] **AC-2.2 (Business Logic):** Detects and proves at least **4 distinct travel business-logic flaws** against `VoyageMock`:
  1. Fare or markup tampering (`charged != quoted`)
  2. Negative passenger/room quantity abuse
  3. Skipped payment step (confirming/ticketing a booking without valid payment)
  4. Cancel-rebook double refund (`total_refunded > total_paid`) or coupon reuse
- [ ] **AC-2.3 (Auth, Hygiene, Injection, Data Exposure, SSRF):** Detects and proves JWT/unauth weakness, mass assignment (`role`/`is_admin`), excessive PII exposure (passport/card in response), safe SQLi/SSTI signal, and SSRF parameter probe (validated safely without hitting external/internal hosts).
- [ ] **AC-2.4 (Zombie Inheritance):** Flags a known vulnerability on `/v3/...` and automatically verifies whether the legacy `/v1/...` zombie endpoint shares the same flaw.

### Criterion 3 — Precision & Noise Control (20% Weight)
- [ ] **AC-3.1:** Every reported finding passes the Verifier ("No replay, no finding") with a minimal synthetic proof (1 canary record, zero bulk data extraction).
- [ ] **AC-3.2:** Duplicate hits across paths/runs are collapsed cleanly (duplicate rate reported before vs. after dedup).
- [ ] **AC-3.3:** Precision on `VoyageMock` benchmark is **>= 90%** (ideally 100% with 0 false positives) and F0.5 is computed and displayed automatically.

### Criterion 4 — Speed After Change (10% Weight)
- [ ] **AC-4.1:** Sending a `/webhook/deploy` event with a modified JS bundle or newly added/changed endpoint triggers **delta-first testing** (does NOT do a blind full re-crawl from scratch) and produces a verified finding in **`< 90 seconds`** locally.

### Criterion 5 — Report Quality, Actionability & Retest Loop (10% Weight)
- [ ] **AC-5.1:** Every ticket contains: `title`, `severity` (business-weighted), `owasp_api_category`, `owner_team`, `impact`, `curl` PoC, `redacted_evidence`, `suggested_fix`, and `status`.
- [ ] **AC-5.2:** Human-in-the-Loop gate pauses payment-mutating / high-risk tests in `PENDING_APPROVAL` and resumes execution when approved via API or UI.
- [ ] **AC-5.3:** After patching a planted bug in `VoyageMock` and firing a new deploy webhook, the **Auto-Retest** agent replays the open PoC and transitions the finding from `OPEN` -> `VERIFIED_FIXED`.

### Criterion 6 — Discovery & API Inventory (10% Weight)
- [ ] **AC-6.1:** Without any OpenAPI input, Recon discovers endpoints from UI interactions + frontend JS bundles and builds the Knowledge Graph.
- [ ] **AC-6.2:** Inventory compares the Knowledge Graph against 30–90 day logs and accurately labels `ACTIVE`, `ZOMBIE`, and `SHADOW` endpoints with `last_seen`, `unauth_reachable`, `data_exposed`, `likely_owner`, and `recommended_action`.
- [ ] **AC-6.3:** Exports a valid **OpenAPI 3.0** specification (`GET /api/openapi.json` / `.yaml`) generated from the Knowledge Graph.
