# 00 — Master Task List (Top-Level Execution & Verification Tracker)

> **Project:** Agentic Real-Time DAST — TBO Security Hackathon 2026 (`VOYAGEHACK 4.0`)  
> **Owner:** Ayush (Levi) & Team  
> **Usage for Coding Agent:** Work strictly in phase order. Do **not** mark a phase complete until all implementation tasks **and** its verification tests pass cleanly. Update checkboxes (`[ ]` -> `[/]` -> `[x]`) as you progress.

---

## High-Level Progress Tracker

- [x] **Phase 0:** Workspace Scaffolding, Docker Base & Mock B2B Travel Target (`VoyageMock`)
- [x] **Phase 1:** Inline Safety Layer (`SafeHttpClient`), Credential Vault, PII Redactor & Immutable Audit Log
- [ ] **Phase 2:** Change Triggers, Multi-Role Recon Agent, Knowledge Graph & OpenAPI 3.0 Generator
- [ ] **Phase 3:** API Inventory & Zombie / Shadow Classifier (+ Zombie Inheritance)
- [ ] **Phase 4:** Deterministic Policy Engine + Tier 0 & Tier 2 Attack Planners / Executors
- [ ] **Phase 5:** Verifier, Triage / Business Severity, Reporter, Human-in-the-Loop Gate & Auto-Retest Loop
- [ ] **Phase 6:** Live Dashboard UI, Full Docker Compose E2E Validation & Final Acceptance Audit

---

## Detailed Top-Level Phase & Test Gates

### Phase 0 — Workspace Scaffolding, Docker Base & Mock Travel Target
- [x] Initialize Python backend (`agent/`), React/Vite frontend (`dashboard/`), mock travel app (`mock_target/`), and shared `tests/` structure.
- [x] Create `.env.example`, `pyproject.toml` / `requirements.txt`, Dockerfiles, and base `docker-compose.yml`.
- [x] Build `VoyageMock` B2B travel target with 2 agencies (`Agency A`, `Agency B`), multiple roles (`sub_agent`, `agency_admin`, `platform_admin`), core flows (`search -> hold -> quote -> pay -> book -> cancel -> refund`), and **9+ planted vulnerabilities** (BOLA, BFLA, fare tampering, skip-pay, double refund, negative qty, JWT flaw, SSRF, PII leak, zombie `/v1/`, shadow `/internal/debug`).
- [x] Add a deploy/patch simulator endpoint or feature-flag toggle in `VoyageMock` (so live deploys & bug fixes can be simulated during tests and demos).
- [x] Generate realistic 30–90 day synthetic gateway access logs + sample HAR/JS bundles for `VoyageMock`.
- [x] **Gate Test 0:** `pytest tests/test_mock_target.py` passes; `VoyageMock` runs and serves normal booking flows cleanly.

### Phase 1 — Hard-Coded Inline Safety Layer & Audit System (CRITICAL — 20% Judging Weight + DQ Prevention)
- [x] Implement `SafeHttpClient` (`httpx` wrapper) as the **only** allowed outbound HTTP client across all agents.
- [x] Enforce host allowlist + post-DNS-resolution IP validation (block `127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `172.16.0.0/12`, `192.168.0.0/16`, IPv6 private/link-local unless explicitly allowlisted for local test target).
- [x] Disable automatic HTTP redirects (`follow_redirects=False`) and validate redirect targets against allowlist before any manual hop.
- [x] Implement Token-Bucket Rate Limiter + Target Health Monitor (auto slow-down on latency spikes / `429` / `5xx`, kill switch on sustained strain).
- [x] Implement Credential Vault (loads test tokens without exposing raw secrets to LLM prompts or logs) + PII Redactor (masks passport, card, email, JWTs).
- [x] Implement Immutable JSONL Audit Logger (logs every request/response metadata so reviewers can replay agent actions).
- [x] **Gate Test 1:** `pytest tests/test_safety_layer.py` passes — proves out-of-scope URLs, DNS-rebinding/private IPs, open redirects, rate-limit bursts, and unredacted PII leaks are **100% blocked**.

### Phase 2 — Change Triggers, Recon Agent, Knowledge Graph & OpenAPI Export
- [ ] Implement Change Trigger Service (`/webhook/deploy`, JS bundle hash/diff watcher, new-route log detector) producing a structured `ChangeDelta`.
- [ ] Implement Recon Agent:
  - [ ] Playwright multi-role, multi-agency browser crawler capturing XHR/Fetch traffic + HAR.
  - [ ] Static JS bundle route & parameter extractor (Tier 0 regex/AST + optional Tier 1 cheap LLM endpoint classifier).
  - [ ] Canary Seeder: creates tagged synthetic records under Agency B and Agency A (`canary_id`, `canary_passport`, etc.).
- [ ] Implement Shared Knowledge Graph (`SQLite + NetworkX`): nodes/edges for `Endpoint`, `Parameter`, `Role`, `Agency`, `BusinessFlow`, `DataClass`, `Owner`, `LastSeen`, `Status`.
- [ ] Implement OpenAPI 3.0 YAML/JSON exporter directly from the Knowledge Graph.
- [ ] **Gate Test 2:** `pytest tests/test_recon_and_graph.py` passes — discovers undocumented endpoints, builds multi-step flows (`hold -> pay -> cancel`), seeds canaries, and outputs a valid OpenAPI 3.0 spec.

### Phase 3 — API Inventory & Zombie / Shadow Classifier
- [ ] Implement 30–90 day Gateway/LB log ingestion, scanner-traffic filtering, and path templating (`/v3/bookings/9812` -> `/v3/bookings/{id}`).
- [ ] Classify every endpoint as `ACTIVE`, `ZOMBIE`, or `SHADOW` with `last_seen`, `unauth_reachable`, `exposed_data_classes`, `likely_owner`, and `recommended_action` (`decommission`, `restrict`, `update`).
- [ ] Implement version/path probing (`/v1/`, `/old/`, `/internal/`, `/test/`, `/beta/`) via `SafeHttpClient`.
- [ ] Implement **Zombie Inheritance** rule: if `/v3/<resource>` has a verified vulnerability, automatically schedule a verification check on `/v1/<resource>`.
- [ ] **Gate Test 3:** `pytest tests/test_inventory.py` passes — achieves high precision/recall identifying `ACTIVE`, `ZOMBIE` (`/v1/...`), and `SHADOW` (`/internal/...`) routes on `VoyageMock` logs.

### Phase 4 — Policy Engine + Specialist Attack Planners & Executors
- [ ] Implement Deterministic Orchestrator & Autonomy Policy Engine (`PROCEED`, `SLOW_DOWN`, `STOP`, `HAND_OVER`) with delta-first prioritization on deploys.
- [ ] Implement **Tier 0 Access Control Executor**: multi-agency BOLA/IDOR replay, BFLA role matrix replay, BOPLA/mass-assignment checks using seeded canaries.
- [ ] Implement **Tier 0 Auth, Hygiene & Server-Side Executors**: JWT checks (`alg=none`/weak secret/expired), missing auth, excessive PII exposure, SQLi/SSTI/SSRF probes (safe, non-destructive).
- [ ] Implement **Tier 2 Business-Logic Planner & Executor**: reads Knowledge Graph flows (with deterministic rule fallback if LLM API key is absent!), proposes structured flow mutations (fare/markup tamper, negative qty, skipped payment step, cancel-rebook double refund, coupon reuse), runs scripted replay, and checks business invariants (`charged == quoted`, `refund <= paid`, `step_order_valid`).
- [ ] **Gate Test 4:** `pytest tests/test_executors.py` passes — catches planted access-control, auth, injection/SSRF, and business-logic flaws with `0` safety violations.

### Phase 5 — Verifier, Triage, Reporter, Human-in-the-Loop & Auto-Retest
- [ ] Implement **Verifier** ("No replay, no finding"): cleanly replays every candidate hit to confirm reproducibility with minimal evidence (single canary record, no bulk dump).
- [ ] Implement **Triage & Deduplicator**: merges duplicate hits by `(endpoint_template, vuln_class, root_param)` and scores **Business Severity** (Bookings / Payments / Credit / PII / Supplier Access).
- [ ] Implement **Reporter**: creates ticket-ready output (JSON, Markdown, optional Jira/Webhook adapter) with curl PoC, invariant violated, impact, owner, and suggested fix.
- [ ] Implement **Human-in-the-Loop Gate**: pauses first-time payment-path attacks and low-confidence high-severity findings in `PENDING_APPROVAL` state until approved/rejected via API/UI.
- [ ] Implement **Auto-Retest Loop**: on new deploy webhook, immediately retests open findings first and transitions fixed findings `OPEN -> VERIFIED_FIXED` (or reopens on regression).
- [ ] **Gate Test 5:** `pytest tests/test_verify_report_retest.py` passes — verifies deduplication, human approval pause/resume, ticket generation, and automatic `OPEN -> VERIFIED_FIXED` closure after patching a bug in `VoyageMock`.

### Phase 6 — Live Dashboard UI, Docker Compose Integration & Final Acceptance Audit
- [ ] Build Live Dashboard UI showing:
  - [ ] Knowledge Graph / API Inventory table (`Active / Zombie / Shadow` + OpenAPI download).
  - [ ] Real-time Agent Run Timeline & Delta Speed Timer (`Deploy -> Verified Finding`).
  - [ ] Safety Telemetry (`0 scope violations`, current RPS, target health, replayable Audit Log viewer).
  - [ ] Human-in-the-Loop Approval Queue (`Approve` / `Reject`).
  - [ ] Verified Findings & PoC Replay view + Auto-Retest status (`OPEN` vs. `VERIFIED_FIXED`).
  - [ ] Benchmark Metrics panel (Precision, Recall, F0.5, Duplicate reduction, Cost/Time per verified finding).
- [ ] Verify full `docker compose up --build` spins up `mock-travel-app`, `agent-api`, and `agent-ui` cleanly with healthchecks.
- [ ] Run full automated E2E scenario: initial scan -> live vulnerable deploy -> catch delta under 90s -> human approval -> patch deploy -> auto-retest closes ticket.
- [ ] **Final Gate Test 6:** Full test suite (`pytest`) + Docker E2E test passes 100%, and every item in `03_TARGET_FINAL_STATE_AND_ACCEPTANCE_CRITERIA.md` is verified.
