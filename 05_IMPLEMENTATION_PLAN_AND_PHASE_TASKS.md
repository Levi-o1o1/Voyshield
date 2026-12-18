# 05 — Detailed Implementation Plan & Phase Task Lists

This document gives the exact phase-by-phase build plan. Each phase has **Design Specs**, **Task Checklist**, and **Mandatory Gate Tests**. Never skip a phase or fake a test.

---

## Phase 0: Workspace Scaffolding, Docker Base & Mock Travel Target (`VoyageMock`)

### Objective
Stand up a realistic B2B travel staging target (`VoyageMock`) and base repository/Docker structure so every subsequent agent stage can be built and verified against real multi-tenant travel APIs, JS bundles, and 90-day traffic logs.

### Design Specs (`mock_target/`)
- **Multi-tenant & multi-role auth (`/v3/auth/login`):**
  - JWT-based login supporting `Agency A` (`sub_agent`, `agency_admin`), `Agency B` (`sub_agent`, `agency_admin`), and `Platform Admin`.
- **Web Portal + Frontend JS Bundle (`/`, `/static/app.js`):**
  - Minimal clean HTML/JS travel portal UI allowing login, flight/hotel search, hold, quote, booking, payment, cancellation, and refund—so Playwright actually clicks, fills forms, and triggers real XHR calls.
  - Include hidden/unlinked routes inside `static/app.js` (e.g., `/v3/admin/commission-override`, `/v3/supplier/callback-preview`) so JS bundle parsing proves its value beyond simple UI clicking.
- **Core Travel Flows & Planted Vulnerabilities (toggleable via `vuln_flags.json`):**
  1. **Cross-Agency BOLA / IDOR (`GET /v3/bookings/{id}`, `GET /v3/invoices/{id}`):** Missing `agency_id` check returns Agency B's booking including passenger passport number.
  2. **BFLA / Sub-Agent Escalation (`POST /v3/admin/users/promote` or `GET /v3/admin/commission-override`):** Allows `sub_agent` token when `agency_admin`/`platform_admin` is required.
  3. **Fare / Markup Tampering (`POST /v3/bookings` or `POST /v3/payments`):** Accepts client-supplied `total_fare` instead of server-side quoted fare.
  4. **Negative Quantity (`POST /v3/holds` / `POST /v3/bookings`):** Accepts `passengers: -2` creating negative balance/credit.
  5. **Skipped Payment Step (`POST /v3/bookings/{id}/confirm`):** Confirms/tickets a booking directly from `HELD` state without requiring `PAID` status.
  6. **Cancel-Rebook Double Refund (`POST /v3/bookings/{id}/refund`):** Allows calling refund twice or refunding > paid amount.
  7. **JWT / Auth Weakness:** Accepts `alg=none` or unsigned/weakly verified token on `/v1/` or specific endpoint, plus **Mass Assignment** (`"role": "agency_admin"` accepted on `/v3/profile`).
  8. **Data Exposure & Injection/SSRF:** `/v3/search?q=` has detectable SQL error/boolean reflection or SSRF parameter (`supplier_webhook_url`) on `/v3/supplier/preview`, plus excessive PII (`passport_no`, `card_last4`) in responses.
  9. **Zombie & Shadow APIs:**
     - **Zombie:** `/v1/bookings/{id}` still live, responds `200`, inherits BOLA bug from `/v3/bookings/{id}`, has **0 real traffic** in last 90 days.
     - **Shadow:** `/internal/debug/bookings-dump` or `/partner/v2/fare-sync` has real traffic in the 90-day gateway log, is NOT in the UI/JS bundle, and exposes sensitive data without auth.
- **Live Deploy & Patch Simulator (`/admin/simulate-deploy`, `/admin/simulate-patch`):**
  - Updates `static/app.js` hash + flips a new vulnerable route ON (e.g., `/v3/coupons/redeem` with coupon-reuse flaw) and optionally sends a webhook to `agent-api`, or flips a vuln flag OFF to simulate a developer fix for Auto-Retest.
- **Synthetic 30–90 Day Gateway Logs (`sample_logs/gateway_90d.jsonl`):**
  - 500–1,000 realistic log lines across the past 90 days covering active `/v3/...` routes, shadow `/partner/v2/fare-sync` traffic, and **zero** legitimate traffic on `/v1/bookings/{id}` (zombie).

### Phase 0 Tasks
- [x] Create repo folder layout (`agent/`, `mock_target/`, `dashboard/`, `tests/`, `.env.example`, `docker-compose.yml`).
- [x] Implement `VoyageMock` FastAPI app, auth, UI, and all 9 planted bug categories controlled by `vuln_flags.json`.
- [x] Implement `/admin/simulate-deploy` and `/admin/simulate-patch` endpoints + JS bundle versioning.
- [x] Write generator/fixture for `mock_target/sample_logs/gateway_90d.jsonl` and asset ownership map (`owners.json`).
- [x] Create `mock_target/Dockerfile` and `agent/Dockerfile` skeleton.
- [x] Write `tests/test_mock_target.py` verifying normal flow (`search -> hold -> pay -> cancel -> refund`) and verifying planted bugs exist when enabled and vanish when patched.

### Phase 0 Gate Test
`pytest tests/test_mock_target.py -v` -> **100% pass**.

---

## Phase 1: Hard-Coded Inline Safety Layer, Vault, Redactor & Audit Log

### Objective
Build the unbypassable safety foundation so **no agent can ever violate scope, cause DoS, follow unsafe redirects, or leak PII/secrets**.

### Design Specs (`agent/app/safety/`)
1. **`scope.py` (`ScopeGuard`):**
   - Validates URL scheme (`http`/`https` only), exact host against `ALLOWED_HOSTS`, and port allowlist.
   - Resolves DNS (`socket.getaddrinfo`) *before* every request and rejects loopback (`127.0.0.0/8`, `::1`), private RFC1918 (`10/8`, `172.16/12`, `192.168/16`), and link-local/metadata (`169.254.0.0/16`, `fe80::/10`) IPs—*except* explicitly allowlisted `ALLOW_PRIVATE_TARGET_HOSTS` for local container testing.
2. **`rate_limiter.py` (`RateLimiter` & `HealthMonitor`):**
   - Async token-bucket limiter capped at `MAX_RPS`.
   - Rolling window tracking target latency & error rate (`429`, `5xx`). Automatically halves RPS (`SLOW_DOWN`) or trips circuit breaker (`STOP`) on sustained errors/timeouts.
3. **`http_client.py` (`SafeHttpClient`):**
   - Single async wrapper around `httpx.AsyncClient(follow_redirects=False, timeout=...)`.
   - Every call runs: `ScopeGuard.validate(url)` -> `RateLimiter.acquire()` -> `httpx.request()` -> `HealthMonitor.record()` -> `Redactor.redact()` -> `AuditLogger.log()`.
   - If response is `3xx`, validates `Location` via `ScopeGuard` before ever permitting caller inspection (never auto-follows).
4. **`vault.py` (`CredentialVault`):**
   - Loads Agency A / Agency B test accounts from env/config, acquires/refreshes JWTs via `SafeHttpClient`, returns opaque `token_handle` IDs so LLMs never see raw credentials.
5. **`redactor.py` & `audit.py`:**
   - Redacts `Authorization`, `Cookie`, passwords, card PANs, passport numbers, and emails before writing JSONL audit logs or sending snippets to LLM/UI.
   - Audit record format: `timestamp, run_id, agent_name, rule_id, method, url, status_code, latency_ms, decision (ALLOWED|BLOCKED_SCOPE|RATE_LIMITED), redacted_req, redacted_resp_preview`.

### Phase 1 Tasks
- [x] Implement `scope.py`, `rate_limiter.py`, `redactor.py`, `audit.py`, `vault.py`, and `http_client.py`.
- [x] Add a static CI/test check (`test_no_direct_http_imports`) asserting no recon/inventory/executor/verifier/retest file calls `httpx.get/post/AsyncClient` or `requests` directly.
- [x] Write `tests/test_safety_layer.py` testing: out-of-scope domain block, metadata IP `169.254.169.254` block, private IP block, `302 -> evil.com` redirect block, rate-limit throttling, health monitor `SLOW_DOWN`/`STOP` trip, and PII/JWT redaction in `audit_log.jsonl`.

### Phase 1 Gate Test
`pytest tests/test_safety_layer.py -v` -> **100% pass, 0 unredacted leaks, 0 scope bypasses**.

---

## Phase 2: Change Triggers, Multi-Role Recon, Knowledge Graph & OpenAPI 3.0 Export

### Objective
Automatically detect platform changes, map an undocumented app via browser + JS analysis, seed cross-tenant canaries, populate the Knowledge Graph, and generate an OpenAPI 3.0 spec.

### Design Specs (`triggers/`, `recon/`, `graph/`)
1. **`triggers/webhook.py` & `triggers/watchers.py`:**
   - `POST /webhook/deploy`: accepts `{deploy_id, commit_sha, changed_files, release_notes, target_url}`.
   - Fetches frontend HTML & `.js` bundle hashes via `SafeHttpClient`, diffs against previous snapshot, and emits a structured `ChangeDelta(added_routes, modified_routes, new_js_chunks, release_hints)`.
2. **`recon/crawler.py`:**
   - Uses Playwright (`chromium`) configured to route/inspect requests, logging in with each role from `CredentialVault` (`Agency A sub_agent`, `Agency A admin`, `Agency B agent`) and exercising UI flows (`search -> hold -> quote -> book -> pay -> cancel`).
   - Records every XHR/Fetch request & response schema into normalized endpoint observations.
3. **`recon/js_parser.py`:**
   - Parses frontend `.js` bundles for URL paths (`/v1/...`, `/v3/...`, `/internal/...`), HTTP methods, and JSON field names. Uses Tier 1 cheap LLM (with regex/keyword deterministic fallback) to label `business_domain` and `data_classes`.
4. **`recon/canary_seeder.py`:**
   - Creates at least 1 deterministic booking/traveller/invoice under `Agency B` and `Agency A` via `SafeHttpClient`, storing `{agency_id, resource_type, resource_id, canary_passport, canary_email}` in the Knowledge Graph for deterministic BOLA checks.
5. **`graph/store.py` & `graph/openapi_export.py`:**
   - SQLite persistence + NetworkX directed graph (`EndpointNode`, `FlowEdge`, `Role`, `Owner`).
   - Parameterizes numeric/UUID path segments (`/v3/bookings/42` -> `/v3/bookings/{id}`).
   - Exports a valid OpenAPI 3.0.3 JSON/YAML spec (`GET /api/openapi.json`).

### Phase 2 Tasks
- [ ] Build `ChangeTrigger` webhook + JS bundle diff watcher.
- [ ] Build Playwright multi-role crawler + XHR/HAR recorder (handling both `VoyageMock` UI and generic SPAs).
- [ ] Build `js_parser.py` (Tier 0 regex + optional Tier 1 LLM tagger).
- [ ] Build `canary_seeder.py` and `graph/store.py` (`SQLite + NetworkX`).
- [ ] Build `openapi_export.py` and validate output schema.
- [ ] Write `tests/test_recon_and_graph.py`.

### Phase 2 Gate Test
`pytest tests/test_recon_and_graph.py -v` -> discovers `VoyageMock` endpoints without docs, builds multi-step flows, seeds Agency A/B canaries, detects a simulated JS bundle deploy diff, and validates the exported OpenAPI 3.0 JSON.

---

## Phase 3: API Inventory & Zombie / Shadow Classifier (+ Zombie Inheritance)

### Objective
Compare the Knowledge Graph against 30–90 days of gateway logs, probe legacy/hidden paths, classify every endpoint (`ACTIVE`, `ZOMBIE`, `SHADOW`), and support Zombie Inheritance.

### Design Specs (`inventory/`)
1. **`log_parser.py`:**
   - Parses JSONL/Common Log Format gateway logs, extracts `(method, raw_path, status, timestamp, client_tag)`, filters out known scanner/test-agent traffic, templates paths (`/v1/bookings/99` -> `/v1/bookings/{id}`), and computes `last_seen` + `traffic_count_90d`.
2. **`classifier.py`:**
   - Probes version & common legacy prefixes (`/v1/`, `/v2/`, `/old/`, `/internal/`, `/test/`, `/beta/`, `/debug/`) derived from known `/v3/` paths via `SafeHttpClient`.
   - Classification rules:
     - **ACTIVE:** In Knowledge Graph AND `real_traffic_90d > 0`.
     - **ZOMBIE:** Responds live (`!= 404`) AND `real_traffic_90d == 0` (or no traffic in last 30–90 days).
     - **SHADOW:** `real_traffic_90d > 0` AND NOT in Knowledge Graph/UI/JS discovery.
   - Enriches each Zombie/Shadow record with: `last_seen`, `unauth_reachable` (tested via 1 safe unauth GET/OPTIONS probe), `data_exposed`, `likely_owner`, and `recommended_action` (`decommission`, `restrict`, `bring_up_to_date`).
   - **Zombie Inheritance:** Hooks into Graph/Findings so whenever a `/v3/<path>` finding is verified, `/v1/<path>` (or `/v2/<path>`) is automatically queued for targeted replay.

### Phase 3 Tasks
- [ ] Implement `log_parser.py` with path templating & scanner-traffic exclusion.
- [ ] Implement `classifier.py` (`ACTIVE / ZOMBIE / SHADOW` + unauth probe + action recommender).
- [ ] Implement Zombie Inheritance link in the orchestrator/planner.
- [ ] Write `tests/test_inventory.py` verifying precision & recall against `gateway_90d.jsonl` and `VoyageMock`.

### Phase 3 Gate Test
`pytest tests/test_inventory.py -v` -> accurately classifies `/v3/bookings/{id}` as `ACTIVE`, `/v1/bookings/{id}` as `ZOMBIE`, and `/partner/v2/fare-sync` / `/internal/debug/...` as `SHADOW`.

---

## Phase 4: Deterministic Policy Engine + Tier 0 & Tier 2 Executors

### Objective
Plan and execute targeted, safe attacks using Knowledge Graph context—prioritizing changed endpoints first, routing Tier 0 deterministic checks without LLMs, and using Tier 2 (with deterministic fallback) for business logic.

### Design Specs (`orchestrator/`, `planners/`, `executors/`)
1. **`orchestrator/policy.py` (Deterministic Autonomy State Machine):**
   - Evaluates `(endpoint, attack_type, health_metrics, confidence)` -> returns `PROCEED`, `SLOW_DOWN`, `STOP`, or `HAND_OVER`.
   - Rules:
     - `PROCEED`: Read-only probes, BOLA replays on test-owned canary IDs, non-destructive mutations on test holds.
     - `SLOW_DOWN`: HealthMonitor latency/error warning.
     - `STOP`: Scope error or sustained 5xx.
     - `HAND_OVER`: First-time payment-path mutation or destructive admin mutation (unless pre-approved in policy/run config).
2. **`planners/tier0_rules.py` & Tier 0 Executors (`executors/`):**
   - **`access_control.py`:**
     - *BOLA/IDOR:* Replay Agency B canary endpoints using Agency A token; verify if `canary_marker` or Agency B `passport`/`booking_id` appears in response.
     - *BFLA:* Replay admin/override endpoints using `sub_agent` token.
     - *BOPLA / Mass Assignment:* Send `{"role": "agency_admin", "is_admin": true}` on profile/update endpoints and check if role escalates.
   - **`auth_session.py`:** Test unauthenticated access, JWT `alg=none` forgery, expired token acceptance, missing step-up checks.
   - **`data_exposure.py`:** Inspect responses for unexpected passport numbers, PANs, debug stack traces, secrets.
   - **`injection_ssrf.py`:** Safe non-destructive SQLi error/boolean pair checks on search/filter params, SSTI (`{{7*7}}` -> `49`), and SSRF parameter checks (`supplier_webhook_url` tested with an *allowlisted* local canary sink or safe schema reflection—never hitting external or cloud metadata IPs!).
3. **`planners/tier2_bizlogic.py` & `executors/business_logic.py`:**
   - Feeds compressed `BusinessFlow` JSON from Knowledge Graph to Tier 2 LLM (cached by `flow_fingerprint`) **with deterministic fallback rules if no LLM key is set**.
   - Outputs structured `FlowMutationPlan` items:
     - `FARE_TAMPER`: Set `fare`/`amount`/`price` to `1` or `0.01` in booking/payment step; assert invariant `charged_amount == quoted_amount`.
     - `NEGATIVE_QTY`: Set `passengers` / `rooms` / `quantity` to `-1`; assert invariant `total_amount >= 0` & HTTP `4xx`.
     - `SKIP_PAYMENT`: Call `/confirm` directly after `/hold` skipping `/pay`; assert booking does NOT transition to `CONFIRMED`/`TICKETED`.
     - `DOUBLE_REFUND`: Call `/cancel` + `/refund` twice sequentially/concurrently on same test booking; assert invariant `total_refunded <= total_paid`.
     - `COUPON_REUSE`: Apply same single-use coupon twice across two test bookings; assert invariant `single_use_enforced`.

### Phase 4 Tasks
- [ ] Implement `orchestrator/policy.py` and `orchestrator/engine.py` (supports `full` scan and fast `delta` scan on deploy).
- [ ] Implement `tier0_rules.py` + `access_control.py`, `auth_session.py`, `data_exposure.py`, `injection_ssrf.py`.
- [ ] Implement `tier2_bizlogic.py` (LLM + deterministic fallback) + `business_logic.py` invariant engine.
- [ ] Write `tests/test_executors.py`.

### Phase 4 Gate Test
`pytest tests/test_executors.py -v` -> catches planted BOLA, BFLA, Mass Assignment, JWT, PII leak, SSRF/SQLi, Fare Tamper, Negative Qty, Skip Payment, and Double Refund bugs on `VoyageMock` with `0` scope violations.

---

## Phase 5: Verifier, Triage, Reporter, Human-in-the-Loop & Auto-Retest

### Objective
Eliminate false positives, prioritize findings by business impact, pause risky operations for human review, generate ticket-ready reports, and auto-close resolved bugs on subsequent deploys.

### Design Specs (`pipeline/`, `metrics/`)
1. **`verifier.py`:**
   - "No replay, no finding": Re-executes the minimal sequence of steps cleanly and validates the exact oracle (canary match, invariant breach, or HTTP auth bypass). Attaches exact `curl` reproduction command.
2. **`triage.py`:**
   - Deduplicates by `(path_template, vuln_class, root_param)` and tracks `raw_hits` vs `deduped_findings`.
   - Computes **Business Severity**: boosts score when `business_domain` is `payment`, `refund`, `booking`, `admin`, or `data_classes` includes `PASSPORT`/`CARD`/`PII`.
   - Maps `owner_team` from asset ownership map or path prefix.
3. **`reporter.py`:**
   - Produces ticket-ready JSON/Markdown payloads (plus optional Jira/Slack/Teams webhook delivery) with: `evidence`, `impact`, `severity`, `owner_team`, `suggested_fix`.
4. **Human-in-the-Loop Gate:**
   - When `policy.py` returns `HAND_OVER`, creates an approval request (`PENDING_APPROVAL`) exposed via `GET /api/approvals` and `POST /api/approvals/{id}/decision` (`approve` | `reject`). Approving resumes execution seamlessly.
5. **`retest.py`:**
   - Whenever `/webhook/deploy` fires, runs **Auto-Retest** on all `OPEN` findings matching changed routes (or all `OPEN` findings if global deploy) **before** or alongside delta scans. If proof fails (bug patched), transitions status `OPEN -> VERIFIED_FIXED` and logs `retested_at`.
6. **`metrics/evaluator.py`:**
   - Computes and exposes `/api/metrics`: `precision`, `recall`, `f0_5`, `duplicate_rate_before_after`, `mean_time_to_verify_seconds`, `scope_violations`, `inventory_counts`, `llm_tokens_used`.

### Phase 5 Tasks
- [x] Implement `verifier.py`, `triage.py`, `reporter.py`, `retest.py`, and `evaluator.py`.
- [x] Wire Human-in-the-Loop `PENDING_APPROVAL` pause/resume APIs into `engine.py`.
- [x] Write `tests/test_verify_report_retest.py` covering dedup, severity ranking, human approval pause/resume, and `OPEN -> VERIFIED_FIXED` after `/admin/simulate-patch`.

### Phase 5 Gate Test
`pytest tests/test_verify_report_retest.py -v` -> **100% pass**.

---

## Phase 6: Live Dashboard UI, Full Docker Compose & Final E2E Audit

### Objective
Deliver an intuitive, judge-ready live dashboard and verify the complete multi-container system end-to-end.

### Design Specs (`dashboard/`)
Clean, high-contrast security operations UI (dark or crisp light theme) with 5 focused views/tabs:
1. **Overview & Metrics Bar:** `Time from Deploy -> Verified Finding`, `0 Scope Violations`, `Precision / Recall / F0.5`, `Active / Zombie / Shadow` counts, `Total Deduplicated Findings`.
2. **Live Agent & Safety Feed:** Real-time WebSocket/polling timeline of `Change Trigger -> Recon -> Policy -> Executor -> Verifier -> Retest`, RPS gauge, target health indicator, plus **Human-in-the-Loop Approval Banner** with `Approve` / `Reject` buttons.
3. **Knowledge Graph & API Inventory:** Interactive endpoint/flow table + visual flow map (`search -> hold -> book -> pay -> cancel -> refund`), filterable by `ACTIVE / ZOMBIE / SHADOW`, with **Download OpenAPI 3.0 Spec** button.
4. **Findings & PoC Replay:** Severity-ranked findings list with business-impact badge, owner team, invariant violated, PII-redacted evidence, copyable `curl` PoC, `OPEN / VERIFIED_FIXED` badge, and manual `Retest Now` button.
5. **Audit Log & Demo Controls:** Replayable request audit log viewer + convenient demo buttons (`Trigger Baseline Scan`, `Simulate Vulnerable Deploy`, `Simulate Fix Patch`) when connected to `VoyageMock`.

### Phase 6 Tasks
- [ ] Build React + Vite + Tailwind `dashboard/` app consuming `agent-api` endpoints.
- [ ] Finalize `docker-compose.yml`, `agent/Dockerfile`, `mock_target/Dockerfile`, `dashboard/Dockerfile`.
- [ ] Write `tests/test_e2e_docker.py` (or `tests/test_e2e_flow.py`) testing the full lifecycle:
  1. Initial Recon + Inventory + Baseline Scan
  2. Human-in-the-loop approve payment test
  3. Simulated vulnerable deploy -> caught & verified in `< 90s`
  4. Simulated patch deploy -> auto-retest marks finding `VERIFIED_FIXED`
  5. Audit log check confirms `0` scope violations and `0` unredacted secrets/PII.
- [ ] Run full `pytest -v` and `docker compose up --build` verification and mark `00_MASTER_TASK_LIST.md` complete.

### Phase 6 Gate Test
`docker compose up -d --build` healthy on all 3 services + `pytest -v` passes 100% + all Acceptance Criteria in `03_TARGET_FINAL_STATE_AND_ACCEPTANCE_CRITERIA.md` verified.
