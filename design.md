# Software Design Document (`design.md`) — Agentic Real-Time DAST

**Project:** Agentic Real-Time DAST (`VOYAGEHACK 4.0` — TBO Security Hackathon 2026)  
**Target Domain:** Undocumented B2B Travel Platform (Multi-Agency, Multi-Role, High-Velocity Deploys)  
**Companion Docs:** [00_MASTER_TASK_LIST.md](./00_MASTER_TASK_LIST.md) · [01_HACKATHON_CONTEXT_AND_WHY.md](./01_HACKATHON_CONTEXT_AND_WHY.md) · [02_TECH_STACK_AND_ARCHITECTURE.md](./02_TECH_STACK_AND_ARCHITECTURE.md) · [05_IMPLEMENTATION_PLAN_AND_PHASE_TASKS.md](./05_IMPLEMENTATION_PLAN_AND_PHASE_TASKS.md)

---

## 1. Design Philosophy & Architectural Invariants

1. **Safety-by-Construction (Unbypassable Proxy):** Every outbound request from every module (`recon`, `inventory`, `executors`, `verifier`, `retest`) MUST flow through `SafeHttpClient`. No module may call raw `httpx`, `urllib`, `aiohttp`, or `requests`.
2. **Graph-Centric Pipeline:** `Recon` and `Inventory` populate the **Shared Knowledge Graph** (`SQLite + NetworkX`) *before* `Planners` and `Executors` query it.
3. **Deterministic Core, Gated Intelligence:** Orchestration, policy decisions, scope guards, access-control replays, and verification oracles are **100% deterministic Python**. LLMs are strictly scoped to Tier 1 endpoint domain tagging and Tier 2 multi-step business-logic hypothesis generation—with full deterministic fallback when offline or unkeyed.
4. **No Replay, No Finding:** Raw scanner/executor hits are unconfirmed candidates until `PoCVerifier` cleanly reproduces them with minimal synthetic evidence (1 canary record) and records an exact `curl` command.
5. **Delta-First Reactivity:** Deploy events never force a slow full re-crawl from scratch; `ChangeDelta` prioritizes new/changed endpoints and connected flows within `< 90s`.

---

## 2. End-to-End Sequence Flows

### Flow A — Baseline Discovery, Canary Seeding, Human Gate & Verification
```mermaid
sequenceDiagram
    participant Orch as Orchestrator + Policy
    participant Recon as Playwright Recon & JS Parser
    participant KG as Knowledge Graph (SQLite+NX)
    participant Inv as Inventory (90d Logs)
    participant Exec as Tier 0/2 Executors
    participant Safe as SafeHttpClient
    participant App as Target Staging App
    participant Ver as Verifier & Triage

    Orch->>Recon: Run multi-role crawl (Agency A, Agency B)
    Recon->>Safe: UI XHR + JS bundle fetch + Canary booking seed
    Safe->>App: Scoped, rate-limited requests
    App-->>Recon: Responses + Canary IDs
    Recon->>KG: Write Endpoints, Params, Roles, Flows, Canaries
    Inv->>KG: Diff 90d logs -> tag ACTIVE / ZOMBIE / SHADOW
    Orch->>Exec: Run Tier 0 (BOLA/BFLA/Auth) & Tier 2 (BizLogic)
    Exec->>Orch: Payment mutation hits HAND_OVER policy
    Orch-->>Orch: Pause in PENDING_APPROVAL until human approves
    Exec->>Safe: Execute approved/proceeded test cases
    Safe->>App: Scoped attack probes
    App-->>Exec: Candidate violations
    Exec->>Ver: CandidateHits
    Ver->>Safe: Clean 1-shot minimal PoC replay
    Ver->>KG: Store Verified Finding + Business Severity + Owner
```

### Flow B — Live Vulnerable Deploy & Auto-Retest Closure
```mermaid
sequenceDiagram
    participant CI as CI/CD or Deploy Simulator
    participant Trig as Change Trigger & Delta
    participant Retest as Auto-Retest Runner
    participant Exec as Targeted Executors
    participant Ver as Verifier & Reporter

    CI->>Trig: POST /webhook/deploy (changed_files, js_hash)
    Trig->>Trig: Diff JS bundles & routes -> ChangeDelta
    Trig->>Retest: Replay existing OPEN findings first
    alt Previously open bug is patched
        Retest->>Ver: Transition OPEN -> VERIFIED_FIXED
    end
    Trig->>Exec: Run delta-first tests on new/changed routes (< 90s)
    Exec->>Ver: Verify new hit -> Create ticket-ready OPEN finding
```

---

## 3. Low-Level Module Contracts

### 3.1 Inline Safety & Audit Layer (`agent/app/safety/`)

#### `ScopeGuard` (`scope.py`)
- **Config Inputs:** `ALLOWED_HOSTS: list[str]`, `ALLOWED_PORTS: list[int]`, `ALLOW_PRIVATE_TARGET_HOSTS: list[str]`.
- **Method:** `validate_url(url: str) -> ValidatedTarget`
  1. Parse scheme (`http` or `https` only), hostname, port.
  2. Reject if `hostname.lower() not in ALLOWED_HOSTS` or `port not in ALLOWED_PORTS`.
  3. Resolve DNS (`socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)`).
  4. For every returned IP address: parse with `ipaddress.ip_address`. Reject if `is_loopback`, `is_private`, `is_link_local` (`169.254.0.0/16`), `is_multicast`, or `is_reserved`—**unless** `hostname in ALLOW_PRIVATE_TARGET_HOSTS`.
  5. On failure, raise `ScopeViolationError` and log `BLOCKED_SCOPE` to `AuditLogger`.

#### `RateLimiter` & `HealthMonitor` (`rate_limiter.py`)
- **Token Bucket:** `acquire()` enforces `MAX_RPS` (default `10 req/s`) and `MAX_CONCURRENCY` (default `5`).
- **HealthMonitor:** Sliding window over last 20 requests:
  - If `avg_latency_ms > 2000` or `error_rate_5xx_429 >= 0.25`: transition to `SLOW_DOWN` (halve RPS, add jitter).
  - If `error_rate_5xx_429 >= 0.60` or 5 consecutive timeouts: transition to `STOP` (trip circuit breaker; pause active run).

#### `Redactor` (`redactor.py`) & `AuditLogger` (`audit.py`)
- **Redaction Patterns:**
  - Headers: `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` -> `[REDACTED_SECRET]`
  - JSON fields: `password`, `token`, `jwt`, `secret`, `passport_no`, `card_number`, `cvv` -> masked keeping last 2 chars if needed for proof correlation (`[REDACTED_PASSPORT:**89]`).
  - Regex: JWTs (`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`), 13–19 digit card numbers, emails.
- **Audit Record (`audit_log.jsonl`, append-only):**
  ```json
  {
    "event_id": "uuid",
    "timestamp": "2026-12-16T02:20:00Z",
    "run_id": "run_001",
    "agent_name": "access_control_executor",
    "rule_id": "BOLA_CROSS_AGENCY",
    "decision": "ALLOWED",
    "method": "GET",
    "url": "http://mock-travel-app:8001/v3/bookings/102",
    "request_headers": {"Authorization": "[REDACTED_SECRET]"},
    "request_body": null,
    "status_code": 200,
    "latency_ms": 14.2,
    "response_preview": "{\"booking_id\":102,\"agency_id\":\"agency_b\",...}"
  }
  ```

#### `SafeHttpClient` (`http_client.py`)
- Wraps `httpx.AsyncClient(follow_redirects=False, timeout=REQUEST_TIMEOUT_SECONDS)`.
- Signature:
  `async def request(self, method: str, url: str, *, agent_name: str, rule_id: str, run_id: str, token_handle: str | None = None, headers: dict | None = None, params: dict | None = None, json: Any = None) -> SafeResponse`
- Injects bearer token from `CredentialVault.get_token(token_handle)` right before dispatch (never stored in LLM context).
- If target returns `301/302/303/307/308`, checks `Location` header via `ScopeGuard.validate_url()` before returning `SafeResponse` and marks `redirect_blocked=True` if off-scope.

---

### 3.2 Change Triggers & Recon (`agent/app/triggers/`, `agent/app/recon/`)

#### `ChangeTriggerService` (`triggers/webhook.py`, `triggers/watchers.py`)
- Computes `ChangeDelta`:
  - `deploy_id: str`
  - `js_bundle_hash_prev: str | None`, `js_bundle_hash_curr: str`
  - `added_routes: list[str]` (newly appeared in JS bundle or release payload)
  - `modified_routes: list[str]`
  - `unseen_log_routes: list[str]`
  - `requires_full_recon: bool` (only `True` on cold start when Knowledge Graph is empty).

#### `PlaywrightCrawler` (`recon/crawler.py`)
- Launches headless Chromium with `page.on("request", ...)` and `page.on("response", ...)` listeners.
- **Playwright Scope Guard:** Intercepts `page.route("**/*", ...)` so even browser sub-requests/redirects are validated via `ScopeGuard.validate_url(route.request.url)` and aborted if out-of-scope!
- Logs in sequentially using each role in `CredentialVault`:
  1. `agency_a_sub_agent`
  2. `agency_a_admin`
  3. `agency_b_sub_agent`
- Executes deterministic UI interaction script (navigate nav links, submit search, click hold, book, pay, cancel, profile) and captures `(method, url, req_headers, req_body, status, resp_body)` per role.

#### `JSBundleParser` (`recon/js_parser.py`)
- Fetches `<script src="...">` bundles via `SafeHttpClient`.
- Extracts route strings matching `/(v\d+|api|internal|partner|admin)/[a-zA-Z0-9_/{}/:-]+`, HTTP verbs, and payload keys.
- **Tier 1 Classification:** If LLM key is available, batches discovered routes to Tier 1 model (`gemini-2.5-flash`) for `(business_domain, data_classes, auth_expected)`. Otherwise uses deterministic keyword rules (`/pay|/refund|/fare` -> `payment/MONEY`; `/passport|/traveller|/profile` -> `PII`; `/admin|/promote|/override` -> `admin`).

#### `CanarySeeder` (`recon/canary_seeder.py`)
- Runs once per baseline/session via `SafeHttpClient` using `Agency B` and `Agency A` tokens:
  - Creates a booking & invoice for `Agency B` with deterministic marker `CANARY-AGB-<rand>` in traveller name/reference and synthetic passport `P-AGB-9901`.
  - Creates a booking for `Agency A` with `CANARY-AGA-<rand>` for baseline ownership comparison and safe state-mutation tests (hold/cancel/refund).
  - Persists records into `canaries` table.

---

### 3.3 Shared Knowledge Graph & OpenAPI Export (`agent/app/graph/`)

#### SQLite Schema (`store.py`)
```sql
CREATE TABLE endpoints (
    id TEXT PRIMARY KEY,              -- e.g. "GET:/v3/bookings/{id}"
    method TEXT NOT NULL,
    path_template TEXT NOT NULL,
    params_json TEXT NOT NULL,        -- path, query, body fields + inferred types
    roles_allowed_json TEXT NOT NULL, -- ["agency_a:sub_agent", ...]
    business_domain TEXT NOT NULL,    -- booking | payment | refund | auth | admin | supplier | search | debug
    data_classes_json TEXT NOT NULL,  -- ["PII", "PASSPORT", "FARE", "CARD", "TOKEN"]
    owner_team TEXT NOT NULL,
    inventory_status TEXT NOT NULL,   -- ACTIVE | ZOMBIE | SHADOW
    last_seen_traffic TEXT,
    unauth_reachable INTEGER DEFAULT 0,
    recommended_action TEXT,
    discovered_via TEXT NOT NULL,     -- playwright | js_bundle | gateway_log | version_probe
    updated_at TEXT NOT NULL
);

CREATE TABLE flow_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_name TEXT NOT NULL,          -- e.g. "booking_payment_refund"
    step_order INTEGER NOT NULL,
    from_endpoint_id TEXT NOT NULL,
    to_endpoint_id TEXT NOT NULL,
    invariants_json TEXT NOT NULL
);

CREATE TABLE canaries (
    id TEXT PRIMARY KEY,
    agency_id TEXT NOT NULL,
    role TEXT NOT NULL,
    resource_type TEXT NOT NULL,      -- booking | invoice | hold
    resource_id TEXT NOT NULL,
    canary_marker TEXT NOT NULL,
    extra_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE findings (
    finding_id TEXT PRIMARY KEY,
    dedup_key TEXT UNIQUE NOT NULL,   -- "{path_template}|{vuln_class}|{root_param}"
    title TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    owasp_api_category TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    method TEXT NOT NULL,
    root_param TEXT NOT NULL,
    severity TEXT NOT NULL,           -- CRITICAL | HIGH | MEDIUM | LOW
    business_impact_score REAL NOT NULL,
    business_context_reason TEXT NOT NULL,
    confidence REAL NOT NULL,
    owner_team TEXT NOT NULL,
    proof_json TEXT NOT NULL,         -- steps_replayed, curl_command, redacted_req, redacted_resp, oracle_match
    suggested_fix TEXT NOT NULL,
    status TEXT NOT NULL,             -- OPEN | PENDING_APPROVAL | VERIFIED_FIXED | DISMISSED
    deploy_id TEXT,
    detected_at TEXT NOT NULL,
    verified_at TEXT,
    retested_at TEXT
);

CREATE TABLE approvals (
    approval_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    action_type TEXT NOT NULL,        -- e.g. "PAYMENT_MUTATION_TEST" | "LOW_CONFIDENCE_CRITICAL"
    endpoint_id TEXT NOT NULL,
    description TEXT NOT NULL,
    planned_payload_json TEXT NOT NULL,
    status TEXT NOT NULL,             -- PENDING | APPROVED | REJECTED
    decided_by TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE deploy_runs (
    run_id TEXT PRIMARY KEY,
    deploy_id TEXT,
    trigger_type TEXT NOT NULL,       -- baseline | webhook | manual
    started_at TEXT NOT NULL,
    first_verified_at TEXT,
    finished_at TEXT,
    raw_hits_count INTEGER DEFAULT 0,
    verified_count INTEGER DEFAULT 0,
    scope_violations INTEGER DEFAULT 0,
    llm_tokens_used INTEGER DEFAULT 0,
    status TEXT NOT NULL              -- RUNNING | PAUSED_APPROVAL | COMPLETED | STOPPED_SAFETY
);
```

- **NetworkX In-Memory Graph:** Built/hydrated from `endpoints` + `flow_edges` to compute blast radius, connected flow neighbors on `ChangeDelta`, and Zombie Inheritance links (`v3` <-> `v1`).
- **OpenAPI 3.0 Generator (`openapi_export.py`):** Emits valid OpenAPI `3.0.3` JSON/YAML with paths, path/query/body schemas, bearer security scheme, and `x-inventory-status` / `x-owner-team` extensions.

---

### 3.4 API Inventory & Zombie/Shadow Classifier (`agent/app/inventory/`)

1. **Path Normalization (`log_parser.py`):**
   - Replaces integer IDs (`/1024`), UUIDs, and alphanumeric booking codes (`/BK-9912A`) with `{id}`.
   - Excludes log entries whose `user_agent` or `client_id` matches our scanner/canary tag.
2. **Version & Hidden Path Prober (`classifier.py`):**
   - For every `/v3/<rest>` endpoint in Knowledge Graph, probes `/v1/<rest>` and `/v2/<rest>`, plus root prefixes (`/internal/debug`, `/old`, `/test`, `/beta`) via `SafeHttpClient`.
   - Status `< 404` (e.g., `200`, `401`, `403`, `405`, `500`) marks route as **live**.
3. **Classification Matrix:**
   - `ACTIVE`: Discovered in UI/JS AND `hits_in_window > 0`
   - `ZOMBIE`: Responds live (`!= 404`) AND `hits_in_window == 0`
   - `SHADOW`: `hits_in_window > 0` AND NOT in UI/JS discovery
4. **Zombie Inheritance Rule:**
   - Whenever `PoCVerifier` confirms a vulnerability on `/v3/<suffix>`, `InventoryClassifier` checks if `/v1/<suffix>` or `/v2/<suffix>` exists as `ZOMBIE`; if yes, `Orchestrator` automatically injects a targeted verification task for the legacy sibling.

---

### 3.5 Policy Engine, Planners & Specialist Executors

#### `AutonomyPolicyEngine` (`orchestrator/policy.py`)
```python
def evaluate(ctx: PolicyContext) -> PolicyDecision:
    if ctx.scope_error or ctx.health_state == "STOP":
        return PolicyDecision.STOP
    if ctx.health_state == "SLOW_DOWN":
        return PolicyDecision.SLOW_DOWN
    if ctx.is_payment_mutation and not ctx.flow_template_approved:
        return PolicyDecision.HAND_OVER  # Pause in PENDING_APPROVAL
    if ctx.is_high_severity and ctx.confidence < 0.70:
        return PolicyDecision.HAND_OVER
    return PolicyDecision.PROCEED
```

#### Specialist Executor Oracles (`executors/`)
| Executor | Tier | Exact Proof Oracle |
|---|---|---|
| `access_control.py` | Tier 0 | **BOLA:** Agency A requests Agency B's seeded `resource_id`; HTTP 200 AND response contains Agency B's `canary_marker` or `agency_b` data.<br/>**BFLA:** `sub_agent` token calls admin endpoint -> HTTP 2xx.<br/>**BOPLA:** `PATCH /v3/profile` with `{"role":"agency_admin"}` -> subsequent token/profile shows elevated role. |
| `auth_session.py` | Tier 0 | Protected endpoint returns `200` with no `Authorization` header, OR accepts unsigned JWT (`{"alg":"none"}`), OR accepts expired token. |
| `data_exposure.py` | Tier 0 | Response leaks unmasked `passport_no`, full card number, stack trace, or internal config/debug dump. |
| `injection_ssrf.py` | Tier 0 | Safe SQLi boolean/error delta (`' OR '1'='1` vs `' AND '1'='2` count difference or SQL syntax error), SSTI (`{{7*7}}` -> `49`), or SSRF parameter (`supplier_webhook_url`) accepted/fetched against allowlisted local echo sink (and explicitly tests that `169.254.169.254` in client outbound calls is blocked by `SafeHttpClient`). |
| `business_logic.py` | Tier 2 | **Fare Tamper:** Send `total_fare: 1.0` on booking/payment when quoted fare was `500.0`; oracle fails if `charged_amount < quoted_amount`.<br/>**Negative Qty:** `passengers: -2`; oracle fails if HTTP 2xx and `total_fare <= 0`.<br/>**Skip Payment:** Call `/confirm` on `HELD` booking without `/pay`; oracle fails if status becomes `CONFIRMED`.<br/>**Double Refund:** Call `/refund` twice after `/cancel`; oracle fails if `total_refunded > total_paid`.<br/>**Coupon Reuse:** Redeem single-use promo on 2 separate bookings; oracle fails if both succeed. |

---

### 3.6 Verifier, Triage, Reporter, Auto-Retest & Metrics (`pipeline/`, `metrics/`)

1. **`PoCVerifier` (`verifier.py`):**
   - Takes `CandidateHit`, executes clean minimal reproduction sequence through `SafeHttpClient`, re-evaluates oracle, and generates a redacted `curl` command. Drops unconfirmed hits completely (keeps Precision near 100%).
2. **`BusinessTriageEngine` (`triage.py`):**
   - Dedup key: `f"{path_template}|{vuln_class}|{root_param}"`.
   - Business impact multiplier:
     - Base CVSS-like weight (`BOLA=8.5`, `BIZ_LOGIC=9.0`, `BFLA=8.5`, `SSRF=8.0`, `AUTH=8.5`, `DATA=7.5`, `HYGIENE=5.0`).
     - `+1.5` if `business_domain in {"payment", "refund", "booking", "admin"}` or `"PASSPORT"`/`"CARD"` in `data_classes`.
     - Maps score `>= 9.0` -> `CRITICAL`, `>= 7.0` -> `HIGH`, `>= 4.0` -> `MEDIUM`, else `LOW`.
3. **`AutoRetestRunner` (`retest.py`):**
   - Triggered automatically on every `/webhook/deploy` (or manually via `POST /api/findings/{id}/retest`).
   - Re-runs stored `steps_replayed` against target. If oracle no longer triggers (e.g. returns `403`/`400`/`409` or invariant holds), sets `status = "VERIFIED_FIXED"` and stamps `retested_at`.
4. **`BenchmarkEvaluator` (`metrics/evaluator.py`):**
   - Computes Precision `TP / (TP + FP)`, Recall `TP / (TP + FN)`, `F0.5 = (1.25 * P * R) / (0.25 * P + R)`, Duplicate Reduction `(raw - deduped) / raw`, Mean Deploy-to-Verify Latency, and `scope_violations` count directly from `audit_log.jsonl`.

---

## 4. `agent-api` REST & Live Stream Contract (`:8000`)

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/health` | `GET` | Container health & target connectivity status |
| `/webhook/deploy` | `POST` | Receives deploy event, computes `ChangeDelta`, runs Auto-Retest + Delta Scan |
| `/api/scans/baseline` | `POST` | Triggers full Recon -> Graph -> Inventory -> Executors -> Verify pipeline |
| `/api/runs` | `GET` | Lists scan/deploy runs with timestamps, delta speed, token usage, status |
| `/api/graph` | `GET` | Returns Knowledge Graph nodes (`endpoints`) & edges (`flow_edges`) for UI |
| `/api/inventory` | `GET` | Returns `ACTIVE / ZOMBIE / SHADOW` inventory table with Zombie/Shadow metadata |
| `/api/openapi.json` | `GET` | Downloads generated OpenAPI 3.0.3 JSON spec |
| `/api/openapi.yaml` | `GET` | Downloads generated OpenAPI 3.0.3 YAML spec |
| `/api/findings` | `GET` | Lists verified findings (filterable by `status`, `severity`, `vuln_class`) |
| `/api/findings/{id}/retest` | `POST` | Manually re-runs PoC verification for a finding |
| `/api/approvals` | `GET` | Lists Human-in-the-Loop `PENDING` approval requests |
| `/api/approvals/{id}/decision` | `POST` | Body `{"decision": "approve" | "reject", "reviewer": "levi"}` -> resumes engine |
| `/api/audit-logs` | `GET` | Paginated replayable PII-redacted request/response audit logs |
| `/api/metrics` | `GET` | Precision, Recall, F0.5, Dedup stats, Deploy-to-Verify latency, `0` scope violations |
| `/api/demo/simulate-deploy` | `POST` | Proxies demo trigger to `VoyageMock /admin/simulate-deploy` |
| `/api/demo/simulate-patch` | `POST` | Proxies demo trigger to `VoyageMock /admin/simulate-patch` |

---

## 5. `VoyageMock` Target Design (`mock_target/` `:8001`)

### Endpoints & State Machine
- **Auth:** `POST /v3/auth/login`, `GET /v3/profile`, `PATCH /v3/profile` (mass assignment bug when `mass_assignment_vuln=true`).
- **Discovery & Search:** `GET /v3/search?q=...` (safe SQLi/reflection toggle), `GET /static/app.js` (dynamic JS bundle containing hidden routes).
- **Booking Lifecycle:**
  - `POST /v3/holds` (`flight_id`, `passengers`, `quoted_fare`) -> `HELD` (`negative_qty_vuln`)
  - `POST /v3/bookings` (`hold_id`, `total_fare`, `traveller_name`, `passport_no`) -> `PENDING_PAYMENT` (`fare_tamper_vuln`)
  - `POST /v3/payments` (`booking_id`, `amount`, `coupon_code`) -> `PAID` (`coupon_reuse_vuln`)
  - `POST /v3/bookings/{id}/confirm` -> `CONFIRMED` (`skip_payment_vuln` skips `PAID` check)
  - `GET /v3/bookings/{id}` & `GET /v3/invoices/{id}` (`bola_vuln` skips `agency_id` ownership check)
  - `POST /v3/bookings/{id}/cancel` -> `CANCELLED`
  - `POST /v3/bookings/{id}/refund` -> `REFUNDED` (`double_refund_vuln` permits >1 refund)
- **Admin & Supplier:**
  - `GET /v3/admin/commission-override` (`bfla_vuln` skips `agency_admin` role check)
  - `POST /v3/supplier/preview` (`supplier_webhook_url` — `ssrf_vuln` / schema reflection)
- **Zombie & Shadow Endpoints:**
  - `GET /v1/bookings/{id}` (Zombie: 0 traffic in 90d logs; inherits `bola_vuln`)
  - `GET /internal/debug/bookings-dump` (Shadow: unauthenticated PII/debug leak)
  - `POST /partner/v2/fare-sync` (Shadow: active in 90d logs, missing from UI/JS)
- **Deploy / Patch Simulator:**
  - `POST /admin/simulate-deploy` -> enables `coupon_reuse_vuln` (or newly deployed `/v3/coupons/redeem` flaw), appends route to `static/app.js` (changing hash), and sends `POST http://agent-api:8000/webhook/deploy`.
  - `POST /admin/simulate-patch` -> disables a specified vuln flag (default `bola_vuln` or `coupon_reuse_vuln`) and sends `POST http://agent-api:8000/webhook/deploy`.

---

## 6. Security & Threat Model of Our DAST Agent

| Threat / Hazard | Mitigation in Design |
|---|---|
| **SSRF / DNS Rebinding to host or cloud metadata (`169.254.169.254`)** | `ScopeGuard` resolves DNS before every connection, checks every returned IP against private/link-local/loopback CIDR blocklists, and keeps `follow_redirects=False`. |
| **Agent accidentally attacking external internet via `302` redirect** | Playwright `page.route` + `SafeHttpClient` disable auto-redirects and reject any target host not in `ALLOWED_HOSTS`. |
| **LLM prompt injection / secret leakage** | LLMs never receive raw credentials, JWTs, or full PII responses; only redacted structural flow graphs and parameter names. |
| **Destructive / DoS load on staging** | Token-bucket rate limiter (`MAX_RPS`), concurrency cap (`5`), and automatic `SLOW_DOWN` / `STOP` health-monitor circuit breaker. |
| **Risky payment mutations without oversight** | `AutonomyPolicyEngine` forces `HAND_OVER` (`PENDING_APPROVAL`) before mutating payment endpoints for the first time. |
