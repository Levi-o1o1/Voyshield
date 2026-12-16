# 02 — Tech Stack, Architecture & Data Models

## 1. Approved Tech Stack (Fast, Reliable, Zero Bloat)

| Layer | Choice | Why |
|---|---|---|
| **Core Language** | Python 3.11+ | Fast async I/O, best security/HTTP tooling, single unified backend codebase |
| **API & Orchestrator** | FastAPI + Uvicorn + Pydantic v2 | Clean async REST + WebSocket/SSE live updates, strict schema validation |
| **Mandatory HTTP Layer** | `httpx` wrapped inside `SafeHttpClient` | Async HTTP with `follow_redirects=False`, DNS-resolved IP checks, rate limiting |
| **Browser Recon** | Playwright (Python, Chromium) | Crawls undocumented SPAs with multi-role test accounts, captures XHR/HAR & JS bundles |
| **Knowledge Graph & DB** | `NetworkX` + `SQLite` (`aiosqlite` / `SQLAlchemy`) | Zero external graph-DB ops; supports path/flow traversal + persistence + fast queries |
| **LLM Routing (Tier 1 & 2)** | Pluggable `litellm` / `google-genai` / `openai` + Deterministic Fallback | Uses cheap model for JS classification, frontier model for business-logic hypotheses, **and works offline with deterministic fallback** |
| **OpenAPI Export** | `PyYAML` + Pydantic OpenAPI 3.0 builder | Emits valid OpenAPI 3.0 spec directly from discovered Knowledge Graph |
| **Dashboard UI** | React + TypeScript + Vite + Tailwind CSS | Snappy live dashboard for Knowledge Graph, Inventory, Findings, PoC Replay, Approval Gate |
| **Testing** | `pytest` + `pytest-asyncio` + `respx` / live FastAPI `TestClient` | Automated gate tests per phase + full Docker E2E verification |
| **Containerization** | Docker + Docker Compose | One-command startup (`agent-api`, `agent-ui`, `mock-travel-app`) |

> **Important:** Do **not** depend on Neo4j, OWASP ZAP daemons, or external Jira servers to boot. Provide a clean Jira/Webhook exporter adapter that writes local ticket payloads and optionally posts to a configured webhook URL.

---

## 2. System Architecture & Tiered Routing

### Architectural Pipeline (Strict Order)
```text
+-----------------------------------------------------------------------------+
| 1. CHANGE TRIGGERS                                                          |
|    • POST /webhook/deploy (CI/CD payload + release notes)                   |
|    • JS Bundle Watcher (hashes & diffs frontend .js chunks)                 |
|    • Traffic Log Watcher (detects unseen routes in gateway logs)            |
+--------------------------------------+--------------------------------------+
                                       | ChangeDelta (changed endpoints/bundles)
                                       ▼
+-----------------------------------------------------------------------------+
| 2. DETERMINISTIC ORCHESTRATOR + POLICY ENGINE (State Machine, NEVER an LLM) |
|    • Decides scope, test order (delta-first!), autonomy mode:               |
|      PROCEED | SLOW_DOWN | STOP | HAND_OVER                               |
+------+-------------------------------+-------------------------------+------+
       |                               |                               |
       ▼                               ▼                               ▼
+---------------+             +-----------------+             +---------------+
| 3a. RECON     |             | 3b. INVENTORY   |             | 5. PLANNERS & |
| • Playwright  |             | • 30-90d log    |             |    EXECUTORS  |
|   multi-role  |             |   parser/diff   |             | • Tier 0:     |
| • JS extractor|             | • Version probe |             |   BOLA/BFLA,  |
| • Canary seed |             | • Zombie Inherit|             |   Auth, SSRF, |
+-------+-------+             +--------+--------+             |   Hygiene     |
        | writes                       ▲ reads/updates        | • Tier 2:     |
        ▼                              |                      |   Biz-Logic   |
+-----------------------------------------------------------------------------+
| 4. SHARED APP KNOWLEDGE GRAPH (SQLite + NetworkX)                           |
|    Nodes: Endpoint, Parameter, Role, Agency, Flow, DataClass, Owner         |
|    Outputs: OpenAPI 3.0 Spec + Attack Surface Map + Inventory Report        |
+-----------------------------------------------------------------------------+
                                       |
                                       ▼ (Every request MUST pass through here)
+-----------------------------------------------------------------------------+
| 6. HARD-CODED INLINE SAFETY LAYER (SafeHttpClient)                          |
|    • Host Allowlist + Post-DNS IP Check (blocks loopback/RFC1918/metadata)  |
|    • follow_redirects=False (re-validates any redirect target manually)     |
|    • Token-Bucket Rate Limiter + Target Health Monitor (latency/5xx backoff)|
|    • Test-Credential Vault + PII Redactor + Immutable Replayable Audit Log  |
+--------------------------------------+--------------------------------------+
                                       |
                                       ▼
+-----------------------------------------------------------------------------+
| 7. TARGET APP (VoyageMock Staging OR Live TBO Staging URL)                  |
+--------------------------------------+--------------------------------------+
                                       |
                                       ▼
+-----------------------------------------------------------------------------+
| 8. VERIFIER -> TRIAGE -> REPORTER -> HUMAN GATE -> AUTO-RETEST              |
|    • Verifier: clean minimal PoC replay ("No replay, no finding")           |
|    • Triage: dedup by (template, class, param) + Business Severity + Owner  |
|    • Human Gate: pauses payment-path / low-confidence high-sev for approval |
|    • Auto-Retest: on next deploy, replays open PoCs -> OPEN to VERIFIED_FIXED|
+-----------------------------------------------------------------------------+
```

### Tiered Routing Strategy (Cost & Speed Optimization)
- **Tier 0 (Deterministic / No LLM):**
  - Path templating & log diffing (`ACTIVE / ZOMBIE / SHADOW`)
  - Cross-agency & cross-role replay (`BOLA`, `BFLA`, `BOPLA` / mass assignment)
  - JWT `alg=none` / weak secret / missing auth / debug route probing
  - Safe injection & SSRF probes, PII regex scanning, severity rules, deduplication
- **Tier 1 (Cheap / Fast LLM — optional with deterministic fallback):**
  - Classifying undocumented JS routes by business purpose (`booking`, `payment`, `auth`, `supplier`, `admin`) and data sensitivity (`PII`, `MONEY`, `CREDENTIAL`)
- **Tier 2 (Frontier LLM — gated, cached by `flow_fingerprint`):**
  - **Only** invoked on multi-step business flows (`search -> hold -> quote -> pay -> cancel -> refund`) to generate structured business-logic abuse hypotheses (`tamper_field`, `skip_step`, `replay_action`, `negative_value`), which are then converted into deterministic Python replay tests.

---

## 3. Core Knowledge Graph & Finding Data Models

### Knowledge Graph Entities
- `EndpointNode`: `id`, `method`, `path_template` (e.g. `/v3/bookings/{id}`), `raw_examples`, `auth_required`, `roles_allowed`, `params` (`name`, `location`, `inferred_type`, `is_sensitive`), `business_domain` (`booking`, `payment`, `refund`, `auth`, `admin`, `supplier`, `search`), `data_classes` (`PII`, `PASSPORT`, `CARD`, `FARE`, `TOKEN`), `owner_team`, `inventory_status` (`ACTIVE`, `ZOMBIE`, `SHADOW`), `last_seen_traffic`, `recommended_action`.
- `FlowEdge / BusinessFlow`: ordered sequence of endpoints, e.g. `POST /v3/search -> POST /v3/holds -> POST /v3/bookings -> POST /v3/payments -> POST /v3/bookings/{id}/cancel -> POST /v3/refunds`, plus expected **business invariants** (`charged_amount == quoted_amount`, `total_refunded <= total_paid`, `status_transition_valid`).
- `CanaryRecord`: `agency_id`, `role`, `resource_type`, `resource_id`, `canary_marker` (e.g. `CANARY-AGB-9041`), `created_at`.

### Verified Finding Schema
- `finding_id`, `title`, `vuln_class` (`ACCESS_CONTROL`, `BUSINESS_LOGIC`, `AUTH_SESSION`, `INJECTION`, `API_HYGIENE`, `DATA_EXPOSURE`, `SSRF`, `ZOMBIE_SHADOW`)
- `owasp_api_category` (e.g. `API1:2023 BOLA`, `API6:2023 Sensitive Business Flows`)
- `endpoint`, `method`, `root_param`
- `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) + `business_impact_score` + `business_context_reason`
- `confidence` (`0.0 - 1.0`)
- `owner_team`
- `proof`: `steps_replayed`, `curl_command`, `redacted_request`, `redacted_response`, `invariant_violated` / `canary_leaked`
- `suggested_fix`
- `status`: `OPEN` | `PENDING_APPROVAL` | `VERIFIED_FIXED` | `DISMISSED`
- `detected_at`, `verified_at`, `retested_at`, `deploy_id`

---

## 4. Target Repository Directory Layout

```text
hackthon/
├── project-context/                  # This context & planning folder
├── agent/                            # Main Agentic Real-Time DAST backend
│   ├── app/
│   │   ├── main.py                   # FastAPI entrypoint (API + webhooks + dashboard endpoints)
│   │   ├── config.py                 # Settings, target allowlist, LLM config, safety thresholds
│   │   ├── safety/
│   │   │   ├── http_client.py        # SafeHttpClient (ONLY allowed outbound HTTP client)
│   │   │   ├── scope.py              # Host allowlist + post-DNS IP check + redirect guard
│   │   │   ├── rate_limiter.py       # Token bucket + health monitor backoff
│   │   │   ├── vault.py              # Test credential vault (Agency A/B tokens)
│   │   │   ├── redactor.py           # PII & secret masking
│   │   │   └── audit.py              # Immutable JSONL request/response audit logger
│   │   ├── triggers/
│   │   │   ├── webhook.py            # CI/CD deploy webhook handler + ChangeDelta calculator
│   │   │   └── watchers.py           # JS bundle hash diff + log new-route watcher
│   │   ├── recon/
│   │   │   ├── crawler.py            # Playwright multi-role crawler + HAR/XHR capture
│   │   │   ├── js_parser.py          # Frontend JS bundle route & param extraction
│   │   │   └── canary_seeder.py      # Creates tagged synthetic Agency A/B records
│   │   ├── graph/
│   │   │   ├── store.py              # SQLite + NetworkX Knowledge Graph store
│   │   │   ├── models.py             # Pydantic models for nodes, flows, findings, inventory
│   │   │   └── openapi_export.py     # Generates OpenAPI 3.0 JSON/YAML from graph
│   │   ├── inventory/
│   │   │   ├── log_parser.py         # 30-90d access log parser & path normalizer
│   │   │   └── classifier.py         # Active/Zombie/Shadow + version prober + Zombie Inheritance
│   │   ├── orchestrator/
│   │   │   ├── engine.py             # Deterministic state machine & pipeline runner
│   │   │   └── policy.py             # PROCEED / SLOW_DOWN / STOP / HAND_OVER rules
│   │   ├── planners/
│   │   │   ├── tier0_rules.py        # Deterministic attack plan selection per endpoint
│   │   │   └── tier2_bizlogic.py     # LLM + deterministic fallback flow-mutation planner
│   │   ├── executors/
│   │   │   ├── access_control.py     # BOLA/IDOR, BFLA, BOPLA multi-agency/role replay
│   │   │   ├── business_logic.py     # Fare tamper, skip-pay, negative qty, double-refund
│   │   │   ├── auth_session.py       # JWT flaws, unauth access, step-up auth checks
│   │   │   ├── injection_ssrf.py     # Safe SQLi/SSTI/SSRF probes
│   │   │   └── data_exposure.py      # PII/passport/card/debug response checks
│   │   ├── pipeline/
│   │   │   ├── verifier.py           # Clean 1-shot PoC verification ("No replay, no finding")
│   │   │   ├── triage.py             # Dedup + Business Severity scorer + Owner mapper
│   │   │   ├── reporter.py           # Ticket-ready generator + Jira/Webhook adapter
│   │   │   └── retest.py             # Auto-retest runner on deploy events
│   │   └── metrics/
│   │       └── evaluator.py          # Precision, Recall, F0.5, Time-to-Verify, Scope Violations
│   ├── Dockerfile
│   └── requirements.txt
├── mock_target/                      # VoyageMock: Realistic B2B Travel Staging App
│   ├── app.py                        # FastAPI travel portal + APIs (v1 zombie + v3 active + shadow)
│   ├── static/app.js                 # Frontend JS bundle (updates on simulated deploys!)
│   ├── sample_logs/                  # Synthetic 30-90d gateway logs & sample HARs
│   ├── vuln_flags.json               # Toggleable planted bugs to simulate deploy & fix patches!
│   └── Dockerfile
├── dashboard/                        # React + Vite + Tailwind Live UI
│   ├── src/
│   ├── Dockerfile
│   └── package.json
├── tests/                            # Phase-by-phase pytest suite + E2E tests
├── docker-compose.yml
└── .env.example
```
