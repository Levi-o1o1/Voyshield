# 04 — Docker & Infrastructure Specification

## 1. Container Architecture (`docker-compose.yml`)

The project runs as a clean, reproducible 3-service Docker Compose stack (plus optional test-only helper network check):

| Service | Container Name | Port | Role |
|---|---|---|---|
| **`mock-travel-app`** | `voyage-mock-target` | `8001` | Production-like B2B travel staging target (`VoyageMock`) with Agency A/B, v1/v3 APIs, JS bundle, synthetic 30–90d logs, and live deploy/patch simulator |
| **`agent-api`** | `agentic-dast-api` | `8000` | FastAPI orchestrator, Playwright recon, Knowledge Graph (SQLite + NetworkX), Inventory, Planners, Executors, `SafeHttpClient`, Verifier, Triage, Retest |
| **`agent-ui`** | `agentic-dast-ui` | `3000` | React + Vite + Tailwind Live Dashboard |

---

## 2. Networking & Safety Isolation Rules

1. **Dedicated Bridge Network (`dast_net`):**
   - All three containers share `dast_net`, allowing `agent-api` to reach `http://mock-travel-app:8001` cleanly by service name.
2. **Explicit Scope Allowlist (`TARGET_ALLOWLIST`):**
   - In local dev/demo mode: `ALLOWED_HOSTS=mock-travel-app,localhost,127.0.0.1` (and `ALLOW_PRIVATE_TARGET_HOSTS=mock-travel-app` *only* for the explicitly configured container hostname, while **all other** RFC1918/loopback/metadata IPs like `169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` remain strictly blocked by `SafeHttpClient`!).
   - When switching to the live TBO Hackathon staging environment: simply update `.env`:
     ```env
     TARGET_BASE_URL=https://staging-travel.example.com
     ALLOWED_HOSTS=staging-travel.example.com
     ALLOW_PRIVATE_TARGET_HOSTS=
     ```
     With `ALLOW_PRIVATE_TARGET_HOSTS` empty, **every** private/internal/metadata IP is strictly denied, including via SSRF or DNS rebinding!
3. **Persistence Volumes:**
   - `./data/db` mounted to `/app/data` in `agent-api` for SQLite Knowledge Graph, findings, and replayable audit logs (`audit_log.jsonl`).
   - `./mock_target/sample_logs` mounted or bundled so `agent-api` can ingest the 30–90 day gateway access logs (or fetch via configurable log path/endpoint).
4. **Playwright in Docker (`agent-api`):**
   - Base `agent-api` on `mcr.microsoft.com/playwright/python:v1.49.0-jammy` (or install `playwright` + `chromium` system deps explicitly) so headless Chromium works reliably inside Linux containers without missing shared libraries.
5. **Non-Root & Resource Limits:**
   - Run services as non-root users where practical and configure Docker `healthcheck` on `mock-travel-app` (`/health`) and `agent-api` (`/api/health`) so `agent-ui` and automated E2E scripts start cleanly only after backends are healthy.

---

## 3. Environment Variables (`.env.example`)

```env
# Target Configuration
TARGET_BASE_URL=http://mock-travel-app:8001
ALLOWED_HOSTS=mock-travel-app
ALLOW_PRIVATE_TARGET_HOSTS=mock-travel-app
MAX_RPS=10
REQUEST_TIMEOUT_SECONDS=8.0

# Test Credentials (Vault-loaded, never hardcoded in code or sent to LLMs)
AGENCY_A_SUBAGENT_USER=subagent@agency-a.test
AGENCY_A_SUBAGENT_PASS=TestPassA1!
AGENCY_A_ADMIN_USER=admin@agency-a.test
AGENCY_A_ADMIN_PASS=TestAdminA1!
AGENCY_B_AGENT_USER=agent@agency-b.test
AGENCY_B_AGENT_PASS=TestPassB1!

# Optional LLM Configuration (System runs with deterministic fallback if empty)
LLM_PROVIDER=gemini
GEMINI_API_KEY=
OPENAI_API_KEY=
TIER1_MODEL=gemini-2.5-flash
TIER2_MODEL=gemini-2.5-pro
LLM_MAX_TOKENS_PER_RUN=25000

# Paths & Storage
DATABASE_URL=sqlite+aiosqlite:///./data/dast.db
AUDIT_LOG_PATH=./data/audit_log.jsonl
GATEWAY_LOGS_PATH=/app/sample_logs/gateway_90d.jsonl
```

---

## 4. Standard Developer & Demo Commands

- **Run full stack:** `docker compose up --build`
- **Run full stack detached + verify health:** `docker compose up -d --build`
- **Run unit & integration tests inside container or local venv:** `pytest -v`
- **Simulate a vulnerable deploy during demo:**
  `POST http://localhost:8001/admin/simulate-deploy` (enables a new vulnerable route/JS chunk + fires `POST http://agent-api:8000/webhook/deploy`)
- **Simulate a fix deploy during demo:**
  `POST http://localhost:8001/admin/simulate-patch` (fixes the route + fires `POST http://agent-api:8000/webhook/deploy` -> triggers Auto-Retest -> marks finding `VERIFIED_FIXED`)
