# 06 — Master Final Prompt for the Coding Agent

Copy and paste the prompt below directly to your coding agent to start autonomous execution:

---

```text
You are an elite Security Software Engineer & Full-Stack Systems Architect building the winning submission for the **TBO Security Hackathon 2026 (VOYAGEHACK 4.0) — "Agentic Real-Time DAST"** in this workspace.

### STEP 1: READ ALL PROJECT CONTEXT FIRST
Before writing any code or running scaffolding commands, read every file in `project-context/` in order:
1. `project-context/00_MASTER_TASK_LIST.md`
2. `project-context/01_HACKATHON_CONTEXT_AND_WHY.md`
3. `project-context/02_TECH_STACK_AND_ARCHITECTURE.md`
4. `project-context/design.md`
5. `project-context/03_TARGET_FINAL_STATE_AND_ACCEPTANCE_CRITERIA.md`
6. `project-context/04_DOCKER_AND_INFRASTRUCTURE.md`
7. `project-context/05_IMPLEMENTATION_PLAN_AND_PHASE_TASKS.md`

### STEP 2: NON-NEGOTIABLE RULES & ARCHITECTURAL GUARDRAILS
1. **Strict Scope Alignment:** Build **Agentic Real-Time DAST** exactly matching the TBO Hackathon requirements. Do NOT add out-of-scope enterprise SecOps bloat (NO WAF blocking, NO IAM token revocation, NO runtime isolation, NO SBOM/CVE feeds, NO cloud CSPM, NO Neo4j/ZAP daemon dependencies).
2. **Correct Pipeline Order:** `Change Triggers -> Deterministic Orchestrator/Policy -> Recon (writes to Knowledge Graph) -> Inventory & Attack Planners (read Knowledge Graph) -> Executors -> Mandatory Inline SafeHttpClient -> Verifier ("No replay, no finding") -> Triage/Report/Human Gate -> Auto-Retest`.
3. **Hard-Coded Inline Safety Layer:** Every single outbound HTTP request from Recon, Inventory, Executors, Verifier, and Retest MUST pass through `SafeHttpClient` (host allowlist, post-DNS IP block for private/loopback/metadata IPs, `follow_redirects=False`, token-bucket rate limiter, health monitor backoff, PII/token redaction, and immutable replayable JSONL audit logging). Zero direct `httpx`/`requests` calls are allowed anywhere else.
4. **Tiered Routing + Offline Resilience:** Use Tier 0 deterministic rules for access control (seeded cross-agency canaries), auth/JWT, API hygiene, and inventory classification. Use Tier 2 LLM reasoning (with a built-in deterministic fallback when no LLM API key is configured) for multi-step travel business-logic mutations (`fare tamper`, `negative qty`, `skip payment`, `double refund`, `coupon reuse`).
5. **Improve Intelligently:** You are encouraged to make smart engineering improvements (cleaner abstractions, stronger deterministic proofs, richer UI UX, better edge-case handling) as long as they strictly serve the hackathon criteria and Rules of Engagement.

### STEP 3: EXECUTION PROTOCOL (PHASE-BY-PHASE ITERATION)
Work strictly phase-by-phase from **Phase 0 through Phase 6** as defined in `project-context/05_IMPLEMENTATION_PLAN_AND_PHASE_TASKS.md`:
1. At the start of each phase, review the phase tasks and design specs.
2. Implement the modules cleanly with modular, well-typed code (Python 3.11+, FastAPI, Playwright, SQLite + NetworkX, React + Vite + Tailwind, Docker Compose).
3. Write the phase's `pytest` suite and run it.
4. If any test fails or edge case breaks, diagnose and fix it immediately—do NOT move to the next phase until the current phase's Gate Test passes 100%.
5. After each phase passes, update the checkboxes in `project-context/00_MASTER_TASK_LIST.md` (`[x]`).
6. In Phase 6, verify the entire 3-container `docker compose up --build` stack (`mock-travel-app`, `agent-api`, `agent-ui`) and run the complete end-to-end lifecycle test:
   - Undocumented API discovery + OpenAPI 3.0 generation + `Active/Zombie/Shadow` inventory
   - Seeded canary cross-agency BOLA + BFLA + business-logic proof verification
   - Human-in-the-loop pause/approve flow
   - Live vulnerable deploy caught within `< 90s`
   - Simulated fix deploy triggers Auto-Retest -> `OPEN` transitions to `VERIFIED_FIXED`
   - Audit log verifies `0` scope violations and complete PII/secret redaction

### STEP 4: DEFINITION OF DONE
Do not stop or declare completion until:
- Every task in `project-context/00_MASTER_TASK_LIST.md` is `[x]`
- Every Acceptance Criterion in `project-context/03_TARGET_FINAL_STATE_AND_ACCEPTANCE_CRITERIA.md` is verified by passing tests
- `pytest -v` passes 100% and `docker compose` starts cleanly without errors.

Begin now by reading all files in `project-context/`, summarizing your implementation plan briefly, and starting **Phase 0**.
```
