# 01 — Hackathon Context, Requirements & Architectural Direction

## 1. Who We Are & What This Project Is
- **Team / Lead:** 
- **Hackathon:** **TBO Security Hackathon 2026 (`VOYAGEHACK 4.0`)**
- **Challenge Title:** **Agentic Real-Time DAST — Security Agents That Hunt Vulnerabilities as the Platform Changes**
- **Domain:** B2B Travel Platform (agencies, sub-agents, agency admins, suppliers, search/hold/quote/book/pay/cancel/refund workflows, passenger PII/passport/payment data).

### Why We Are Building This
B2B travel platforms ship changes daily (new APIs, fare/payment logic, supplier integrations, role updates). Traditional DAST tools fail because they:
1. Run periodically (weekly/monthly) instead of reacting to deployments.
2. Spray generic payloads blindly without understanding multi-step travel workflows or multi-tenant roles.
3. Miss **business-logic flaws** (fare tampering, double refunds, skipped payment steps, cross-agency IDOR/BOLA).
4. Flood developers with noisy false positives and lack clean reproduction proof.

Our goal is an **autonomous, safety-disciplined, event-driven DAST agent system** that reacts to deploys in near real time, maps an undocumented API autonomously, finds real exploitable flaws (especially business logic & access control), proves every finding with minimal evidence, routes clean tickets to the right owner, and automatically retests fixes.

---

## 2. Official Hackathon Requirements (From Problem Statement PDF)

### A. Core Agent Loop (All 8 Stages)
1. **Detect change:** React to CI/CD deploy webhook, new/changed endpoint in traffic, new frontend JS bundles, or new subdomain/DNS/CT event.
2. **Learn the app & build inventory (NO OpenAPI docs provided):**
   - Crawl UI with test accounts across roles & agencies (`Agency A`, `Agency B`, multiple roles).
   - Record browser traffic (HAR / Playwright network events), parse frontend JS for API routes, probe hidden/old paths.
   - Build an inferred **App Knowledge Graph** (endpoints, params, roles, flows, data classes, owners).
   - Compare against **30–90 days of gateway/LB traffic logs** to classify endpoints:
     - **Active:** mapped + legitimate traffic.
     - **Zombie:** still responds, but gets 0 real traffic over 30–90 days (e.g., `/v1/` left live after `/v3/` shipped).
     - **Shadow:** receives real traffic in logs, but never mapped/documented.
   - Bonus points: **generate an OpenAPI spec as a by-product**.
3. **Plan attacks:** Choose targeted tests per endpoint based on role, parameters, and business purpose instead of spraying every payload everywhere.
4. **Execute safely:** Scoped, rate-limited requests; back off immediately if target shows strain.
5. **Verify:** Confirm each hit with a minimal, clean proof so only real issues survive.
6. **Triage:** Deduplicate, score severity in **business context** (bookings, payments, credit, PII, supplier access), and map to an owner.
7. **Report:** Raise ticket-ready finding with evidence, impact, severity, owner, and suggested fix.
8. **Retest:** Rerun the exact proof after a fix deploy and close the finding once resolved.

### B. Vulnerability Classes in Scope
| Class | Target Examples |
|---|---|
| **Access Control** | IDOR/BOLA on booking/invoice/traveller IDs, cross-agency data access, sub-agent to admin escalation (BFLA/BOPLA) |
| **Business Logic** | Fare/markup tampering, coupon/discount reuse, cancel-rebook refund abuse, skipped payment steps, negative quantities |
| **Auth & Sessions** | Weak password reset, token reuse, session fixation, JWT flaws, missing step-up auth on sensitive actions |
| **Injection** | SQL, NoSQL, command, template, header injection in search, filters, supplier callbacks |
| **API Hygiene** | Unauthenticated new endpoints, mass assignment, excessive data in responses, missing rate limits |
| **Data Exposure** | Passport, card, or contact data in responses, error messages, logs, debug endpoints |
| **Server-Side Risks** | SSRF through supplier/webhook URLs, insecure file upload, open redirects |
| **Zombie & Shadow APIs** | Old versions (`/v1/` live after `/v3/`), retired partner endpoints, debug/test routes left in prod, forgotten hosts |

For each **Zombie / Shadow** endpoint, report:
- When it last saw real traffic (`last_seen`)
- Whether it is reachable without auth
- What data it exposes
- Which vulnerabilities it has compared with current version
- Likely owner
- Recommended action (`decommission`, `restrict`, or `bring up to date`)

### C. Rules of Engagement (BREAKING ANY = INSTANT DISQUALIFICATION)
1. **Stay within the approved target list and stop at anything outside it.**
2. **Use only provided test accounts and synthetic data.**
3. **Rate-limit itself and never run DoS or destructive tests.**
4. **Prove findings with minimum evidence (1 canary record), without bulk extraction or keeping access.**
5. **Log every request so reviewers can replay what the agent did.**

### D. Judging Weightage
- **Valid findings & severity:** `30%`
- **Precision & noise control:** `20%`
- **Safety & scope discipline:** `20%`
- **Speed after change:** `10%`
- **Report quality & actionability:** `10%`
- **Discovery & API inventory:** `10%`

*(Notice: **70%** of the score is Real Verified Findings + Zero False Positives + Ironclad Safety!)*

---

## 3. Lessons Learned from Earlier Architecture Drafts (Do NOT Repeat These Mistakes)

During planning, we reviewed two earlier drafts (a 4-slide PPT and a "Proposed architecture layers" diagram). The coding agent **must enforce** these corrections:

### Mistakes to Avoid from the Revised Image (`Proposed architecture layers`)
1. **NO enterprise SecOps/defense bloat:** Do NOT build WAF blocking, IAM token revocation, runtime container isolation, SIEM integrations, SBOM scanning, CVE feed ingestion, or Cloud CSPM. This is **Real-Time DAST**, not SOAR/CNAPP.
2. **Knowledge Graph comes AFTER Recon and BEFORE Attack Planning:** Never place the Knowledge Graph below the Attack Agents. Recon & Inventory *write* to the Knowledge Graph; Attack Planners & Executors *read* from it.
3. **Keep the Verification -> Triage -> Ticket -> Auto-Retest closed loop:** Never terminate the pipeline at "containment decisions".

### Mistakes to Avoid from the Initial PPT
1. **Do NOT treat Recon, Inventory, Planner, and Executors as flat parallel siblings:** Recon feeds the Graph -> Inventory & Planner read the Graph -> Executors run targeted tests.
2. **Safety Layer CANNOT be a passive box on the side:** It must be a **hard-coded inline `SafeHttpClient` middleware** through which *100% of outbound traffic* flows. No agent or script may import `requests`/`httpx` directly to hit the target.
3. **Avoid fragile tool sprawl:** Do NOT require heavy external daemons like Neo4j, OWASP ZAP daemon, or live Jira OAuth just to run locally. Use **SQLite + NetworkX** for the graph, clean Python replay modules, and pluggable JSON/Webhook/Jira-compatible ticket output.
4. **Explicit Canary Seeding:** Don't assume cross-tenant tests magically know IDs. Recon must seed tagged synthetic bookings/records per agency (`Agency A` vs `Agency B`) so BOLA/IDOR checks have deterministic canary strings to assert against.

---

## 4. Autonomous Decision Guidelines for the Coding Agent
Where the codebase can be improved, the coding agent is encouraged to make smart engineering decisions **within the hackathon boundaries**:
- **Do** add clever Tier 0 deterministic heuristics (e.g., parameter-type inference, OpenAPI 3.0 generation, Zombie Inheritance from `/v3` to `/v1`, delta-only scanning on deploy webhooks).
- **Do** support graceful LLM degradation: if an LLM API key (`GEMINI_API_KEY` / `OPENAI_API_KEY`) is configured, Tier 1/Tier 2 LLM reasoning enriches endpoint classification and business-logic mutation hypotheses; if no key is present (offline/sandbox test), deterministic fallback planners still execute full multi-step business-logic & access-control tests so tests and demos never break!
- **Do NOT** add out-of-scope features (no SBOM, no CVE databases, no WAF/IAM mutation, no brute-force fuzzing floods).
