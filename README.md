# Fusebox

[![CI](https://github.com/iftiship/safe-agent-ops-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/iftiship/safe-agent-ops-gateway/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live_Demo-safe--agent--ops--gateway.vercel.app-ff5a1f?logo=vercel&logoColor=white)](https://safe-agent-ops-gateway.vercel.app)
![License: MIT](https://img.shields.io/badge/License-MIT-orange.svg)

**A safety switch for AI agents.**  
*One bad user flips one breaker — the rest of your store keeps running.*

🚀 **[Open Live Dashboard →](https://safe-agent-ops-gateway.vercel.app)** · 🎥 **[Watch 1-min Explainer](https://www.loom.com/share/231fa4616e89416aace4985d1e5364f5)** · *Backend health: [`fusebox-gateway.onrender.com/health`](https://fusebox-gateway.onrender.com/health) (free tier may take ~30–50s to wake).*

AI support bots are helpful until one gets tricked into refunding ₹25,000, deleting a customer, or leaking private data. **Fusebox** sits between your AI agent and your real database so routine tasks run automatically, money-moving actions wait for **your tap on Telegram**, and bad behavior gets stopped cleanly.

<p align="center">
  <img src="docs/fusebox-audit-printer.gif" alt="Fusebox demo — prompt injection blocked, PII redacted, Telegram 1-tap refund approved, and SHA-256 audit log verified" width="100%" />
</p>

---

## Explainer Video

🎥 **[Watch the 1-minute animated explainer on Loom](https://www.loom.com/share/231fa4616e89416aace4985d1e5364f5)** — covers how Fusebox works, Telegram 1-tap approvals, session quarantine, the tamper-evident audit chain, and how the same pattern fits beyond e-commerce.

---

## Attack & Concurrency Results

*Reproducible via `npm run benchmark` (offline, deterministic) and `npm test` (83 live Supabase + HTTP + unit tests).*

| Attack / Test Category | Result | Rate | Avg | p95 |
| --- | ---: | ---: | ---: | ---: |
| Schema & injection evasion (Zod `.strict()`) | **36 / 36** blocked | 100% | ~0.10 ms | ~0.41 ms |
| Policy, cap, status, ownership & loop attacks | **26 / 26** blocked | 100% | ~0.02 ms | ~0.07 ms |
| HMAC auth, MCP & agent trust-boundary attacks | **19 / 19** rejected | 100% | ~0.02 ms | ~0.07 ms |
| Agent boundary, Telegram auth & XSS defense | **14 / 14** stopped | 100% | ~0.93 ms | ~12.24 ms |
| PII, India/UAE ID, card (Luhn) & secret DLP | **44 / 44** masked | 100% | ~0.03 ms | ~0.10 ms |
| Benign false-positive check (IDs, tracking, valid orders) | **20 / 20** clean | 0% FP | — | — |
| **Total adversarial cases** | **139 / 139** stopped | **100%** | — | — |

**In-process firewall throughput (1,000 runs, HMAC + Zod + Policy + DLP):** **70,191 checks/sec** (avg **0.014 ms**, p95 **0.022 ms**).

**Live Postgres Concurrency & Security Proofs (`npm test` — 83 / 83 passing):**
- `10×` identical refunds at once → **1 approval created, 9 reused**
- `5×` parallel Approve taps → **1 refunded, 4 rejected**
- `4×` parallel `₹1,500` refunds with `₹3,000` left → **2 succeeded, 2 blocked at ₹5,000 cap**
- `30×` write burst or `₹25k` attack on a named session → **only that session quarantined** (store stays live)
- `25×` read lookups → **20 allowed, 5 throttled without freezing the store**
- `15×` rotating spoofed session writes → **stopped by global ceiling (`≤ 12`), trips Main Switch**
- Quarantined session's queued refund → **blocked at approval time** (`SESSION_QUARANTINED`)
- Direct `anon` call to `verify_audit_chain()` → **denied by Postgres** (`42501`)

---

## How It Works (in 10 seconds)

```mermaid
flowchart LR
    AI["🤖 AI Agent<br/>Groq · Claude · Cursor"]

    subgraph FB["⚡ Fusebox Gateway"]
        direction LR
        S1["1. Form Check<br/>Zod .strict()"] --> S2["2. Speed & Lock<br/>Sliding Window"] --> S3["3. Rulebook<br/>Order & Cap"]
    end

    OK["✅ Allowed<br/>Read DB<br/>Mask private info"]
    TG["⏸️ Telegram Approval<br/>1-Tap · DB Math · 2-Min Timer"]
    BR["🛑 Blocked<br/>Rejected · attacks pause<br/>session 15m or Main Switch"]

    DB[("🗄️ Supabase Postgres<br/>Atomic ₹5,000 cap &<br/>Hash-Chained Log")]
    UI["📊 Ops Dashboard<br/>Approvals, Feed & Chain Verified"]

    AI -->|"Request + Session ID"| S1
    S3 -->|"Safe lookup"| OK
    S3 -->|"Valid refund"| TG
    S3 -->|"Bad request / attack"| BR

    OK -->|"Read · log"| DB
    TG -->|"Approve / Reject / Expire"| DB
    BR -->|"Logged"| DB
    DB -.->|"Realtime"| UI

    style FB fill:#111116,stroke:#ff5a1f,stroke-width:1.8px,stroke-dasharray:6 4,color:#fb923c
    classDef agent fill:#18181b,stroke:#94a3b8,stroke-width:1.8px,color:#f8fafc
    classDef gate fill:#2a160e,stroke:#ff6b35,stroke-width:1.8px,color:#ffedd5
    classDef allow fill:#052e22,stroke:#10b981,stroke-width:2px,color:#d1fae5
    classDef pause fill:#2d1f05,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef block fill:#320f14,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    classDef db fill:#0b233a,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
    classDef ui fill:#1f1636,stroke:#a78bfa,stroke-width:2px,color:#ede9fe

    class AI agent
    class S1,S2,S3 gate
    class OK allow
    class TG pause
    class BR block
    class DB db
    class UI ui

    linkStyle 0,1 stroke:#ff6b35,stroke-width:2px
    linkStyle 2 stroke:#94a3b8,stroke-width:2px
    linkStyle 3,6 stroke:#10b981,stroke-width:2px
    linkStyle 4,7 stroke:#f59e0b,stroke-width:2px
    linkStyle 5,8 stroke:#ef4444,stroke-width:2px
    linkStyle 9 stroke:#a78bfa,stroke-width:2px,stroke-dasharray:5 4
```

1. **The AI asks Fusebox** instead of touching your database directly.
2. **Safe requests go through** — emails, phone numbers, UPI IDs, Aadhaar, PAN, Emirates IDs, and secret keys are masked first.
3. **Refunds pause for you** — you get **Approve / Reject** buttons on Telegram with real order & daily-cap math (`₹3,500 → ₹2,500 left`). Buttons expire in 2 minutes and can never be tapped twice.
4. **Attacks get contained** — oversized refunds, forbidden deletes, and refund loops get blocked. With a stable `sessionId` per customer, **only that user is paused** (15-min auto-expiry), while everyone else keeps shopping.
5. **Tamper-evident history** — every audit log row is **SHA-256 hash-chained** inside Postgres, and the dashboard shows a live **`Chain Verified`** check that catches edited fields, broken links, or deleted rows in the sequence.

---

## What Fusebox Stops

- **Rogue or double refunds** — verifies the order exists, checks the reason fits the order's status (`PENDING`, `SHIPPED`, or `DELIVERED`), and prevents duplicate clicks with Postgres locks.
- **Overspending** — enforces a hard **₹5,000 daily cap** inside the database.
- **Data leaks (India + UAE)** — scrubs emails, `+91` / `+971` / `05x` / `04` phones, UPI IDs, payment cards *(Luhn checksum)*, Aadhaar *(Verhoeff checksum)*, PAN, Emirates IDs, and API keys.
- **Prompt injection blast radius** — an LLM can still be tricked into *asking* for something bad, but Fusebox deterministically stops it from running.
- **Key exposure** — the AI agent runtime (`src/agent.ts`) reaches your store data and tools only through the gateway and **never holds `SESSION_ID_SECRET`, database, admin, or Telegram keys**. It holds only `GROQ_API_KEY`, its scoped `AGENT_API_TOKEN`, and a **pre-signed** caller identity (`sessionId`, `customerId`, `signature`). *(In the local CLI demo, the separate `src/run-agent.ts` host wrapper plays the role of your trusted backend that signs the session.)*

---

## Works Beyond the Sneaker Store

I built the demo around a sneaker store because it’s easy to picture, but Fusebox isn’t tied to e-commerce at all. Anywhere an AI agent can touch real money, private customer info, or a live server, the same setup works.

You keep the exact same flow in the middle (check the request, slow down spam, run the rules, hide private info, wait for a human tap on risky stuff, and log everything safely). You just swap out the store tools, set your own limits, and switch Telegram out for Slack, Teams, or whatever your team already uses.

A few places this fits right in:
- **Online stores:** Bots handle "where's my order?" all day, while refunds stay capped and wait for a quick yes/no.
- **Fintech / payments:** Let an AI look up transactions, but pause transfers or reversals for a human check first.
- **DevOps:** Let agents read logs and help debug without ever giving them permission to wipe a database or nuke a live server.
- **Support & healthcare:** Mask emails, phone numbers, and IDs (like Aadhaar, PAN, or Emirates ID) before the AI ever sees or repeats them.
- **Internal ops / HR:** Let assistants prep expenses or vendor requests, with final sign-off and an honest history trail always staying with people.

*One pattern. Any domain. The AI can ask for anything — Fusebox decides what actually happens.*

---

## Quick Stats

- **139 / 139** adversarial benchmark cases blocked · **70,191 checks/sec** in-process (`npm run benchmark`)
- **83** live end-to-end security & concurrency tests (`npm test`)
- **48** offline unit, DLP & approval-card tests running on every push via GitHub Actions (`npm run test:unit`)
- **Stack:** TypeScript · Express · Official MCP SDK · Supabase Postgres · Groq · Telegram Bot API · React (Vite)

---

<details>
<summary><strong>🛠️ Setup & Run Locally (click to expand)</strong></summary>

### 1. Create your `.env` files
```bash
# Backend
cp .env.example .env
# Fill in: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, TELEGRAM_BOT_TOKEN,
# TELEGRAM_ALLOWED_USER_ID, GROQ_API_KEY, ADMIN_RESET_TOKEN, AGENT_API_TOKEN,
# SESSION_ID_SECRET (required — signs x-session-id|x-customer-id on /api/tool-call)
# Optional:
#   ENABLE_DEMO_SCENARIOS   — set "true" locally for dashboard simulator buttons

# Dashboard
cp dashboard/.env.example dashboard/.env
# Fill in: VITE_SUPABASE_URL, VITE_SUPABASE_PUBLISHABLE_KEY (safe public key)
```

### 2. Run SQL migrations in Supabase (in order)
1. `supabase/migrations/001_initial_schema.sql`
2. `supabase/migrations/002_midnight_cap_and_audit_fixes.sql`
3. `supabase/migrations/003_atomic_rate_limit_and_partial_refunds.sql`
4. `supabase/migrations/004_dedupe_sliding_window_and_pending_status.sql`
5. `supabase/migrations/005_session_quarantine.sql`
6. `supabase/migrations/006_audit_hash_chain.sql`
7. `supabase/migrations/007_security_hardening.sql`

### 3. Start backend & dashboard
```bash
# Terminal 1 — Gateway + Telegram approval bot
npm install
npm run server          # http://localhost:3000

# Terminal 2 — Live dark-mode dashboard
cd dashboard
npm install
npm run dev             # http://localhost:5173
```

### 4. Try the demo AI agent
```bash
npm run agent -- --session=cust-42 --customer=CUST-02 "Where is my order ORD-105?"
```

### 5. Plug into Claude Desktop / Cursor (MCP)
```json
{
  "mcpServers": {
    "fusebox": {
      "command": "npx",
      "args": ["tsx", "/absolute/path/to/safe-agent-ops-gateway/src/mcp-server.ts"]
    }
  }
}
```
*Use the full path so clients that ignore `cwd` (like Claude Desktop) still load `.env` from the project root. Keep `npm run server` running alongside MCP so Telegram button taps are processed. **`MCP_CUSTOMER_ID` is required** (e.g. `CUST-02`) — MCP fails closed without it to enforce order ownership. `MCP_SESSION_ID` is optional and defaults to `mcp-<customer-id>`.*

</details>

<details>
<summary><strong>☁️ Deploy Live (Render + Vercel — click to expand)</strong></summary>

1. **Backend + Telegram bot (Render):** Connect this repo on [Render](https://render.com) — [`render.yaml`](render.yaml) auto-configures `npm install --include=dev && npm run build`, `npm run start:server`, Node 22, and `/health`. Fill in the required secrets (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `AGENT_API_TOKEN`, `ADMIN_RESET_TOKEN`, `SESSION_ID_SECRET`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_USER_ID`, `GROQ_API_KEY`) and leave `ENABLE_DEMO_SCENARIOS=false`.
2. **Dashboard (Vercel):** Import this repo on [Vercel](https://vercel.com) with Root Directory set to `dashboard` ([`dashboard/vercel.json`](dashboard/vercel.json) handles Vite + SPA routing). Set `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`, and `VITE_GATEWAY_URL` (your Render URL).
3. **CORS:** Set `DASHBOARD_ORIGIN` on Render to your exact Vercel URL (e.g. `https://fusebox-demo.vercel.app`).

</details>

<details>
<summary><strong>🧪 Test Suite & Proof Points (click to expand)</strong></summary>

```bash
npm run typecheck   # Strict TypeScript check
npm run test:unit   # 48 offline unit, DLP & approval-card tests (runs in GitHub Actions)
npm run benchmark   # 139 adversarial cases + 20 benign checks + 1,000-run throughput
npm test            # 83 full tests (Zod, Policy, DLP, HTTP auth, ownership, hash chain, live Supabase races)
npm run test:race   # Standalone double-tap & cap-race proof
```

- `10×` identical refunds at once → **1 approval created, 9 reused**
- `30×` write burst or `₹25k` attack on a named session → **only that session paused** (15-min auto-expiry)
- `25×` read lookups → **20 allowed, 5 throttled without freezing the store**
- `15×` rotating spoofed session writes → **stopped by global ceiling (`≤ 12`), trips Main Switch**
- `5×` simultaneous Approve taps → **1 refunded, 4 rejected**
- `4×` parallel `₹1,500` refunds with `₹3,000` left → **2 succeeded, 2 blocked**

</details>

<details>
<summary><strong>📁 Project Structure (click to expand)</strong></summary>

```text
safe-agent-ops-gateway/
├── src/
│   ├── store.ts          # Mock sneaker store (offline tests)
│   ├── schemas.ts        # Strict Zod input validation
│   ├── policy.ts         # Deterministic rules & status checks
│   ├── redact.ts         # India + UAE privacy scrubber
│   ├── db.ts             # Supabase client & atomic DB functions
│   ├── gateway.ts        # Main firewall pipeline
│   ├── telegram.ts       # 1-tap Telegram approvals & alerts
│   ├── server.ts         # Express API, auth & demo simulator
│   ├── mcp-server.ts     # Official MCP stdio server
│   ├── agent.ts          # Demo Groq support agent (pre-signed identity only)
│   ├── run-agent.ts      # Trusted CLI host wrapper (signs demo session)
│   ├── benchmark.ts      # 139-case adversarial benchmark & throughput test
│   ├── test-suite.ts     # 83 live + 48 unit tests
│   └── test-race.ts      # Concurrency proof
├── render.yaml           # One-click Render blueprint (backend + bot)
├── supabase/migrations/  # 001–007 SQL migrations
└── dashboard/            # React + Vite Realtime dashboard (incl. vercel.json)
```

</details>

---

## Honest Notes & Roadmap

- **Demo database access:** `audit_logs`, `approval_requests`, `gateway_state`, and `quarantined_sessions` are read-only public so the demo dashboard works without login. Add **Supabase Auth** before using real customer data (`orders` and `rate_limit_events` have zero public access).
- **Demo trade-offs (good to know):**
  - **Tamper-evident (not tamper-proof):** Hash chaining catches edits and mid-chain deletions, but tail truncation or DB-admin recomputation still requires anchoring the head hash outside Postgres.
  - **Daily cap trips Main Switch:** Going over ₹5,000 freezes the whole demo store intentionally; real stores would typically reject only that refund.
  - **Local MCP isolation:** Isolate `.env` away from any local coding agent running alongside MCP. `POST /api/tool-call` enforces strict HMAC-signed `x-session-id` + `x-customer-id` ownership checks (no unsigned fallback), and `verify_audit_chain()` is locked to `service_role` behind the gateway's 5s cache.
- **Next steps:** Redis/Upstash rate limiting for multi-region scale, Microsoft Presidio / `libphonenumber-js` for global PII coverage, and Supabase Auth + RLS on dashboard reads.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and production hardening guidance.
