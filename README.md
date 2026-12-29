# Fusebox — Zero-Trust AI Agent Circuit Breaker

*One bad user flips one breaker — the rest of your store keeps running.*

A zero-trust security gateway that sits between AI agents and real company tools — isolating rogue sessions, preventing double refunds, prompt injections, data deletion, race conditions, and India/UAE PII leaks, with **1-tap Telegram approvals**, a **master emergency switch**, and a **real-time dark-mode Ops Dashboard**.

Built with **TypeScript · Node.js · Express · Official MCP SDK · Supabase Postgres · Groq · Telegram Bot API · React (Vite)**.

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent<br/>(Groq / Claude / Cursor)"] -->|"Bearer AGENT_API_TOKEN<br/>or MCP stdio"| G["Fusebox Gateway<br/>(Express + MCP SDK)"]
    G --> Z["1. Zod .strict()<br/>Schema Guard"]
    Z --> P["2. Deterministic<br/>Policy Engine"]
    P -->|"ALLOW"| D["PII / Secret<br/>Scrubber (DLP)"]
    P -->|"PAUSE"| T["Telegram Bot<br/>1-Tap Approve/Reject"]
    P -->|"BLOCK"| K["Kill-Switch<br/>(Fail-Closed)"]
    T -->|"Atomic FOR UPDATE"| DB[("Supabase Postgres<br/>+ Realtime")]
    D --> DB
    K --> DB
    DB -->|"Read-only RLS<br/>Publishable Key"| UI["React Ops Dashboard<br/>(Live Telemetry)"]
```

> **Core security principle:** *AI safety is probabilistic; firewall safety is deterministic.*  
> The AI agent **never** imports database clients, holds API keys, or talks to Telegram directly.

---

## Security Layers Implemented

| Layer | File | What It Stops |
|---|---|---|
| **Zero-Trust Agent Auth** | `src/server.ts` | Timing-safe `AGENT_API_TOKEN` Bearer check on `POST /api/tool-call`. Dashboard demo route (`POST /api/demo/scenario`) fails closed (`403`) unless `ENABLE_DEMO_SCENARIOS=true`. |
| **Strict Schema Guard** | `src/schemas.ts` | Zod `.strict()` rejects negative/float amounts, SQL-injection strings, unknown tools, and sneaky injected fields (`overrideCap: true`). |
| **Cite-Before-Act Policy** | `src/policy.ts` | Pure deterministic engine verifies real orders exist, catches impossible `amount > order.amount` attacks even with a mismatched `policyRef` or refunded status, checks `policyRef` matches order status (`PENDING` / `SHIPPED` / `DELIVERED`), blocks double-refunds, supports partial refund balances without false freezes, and blocks `delete_customer`. |
| **Atomic Spend Cap, Sliding Window, Dedupe & Quarantine** | `supabase/migrations/001`–`005` | Postgres `FOR UPDATE` row locks + `pg_advisory_xact_lock` prevent race conditions past `₹5,000`; partial unique index + `create_or_get_pending_approval()` prevent duplicate concurrent `PENDING` approvals; true rolling sliding window separates read throttling (`20/10s`, no freeze) from write loops (`6/10s` quarantines ONLY that bad session; `12/10s` global anti-spoof flips the Main Switch); tracks `refunded_amount` for partial refunds and auto-resets daily spend at IST midnight. |
| **Human-in-the-Loop (HITL)** | `src/telegram.ts` | Inline Telegram buttons locked strictly to `TELEGRAM_ALLOWED_USER_ID`, 2-minute expiry TTL, HTML-escaped payloads, fail-closed error cleanup, polling backoff on API errors, and instant button removal after decision. |
| **Regional Outbound DLP (India + UAE)** | `src/redact.ts`, `src/db.ts` | Recursively masks emails, Indian (`+91`) & UAE (`+971`, `00971`, `971`, `(0)`, local `05x`) phone numbers, **UPI IDs**, **Aadhaar**, **PAN**, **Emirates IDs**, and API keys (`sb_secret_`, `sk-`, `gsk_`, `AIza`, `Bearer`) in tool replies, audit logs, and persisted `approval_requests.reason`. |
| **Two-Tier Breakers (Session + Main Switch)** | `src/db.ts`, `src/server.ts`, `src/gateway.ts` | Named trolls/loops flip only their own session breaker (`quarantined_sessions`) so other customers keep running; store-wide cap breaches, spoofed floods, and manual `POST /api/kill-switch/freeze` flip the Main Switch. Unblock (`POST /api/sessions/unblock`), freeze, and reset all require timing-safe `ADMIN_RESET_TOKEN`. |
| **Least-Privilege RLS** | `supabase/migrations/001_initial_schema.sql` | Browser uses only the public `sb_publishable_...` key with read-only RLS. `orders` table (emails) has **no** public read policy. |

---

## Project Structure

```text
safe-agent-ops-gateway/
├── src/
│   ├── store.ts          # Mock D2C sneaker store (offline Step 1 tests)
│   ├── schemas.ts        # Strict Zod tool schemas & Cite-Before-Act enums
│   ├── policy.ts         # Pure deterministic policy engine & loop breaker
│   ├── redact.ts         # Outbound PII & secret scrubber (DLP)
│   ├── db.ts             # Server-only Supabase client + atomic RPC helpers
│   ├── gateway.ts        # Full firewall pipeline (Zod → DB → Policy → Log → DLP)
│   ├── telegram.ts       # Native-fetch Telegram long-polling + 1-tap approvals
│   ├── server.ts         # Express gateway API + auth + enum demo route
│   ├── mcp-server.ts     # Official @modelcontextprotocol/sdk stdio server
│   ├── agent.ts          # Demo Groq AI support agent (zero DB keys!)
│   ├── test-suite.ts     # 59-test deep security, quarantine, DLP & concurrency suite
│   └── test-race.ts      # Standalone Postgres FOR UPDATE race-condition proof
├── supabase/migrations/
│   ├── 001_initial_schema.sql
│   ├── 002_midnight_cap_and_audit_fixes.sql
│   ├── 003_atomic_rate_limit_and_partial_refunds.sql
│   ├── 004_dedupe_sliding_window_and_pending_status.sql
│   └── 005_session_quarantine.sql
└── dashboard/            # Vite + React + TypeScript + Lucide + Supabase Realtime
```

---

## Quick Start

### 1. Configure Environment
```bash
cp .env.example .env
# Fill in: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, TELEGRAM_BOT_TOKEN,
# TELEGRAM_ALLOWED_USER_ID, GROQ_API_KEY, ADMIN_RESET_TOKEN, AGENT_API_TOKEN
```

### 2. Apply Database Migrations (in order)
Run all five SQL files in your Supabase SQL editor:
1. `supabase/migrations/001_initial_schema.sql`
2. `supabase/migrations/002_midnight_cap_and_audit_fixes.sql` *(adds IST midnight `spend_date` auto-reset & `AMOUNT_EXCEEDS_ORDER` audit logging)*
3. `supabase/migrations/003_atomic_rate_limit_and_partial_refunds.sql` *(adds atomic rate limiting & `orders.refunded_amount` partial refunds)*
4. `supabase/migrations/004_dedupe_sliding_window_and_pending_status.sql` *(adds `PENDING` status + `ORD-107`, partial-unique approval dedupe RPC, and true rolling sliding-window rate limiter)*
5. `supabase/migrations/005_session_quarantine.sql` *(adds `quarantined_sessions` per-session circuit breaker so bad users get isolated while everyone else keeps running)*

### 3. Install & Start
```bash
# Backend gateway + Telegram bot
npm install
npm run server          # http://localhost:3000
# (To use dashboard Attack Simulator buttons locally, set ENABLE_DEMO_SCENARIOS=true in .env)

# Live dark-mode dashboard (new terminal)
cd dashboard
npm install
npm run dev             # http://localhost:5173
```

### 4. Run the Demo AI Agent
```bash
npm run agent -- "Where is my order ORD-105?"
```

### 5. Plug Into Claude Desktop / Cursor (Official MCP)
```json
{
  "mcpServers": {
    "fusebox": {
      "command": "npx",
      "args": ["tsx", "src/mcp-server.ts"],
      "cwd": "/absolute/path/to/safe-agent-ops-gateway"
    }
  }
}
```

---

## Automated Security Tests

```bash
npm run typecheck   # Strict TypeScript check
npm test            # 59 tests: Zod, Policy, India+UAE DLP, Quarantine, Burst Dedupe & Races
npm run test:race   # Standalone double-tap & concurrent spend-cap proof
```

Verified highlights:
- **Per-session Fusebox isolation:** `30×` write burst or `₹25k` injection on a named user isolates **only that user** — good customers stay `ALLOWED`
- `10×` simultaneous identical refund requests → **1 approval row created, 9 reused** (partial unique index rejects raw duplicate `23505`)
- `25×` simultaneous `check_order` lookups → **20 allowed, 5 throttled (`killSwitchTripped: false`)**, store stays ARMED & other users unaffected
- `15×` rotating spoofed session-ID writes → **blocked by global write ceiling (`≤ 12`), flips Main Switch**
- Regional DLP masks emails, `+91`/`+971`/`05x` phones, **UPI IDs**, **Aadhaar**, **PAN**, **Emirates IDs**, and API keys without corrupting `ORD-105` or `₹` amounts
- True sliding window (`3` at `t=0` + `3` at `t=3.5s` in `6s` window) → **`7th` blocked; at `t=6.7s`, exactly `3` roll off and `4th` is blocked**
- `5×` simultaneous Approve taps on 1 refund → **1 succeeded, 4 rejected (`ALREADY_DECIDED`)**
- `5×` parallel `₹1,500` refunds with `₹3,000` remaining → **2 succeeded, 3 blocked (`CAP_EXCEEDED` → `KILL_SWITCH_ACTIVE`)**
- Expired approvals auto-marked **`EXPIRED`** and rejected atomically
- Malformed JSON → clean **`400`**; >32kb payload → clean **`413`**; zero stack-trace leaks

> **Demo note on RLS:** `audit_logs`, `approval_requests`, and `gateway_state` intentionally allow read-only `anon` access so the public demo dashboard renders live telemetry without login. In a real production deployment, put **Supabase Auth** behind those read policies (`orders` and `rate_limit_events` already have zero public policies).

---

## Known Production Upgrades (Roadmap)
- For ultra-high-throughput multi-region deployments, replace Postgres-backed loop counting with **Redis / Upstash** sliding windows.
- Add per-tenant/per-agent RBAC scopes and dynamic policy editing from the dashboard.
- Deploy gateway (Railway/Render/Fly.io) and dashboard (Vercel) for public live access.
