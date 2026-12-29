# Fusebox — Zero-Trust AI Agent Circuit Breaker

*One bad user flips one breaker — the rest of your store keeps running.*

**Fusebox** is a safety layer that sits between AI support agents and your company's real money and database. It lets bots handle routine lookups automatically, asks a human on **Telegram** before issuing refunds, hides sensitive **India & UAE** customer data, and isolates abusive sessions — **containing the blast radius of prompt injections, runaway loops, and double-refunds.**

Built with **TypeScript · Node.js · Express · Official MCP SDK · Supabase Postgres · Groq · Telegram Bot API · React (Vite)**.

---

## How It Protects You (Plain English)

| Protection | What Happens |
|---|---|
| **No Rogue Refunds** | Every refund checks real order data, requires a reason that fits the order's status (`PENDING`, `SHIPPED`, or `DELIVERED`), and pauses for **1-tap Telegram approval** (2-minute expiry). |
| **Hard ₹5,000 Daily Cap** | Enforced inside Postgres with atomic locks — even simultaneous clicks can never double-refund or cross the daily cap. |
| **One Bad User ≠ Total Outage** | When callers pass a stable `sessionId`, an abusive chat or refund loop flips **only that user's breaker** (15-min auto-expiry). The store-wide **Main Switch** is reserved for emergencies, cap breaches, or manual freeze. |
| **India + UAE Privacy Scrubbing** | Masks emails, `+91` / `+971` / `05x` / `04` phones, **UPI IDs**, **Aadhaar** (Verhoeff checksum), **PAN**, **Emirates IDs**, and secret keys before replies reach the AI. |
| **Blast-Radius Containment** | Blocks forbidden actions (`delete_customer`), oversized refunds, and malformed payloads before they touch your database. |
| **Zero Admin Keys in the AI** | The AI agent reaches your store data and tools only through the locked gateway URL and **never holds database, admin, or Telegram keys**. *(The demo agent holds only `GROQ_API_KEY` + its scoped `AGENT_API_TOKEN`.)* |

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent<br/>(Groq / Claude / Cursor)"] -->|"Bearer AGENT_API_TOKEN<br/>or MCP stdio"| G["Fusebox Gateway<br/>(Express + MCP SDK)"]
    G --> Z["1. Schema Guard<br/>(Zod .strict())"]
    Z --> P["2. Policy Engine<br/>(Deterministic Rules)"]
    P -->|"ALLOW"| D["PII / ID Scrubber<br/>(IN + UAE DLP)"]
    P -->|"PAUSE"| T["Telegram Bot<br/>1-Tap Approve/Reject"]
    P -->|"BLOCK"| K["Session Breaker<br/>or Main Switch"]
    T -->|"Atomic FOR UPDATE"| DB[("Supabase Postgres<br/>+ Realtime")]
    D --> DB
    K --> DB
    DB -->|"Read-only RLS"| UI["React Ops Dashboard<br/>(Live Telemetry)"]
```

> **Core principle:** *AI behavior is probabilistic; gateway rules are deterministic.*  
> Prompt injections can still trick an LLM into *asking* for something dangerous — Fusebox ensures the request can't execute.

---

## Project Structure

```text
safe-agent-ops-gateway/
├── src/
│   ├── store.ts          # Mock sneaker store (offline unit tests)
│   ├── schemas.ts        # Strict Zod tool schemas & policy codes
│   ├── policy.ts         # Deterministic policy engine & status checks
│   ├── redact.ts         # India + UAE PII/ID & secret scrubber (DLP)
│   ├── db.ts             # Server-only Supabase client + atomic RPC helpers
│   ├── gateway.ts        # Core pipeline (Zod → Rate Limit → Policy → DLP → HITL)
│   ├── telegram.ts       # Telegram long-polling + 1-tap Approve/Reject
│   ├── server.ts         # Express API, token/HMAC auth, demo simulator routes
│   ├── mcp-server.ts     # Official @modelcontextprotocol/sdk stdio server
│   ├── agent.ts          # Demo Groq support agent (per-customer session IDs)
│   ├── test-suite.ts     # 60 live tests + 32 offline unit tests (--unit)
│   └── test-race.ts      # Standalone Postgres concurrency proof
├── supabase/migrations/  # 001–005 (schema, midnight reset, locks, dedupe, quarantine)
└── dashboard/            # Vite + React + TypeScript + Supabase Realtime UI
```

---

## Quick Start

### 1. Configure Environment (Backend & Dashboard)
```bash
# Backend (.env)
cp .env.example .env
# Fill in: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, TELEGRAM_BOT_TOKEN,
# TELEGRAM_ALLOWED_USER_ID, GROQ_API_KEY, ADMIN_RESET_TOKEN, AGENT_API_TOKEN
# Optional:
#   SESSION_ID_SECRET       — HMAC secret to prevent spoofing x-session-id
#   ENABLE_DEMO_SCENARIOS   — set "true" locally for dashboard simulator buttons

# Dashboard (dashboard/.env)
cp dashboard/.env.example dashboard/.env
# Fill in: VITE_SUPABASE_URL, VITE_SUPABASE_PUBLISHABLE_KEY (safe public key)
```

### 2. Apply Database Migrations (in order)
Run all five files in your Supabase SQL editor:
1. `supabase/migrations/001_initial_schema.sql`
2. `supabase/migrations/002_midnight_cap_and_audit_fixes.sql`
3. `supabase/migrations/003_atomic_rate_limit_and_partial_refunds.sql`
4. `supabase/migrations/004_dedupe_sliding_window_and_pending_status.sql`
5. `supabase/migrations/005_session_quarantine.sql`

### 3. Install & Start
```bash
# Terminal 1 — Backend gateway + Telegram approval poller
npm install
npm run server          # http://localhost:3000

# Terminal 2 — Live dark-mode dashboard
cd dashboard
npm install
npm run dev             # http://localhost:5173
```

### 4. Run the Demo AI Agent
```bash
# Pass a stable --session ID per customer so repeat abuse isolates only that user
npm run agent -- --session=cust-42 "Where is my order ORD-105?"
```

### 5. Plug Into Claude Desktop / Cursor (Official MCP)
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
> **Note:** Uses the full path to `mcp-server.ts` so clients that ignore `cwd` (like Claude Desktop) still load `.env` from the project root automatically. Keep `npm run server` running alongside MCP so Telegram **Approve / Reject** button taps are received and processed. Set `MCP_SESSION_ID` in `.env` if you want a named session bucket for MCP calls.

---

## Automated Security Tests

```bash
npm run typecheck   # Strict TypeScript check
npm run test:unit   # 32 offline unit & DLP tests (also runs in GitHub Actions CI)
npm test            # 60 full tests (Zod, Policy, DLP, Express auth, live Supabase races)
npm run test:race   # Standalone double-tap & concurrent spend-cap proof
```

Verified highlights:
- `10×` simultaneous identical refunds → **1 approval row created, 9 reused** (partial unique index blocks raw duplicate `23505`)
- `30×` write burst or `₹25k` injection on a named session → **isolates only that session** (15-min auto-expiry); good customers keep working
- `25×` read lookups → **20 allowed, 5 throttled without freezing the store**
- `15×` rotating spoofed session-ID writes → **stopped by global write ceiling (`≤ 12`), flips Main Switch**
- `5×` simultaneous Approve taps → **1 refunded, 4 rejected (`ALREADY_DECIDED`)**
- `5×` parallel `₹1,500` refunds with `₹3,000` left → **2 succeeded, 3 blocked (`CAP_EXCEEDED` → Main Switch)**
- True sliding window verified across rolling boundaries; malformed JSON → `400`, >32kb → `413`

> **Demo note on RLS:** `audit_logs`, `approval_requests`, `gateway_state`, and `quarantined_sessions` allow read-only `anon` access so the demo dashboard displays live telemetry without login. Put **Supabase Auth** in front of those policies before using real customer data (`orders` and `rate_limit_events` have zero public access).

---

## Production Roadmap
- Add Supabase Auth in front of dashboard read tables.
- Replace Postgres rate-limit event rows with **Redis / Upstash** for high-throughput multi-region scale.
- Swap regex DLP for **Microsoft Presidio** / `libphonenumber-js` for global PII coverage.
- Deploy gateway (Railway/Render/Fly.io) and dashboard (Vercel) for a live public demo URL.
