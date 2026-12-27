# AgentGuard — Safe Agent Ops Gateway (AI Agent Firewall)

A zero-trust security gateway that sits between AI agents and real company tools — preventing rogue refunds, prompt injections, data deletion, race conditions, and secret leaks, with **1-tap Telegram approvals**, an **instant kill-switch**, and a **real-time dark-mode Ops Dashboard**.

Built with **TypeScript · Node.js · Express · Official MCP SDK · Supabase Postgres · Groq · Telegram Bot API · React (Vite)**.

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent<br/>(Groq / Claude / Cursor)"] -->|"Bearer AGENT_API_TOKEN<br/>or MCP stdio"| G["AgentGuard Gateway<br/>(Express + MCP SDK)"]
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
| **Zero-Trust Agent Auth** | `src/server.ts` | Timing-safe `AGENT_API_TOKEN` Bearer check on `POST /api/tool-call`. Dashboard uses a separate allowlisted enum-only route (`POST /api/demo/scenario`). |
| **Strict Schema Guard** | `src/schemas.ts` | Zod `.strict()` rejects negative/float amounts, SQL-injection strings, unknown tools, and sneaky injected fields (`overrideCap: true`). |
| **Cite-Before-Act Policy** | `src/policy.ts` | Pure deterministic engine verifies real orders exist, blocks double-refunds, demands valid `policyRef` codes, blocks `delete_customer`, and catches runaway loops (`>6 calls / 10s`). |
| **Atomic Spend Cap & Replay Lock** | `supabase/migrations/001_initial_schema.sql` | Postgres `approve_and_execute_refund()` uses `FOR UPDATE` row locks so parallel refunds cannot race past `₹5,000` and double-tapping Approve cannot double-refund. |
| **Human-in-the-Loop (HITL)** | `src/telegram.ts` | Inline Telegram buttons locked strictly to `TELEGRAM_ALLOWED_USER_ID`, 2-minute expiry TTL, HTML-escaped payloads, and instant button removal after decision. |
| **Outbound PII / Secret DLP** | `src/redact.ts` | Recursively masks emails, Indian phone numbers, and API keys (`sb_secret_`, `sk-`, `gsk_`, `AIza`, `Bearer`) *before* tool output returns to the LLM. |
| **Fail-Closed Kill-Switch** | `src/db.ts`, `src/server.ts` | Severe attacks lock all tool calls (including reads). Resetting requires timing-safe `ADMIN_RESET_TOKEN` header (never hardcoded in browser JS). |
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
│   ├── test-suite.ts     # 33-test automated security & concurrency suite
│   └── test-race.ts      # Standalone Postgres FOR UPDATE race-condition proof
├── supabase/migrations/
│   └── 001_initial_schema.sql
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

### 2. Apply Database Schema
Run `supabase/migrations/001_initial_schema.sql` in your Supabase SQL editor.

### 3. Install & Start
```bash
# Backend gateway + Telegram bot
npm install
npm run server          # http://localhost:3000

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
    "agentguard": {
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
npm test            # 33 tests: Zod, Policy, DLP, Express auth, live Postgres races
npm run test:race   # Standalone double-tap & concurrent spend-cap proof
```

Verified highlights:
- `5×` simultaneous Approve taps on 1 refund → **1 succeeded, 4 rejected (`ALREADY_DECIDED`)**
- `5×` parallel `₹1,500` refunds with `₹3,000` remaining → **2 succeeded, 3 blocked (`CAP_EXCEEDED` → `KILL_SWITCH_ACTIVE`)**
- Expired approvals auto-marked **`EXPIRED`** and rejected atomically
- Malformed JSON → clean **`400`**; >32kb payload → clean **`413`**; zero stack-trace leaks

---

## Known Production Upgrades (Roadmap)
- For ultra-high-throughput multi-region deployments, replace Postgres-backed loop counting with **Redis / Upstash** sliding windows.
- Add per-tenant/per-agent RBAC scopes and dynamic policy editing from the dashboard.
- Deploy gateway (Railway/Render/Fly.io) and dashboard (Vercel) for public live access.
