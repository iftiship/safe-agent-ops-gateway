# Security Policy

Fusebox (`safe-agent-ops-gateway`) is a reference zero-trust safety gateway for AI agents. Please report security issues responsibly rather than opening a public exploit issue.

## Reporting a Vulnerability

If you discover a vulnerability (auth bypass, DLP leak, policy evasion, race condition, or hash-chain gap):

1. **Do not** post working exploits or sensitive data in a public GitHub issue.
2. Report privately via [GitHub Security Advisories](https://github.com/iftiship/safe-agent-ops-gateway/security/advisories/new) or email `ifti.tailwind@gmail.com`.
3. Include a minimal reproduction, affected file/endpoint, and impact summary.

## Scope & Known Demo Trade-offs

This repository is designed as a working demonstration, not a drop-in PCI/HIPAA-certified appliance. Before using Fusebox with real customer data:

- **Configure every secret:** Set strong random values for `AGENT_API_TOKEN`, `ADMIN_RESET_TOKEN`, and `SESSION_ID_SECRET` (HMAC signing for `x-session-id` / `x-session-sig`).
- **Keep demo routes off:** Leave `ENABLE_DEMO_SCENARIOS` unset or `false` outside local testing.
- **Lock down Supabase reads:** The demo migrations expose read-only public access on `audit_logs`, `approval_requests`, `gateway_state`, and `quarantined_sessions` so the dashboard loads without login. Put these tables behind **Supabase Auth + RLS** in production.
- **Never give agents gateway secrets:** Only pass `AGENT_API_TOKEN` to the AI agent. Keep `SUPABASE_SERVICE_ROLE_KEY`, `TELEGRAM_BOT_TOKEN`, and `ADMIN_RESET_TOKEN` exclusively inside the gateway process (and isolate `.env` when running local MCP clients).
- **Anchor audit chain heads externally:** The Postgres SHA-256 hash chain detects in-place edits and mid-chain deletions, but protecting against tail truncation or privileged DB recomputation requires shipping the latest hash to external append-only storage.
- **Keep `verify_audit_chain()` behind the gateway:** Migration `007_security_hardening.sql` revokes direct `anon`/`authenticated` execute access so callers must use the cached `GET /api/audit/verify` route.
- **Bind real auth identities to `x-customer-id`:** `POST /api/tool-call` enforces HMAC-signed `x-session-id` + `x-customer-id` order ownership checks (and fails closed if `SESSION_ID_SECRET` is unset). Mint those signatures strictly from your authenticated backend, never from untrusted client input.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` (`main`) | Yes |
| `< 0.3.0` | No |
