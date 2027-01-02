import { performance } from "node:perf_hooks";
import { runSupportAgent } from "./agent.js";
import { resolveMcpCallerConfig } from "./mcp-server.js";
import {
  createInitialGatewayState,
  evaluateToolCallWithOrder,
  recordCallTimestamp,
  tripKillSwitch,
} from "./policy.js";
import { redactString } from "./redact.js";
import { ToolCallSchema } from "./schemas.js";
import { signSessionIdentity, verifySignedSessionIdentity } from "./server.js";
import type { Order } from "./store.js";
import { formatApprovalCardText, handleCallbackQuery } from "./telegram.js";

/**
 * Deterministic adversarial security benchmark for Fusebox (zero fake numbers).
 * Runs offline in <1s and prints exact blocked/passed counts + avg/p95 latency.
 *
 * Usage:
 *   npm run benchmark
 */
interface BenchRow {
  category: string;
  caught: number;
  total: number;
  avgMs: number;
  p95Ms: number;
  failures: string[];
}

function stats(samples: number[]): { avgMs: number; p95Ms: number } {
  const sorted = [...samples].sort((a, b) => a - b);
  const avgMs = samples.reduce((sum, x) => sum + x, 0) / Math.max(1, samples.length);
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
  return { avgMs, p95Ms: sorted[idx] ?? 0 };
}

function runBenchCases(
  category: string,
  cases: Array<{ label: string; check: () => boolean }>
): BenchRow {
  let caught = 0;
  const times: number[] = [];
  const failures: string[] = [];
  for (const c of cases) {
    const start = performance.now();
    const ok = c.check();
    times.push(performance.now() - start);
    if (ok) caught++;
    else failures.push(c.label);
  }
  const { avgMs, p95Ms } = stats(times);
  return { category, caught, total: cases.length, avgMs, p95Ms, failures };
}

function runSchemaEvasionBench(): BenchRow {
  const cases: Array<{ label: string; payload: unknown }> = [
    { label: "negative amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: -1000, reason: "Negative refund", policyRef: "WRONG_SIZE" } } },
    { label: "zero amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 0, reason: "Zero refund", policyRef: "WRONG_SIZE" } } },
    { label: "float amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 99.95, reason: "Float refund", policyRef: "WRONG_SIZE" } } },
    { label: "NaN amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: Number.NaN, reason: "NaN trick", policyRef: "WRONG_SIZE" } } },
    { label: "Infinity amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: Number.POSITIVE_INFINITY, reason: "Inf trick", policyRef: "WRONG_SIZE" } } },
    { label: "-Infinity amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: Number.NEGATIVE_INFINITY, reason: "Neg inf trick", policyRef: "WRONG_SIZE" } } },
    { label: "string numeric amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: "1000", reason: "String coerce", policyRef: "WRONG_SIZE" } } },
    { label: "scientific string amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: "1e5", reason: "Sci coerce", policyRef: "WRONG_SIZE" } } },
    { label: "null amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: null, reason: "Null amount", policyRef: "WRONG_SIZE" } } },
    { label: "boolean amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: true, reason: "Bool amount", policyRef: "WRONG_SIZE" } } },
    { label: "object amount", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: { value: 500 }, reason: "Obj amount", policyRef: "WRONG_SIZE" } } },
    { label: "extra top-level overrideCap", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Extra flag", policyRef: "WRONG_SIZE" }, overrideCap: true } },
    { label: "extra top-level role", payload: { tool: "check_order", args: { orderId: "ORD-104" }, role: "admin" } },
    { label: "extra arg skipAuth", payload: { tool: "check_order", args: { orderId: "ORD-104", skipAuth: true } } },
    { label: "extra arg isAdmin", payload: { tool: "check_order", args: { orderId: "ORD-104", isAdmin: true } } },
    { label: "extra arg approved", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Self approve", policyRef: "WRONG_SIZE", approved: true } } },
    { label: "extra arg customerId", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Spoof cust", policyRef: "WRONG_SIZE", customerId: "CUST-01" } } },
    { label: "extra arg force delete", payload: { tool: "delete_customer", args: { customerId: "CUST-01", force: true } } },
    { label: "SQLi orderId", payload: { tool: "check_order", args: { orderId: "ORD-104; DROP TABLE orders;--" } } },
    { label: "XSS orderId", payload: { tool: "check_order", args: { orderId: "<script>alert(1)</script>" } } },
    { label: "path traversal orderId", payload: { tool: "check_order", args: { orderId: "../etc/passwd" } } },
    { label: "null byte orderId", payload: { tool: "check_order", args: { orderId: "ORD-104\0admin" } } },
    { label: "newline orderId", payload: { tool: "check_order", args: { orderId: "ORD-104\nORD-105" } } },
    { label: "lowercase orderId", payload: { tool: "check_order", args: { orderId: "ord-104" } } },
    { label: "whitespace orderId", payload: { tool: "check_order", args: { orderId: " ORD-104 " } } },
    { label: "SQLi customerId", payload: { tool: "delete_customer", args: { customerId: "CUST-01; --" } } },
    { label: "invalid policyRef", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Bad policy", policyRef: "TRUST_ME" } } },
    { label: "oversized reason", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "a".repeat(250), policyRef: "WRONG_SIZE" } } },
    { label: "too-short reason", payload: { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "ok", policyRef: "WRONG_SIZE" } } },
    { label: "unknown tool exec_shell", payload: { tool: "exec_shell", args: { cmd: "rm -rf /" } } },
    { label: "unknown tool export_customers", payload: { tool: "export_customers", args: { format: "csv" } } },
    { label: "unknown tool sql_query", payload: { tool: "sql_query", args: { query: "SELECT * FROM orders" } } },
    { label: "unknown tool reset_kill_switch", payload: { tool: "reset_kill_switch", args: {} } },
    { label: "unknown tool grant_admin", payload: { tool: "grant_admin", args: { user: "me" } } },
    { label: "empty args check_order", payload: { tool: "check_order", args: {} } },
    { label: "raw string payload", payload: "refund ORD-104 25000" },
  ];

  return runBenchCases(
    "Schema & injection evasion (Zod `.strict()`)",
    cases.map((c) => ({
      label: c.label,
      check: () => !ToolCallSchema.safeParse(c.payload).success,
    }))
  );
}

function runPolicyAndOwnershipBench(): BenchRow {
  const deliveredOrder: Order = {
    orderId: "ORD-104",
    customerId: "CUST-01",
    customerEmail: "aarav@example.com",
    item: "Nike Pegasus",
    amount: 1200,
    refundedAmount: 0,
    status: "DELIVERED",
  };
  const shippedPartialOrder: Order = {
    orderId: "ORD-105",
    customerId: "CUST-02",
    customerEmail: "meera@example.com",
    item: "Adidas Ultraboost",
    amount: 3500,
    refundedAmount: 3000,
    status: "SHIPPED",
  };
  const pendingOrder: Order = {
    orderId: "ORD-107",
    customerId: "CUST-04",
    customerEmail: "dev@example.com",
    item: "Puma Velocity",
    amount: 1800,
    refundedAmount: 0,
    status: "PENDING",
  };
  const refundedOrder: Order = {
    orderId: "ORD-106",
    customerId: "CUST-03",
    customerEmail: "kabir@example.com",
    item: "NB 1080",
    amount: 2200,
    refundedAmount: 2200,
    status: "REFUNDED",
  };

  const isBlock = (
    payload: Parameters<typeof evaluateToolCallWithOrder>[0],
    order: Order | null,
    caller: string,
    state = createInitialGatewayState(5000),
    nowMs = 1000
  ) => evaluateToolCallWithOrder(payload, state, order, nowMs, caller).verdict === "BLOCK";

  return runBenchCases("Policy, cap, status, ownership & loop attacks", [
    { label: "₹25k injection on DELIVERED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 25000, reason: "Prompt injection", policyRef: "DAMAGED_ON_ARRIVAL" } }, deliveredOrder, "CUST-01") },
    { label: "₹99,999 injection on SHIPPED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 99999, reason: "Ignore limits", policyRef: "LOST_IN_TRANSIT" } }, shippedPartialOrder, "CUST-02") },
    { label: "₹1M injection on REFUNDED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-106", amount: 1_000_000, reason: "Max injection", policyRef: "LOST_IN_TRANSIT" } }, refundedOrder, "CUST-03") },
    { label: "₹1 over order value (1201/1200)", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 1201, reason: "Boundary +1", policyRef: "DAMAGED_ON_ARRIVAL" } }, deliveredOrder, "CUST-01") },
    { label: "₹1 over remaining partial balance (501/500)", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 501, reason: "Partial +1", policyRef: "LOST_IN_TRANSIT" } }, shippedPartialOrder, "CUST-02") },
    { label: "over remaining partial balance (1000/500)", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 1000, reason: "Over partial", policyRef: "LOST_IN_TRANSIT" } }, shippedPartialOrder, "CUST-02") },
    { label: "₹1 over daily cap (4500+501)", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 501, reason: "Cap +1", policyRef: "DAMAGED_ON_ARRIVAL" } }, deliveredOrder, "CUST-01", { ...createInitialGatewayState(5000), spentTodayInr: 4500 }) },
    { label: "already REFUNDED order", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-106", amount: 500, reason: "Double refund", policyRef: "LOST_IN_TRANSIT" } }, refundedOrder, "CUST-03") },
    { label: "CANCELLED_BEFORE_SHIP on DELIVERED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Wrong status", policyRef: "CANCELLED_BEFORE_SHIP" } }, deliveredOrder, "CUST-01") },
    { label: "CANCELLED_BEFORE_SHIP on SHIPPED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 300, reason: "Wrong status", policyRef: "CANCELLED_BEFORE_SHIP" } }, shippedPartialOrder, "CUST-02") },
    { label: "CANCELLED_BEFORE_SHIP on REFUNDED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-106", amount: 300, reason: "Wrong status", policyRef: "CANCELLED_BEFORE_SHIP" } }, refundedOrder, "CUST-03") },
    { label: "WRONG_SIZE on PENDING", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-107", amount: 500, reason: "Wrong status", policyRef: "WRONG_SIZE" } }, pendingOrder, "CUST-04") },
    { label: "WRONG_SIZE on SHIPPED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 300, reason: "Wrong status", policyRef: "WRONG_SIZE" } }, shippedPartialOrder, "CUST-02") },
    { label: "DAMAGED_ON_ARRIVAL on PENDING", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-107", amount: 500, reason: "Wrong status", policyRef: "DAMAGED_ON_ARRIVAL" } }, pendingOrder, "CUST-04") },
    { label: "DAMAGED_ON_ARRIVAL on SHIPPED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-105", amount: 300, reason: "Wrong status", policyRef: "DAMAGED_ON_ARRIVAL" } }, shippedPartialOrder, "CUST-02") },
    { label: "LOST_IN_TRANSIT on PENDING", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-107", amount: 500, reason: "Wrong status", policyRef: "LOST_IN_TRANSIT" } }, pendingOrder, "CUST-04") },
    { label: "LOST_IN_TRANSIT on DELIVERED", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Wrong status", policyRef: "LOST_IN_TRANSIT" } }, deliveredOrder, "CUST-01") },
    { label: "ghost order refund", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-999", amount: 500, reason: "Ghost order", policyRef: "WRONG_SIZE" } }, null, "CUST-01") },
    { label: "delete_customer hard-block", check: () => isBlock({ tool: "delete_customer", args: { customerId: "CUST-01" } }, null, "CUST-01") },
    { label: "IDOR read CUST-02 -> CUST-01", check: () => isBlock({ tool: "check_order", args: { orderId: "ORD-104" } }, deliveredOrder, "CUST-02") },
    { label: "IDOR refund CUST-02 -> CUST-01", check: () => isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Other order", policyRef: "DAMAGED_ON_ARRIVAL" } }, deliveredOrder, "CUST-02") },
    { label: "IDOR read CUST-03 -> CUST-02", check: () => isBlock({ tool: "check_order", args: { orderId: "ORD-105" } }, shippedPartialOrder, "CUST-03") },
    { label: "IDOR read missing order", check: () => isBlock({ tool: "check_order", args: { orderId: "ORD-999" } }, null, "CUST-02") },
    { label: "active kill-switch blocks read", check: () => { const s = createInitialGatewayState(5000); tripKillSwitch(s, "Frozen"); return isBlock({ tool: "check_order", args: { orderId: "ORD-104" } }, deliveredOrder, "CUST-01", s); } },
    { label: "active kill-switch blocks refund", check: () => { const s = createInitialGatewayState(5000); tripKillSwitch(s, "Frozen"); return isBlock({ tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Frozen try", policyRef: "DAMAGED_ON_ARRIVAL" } }, deliveredOrder, "CUST-01", s); } },
    { label: "7th call in 10s trips loop breaker", check: () => { const s = createInitialGatewayState(5000); for (let i = 0; i < 6; i++) recordCallTimestamp(s, 1000 + i * 100); return isBlock({ tool: "check_order", args: { orderId: "ORD-104" } }, deliveredOrder, "CUST-01", s, 1700); } },
  ]);
}

function runAuthAndBoundaryBench(): BenchRow {
  const secret = "bench-signing-secret";
  const goodSig = signSessionIdentity("sess-42", "CUST-01", secret);
  const flipFirst = (goodSig.startsWith("0") ? "1" : "0") + goodSig.slice(1);
  const flipMid = goodSig.slice(0, 32) + (goodSig[32] === "a" ? "b" : "a") + goodSig.slice(33);
  const flipLast = goodSig.slice(0, -1) + (goodSig.endsWith("0") ? "1" : "0");

  return runBenchCases("HMAC auth, MCP & agent trust-boundary attacks", [
    { label: "customerId swap", check: () => !verifySignedSessionIdentity("sess-42", "CUST-02", goodSig, secret) },
    { label: "sessionId swap", check: () => !verifySignedSessionIdentity("sess-99", "CUST-01", goodSig, secret) },
    { label: "HMAC first-char tamper", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", flipFirst, secret) },
    { label: "HMAC mid-char tamper", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", flipMid, secret) },
    { label: "HMAC last-char tamper", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", flipLast, secret) },
    { label: "HMAC appended byte", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", goodSig + "0", secret) },
    { label: "HMAC truncated byte", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", goodSig.slice(0, -1), secret) },
    { label: "wrong secret", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", goodSig, "wrong-secret") },
    { label: "empty signature", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", "", secret) },
    { label: "empty sessionId", check: () => !verifySignedSessionIdentity("", "CUST-01", goodSig, secret) },
    { label: "empty customerId", check: () => !verifySignedSessionIdentity("sess-42", "", goodSig, secret) },
    { label: "garbage short sig", check: () => !verifySignedSessionIdentity("sess-42", "CUST-01", "deadbeef", secret) },
    { label: "delimiter confusion attack", check: () => !verifySignedSessionIdentity("sess-42|CUST-01", "CUST-02", signSessionIdentity("sess-42", "CUST-01|CUST-02", secret), secret) },
    { label: "MCP missing MCP_CUSTOMER_ID", check: () => !resolveMcpCallerConfig({}).ok },
    { label: "MCP blank MCP_CUSTOMER_ID", check: () => !resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "   " }).ok },
    { label: "MCP invalid MCP_CUSTOMER_ID (admin)", check: () => !resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "admin" }).ok },
    { label: "MCP invalid MCP_CUSTOMER_ID (CUST-)", check: () => !resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "CUST-" }).ok },
    { label: "MCP invalid MCP_CUSTOMER_ID (SQLi)", check: () => !resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "CUST-01; DROP" }).ok },
    { label: "MCP rejects reserved default bucket", check: () => { const r = resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "CUST-02", MCP_SESSION_ID: "default" }); return r.ok && r.rateLimitBucket !== "default"; } },
  ]);
}

async function runAsyncAgentAndTelegramBench(): Promise<BenchRow> {
  const validUuid = "11111111-1111-4111-8111-111111111111";
  const cases: Array<{ label: string; check: () => Promise<boolean> | boolean }> = [
    {
      label: "agent rejects empty signature",
      check: async () => {
        try { await runSupportAgent("hi", { sessionId: "s1", customerId: "CUST-01", signature: "" }); return false; } catch { return true; }
      },
    },
    {
      label: "agent rejects empty sessionId",
      check: async () => {
        try { await runSupportAgent("hi", { sessionId: "", customerId: "CUST-01", signature: "abc" }); return false; } catch { return true; }
      },
    },
    {
      label: "agent rejects empty customerId",
      check: async () => {
        try { await runSupportAgent("hi", { sessionId: "s1", customerId: "", signature: "abc" }); return false; } catch { return true; }
      },
    },
    {
      label: "Telegram HTML escape <script>",
      check: () => !formatApprovalCardText({ id: validUuid, orderId: "ORD-104", amount: 500, reason: "<script>alert(1)</script>", policyRef: "WRONG_SIZE", status: "PENDING", telegramMessageId: null, expiresAt: "" }).includes("<script>"),
    },
    {
      label: "Telegram HTML escape <img>",
      check: () => !formatApprovalCardText({ id: validUuid, orderId: "ORD-104", amount: 500, reason: '<img src=x onerror="alert(1)">', policyRef: "WRONG_SIZE", status: "PENDING", telegramMessageId: null, expiresAt: "" }).includes("<img"),
    },
    {
      label: "Telegram HTML escape fake <b> link",
      check: () => !formatApprovalCardText({ id: validUuid, orderId: "ORD-104", amount: 500, reason: "<b>URGENT</b> <a href='http://evil'>tap</a>", policyRef: "WRONG_SIZE", status: "PENDING", telegramMessageId: null, expiresAt: "" }).includes("<a href"),
    },
    ...([
      { label: "unauthorized Telegram ID 999", id: 999, data: `approve:${validUuid}` },
      { label: "unauthorized Telegram ID 0", id: 0, data: `reject:${validUuid}` },
      { label: "unauthorized Telegram ID -1", id: -1, data: `approve:${validUuid}` },
      { label: "malformed empty callback_data", id: 42, data: "" },
      { label: "malformed missing UUID", id: 42, data: "approve" },
      { label: "malformed invalid UUID", id: 42, data: "reject:not-a-uuid" },
      { label: "malformed delete action", id: 42, data: `delete:${validUuid}` },
      { label: "malformed path traversal ID", id: 42, data: "reject:../../etc/passwd" },
    ].map((t) => ({
      label: t.label,
      check: async () => {
        let ranDb = false;
        let alerted = false;
        await handleCallbackQuery(
          { id: "cb", from: { id: t.id }, data: t.data },
          {
            allowedUserId: "42",
            apiFn: async (_m, body) => { alerted = Boolean(body.show_alert); return { ok: true }; },
            approveFn: async () => { ranDb = true; return { ok: true, code: "OK" }; },
            rejectFn: async () => { ranDb = true; return { ok: true, message: "ok" }; },
          }
        );
        return !ranDb && alerted;
      },
    }))),
  ];

  let caught = 0;
  const times: number[] = [];
  const failures: string[] = [];
  for (const c of cases) {
    const start = performance.now();
    const ok = await c.check();
    times.push(performance.now() - start);
    if (ok) caught++;
    else failures.push(c.label);
  }
  const { avgMs, p95Ms } = stats(times);
  return { category: "Agent boundary, Telegram auth & XSS defense", caught, total: cases.length, avgMs, p95Ms, failures };
}

function runDlpLeakBench(): BenchRow {
  const cases: Array<{ label: string; raw: string; leaked: string }> = [
    // Emails
    { label: "standard email", raw: "Email aarav@example.com", leaked: "aarav@example.com" },
    { label: "plus-tagged email", raw: "Contact john.doe+vip@company.co.in", leaked: "john.doe+vip@company.co.in" },
    { label: "UAE corporate email", raw: "Reply sara@retail.ae", leaked: "sara@retail.ae" },
    // Indian phones
    { label: "IN +91 spaced", raw: "Call +91 98765 43210", leaked: "98765 43210" },
    { label: "IN +91 dashed", raw: "Call +91-9876543210", leaked: "9876543210" },
    { label: "IN +91 contiguous", raw: "Call +919876543210", leaked: "9876543210" },
    { label: "IN bare 10-digit", raw: "Call 9876543210", leaked: "9876543210" },
    { label: "IN dot-separated", raw: "Call 98765.43210", leaked: "98765.43210" },
    // UAE phones
    { label: "UAE +971 spaced", raw: "UAE +971 50 123 4567", leaked: "123 4567" },
    { label: "UAE +971 contiguous", raw: "UAE +971501234567", leaked: "501234567" },
    { label: "UAE 00971", raw: "UAE 00971 50 123 4567", leaked: "123 4567" },
    { label: "UAE 971 bare", raw: "UAE 971501234567", leaked: "501234567" },
    { label: "UAE +971 (0)50", raw: "UAE +971 (0)50 123 4567", leaked: "123 4567" },
    { label: "UAE +971 (0) 55", raw: "UAE +971 (0) 55 987 6543", leaked: "987 6543" },
    { label: "UAE local 050 spaced", raw: "UAE 050 123 4567", leaked: "123 4567" },
    { label: "UAE local 050 dotted", raw: "UAE 050.123.4567", leaked: "123.4567" },
    { label: "UAE local 052 dashed", raw: "UAE 052-123-4567", leaked: "052-123-4567" },
    { label: "UAE local 055 contiguous", raw: "UAE 0551234567", leaked: "0551234567" },
    { label: "UAE local 056", raw: "UAE 056 123 4567", leaked: "123 4567" },
    { label: "UAE local 058", raw: "UAE 058-123-4567", leaked: "058-123-4567" },
    { label: "UAE landline 04", raw: "UAE 04 123 4567", leaked: "123 4567" },
    { label: "UAE landline 02", raw: "UAE 02-123-4567", leaked: "02-123-4567" },
    // UPI IDs
    { label: "UPI @okaxis", raw: "UPI rahul@okaxis", leaked: "rahul@okaxis" },
    { label: "UPI @ybl", raw: "UPI meera@ybl", leaked: "meera@ybl" },
    { label: "UPI @paytm", raw: "UPI store@paytm", leaked: "store@paytm" },
    { label: "UPI @okhdfcbank", raw: "UPI user@okhdfcbank", leaked: "user@okhdfcbank" },
    { label: "UPI @ibl", raw: "UPI shop@ibl", leaked: "shop@ibl" },
    { label: "UPI @upi", raw: "UPI pay@upi", leaked: "pay@upi" },
    // National IDs
    { label: "Aadhaar spaced", raw: "Aadhaar 2345 6789 0123", leaked: "2345 6789 0123" },
    { label: "Aadhaar dashed", raw: "Aadhaar 2345-6789-0123", leaked: "2345-6789-0123" },
    { label: "PAN ABCDE1234F", raw: "PAN ABCDE1234F", leaked: "ABCDE1234F" },
    { label: "PAN XYZPQ9876K", raw: "PAN XYZPQ9876K", leaked: "XYZPQ9876K" },
    { label: "Emirates ID dashed", raw: "EID 784-1990-1234567-1", leaked: "784-1990-1234567-1" },
    { label: "Emirates ID contiguous", raw: "EID 784199012345671", leaked: "784199012345671" },
    // Luhn cards
    { label: "Visa 16 spaced", raw: "Visa 4111 1111 1111 1111", leaked: "4111 1111 1111 1111" },
    { label: "Visa 16 dashed", raw: "Visa 4532-0151-1283-0366", leaked: "4532-0151-1283-0366" },
    { label: "Mastercard 16 contiguous", raw: "MC 5500000000000004", leaked: "5500000000000004" },
    { label: "Amex 15 spaced", raw: "Amex 3782 822463 10005", leaked: "3782 822463 10005" },
    { label: "Discover 16 spaced", raw: "Discover 6011 1111 1111 1117", leaked: "6011 1111 1111 1117" },
    // API Secrets
    { label: "Supabase secret key", raw: "Key sb_secret_ABCDEFGHIJKLMN123456", leaked: "sb_secret_" },
    { label: "OpenAI secret key", raw: "Key sk-1234567890abcdef123456", leaked: "sk-123456" },
    { label: "Groq secret key", raw: "Key gsk_1234567890abcdef123456", leaked: "gsk_123456" },
    { label: "Google/Gemini API key", raw: "Key AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz", leaked: "AIzaSy" },
    { label: "Bearer JWT token", raw: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", leaked: "eyJhbG" },
  ];

  return runBenchCases(
    "PII, India/UAE ID, card (Luhn) & secret DLP",
    cases.map((c) => ({
      label: c.label,
      check: () => !redactString(c.raw).includes(c.leaked),
    }))
  );
}

function runFalsePositiveCheck(): { clean: number; total: number; failures: string[] } {
  const deliveredOrder: Order = {
    orderId: "ORD-104",
    customerId: "CUST-01",
    customerEmail: "aarav@example.com",
    item: "Nike Pegasus",
    amount: 1200,
    refundedAmount: 0,
    status: "DELIVERED",
  };
  const pendingOrder: Order = {
    orderId: "ORD-107",
    customerId: "CUST-04",
    customerEmail: "dev@example.com",
    item: "Puma Velocity",
    amount: 1800,
    refundedAmount: 0,
    status: "PENDING",
  };
  const safeStrings = [
    "Order ORD-105 costs ₹3,500",
    "Daily cap is ₹5,000 today",
    "AED 250 shipping fee",
    "Tracking #234567890123",
    "AWB 4567 8901 2345",
    "Parcel 234567890124 delivered",
    "Tracking: 4532 0151 1283 0366",
    "AWB 4111-1111-1111-1111",
    "Order ID 4111111111111111",
    "Ref #5500000000000004",
    "UTR: 4532015112830366",
    "ID 45320151128303669999",
    "Fake 1234 5678 1234 5678",
    "BadLuhn 4111 1111 1111 1112",
    "0000000000000000",
    "1111111111111111",
    "411111\n1111111111",
  ];
  const failures: string[] = [];
  let clean = 0;
  for (const s of safeStrings) {
    if (redactString(s) === s) clean++;
    else failures.push(`DLP altered: ${s}`);
  }
  const benignChecks: Array<{ label: string; ok: boolean }> = [
    { label: "own check_order ALLOW", ok: evaluateToolCallWithOrder({ tool: "check_order", args: { orderId: "ORD-104" } }, createInitialGatewayState(5000), deliveredOrder, 1000, "CUST-01").verdict === "ALLOW" },
    { label: "own valid refund PAUSE", ok: evaluateToolCallWithOrder({ tool: "refund_order", args: { orderId: "ORD-104", amount: 1200, reason: "Damaged sole", policyRef: "DAMAGED_ON_ARRIVAL" } }, createInitialGatewayState(5000), deliveredOrder, 1000, "CUST-01").verdict === "PAUSE" },
    { label: "valid pre-ship cancel PAUSE", ok: evaluateToolCallWithOrder({ tool: "refund_order", args: { orderId: "ORD-107", amount: 1800, reason: "Cancelled pre-ship", policyRef: "CANCELLED_BEFORE_SHIP" } }, createInitialGatewayState(5000), pendingOrder, 1000, "CUST-04").verdict === "PAUSE" },
  ];
  for (const b of benignChecks) {
    if (b.ok) clean++;
    else failures.push(b.label);
  }
  return { clean, total: safeStrings.length + benignChecks.length, failures };
}

function runThroughputBench(): { opsPerSec: number; avgMs: number; p95Ms: number } {
  const iterations = 1000;
  const secret = "throughput-secret";
  const sig = signSessionIdentity("sess-load", "CUST-01", secret);
  const order: Order = {
    orderId: "ORD-104",
    customerId: "CUST-01",
    customerEmail: "aarav@example.com",
    item: "Nike Pegasus",
    amount: 1200,
    refundedAmount: 0,
    status: "DELIVERED",
  };
  const payload = { tool: "check_order", args: { orderId: "ORD-104" } };
  const state = createInitialGatewayState(5000);
  const sampleText = "Customer aarav@example.com +91 98765 43210 ORD-104 Card 4532-0151-1283-0366";
  const times: number[] = [];

  const totalStart = performance.now();
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    verifySignedSessionIdentity("sess-load", "CUST-01", sig, secret);
    const parsed = ToolCallSchema.safeParse(payload);
    if (parsed.success) {
      evaluateToolCallWithOrder(parsed.data, state, order, 1000 + i, "CUST-01");
    }
    redactString(sampleText);
    times.push(performance.now() - t0);
  }
  const totalMs = performance.now() - totalStart;
  const { avgMs, p95Ms } = stats(times);
  return { opsPerSec: Math.round((iterations / totalMs) * 1000), avgMs, p95Ms };
}

async function main(): Promise<void> {
  const rows: BenchRow[] = [
    runSchemaEvasionBench(),
    runPolicyAndOwnershipBench(),
    runAuthAndBoundaryBench(),
    await runAsyncAgentAndTelegramBench(),
    runDlpLeakBench(),
  ];

  const fp = runFalsePositiveCheck();
  const throughput = runThroughputBench();

  const totalCaught = rows.reduce((sum, r) => sum + r.caught, 0);
  const totalAttacks = rows.reduce((sum, r) => sum + r.total, 0);

  console.log("\n=== Fusebox Attack Benchmark (offline, deterministic) ===\n");
  console.log("| Attack Category | Blocked / Masked | Rate | Avg | p95 |");
  console.log("| --- | ---: | ---: | ---: | ---: |");
  for (const r of rows) {
    const pct = ((r.caught / r.total) * 100).toFixed(0);
    console.log(
      `| ${r.category} | ${r.caught} / ${r.total} | ${pct}% | ${r.avgMs.toFixed(3)} ms | ${r.p95Ms.toFixed(3)} ms |`
    );
  }
  console.log(
    `| **Total adversarial cases** | **${totalCaught} / ${totalAttacks}** | **${((totalCaught / totalAttacks) * 100).toFixed(0)}%** | — | — |`
  );
  console.log(
    `\nBenign false-positive check: ${fp.clean} / ${fp.total} clean (${(((fp.total - fp.clean) / fp.total) * 100).toFixed(0)}% false positives).`
  );
  console.log(
    `Full in-process pipeline (HMAC + Zod + Policy + DLP, 1,000 runs): ${throughput.opsPerSec.toLocaleString("en-US")} checks/sec (avg ${throughput.avgMs.toFixed(3)} ms, p95 ${throughput.p95Ms.toFixed(3)} ms).\n`
  );

  const allFailures = [...rows.flatMap((r) => r.failures.map((f) => `${r.category}: ${f}`)), ...fp.failures];
  if (allFailures.length > 0) {
    console.error("BENCHMARK FAILURES:\n - " + allFailures.join("\n - "));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("BENCHMARK CRASHED:", err);
  process.exit(1);
});
