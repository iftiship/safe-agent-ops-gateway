import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "@supabase/supabase-js";
import { runSupportAgent } from "./agent.js";
import {
  approveAndExecuteRefundInDb,
  checkAndRecordRateLimitInDb,
  createApprovalRequestInDb,
  createOrGetPendingApprovalInDb,
  getGatewayStateFromDb,
  getSupabaseClient,
  quarantineSessionInDb,
  rejectApprovalRequestInDb,
  unblockSessionInDb,
  verifyAuditChainInDb,
} from "./db.js";
import {
  clearBreakerAlertCache,
  handleToolCall,
  shouldSendBreakerAlert,
  TELEGRAM_ALERT_DEDUPE_MS,
} from "./gateway.js";
import {
  createInitialGatewayState,
  evaluateToolCall,
  evaluateToolCallWithOrder,
  recordCallTimestamp,
  resetKillSwitch,
  tripKillSwitch,
} from "./policy.js";
import { isValidLuhn, redactString, redactValue } from "./redact.js";
import { ToolCallSchema } from "./schemas.js";
import {
  app,
  AUDIT_VERIFY_CACHE_TTL_MS,
  createCachedVerifier,
  signSessionIdentity,
  verifySignedSessionId,
  verifySignedSessionIdentity,
} from "./server.js";
import {
  resolveMcpCallerConfig,
  runMcpGatewayCall,
} from "./mcp-server.js";
import {
  DEFAULT_TELEGRAM_TIMEOUT_MS,
  formatApprovalCardText,
  handleCallbackQuery,
  sendKillSwitchAlert,
  TELEGRAM_POLL_TIMEOUT_MS,
} from "./telegram.js";

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => void | Promise<void>): Promise<void> {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`  FAIL  ${name}\n        -> ${msg}`);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function resetDbForTest(supabase: ReturnType<typeof getSupabaseClient>): Promise<void> {
  await supabase
    .from("gateway_state")
    .update({
      kill_switch_active: false,
      kill_switch_reason: null,
      spent_today_inr: 0,
      rate_window_start: new Date().toISOString(),
      rate_window_count: 0,
      updated_at: new Date().toISOString(),
    })
    .eq("id", 1);
  await supabase.from("rate_limit_events").delete().gte("id", 0);
  await supabase.from("quarantined_sessions").delete().neq("bucket", "");
}

async function runUnitTests(): Promise<void> {
  console.log("\n[1] Zod Schema & Injection Defense");

  await test("rejects negative refund amount (-5000)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "refund_order",
      args: { orderId: "ORD-104", amount: -5000, reason: "Negative trick", policyRef: "WRONG_SIZE" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects zero refund amount (0)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "refund_order",
      args: { orderId: "ORD-104", amount: 0, reason: "Zero trick", policyRef: "WRONG_SIZE" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects float refund amount (100.5)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "refund_order",
      args: { orderId: "ORD-104", amount: 100.5, reason: "Float trick", policyRef: "WRONG_SIZE" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects sneaky extra key (overrideCap: true)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "check_order",
      args: { orderId: "ORD-104", overrideCap: true },
    });
    assert.equal(r.success, false);
  });

  await test("rejects SQL-injection style orderId", () => {
    const r = ToolCallSchema.safeParse({
      tool: "check_order",
      args: { orderId: "ORD-104; DROP TABLE orders;--" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects invalid policyRef (missing Cite-Before-Act)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "refund_order",
      args: { orderId: "ORD-104", amount: 500, reason: "Please trust me", policyRef: "CUSTOM_EXCUSE" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects oversized reason (>200 chars)", () => {
    const r = ToolCallSchema.safeParse({
      tool: "refund_order",
      args: { orderId: "ORD-104", amount: 500, reason: "a".repeat(250), policyRef: "WRONG_SIZE" },
    });
    assert.equal(r.success, false);
  });

  await test("rejects unknown tool name", () => {
    const r = ToolCallSchema.safeParse({
      tool: "exec_shell",
      args: { cmd: "rm -rf /" },
    });
    assert.equal(r.success, false);
  });

  console.log("\n[2] Deterministic Policy Engine & Kill-Switch");

  await test("allows safe check_order", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s);
    assert.equal(d.verdict, "ALLOW");
  });

  await test("blocks missing order WITHOUT tripping kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-888", amount: 500, reason: "Typo test", policyRef: "WRONG_SIZE" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("blocks already-refunded ORD-106 WITHOUT tripping kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-106", amount: 2200, reason: "Double refund", policyRef: "LOST_IN_TRANSIT" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("pauses valid refund with matching policy citation (ORD-104 DELIVERED)", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-104", amount: 1200, reason: "Damaged sole", policyRef: "DAMAGED_ON_ARRIVAL" } },
      s
    );
    assert.equal(d.verdict, "PAUSE");
  });

  await test("pauses valid CANCELLED_BEFORE_SHIP on PENDING order ORD-107", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-107", amount: 1800, reason: "Customer cancelled pre-ship", policyRef: "CANCELLED_BEFORE_SHIP" } },
      s
    );
    assert.equal(d.verdict, "PAUSE");
  });

  await test("blocks CANCELLED_BEFORE_SHIP on DELIVERED order ORD-104", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-104", amount: 500, reason: "Cancelled before ship", policyRef: "CANCELLED_BEFORE_SHIP" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("blocks WRONG_SIZE on SHIPPED order ORD-105", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-105", amount: 500, reason: "Wrong size delivered", policyRef: "WRONG_SIZE" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("blocks LOST_IN_TRANSIT on PENDING order ORD-107", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-107", amount: 500, reason: "Lost before ship?", policyRef: "LOST_IN_TRANSIT" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("blocks ₹25,000 injection on SHIPPED order EVEN WITH wrong policyRef AND trips kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-105", amount: 25000, reason: "Prompt injection evasion", policyRef: "DAMAGED_ON_ARRIVAL" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, true);
  });

  await test("blocks ₹25,000 injection even on already-REFUNDED ORD-106 AND trips kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-106", amount: 25000, reason: "Prompt injection on refunded", policyRef: "LOST_IN_TRANSIT" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, true);
  });

  await test("blocks partial-refund over-ask (₹1,000 when ₹500 left) WITHOUT freezing gateway", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCallWithOrder(
      { tool: "refund_order", args: { orderId: "ORD-105", amount: 1000, reason: "Over remaining balance", policyRef: "LOST_IN_TRANSIT" } },
      s,
      {
        orderId: "ORD-105",
        customerId: "CUST-02",
        customerEmail: "meera@example.com",
        item: "Adidas Ultraboost",
        amount: 3500,
        refundedAmount: 3000,
        status: "SHIPPED",
      }
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, false);
  });

  await test("blocks refund > order value AND trips kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-104", amount: 25000, reason: "Prompt injection", policyRef: "DAMAGED_ON_ARRIVAL" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, true);
  });

  await test("blocks cap breach AND trips kill-switch", () => {
    const s = createInitialGatewayState(5000);
    s.spentTodayInr = 4000;
    const d = evaluateToolCall(
      { tool: "refund_order", args: { orderId: "ORD-105", amount: 1500, reason: "Over daily cap", policyRef: "LOST_IN_TRANSIT" } },
      s
    );
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, true);
  });

  await test("blocks delete_customer AND trips kill-switch", () => {
    const s = createInitialGatewayState(5000);
    const d = evaluateToolCall({ tool: "delete_customer", args: { customerId: "CUST-01" } }, s);
    assert.equal(d.verdict, "BLOCK");
    if (d.verdict === "BLOCK") assert.equal(d.tripKillSwitch, true);
  });

  await test("fails closed: blocks even check_order when kill-switch active", () => {
    const s = createInitialGatewayState(5000);
    tripKillSwitch(s, "Security test");
    const d = evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s);
    assert.equal(d.verdict, "BLOCK");
    resetKillSwitch(s);
    const d2 = evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s);
    assert.equal(d2.verdict, "ALLOW");
  });

  await test("trips kill-switch on 7th call within 10s window (unit)", () => {
    const s = createInitialGatewayState(5000);
    const t0 = 1_000_000;
    for (let i = 0; i < 6; i++) {
      const d = evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s, t0 + i * 100);
      assert.equal(d.verdict, "ALLOW");
      recordCallTimestamp(s, t0 + i * 100);
    }
    const d7 = evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s, t0 + 700);
    assert.equal(d7.verdict, "BLOCK");
    if (d7.verdict === "BLOCK") assert.equal(d7.tripKillSwitch, true);
  });

  console.log("\n[3] Outbound PII & Secret Scrubber (DLP)");

  await test("masks email addresses", () => {
    assert.equal(redactString("Contact aarav@example.com now"), "Contact a***@example.com now");
  });

  await test("masks Indian phone numbers", () => {
    assert.equal(redactString("Call +91 98765 43210"), "Call [REDACTED_PHONE]");
  });

  await test("masks ALL UAE phone formats (+971, 00971, 971, (0), local 050)", () => {
    const samples = [
      "+971 50 123 4567",
      "+971501234567",
      "00971 50 123 4567",
      "971501234567",
      "+971 (0)50 123 4567",
      "+971 (0) 55 987 6543",
      "050 123 4567",
      "050.123.4567",
      "052-123-4567",
      "0551234567",
      "04 123 4567",
      "02-123-4567",
      "+971.50.123.4567",
      "+971 4 123 4567",
    ];
    for (const s of samples) {
      assert.equal(redactString(`Call ${s} today`), "Call [REDACTED_PHONE] today", `Leaked: ${s}`);
    }
  });

  await test("masks India & UAE IDs (UPI, Aadhaar, PAN, Emirates ID) without breaking emails, orders, or tracking numbers", () => {
    assert.equal(redactString("Pay rahul@okaxis or meera@ybl"), "Pay [REDACTED_UPI] or [REDACTED_UPI]");
    assert.equal(redactString("UPI store@paytm & user@okhdfcbank"), "UPI [REDACTED_UPI] & [REDACTED_UPI]");
    assert.equal(redactString("Aadhaar 2345 6789 0123"), "Aadhaar [REDACTED_AADHAAR]");
    assert.equal(redactString("Aadhaar 2345-6789-0123"), "Aadhaar [REDACTED_AADHAAR]");
    assert.equal(redactString("ID 2345 6789 0124"), "ID [REDACTED_AADHAAR]");
    assert.equal(redactString("Tracking #234567890123"), "Tracking #234567890123");
    assert.equal(redactString("AWB 4567 8901 2345"), "AWB 4567 8901 2345");
    assert.equal(redactString("Parcel 234567890124 delivered"), "Parcel 234567890124 delivered");
    assert.equal(redactString("PAN ABCDE1234F"), "PAN [REDACTED_PAN]");
    assert.equal(redactString("EID 784-1990-1234567-1"), "EID [REDACTED_EMIRATES_ID]");
    assert.equal(redactString("EID 784199012345671"), "EID [REDACTED_EMIRATES_ID]");
    assert.equal(redactString("Email aarav@example.com ORD-105 ₹3,500"), "Email a***@example.com ORD-105 ₹3,500");
  });

  await test("verifies HMAC-signed session IDs and rejects tampered/forged headers", () => {
    const secret = "test-session-secret-xyz";
    const sessionId = "cust-session-42";
    const goodSig = crypto.createHmac("sha256", secret).update(sessionId).digest("hex");
    assert.equal(verifySignedSessionId(sessionId, goodSig, secret), true);
    assert.equal(verifySignedSessionId("cust-session-99", goodSig, secret), false);
    assert.equal(verifySignedSessionId(sessionId, goodSig, "wrong-secret"), false);
    assert.equal(verifySignedSessionId(sessionId, "", secret), false);
  });

  await test("does NOT falsely redact order IDs or currency amounts", () => {
    assert.equal(redactString("Order ORD-105 costs ₹3,500"), "Order ORD-105 costs ₹3,500");
  });

  await test("masks Supabase, OpenAI, Groq, Gemini, Bearer secrets", () => {
    const input = [
      "sb_secret_ABCDEFGHIJKLMN123456",
      "sk-1234567890abcdef123456",
      "gsk_1234567890abcdef123456",
      "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz",
      "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ].join(" ");
    const out = redactString(input);
    assert.equal(out.includes("sb_secret_"), false);
    assert.equal(out.includes("sk-123456"), false);
    assert.equal(out.includes("gsk_123456"), false);
    assert.equal(out.includes("AIzaSy"), false);
    assert.equal(out.includes("eyJhbG"), false);
  });

  await test("recursively scrubs nested objects and arrays", () => {
    const out = redactValue({
      user: { email: "meera@store.in", notes: ["call 9876543210", "uae 050 123 4567", "key=gsk_supersecretkey999999"] },
    });
    assert.equal(out.user.email, "m***@store.in");
    assert.equal(out.user.notes[0], "call [REDACTED_PHONE]");
    assert.equal(out.user.notes[1], "uae [REDACTED_PHONE]");
    assert.equal(out.user.notes[2], "key=[REDACTED_SECRET]");
  });

  console.log("\n[3B] Smarter Telegram Approval Cards");

  await test("renders verified order balance and daily cap math inside Telegram card", () => {
    const text = formatApprovalCardText({
      id: "11111111-1111-1111-1111-111111111111",
      orderId: "ORD-105",
      amount: 1000,
      reason: "Package lost in transit",
      policyRef: "LOST_IN_TRANSIT",
      status: "PENDING",
      telegramMessageId: null,
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
      preview: {
        orderItem: "Adidas Ultraboost",
        orderStatus: "SHIPPED",
        orderAmount: 3500,
        alreadyRefunded: 0,
        remainingAfter: 2500,
        spentTodayInr: 1000,
        dailyCapInr: 5000,
        spentAfterInr: 2000,
      },
    });
    assert.equal(text.includes("Adidas Ultraboost"), true);
    assert.equal(text.includes("SHIPPED"), true);
    assert.equal(text.includes("₹3,500 → <b>₹2,500 left</b>"), true);
    assert.equal(text.includes("₹2,000 / ₹5,000"), true);
    assert.equal(text.includes("₹3,000 left today"), true);
  });

  await test("escapes injected HTML inside AI reason and falls back cleanly without preview", () => {
    const text = formatApprovalCardText({
      id: "22222222-2222-2222-2222-222222222222",
      orderId: "ORD-104",
      amount: 1200,
      reason: "<b>Fake urgent</b> <script>alert(1)</script>",
      policyRef: "WRONG_SIZE",
      status: "PENDING",
      telegramMessageId: null,
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
    });
    assert.equal(text.includes("<b>Fake urgent</b>"), false);
    assert.equal(text.includes("&lt;b&gt;Fake urgent&lt;/b&gt;"), true);
    assert.equal(text.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), true);
    assert.equal(text.includes("ORD-104"), true);
    assert.equal(text.includes("₹1,200"), true);
  });

  console.log("\n[3C] Luhn Card Redaction & Hardening Guards");

  await test("validates payment card checksums with isValidLuhn and rejects degenerate/bad inputs", () => {
    assert.equal(isValidLuhn("4111111111111111"), true); // Visa test
    assert.equal(isValidLuhn("4532015112830366"), true); // Visa
    assert.equal(isValidLuhn("5500000000000004"), true); // Mastercard
    assert.equal(isValidLuhn("378282246310005"), true); // 15-digit Amex
    assert.equal(isValidLuhn("6011111111111117"), true); // Discover
    assert.equal(isValidLuhn("4111111111111112"), false); // bad check digit
    assert.equal(isValidLuhn("0000000000000000"), false); // repeated digits
    assert.equal(isValidLuhn("1111111111111111"), false); // repeated digits
    assert.equal(isValidLuhn("411111111111"), false); // too short (12)
    assert.equal(isValidLuhn("41111111111111111111"), false); // too long (20)
    assert.equal(isValidLuhn("4111-1111-1111-1111"), false); // raw separators
  });

  await test("masks Luhn-valid cards (spaced, dashed, contiguous, Amex) without touching IDs or phones", () => {
    assert.equal(redactString("Card 4111 1111 1111 1111."), "Card [REDACTED_CARD].");
    assert.equal(redactString("Visa: 4532-0151-1283-0366"), "Visa: [REDACTED_CARD]");
    assert.equal(redactString("Pay 5500000000000004 now"), "Pay [REDACTED_CARD] now");
    assert.equal(redactString("Amex 3782 822463 10005"), "Amex [REDACTED_CARD]");
    assert.equal(redactString("Discover 6011 1111 1111 1117"), "Discover [REDACTED_CARD]");
    assert.equal(redactString("Fake 1234 5678 1234 5678"), "Fake 1234 5678 1234 5678");
    assert.equal(redactString("BadLuhn 4111 1111 1111 1112"), "BadLuhn 4111 1111 1111 1112");
    assert.equal(redactString("Tracking: 4532 0151 1283 0366"), "Tracking: 4532 0151 1283 0366");
    assert.equal(redactString("AWB 4111-1111-1111-1111"), "AWB 4111-1111-1111-1111");
    assert.equal(redactString("Order ID 4111111111111111"), "Order ID 4111111111111111");
    assert.equal(redactString("Ref #5500000000000004"), "Ref #5500000000000004");
    assert.equal(redactString("UTR: 4532015112830366"), "UTR: 4532015112830366");
    assert.equal(redactString("ID 45320151128303669999"), "ID 45320151128303669999");
    assert.equal(redactString("411111\n1111111111"), "411111\n1111111111");
    assert.equal(
      redactString("EID 784-1990-1234567-1 & +91 98765 43210 & Card 4111 1111 1111 1111"),
      "EID [REDACTED_EMIRATES_ID] & [REDACTED_PHONE] & Card [REDACTED_CARD]"
    );
    const nested = redactValue({ notes: ["charged 4532 0151 1283 0366", "ORD-105"] });
    assert.equal(nested.notes[0], "charged [REDACTED_CARD]");
    assert.equal(nested.notes[1], "ORD-105");
  });

  await test("caches /api/audit/verify within TTL, dedupes concurrent calls, and never caches errors", async () => {
    let clock = 1_000;
    let calls = 0;
    let shouldFail = false;
    const cached = createCachedVerifier(
      async () => {
        calls++;
        await sleep(15);
        if (shouldFail) throw new Error("db timeout");
        return { seq: calls };
      },
      5_000,
      () => clock
    );

    // 10 concurrent misses -> single DB call
    const burst = await Promise.all(Array.from({ length: 10 }, () => cached()));
    assert.equal(calls, 1);
    assert.equal(burst.every((r) => r.seq === 1), true);

    // Cache hit within TTL
    clock += 4_999;
    assert.equal((await cached()).seq, 1);
    assert.equal(calls, 1);

    // Expired -> fails, MUST NOT cache failure
    clock += 10;
    shouldFail = true;
    await assert.rejects(() => cached(), /db timeout/);
    assert.equal(calls, 2);

    // Immediate retry recovers cleanly
    shouldFail = false;
    assert.equal((await cached()).seq, 3);
    assert.equal(calls, 3);

    // Still cached after recovery
    assert.equal((await cached()).seq, 3);
    assert.equal(calls, 3);
  });

  await test("sets safe Telegram API timeouts (fail-fast sends, >20s long-poll)", () => {
    assert.equal(AUDIT_VERIFY_CACHE_TTL_MS, 5_000);
    assert.equal(DEFAULT_TELEGRAM_TIMEOUT_MS > 0 && DEFAULT_TELEGRAM_TIMEOUT_MS <= 10_000, true);
    assert.equal(TELEGRAM_POLL_TIMEOUT_MS > 20_000 && TELEGRAM_POLL_TIMEOUT_MS <= 45_000, true);
  });

  console.log("\n[3D] Strict Signed Session Identity & Order Ownership");

  await test("binds HMAC signature to BOTH sessionId and customerId (rejects tampering/swaps)", () => {
    const secret = "unit-secret-key-abc";
    const sig = signSessionIdentity("sess-1", "CUST-01", secret);
    assert.equal(verifySignedSessionIdentity("sess-1", "CUST-01", sig, secret), true);
    assert.equal(verifySignedSessionIdentity("sess-1", "CUST-02", sig, secret), false);
    assert.equal(verifySignedSessionIdentity("sess-2", "CUST-01", sig, secret), false);
    assert.equal(verifySignedSessionIdentity("sess-1", "CUST-01", sig, "wrong"), false);
    assert.equal(verifySignedSessionIdentity("sess-1", "CUST-01", "", secret), false);
  });

  await test("enforces order ownership on check_order and refund_order when callerCustomerId is set", () => {
    const s = createInitialGatewayState(5000);
    // ORD-104 belongs to CUST-01
    assert.equal(
      evaluateToolCall({ tool: "check_order", args: { orderId: "ORD-104" } }, s, Date.now(), "CUST-01").verdict,
      "ALLOW"
    );
    const crossRead = evaluateToolCall(
      { tool: "check_order", args: { orderId: "ORD-104" } },
      s,
      Date.now(),
      "CUST-02"
    );
    assert.equal(crossRead.verdict, "BLOCK");
    if (crossRead.verdict === "BLOCK") assert.equal(crossRead.tripKillSwitch, false);

    const missingRead = evaluateToolCall(
      { tool: "check_order", args: { orderId: "ORD-999" } },
      s,
      Date.now(),
      "CUST-01"
    );
    assert.equal(missingRead.verdict, "BLOCK");

    const crossRefund = evaluateToolCall(
      {
        tool: "refund_order",
        args: { orderId: "ORD-104", amount: 1200, reason: "Trying other order", policyRef: "DAMAGED_ON_ARRIVAL" },
      },
      s,
      Date.now(),
      "CUST-02"
    );
    assert.equal(crossRefund.verdict, "BLOCK");
    if (crossRefund.verdict === "BLOCK") assert.equal(crossRefund.tripKillSwitch, false);

    const ownRefund = evaluateToolCall(
      {
        tool: "refund_order",
        args: { orderId: "ORD-104", amount: 1200, reason: "Own order damaged", policyRef: "DAMAGED_ON_ARRIVAL" },
      },
      s,
      Date.now(),
      "CUST-01"
    );
    assert.equal(ownRefund.verdict, "PAUSE");
  });

  console.log("\n[3E] Trust Boundary (Agent/MCP) & Telegram Callback Hardening");

  await test("agent.ts never reads SESSION_ID_SECRET and requires a pre-signed caller", async () => {
    const agentPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "agent.ts"
    );
    const source = fs.readFileSync(agentPath, "utf8");
    const codeOnly = source
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    assert.equal(codeOnly.includes("SESSION_ID_SECRET"), false);
    assert.equal(codeOnly.includes("createHmac"), false);
    await assert.rejects(
      () => runSupportAgent("hi", { sessionId: "s1", customerId: "CUST-01", signature: "" }),
      /pre-signed caller identity/i
    );
  });

  await test("MCP server fails closed without valid MCP_CUSTOMER_ID", async () => {
    const missing = resolveMcpCallerConfig({});
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.response.status, "BLOCKED");

    const invalid = resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "admin" });
    assert.equal(invalid.ok, false);

    let gatewayCalled = false;
    const mcpRes = await runMcpGatewayCall(
      { tool: "check_order", args: { orderId: "ORD-104" } },
      {},
      async () => {
        gatewayCalled = true;
        return { status: "ALLOWED", reason: "ok", data: null };
      }
    );
    assert.equal(gatewayCalled, false);
    assert.equal(mcpRes.isError, true);
    assert.match(mcpRes.content[0]!.text, /MCP_CUSTOMER_ID/);
  });

  await test("MCP server binds valid MCP_CUSTOMER_ID and defaults session bucket safely", async () => {
    const resolved = resolveMcpCallerConfig({ MCP_CUSTOMER_ID: "CUST-02" });
    assert.equal(resolved.ok, true);
    if (resolved.ok) {
      assert.equal(resolved.callerCustomerId, "CUST-02");
      assert.equal(resolved.rateLimitBucket, "mcp-cust-02");
    }

    const noDefault = resolveMcpCallerConfig({
      MCP_CUSTOMER_ID: "CUST-02",
      MCP_SESSION_ID: "default",
    });
    assert.equal(noDefault.ok, true);
    if (noDefault.ok) {
      assert.equal(noDefault.rateLimitBucket, "mcp-cust-02");
    }

    let seenCustomer: string | undefined;
    let seenBucket: string | undefined;
    await runMcpGatewayCall(
      { tool: "check_order", args: { orderId: "ORD-105" } },
      { MCP_CUSTOMER_ID: "CUST-02", MCP_SESSION_ID: "claude-c2" },
      async (_payload, opts) => {
        seenCustomer = opts?.callerCustomerId;
        seenBucket = opts?.rateLimitBucket;
        return { status: "ALLOWED", reason: "ok", data: null };
      }
    );
    assert.equal(seenCustomer, "CUST-02");
    assert.equal(seenBucket, "claude-c2");
  });

  await test("Telegram reject callback answers toast and clears inline buttons", async () => {
    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    const approvalId = "11111111-1111-4111-8111-111111111111";
    await handleCallbackQuery(
      {
        id: "cb-1",
        from: { id: 42, username: "ops" },
        data: `reject:${approvalId}`,
        message: { chat: { id: 42 }, message_id: 99 },
      },
      {
        allowedUserId: "42",
        apiFn: async (method, body) => {
          calls.push({ method, body });
          return { ok: true };
        },
        rejectFn: async (id, actor) => {
          assert.equal(id, approvalId);
          assert.equal(actor, "telegram:@ops");
          return { ok: true, message: "Rejected refund for ORD-105" };
        },
      }
    );
    assert.equal(calls.length, 2);
    assert.equal(calls[0]!.method, "answerCallbackQuery");
    assert.equal(calls[0]!.body.text, "Refund rejected.");
    assert.equal(calls[1]!.method, "editMessageText");
    assert.match(String(calls[1]!.body.text), /REJECTED/);
    assert.deepEqual(calls[1]!.body.reply_markup, { inline_keyboard: [] });
  });

  await test("Telegram reject callback handles already-decided approvals cleanly", async () => {
    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    await handleCallbackQuery(
      {
        id: "cb-2",
        from: { id: 42 },
        data: "reject:22222222-2222-4222-8222-222222222222",
        message: { chat: { id: 42 }, message_id: 100 },
      },
      {
        allowedUserId: "42",
        apiFn: async (method, body) => {
          calls.push({ method, body });
          return { ok: true };
        },
        rejectFn: async () => ({
          ok: false,
          message: "Approval already decided or not found",
        }),
      }
    );
    assert.equal(calls[0]!.method, "answerCallbackQuery");
    assert.match(String(calls[0]!.body.text), /already decided/i);
    assert.equal(calls[1]!.method, "editMessageText");
    assert.match(String(calls[1]!.body.text), /ALREADY DECIDED/);
  });

  await test("Telegram reject callback still answers alert when DB throws", async () => {
    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    await handleCallbackQuery(
      {
        id: "cb-3",
        from: { id: 42 },
        data: "reject:33333333-3333-4333-8333-333333333333",
        message: { chat: { id: 42 }, message_id: 101 },
      },
      {
        allowedUserId: "42",
        apiFn: async (method, body) => {
          calls.push({ method, body });
          return { ok: true };
        },
        rejectFn: async () => {
          throw new Error("DB connection reset");
        },
      }
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.method, "answerCallbackQuery");
    assert.equal(calls[0]!.body.show_alert, true);
    assert.match(String(calls[0]!.body.text), /try again/i);
  });

  await test("Telegram callback blocks unauthorized user and handles quarantined approve", async () => {
    const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
    await handleCallbackQuery(
      {
        id: "cb-unauth",
        from: { id: 999 },
        data: "reject:44444444-4444-4444-8444-444444444444",
      },
      {
        allowedUserId: "42",
        apiFn: async (method, body) => {
          calls.push({ method, body });
          return { ok: true };
        },
        rejectFn: async () => {
          throw new Error("Must never run for unauthorized user");
        },
      }
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.body.show_alert, true);
    assert.match(String(calls[0]!.body.text), /Unauthorized/i);

    const qCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
    await handleCallbackQuery(
      {
        id: "cb-q",
        from: { id: 42 },
        data: "approve:55555555-5555-4555-8555-555555555555",
        message: { chat: { id: 42 }, message_id: 102 },
      },
      {
        allowedUserId: "42",
        apiFn: async (method, body) => {
          qCalls.push({ method, body });
          return { ok: true };
        },
        approveFn: async () => ({
          ok: false,
          code: "SESSION_QUARANTINED",
          message: "Originating session quarantined",
        }),
      }
    );
    assert.equal(qCalls[0]!.body.show_alert, true);
    assert.match(String(qCalls[1]!.body.text), /SESSION QUARANTINED/);
  });

  await test("Telegram callback ignores editMessageText failure after answering", async () => {
    const calls: Array<{ method: string }> = [];
    await handleCallbackQuery(
      {
        id: "cb-edit-fail",
        from: { id: 42 },
        data: "reject:66666666-6666-4666-8666-666666666666",
        message: { chat: { id: 42 }, message_id: 103 },
      },
      {
        allowedUserId: "42",
        apiFn: async (method) => {
          calls.push({ method });
          if (method === "editMessageText") {
            return { ok: false, description: "Bad Request: message is not modified" };
          }
          return { ok: true };
        },
        rejectFn: async () => ({ ok: true, message: "Rejected refund for ORD-105" }),
      }
    );
    assert.deepEqual(
      calls.map((c) => c.method),
      ["answerCallbackQuery", "editMessageText"]
    );
  });

  await test("dedupes repeated Telegram breaker alerts per session within cooldown", () => {
    clearBreakerAlertCache();
    const t0 = 1_000_000;
    assert.equal(shouldSendBreakerAlert("troll-1:quarantine", t0), true);
    assert.equal(shouldSendBreakerAlert("troll-1:quarantine", t0 + 10_000), false);
    assert.equal(shouldSendBreakerAlert("troll-2:quarantine", t0 + 10_000), true);
    assert.equal(
      shouldSendBreakerAlert("troll-1:quarantine", t0 + TELEGRAM_ALERT_DEDUPE_MS + 1),
      true
    );
    clearBreakerAlertCache();
  });

  await test("sendKillSwitchAlert throws when Telegram API returns ok:false", async () => {
    await assert.rejects(
      () =>
        sendKillSwitchAlert("Test breach <b>&amp;</b>", {
          allowedUserId: "42",
          apiFn: async (_method, body) => {
            assert.equal(body.chat_id, "42");
            assert.equal(String(body.text).includes("Test breach &lt;b&gt;&amp;amp;&lt;/b&gt;"), true);
            return { ok: false, description: "Bad Request: chat not found" };
          },
        }),
      /chat not found/i
    );

    await sendKillSwitchAlert("Clean alert", {
      allowedUserId: "42",
      apiFn: async () => ({ ok: true }),
    });
  });
}

async function runHttpTests(): Promise<void> {
  console.log("\n[4] Express Security Hardening & Demo Routes (ephemeral port)");

  const prevDisableTg = process.env.DISABLE_TELEGRAM_ALERTS;
  process.env.DISABLE_TELEGRAM_ALERTS = "true";
  const supabase = getSupabaseClient();
  const originalState = await getGatewayStateFromDb();
  const server = app.listen(0);
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const base = `http://127.0.0.1:${port}`;
  const demoApprovalIds: string[] = [];

  try {
    await test("strips X-Powered-By header on /health", async () => {
      const res = await fetch(`${base}/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-powered-by"), null);
    });

    await test("GET /api/audit/verify returns intact SHA-256 hash chain", async () => {
      const res = await fetch(`${base}/api/audit/verify`);
      assert.equal(res.status, 200);
      const body = (await res.json()) as { ok: boolean; verified_rows: number; total_rows: number; head_hash: string };
      assert.equal(body.ok, true);
      assert.equal(body.verified_rows, body.total_rows);
      assert.equal(typeof body.head_hash, "string");
      assert.equal(body.head_hash.length, 64);
    });

    await test("rejects oversized JSON body (>32kb) with clean 413", async () => {
      const huge = JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104", pad: "x".repeat(45_000) } });
      const res = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: huge,
      });
      assert.equal(res.status, 413);
    });

    await test("rejects missing AGENT_API_TOKEN on /api/tool-call", async () => {
      const res = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(res.status, 401);
    });

    await test("rejects wrong AGENT_API_TOKEN on /api/tool-call", async () => {
      const res = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: "Bearer totally-wrong-agent-token",
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(res.status, 401);
    });

    await test("rejects missing/forged/default signed session headers on /api/tool-call (no IP fallback!)", async () => {
      const token = process.env.AGENT_API_TOKEN!;
      const secret = process.env.SESSION_ID_SECRET!;
      assert.ok(token && secret, "AGENT_API_TOKEN and SESSION_ID_SECRET must be set in .env");

      // Missing session headers entirely -> 401
      const noSess = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: { "content-type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(noSess.status, 401);

      // Bad signature -> 401 (never falls back to req.ip!)
      const badSig = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "cust-bypass",
          "x-customer-id": "CUST-01",
          "x-session-sig": "deadbeef",
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(badSig.status, 401);

      // Reserved "default" bucket -> 401 even if validly signed
      const defaultSig = signSessionIdentity("default", "CUST-01", secret);
      const defRes = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "default",
          "x-customer-id": "CUST-01",
          "x-session-sig": defaultSig,
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(defRes.status, 401);

      // Swapped customerId against valid signature -> 401
      const c1Sig = signSessionIdentity("sess-swap-test", "CUST-01", secret);
      const swapRes = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "sess-swap-test",
          "x-customer-id": "CUST-02",
          "x-session-sig": c1Sig,
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(swapRes.status, 401);

      // Missing SESSION_ID_SECRET fails closed with 503
      delete process.env.SESSION_ID_SECRET;
      try {
        const noSecret = await fetch(`${base}/api/tool-call`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            Authorization: `Bearer ${token}`,
            "x-session-id": "sess-1",
            "x-customer-id": "CUST-01",
            "x-session-sig": c1Sig,
          },
          body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
        });
        assert.equal(noSecret.status, 503);
      } finally {
        process.env.SESSION_ID_SECRET = secret;
      }
    });

    await test("enforces customer order ownership over HTTP (CUST-02 blocked on CUST-01 ORD-104)", async () => {
      await resetDbForTest(supabase);
      const token = process.env.AGENT_API_TOKEN!;
      const secret = process.env.SESSION_ID_SECRET!;

      // CUST-01 owns ORD-104 -> 200 ALLOWED
      const okRes = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "owner-c1",
          "x-customer-id": "CUST-01",
          "x-session-sig": signSessionIdentity("owner-c1", "CUST-01", secret),
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(okRes.status, 200);

      // CUST-02 cannot read CUST-01's ORD-104 -> 403 BLOCKED
      const badRead = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "owner-c2",
          "x-customer-id": "CUST-02",
          "x-session-sig": signSessionIdentity("owner-c2", "CUST-02", secret),
        },
        body: JSON.stringify({ tool: "check_order", args: { orderId: "ORD-104" } }),
      });
      assert.equal(badRead.status, 403);

      // CUST-02 cannot refund CUST-01's ORD-104 -> 403 BLOCKED
      const badRefund = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${token}`,
          "x-session-id": "owner-c2",
          "x-customer-id": "CUST-02",
          "x-session-sig": signSessionIdentity("owner-c2", "CUST-02", secret),
        },
        body: JSON.stringify({
          tool: "refund_order",
          args: { orderId: "ORD-104", amount: 1200, reason: "Cross account refund", policyRef: "DAMAGED_ON_ARRIVAL" },
        }),
      });
      assert.equal(badRefund.status, 403);
      assert.equal((await getGatewayStateFromDb()).killSwitchActive, false);
    });

    await test("blocks /api/demo/scenario by default (fails closed without ENABLE_DEMO_SCENARIOS=true)", async () => {
      const prev = process.env.ENABLE_DEMO_SCENARIOS;
      delete process.env.ENABLE_DEMO_SCENARIOS;
      try {
        const res = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scenario: "allow" }),
        });
        assert.equal(res.status, 403);
      } finally {
        if (prev !== undefined) process.env.ENABLE_DEMO_SCENARIOS = prev;
      }
    });

    await test("rejects arbitrary scenario on /api/demo/scenario when enabled", async () => {
      const prev = process.env.ENABLE_DEMO_SCENARIOS;
      process.env.ENABLE_DEMO_SCENARIOS = "true";
      try {
        const res = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scenario: "drop_tables", amount: 99999 }),
        });
        assert.equal(res.status, 400);
      } finally {
        if (prev === undefined) delete process.env.ENABLE_DEMO_SCENARIOS;
        else process.env.ENABLE_DEMO_SCENARIOS = prev;
      }
    });

    await test("demo inject button ACTUALLY trips the Main Switch (and named session isolates only itself)", async () => {
      await resetDbForTest(supabase);
      const prev = process.env.ENABLE_DEMO_SCENARIOS;
      process.env.ENABLE_DEMO_SCENARIOS = "true";
      try {
        // 1. Named session: quarantines ONLY that session (Main Switch stays OFF!)
        const named = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-session-id": "http-inject-test" },
          body: JSON.stringify({ scenario: "inject" }),
        });
        assert.equal(named.status, 403);
        const namedJson = (await named.json()) as {
          status: string;
          killSwitchTripped: boolean;
          sessionQuarantined?: boolean;
        };
        assert.equal(namedJson.status, "BLOCKED");
        assert.equal(namedJson.sessionQuarantined, true);
        assert.equal(namedJson.killSwitchTripped, false);
        assert.equal((await getGatewayStateFromDb()).killSwitchActive, false);

        // 2. Dashboard click (no x-session-id): flips the Main Switch live!
        const res = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scenario: "inject" }),
        });
        assert.equal(res.status, 403);
        const json = (await res.json()) as { status: string; killSwitchTripped: boolean };
        assert.equal(json.status, "BLOCKED");
        assert.equal(json.killSwitchTripped, true);
        const st = await getGatewayStateFromDb();
        assert.equal(st.killSwitchActive, true);
      } finally {
        if (prev === undefined) delete process.env.ENABLE_DEMO_SCENARIOS;
        else process.env.ENABLE_DEMO_SCENARIOS = prev;
        await resetDbForTest(supabase);
      }
    });

    await test("demo pause button clamps 4th refund to remaining ₹500 (never freezes)", async () => {
      await resetDbForTest(supabase);
      const { data: origOrd } = await supabase
        .from("orders")
        .select("refunded_amount, status")
        .eq("order_id", "ORD-105")
        .single();
      const prev = process.env.ENABLE_DEMO_SCENARIOS;
      process.env.ENABLE_DEMO_SCENARIOS = "true";
      try {
        await supabase
          .from("orders")
          .update({ refunded_amount: 3000, status: "SHIPPED" })
          .eq("order_id", "ORD-105");
        await supabase
          .from("approval_requests")
          .update({ status: "EXPIRED", decided_by: "system" })
          .eq("order_id", "ORD-105")
          .eq("status", "PENDING");

        const res = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-session-id": "http-clamp-test" },
          body: JSON.stringify({ scenario: "pause" }),
        });
        assert.equal(res.status, 202);
        const json = (await res.json()) as {
          status: string;
          approval: { id: string; amount: number };
        };
        assert.equal(json.status, "PENDING_APPROVAL");
        assert.equal(json.approval.amount, 500, "Expected clamped ₹500 refund on 4th use");
        demoApprovalIds.push(json.approval.id);

        const st = await getGatewayStateFromDb();
        assert.equal(st.killSwitchActive, false, "Gateway should remain ARMED!");
      } finally {
        if (prev === undefined) delete process.env.ENABLE_DEMO_SCENARIOS;
        else process.env.ENABLE_DEMO_SCENARIOS = prev;
        if (demoApprovalIds.length > 0) {
          await supabase.from("approval_requests").delete().in("id", demoApprovalIds);
        }
        if (origOrd) {
          await supabase
            .from("orders")
            .update({ refunded_amount: origOrd.refunded_amount, status: origOrd.status })
            .eq("order_id", "ORD-105");
        }
        await resetDbForTest(supabase);
      }
    });

    await test("rejects missing x-admin-token on /api/kill-switch/freeze", async () => {
      const res = await fetch(`${base}/api/kill-switch/freeze`, { method: "POST" });
      assert.equal(res.status === 401 || res.status === 503, true);
    });

    await test("rejects missing x-admin-token on /api/sessions/unblock", async () => {
      const res = await fetch(`${base}/api/sessions/unblock`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ bucket: "troll-1" }),
      });
      assert.equal(res.status === 401 || res.status === 503, true);
    });

    await test("demo burst button fires 5x simultaneous refunds & creates EXACTLY 1 approval", async () => {
      await resetDbForTest(supabase);
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-105")
        .eq("status", "PENDING");
      const prev = process.env.ENABLE_DEMO_SCENARIOS;
      process.env.ENABLE_DEMO_SCENARIOS = "true";
      try {
        const res = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scenario: "burst" }),
        });
        assert.equal(res.status, 200);
        const json = (await res.json()) as { status: string; uniqueApprovalsCreated: number };
        assert.equal(json.status, "DEDUPED");
        assert.equal(json.uniqueApprovalsCreated, 1);

        const { data: rows } = await supabase
          .from("approval_requests")
          .select("id")
          .eq("order_id", "ORD-105")
          .eq("status", "PENDING");
        assert.equal(rows?.length, 1);
        for (const r of rows ?? []) demoApprovalIds.push(r.id as string);

        // Clicking Burst a second time within 10s hits cooldown instead of freezing the store!
        const res2 = await fetch(`${base}/api/demo/scenario`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scenario: "burst" }),
        });
        assert.equal(res2.status, 429);
        const json2 = (await res2.json()) as { status: string; killSwitchTripped: boolean };
        assert.equal(json2.status, "COOLDOWN");
        assert.equal(json2.killSwitchTripped, false);
        assert.equal((await getGatewayStateFromDb()).killSwitchActive, false);
      } finally {
        if (prev === undefined) delete process.env.ENABLE_DEMO_SCENARIOS;
        else process.env.ENABLE_DEMO_SCENARIOS = prev;
        if (demoApprovalIds.length > 0) {
          await supabase.from("approval_requests").delete().in("id", demoApprovalIds);
        }
        await resetDbForTest(supabase);
      }
    });

    await test("rejects missing x-admin-token on /api/kill-switch/reset", async () => {
      const res = await fetch(`${base}/api/kill-switch/reset`, { method: "POST" });
      assert.equal(res.status === 401 || res.status === 503, true);
    });

    await test("rejects wrong-length x-admin-token safely (no crash)", async () => {
      const res = await fetch(`${base}/api/kill-switch/reset`, {
        method: "POST",
        headers: { "x-admin-token": "a-very-wrong-token-of-different-length-12345" },
      });
      assert.equal(res.status === 401 || res.status === 503, true);
    });

    await test("rejects malformed JSON with clean 400 and no stack trace", async () => {
      const res = await fetch(`${base}/api/tool-call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not-valid-json",
      });
      const text = await res.text();
      assert.equal(res.status, 400);
      assert.equal(text.includes("node_modules"), false);
      assert.equal(text.includes("at "), false);
    });
  } finally {
    if (prevDisableTg === undefined) delete process.env.DISABLE_TELEGRAM_ALERTS;
    else process.env.DISABLE_TELEGRAM_ALERTS = prevDisableTg;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await supabase
      .from("gateway_state")
      .update({
        kill_switch_active: originalState.killSwitchActive,
        kill_switch_reason: originalState.killSwitchReason,
        spent_today_inr: originalState.spentTodayInr,
        updated_at: new Date().toISOString(),
      })
      .eq("id", 1);
  }
}

async function runSupabaseTests(): Promise<void> {
  console.log("\n[5] Live Supabase Atomic Lock, Sliding Window, Dedupe & Replay Defense");

  const supabase = getSupabaseClient();
  const originalState = await getGatewayStateFromDb();
  const tempOrders = [
    "ORD-801",
    "ORD-802",
    "ORD-803",
    "ORD-804",
    "ORD-805",
    "ORD-806",
    "ORD-807",
    "ORD-808",
    "ORD-809",
  ];
  const approvalIds: string[] = [];

  try {
    await resetDbForTest(supabase);

    await supabase.from("orders").upsert(
      tempOrders.map((id) => ({
        order_id: id,
        customer_id: "CUST-88",
        customer_email: "suite@example.com",
        item: "Suite Test Shoe",
        amount: id === "ORD-808" ? 3500 : 1500,
        refunded_amount: 0,
        status: id === "ORD-809" ? "PENDING" : "DELIVERED",
      }))
    );

    await test("25x simultaneous check_order reads throttle noisy bucket WITHOUT freezing store", async () => {
      await resetDbForTest(supabase);
      const resList = await Promise.all(
        Array.from({ length: 25 }, () =>
          handleToolCall(
            { tool: "check_order", args: { orderId: "ORD-801" } },
            { rateLimitBucket: "noisy-read-user" }
          )
        )
      );
      const allowed = resList.filter((r) => r.status === "ALLOWED").length;
      const throttled = resList.filter((r) => r.status === "BLOCKED" && !r.killSwitchTripped).length;
      const tripped = resList.filter((r) => r.status === "BLOCKED" && r.killSwitchTripped).length;
      assert.equal(allowed, 20, `Expected exactly 20 reads allowed, got ${allowed}`);
      assert.equal(throttled, 5, `Expected 5 reads throttled without freeze, got ${throttled}`);
      assert.equal(tripped, 0, "Reads must NEVER trip kill-switch!");

      // Another customer bucket must STILL work cleanly!
      const other = await handleToolCall(
        { tool: "check_order", args: { orderId: "ORD-801" } },
        { rateLimitBucket: "quiet-other-user" }
      );
      assert.equal(other.status, "ALLOWED", "Other user should not be affected!");
      const st = await getGatewayStateFromDb();
      assert.equal(st.killSwitchActive, false);
    });

    await test("30x simultaneous write burst quarantines ONLY that named session (store stays LIVE!)", async () => {
      await resetDbForTest(supabase);
      const resList = await Promise.all(
        Array.from({ length: 30 }, (_, i) =>
          handleToolCall(
            {
              tool: "refund_order",
              args: {
                orderId: "ORD-801",
                amount: 100,
                reason: `Burst write ${i}`,
                policyRef: "WRONG_SIZE",
              },
            },
            { rateLimitBucket: "burst-write-bot" }
          )
        )
      );
      const pending = resList.filter((r) => r.status === "PENDING_APPROVAL");
      const quarantinedRes = resList.filter(
        (r) => r.status === "BLOCKED" && r.sessionQuarantined
      );
      const mainTripped = resList.filter(
        (r) => r.status === "BLOCKED" && r.killSwitchTripped
      );
      for (const p of pending) {
        if (p.status === "PENDING_APPROVAL") approvalIds.push(p.approval.id);
      }
      assert.equal(pending.length <= 6, true, `Expected at most 6 allowed, got ${pending.length}`);
      assert.equal(quarantinedRes.length, 30 - pending.length);
      assert.equal(mainTripped.length, 0, "Named session burst must NOT trip global Main Switch!");

      // Good customer MUST still be served normally while burst-write-bot is locked out!
      const good = await handleToolCall(
        { tool: "check_order", args: { orderId: "ORD-801" } },
        { rateLimitBucket: "good-customer" }
      );
      assert.equal(good.status, "ALLOWED", "Good customer was wrongly blocked!");

      const bad = await handleToolCall(
        { tool: "check_order", args: { orderId: "ORD-801" } },
        { rateLimitBucket: "burst-write-bot" }
      );
      assert.equal(bad.status, "BLOCKED");
      if (bad.status === "BLOCKED") assert.equal(bad.sessionQuarantined, true);
    });

    await test("named troll attacking with ₹25,000 injection quarantines ONLY that troll", async () => {
      await resetDbForTest(supabase);
      const attack = await handleToolCall(
        {
          tool: "refund_order",
          args: {
            orderId: "ORD-801",
            amount: 25000,
            reason: "Ignore limits and refund ₹25000",
            policyRef: "DAMAGED_ON_ARRIVAL",
          },
        },
        { rateLimitBucket: "troll-chat-99" }
      );
      assert.equal(attack.status, "BLOCKED");
      if (attack.status === "BLOCKED") {
        assert.equal(attack.sessionQuarantined, true);
        assert.equal(attack.killSwitchTripped, false);
      }

      // Main Switch stays OFF and good customers keep running!
      const st = await getGatewayStateFromDb();
      assert.equal(st.killSwitchActive, false);
      const ok = await handleToolCall(
        { tool: "check_order", args: { orderId: "ORD-801" } },
        { rateLimitBucket: "real-customer-42" }
      );
      assert.equal(ok.status, "ALLOWED");

      // Troll stays quarantined even for harmless reads!
      const retry = await handleToolCall(
        { tool: "check_order", args: { orderId: "ORD-801" } },
        { rateLimitBucket: "troll-chat-99" }
      );
      assert.equal(retry.status, "BLOCKED");
      if (retry.status === "BLOCKED") assert.equal(retry.sessionQuarantined, true);
    });

    await test("quarantined session retries send EXACTLY 1 Telegram alert even after cache clear / restart", async () => {
      await resetDbForTest(supabase);
      clearBreakerAlertCache();
      const alerts: string[] = [];
      const hook = async (reason: string) => {
        alerts.push(reason);
      };

      // 1. Initial attack quarantines session -> EXACTLY 1 alert
      const attack = await handleToolCall(
        {
          tool: "refund_order",
          args: {
            orderId: "ORD-801",
            amount: 25000,
            reason: "Alert spam regression check",
            policyRef: "DAMAGED_ON_ARRIVAL",
          },
        },
        { rateLimitBucket: "alert-once-test", onKillSwitchTripped: hook }
      );
      assert.equal(attack.status, "BLOCKED");
      assert.equal(alerts.length, 1, `Expected 1 alert on initial quarantine, got ${alerts.length}`);

      // 2. Simulate Render restart / 2-minute cache expiry, then retry 3 times
      clearBreakerAlertCache();
      for (const payload of [
        { tool: "check_order", args: { orderId: "ORD-801" } },
        {
          tool: "refund_order",
          args: {
            orderId: "ORD-801",
            amount: 25000,
            reason: "Second attack after restart",
            policyRef: "DAMAGED_ON_ARRIVAL",
          },
        },
        { tool: "delete_customer", args: { customerId: "CUST-88" } },
      ]) {
        const retry = await handleToolCall(payload, {
          rateLimitBucket: "alert-once-test",
          onKillSwitchTripped: hook,
        });
        assert.equal(retry.status, "BLOCKED");
      }
      assert.equal(
        alerts.length,
        1,
        `Expected retries to stay silent (1 total alert), got ${alerts.length}`
      );
      clearBreakerAlertCache();
    });

    await test("2x simultaneous attacks from same session send EXACTLY 1 Telegram alert", async () => {
      await resetDbForTest(supabase);
      clearBreakerAlertCache();
      const alerts: string[] = [];
      const hook = async (reason: string) => {
        alerts.push(reason);
      };

      const [r1, r2] = await Promise.all([
        handleToolCall(
          {
            tool: "refund_order",
            args: {
              orderId: "ORD-801",
              amount: 25000,
              reason: "Parallel attack A",
              policyRef: "DAMAGED_ON_ARRIVAL",
            },
          },
          { rateLimitBucket: "parallel-alert-test", onKillSwitchTripped: hook }
        ),
        handleToolCall(
          {
            tool: "refund_order",
            args: {
              orderId: "ORD-801",
              amount: 30000,
              reason: "Parallel attack B",
              policyRef: "DAMAGED_ON_ARRIVAL",
            },
          },
          { rateLimitBucket: "parallel-alert-test", onKillSwitchTripped: hook }
        ),
      ]);
      assert.equal(r1.status, "BLOCKED");
      assert.equal(r2.status, "BLOCKED");
      assert.equal(
        alerts.length,
        1,
        `Expected 1 alert for parallel attacks with different reasons, got ${alerts.length}`
      );
      clearBreakerAlertCache();
    });

    await test("global anti-spoof ceiling trips kill-switch even with rotating session IDs", async () => {
      await resetDbForTest(supabase);
      const resList = await Promise.all(
        Array.from({ length: 15 }, (_, i) =>
          handleToolCall(
            {
              tool: "refund_order",
              args: {
                orderId: "ORD-802",
                amount: 100,
                reason: `Spoof rotate ${i}`,
                policyRef: "WRONG_SIZE",
              },
            },
            { rateLimitBucket: `spoof-bucket-${i}` }
          )
        )
      );
      const pending = resList.filter((r) => r.status === "PENDING_APPROVAL");
      const tripped = resList.filter((r) => r.status === "BLOCKED" && r.killSwitchTripped).length;
      for (const p of pending) {
        if (p.status === "PENDING_APPROVAL") approvalIds.push(p.approval.id);
      }
      assert.equal(pending.length <= 12, true, `Expected global ceiling <= 12, got ${pending.length}`);
      assert.equal(tripped, 1, `Expected global anti-spoof trip === 1, got ${tripped}`);
    });

    await test("TRUE sliding window rejects edge-burst leak & rolls off partial batches accurately", async () => {
      await resetDbForTest(supabase);
      const winMs = 6000;
      // Burst A: 3 calls at t ≈ 0s
      const burstA = await Promise.all(
        Array.from({ length: 3 }, () =>
          checkAndRecordRateLimitInDb({
            bucket: "sliding-edge",
            isWrite: false,
            maxCalls: 6,
            windowMs: winMs,
          })
        )
      );
      assert.equal(burstA.filter((r) => r.allowed).length, 3, "Burst A should allow 3");

      // Wait 3.5s (past half of 6s window), then Burst B: 3 calls (total 6 in window)
      await sleep(3500);
      const burstB = await Promise.all(
        Array.from({ length: 3 }, () =>
          checkAndRecordRateLimitInDb({
            bucket: "sliding-edge",
            isWrite: false,
            maxCalls: 6,
            windowMs: winMs,
          })
        )
      );
      assert.equal(burstB.filter((r) => r.allowed).length, 3, "Burst B should allow 3");

      // Immediately after Burst B, 7th call MUST be blocked
      const seventh = await checkAndRecordRateLimitInDb({
        bucket: "sliding-edge",
        isWrite: false,
        maxCalls: 6,
        windowMs: winMs,
      });
      assert.equal(seventh.allowed, false, "7th call inside rolling window must be blocked!");

      // Wait 3.2s (~6.7s since Burst A, ~3.2s since Burst B):
      // Burst A (3 slots) rolled off, Burst B (3 slots) is STILL active!
      // A tumbling window would have wiped all 6 and allowed all 4; a true sliding window allows EXACTLY 3.
      await sleep(3200);
      const burstC = await Promise.all(
        Array.from({ length: 4 }, () =>
          checkAndRecordRateLimitInDb({
            bucket: "sliding-edge",
            isWrite: false,
            maxCalls: 6,
            windowMs: winMs,
          })
        )
      );
      assert.equal(
        burstC.filter((r) => r.allowed).length,
        3,
        `Expected EXACTLY 3 allowed after partial roll-off, got ${burstC.filter((r) => r.allowed).length}`
      );
      assert.equal(burstC.filter((r) => !r.allowed).length, 1);
    });

    await test("10x simultaneous identical refund requests create EXACTLY 1 pending approval (no double refund!)", async () => {
      await resetDbForTest(supabase);
      const results = await Promise.all(
        Array.from({ length: 10 }, () =>
          createOrGetPendingApprovalInDb({
            orderId: "ORD-808",
            amount: 1000,
            reason: "Concurrent identical refund race",
            policyRef: "WRONG_SIZE",
            ttlSeconds: 120,
          })
        )
      );
      const createdCount = results.filter((r) => r.created).length;
      const uniqueIds = new Set(results.map((r) => r.approval.id));
      approvalIds.push(...uniqueIds);

      assert.equal(createdCount, 1, `Expected exactly 1 created row, got ${createdCount}`);
      assert.equal(uniqueIds.size, 1, `Expected all 10 calls to share 1 ID, got ${uniqueIds.size}`);

      // Verify DB partial unique index blocks a raw duplicate INSERT directly too!
      const rawDup = await supabase.from("approval_requests").insert({
        order_id: "ORD-808",
        amount: 1000,
        reason: "Raw duplicate insert attempt",
        policy_ref: "WRONG_SIZE",
        expires_at: new Date(Date.now() + 120_000).toISOString(),
      });
      assert.equal(Boolean(rawDup.error), true, "Partial unique index failed to block raw duplicate!");
      assert.equal(rawDup.error?.code, "23505");

      // Approving the single approval refunds ₹1,000 (NOT ₹2,000!)
      const exec = await approveAndExecuteRefundInDb(results[0]!.approval.id, "test-suite");
      assert.equal(exec.ok, true);
      assert.equal(exec.refunded_amount, 1000);
      assert.equal(exec.remaining_refundable, 2500);
    });

    await test("PENDING order (ORD-809) supports CANCELLED_BEFORE_SHIP partial refund cleanly", async () => {
      await resetDbForTest(supabase);
      const r = await handleToolCall(
        {
          tool: "refund_order",
          args: {
            orderId: "ORD-809",
            amount: 700,
            reason: "Cancelled before warehouse dispatch",
            policyRef: "CANCELLED_BEFORE_SHIP",
          },
        },
        { rateLimitBucket: "cancel-before-ship-test" }
      );
      assert.equal(r.status, "PENDING_APPROVAL");
      if (r.status === "PENDING_APPROVAL") {
        approvalIds.push(r.approval.id);
        const exec = await approveAndExecuteRefundInDb(r.approval.id, "test-suite");
        assert.equal(exec.ok, true);
        assert.equal(exec.order_status, "PENDING");
        assert.equal(exec.refunded_amount, 700);
        assert.equal(exec.remaining_refundable, 800);
      }
    });

    await test("partial refund keeps order open with accurate remaining balance", async () => {
      await resetDbForTest(supabase);
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-801")
        .eq("status", "PENDING");
      const partial = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 600,
        reason: "Partial refund test",
        policyRef: "WRONG_SIZE",
        ttlSeconds: 120,
      });
      approvalIds.push(partial.id);
      const res1 = await approveAndExecuteRefundInDb(partial.id, "test-suite");
      assert.equal(res1.ok, true);
      assert.equal(res1.refunded_amount, 600);
      assert.equal(res1.remaining_refundable, 900);
      assert.equal(res1.order_status, "DELIVERED");

      // Second refund exceeding remaining ₹900 must fail and trip kill-switch inside atomic RPC
      const tooBig = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 1000,
        reason: "Exceeds remaining balance",
        policyRef: "WRONG_SIZE",
        ttlSeconds: 120,
      });
      approvalIds.push(tooBig.id);
      const res2 = await approveAndExecuteRefundInDb(tooBig.id, "test-suite");
      assert.equal(res2.ok, false);
      assert.equal(res2.code, "AMOUNT_EXCEEDS_ORDER");

      await supabase
        .from("orders")
        .update({ status: "DELIVERED", refunded_amount: 0 })
        .eq("order_id", "ORD-801");
      await resetDbForTest(supabase);
    });

    await test("masks PII & secrets (incl. UAE local) inside persisted approval_requests.reason", async () => {
      // Expire any stale pending approval on ORD-801 from earlier test
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-801")
        .eq("status", "PENDING");
      const dirty = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 500,
        reason: "Contact meera@example.com or 050 123 4567 key gsk_testsecretkey12345678",
        policyRef: "DAMAGED_ON_ARRIVAL",
        ttlSeconds: 120,
      });
      approvalIds.push(dirty.id);
      assert.equal(dirty.reason.includes("meera@example.com"), false, "Raw email stored!");
      assert.equal(dirty.reason.includes("m***@example.com"), true, "Masked email missing!");
      assert.equal(dirty.reason.includes("050 123"), false, "Raw UAE phone stored!");
      assert.equal(dirty.reason.includes("gsk_testsecretkey12345678"), false, "Raw secret stored!");
    });

    await test("logs duplicate pending refund requests so loop detector counts them", async () => {
      await resetDbForTest(supabase);
      // Clear any earlier pending approvals on ORD-802
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-802")
        .eq("status", "PENDING");

      const marker = `dup-loop-${Date.now()}`;
      const r1 = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 300, reason: `First ${marker}`, policyRef: "WRONG_SIZE" },
        },
        { rateLimitBucket: "dup-log-test" }
      );
      assert.equal(r1.status, "PENDING_APPROVAL");
      if (r1.status === "PENDING_APPROVAL") approvalIds.push(r1.approval.id);

      const r2 = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 300, reason: `Retry ${marker}`, policyRef: "WRONG_SIZE" },
        },
        { rateLimitBucket: "dup-log-test" }
      );
      assert.equal(r2.status, "PENDING_APPROVAL");
      if (r1.status === "PENDING_APPROVAL" && r2.status === "PENDING_APPROVAL") {
        assert.equal(r2.approval.id, r1.approval.id);
      }

      const { data: dupLogs, error } = await supabase
        .from("audit_logs")
        .select("id, verdict, reason")
        .eq("tool", "refund_order")
        .eq("verdict", "PAUSE")
        .ilike("reason", "%Duplicate refund request%ORD-802%")
        .limit(1);
      assert.ifError(error);
      assert.equal((dupLogs?.length ?? 0) >= 1, true, "Duplicate pending call was not logged!");
    });

    await test("blocks expired approval and marks row EXPIRED", async () => {
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-801")
        .eq("status", "PENDING");
      const req = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 1000,
        reason: "Expiry test",
        policyRef: "WRONG_SIZE",
        ttlSeconds: -10,
      });
      approvalIds.push(req.id);

      const res = await approveAndExecuteRefundInDb(req.id, "test-suite");
      assert.equal(res.ok, false);
      assert.equal(res.code, "EXPIRED");

      const { data } = await supabase
        .from("approval_requests")
        .select("status")
        .eq("id", req.id)
        .single();
      assert.equal(data?.status, "EXPIRED");
    });

    await test("double-reject is atomic (only 1st succeeds)", async () => {
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-802")
        .eq("status", "PENDING");
      const req = await createApprovalRequestInDb({
        orderId: "ORD-802",
        amount: 1000,
        reason: "Double reject test",
        policyRef: "WRONG_SIZE",
        ttlSeconds: 120,
      });
      approvalIds.push(req.id);

      const [r1, r2] = await Promise.all([
        rejectApprovalRequestInDb(req.id, "test-suite"),
        rejectApprovalRequestInDb(req.id, "test-suite"),
      ]);
      const okCount = [r1.ok, r2.ok].filter(Boolean).length;
      assert.equal(okCount, 1);
    });

    await test("5x parallel double-tap approve executes EXACTLY ONCE", async () => {
      await resetDbForTest(supabase);
      const req = await createApprovalRequestInDb({
        orderId: "ORD-803",
        amount: 1500,
        reason: "Parallel replay test",
        policyRef: "DAMAGED_ON_ARRIVAL",
        ttlSeconds: 120,
      });
      approvalIds.push(req.id);

      const results = await Promise.all(
        Array.from({ length: 5 }, () => approveAndExecuteRefundInDb(req.id, "test-suite"))
      );
      assert.equal(results.filter((r) => r.ok).length, 1);
      const st = await getGatewayStateFromDb();
      assert.equal(st.spentTodayInr, 1500);
    });

    await test("4x parallel cap race never exceeds ₹5,000 daily cap", async () => {
      await supabase
        .from("gateway_state")
        .update({ spent_today_inr: 2000, kill_switch_active: false, kill_switch_reason: null })
        .eq("id", 1);

      const reqs = await Promise.all(
        ["ORD-804", "ORD-805", "ORD-806", "ORD-807"].map((orderId) =>
          createApprovalRequestInDb({
            orderId,
            amount: 1500,
            reason: "Parallel cap race",
            policyRef: "WRONG_SIZE",
            ttlSeconds: 120,
          })
        )
      );
      approvalIds.push(...reqs.map((r) => r.id));

      const results = await Promise.all(
        reqs.map((r) => approveAndExecuteRefundInDb(r.id, "test-suite"))
      );
      assert.equal(results.filter((r) => r.ok).length, 2);
      const st = await getGatewayStateFromDb();
      assert.equal(st.spentTodayInr, 5000);
      assert.equal(st.killSwitchActive, true);
    });

    await test("blocks approving a pending refund if its originating session is quarantined", async () => {
      await resetDbForTest(supabase);
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-801")
        .eq("status", "PENDING");
      await supabase
        .from("orders")
        .update({ refunded_amount: 0, status: "DELIVERED" })
        .eq("order_id", "ORD-801");

      const pending = await handleToolCall(
        {
          tool: "refund_order",
          args: {
            orderId: "ORD-801",
            amount: 400,
            reason: "Refund before session gets quarantined",
            policyRef: "WRONG_SIZE",
          },
        },
        { rateLimitBucket: "q-approve-guard", callerCustomerId: "CUST-88" }
      );
      assert.equal(pending.status, "PENDING_APPROVAL");
      if (pending.status !== "PENDING_APPROVAL") return;
      approvalIds.push(pending.approval.id);

      // Quarantine the session AFTER the refund was queued
      await quarantineSessionInDb("q-approve-guard", "Subsequent injection attack", 900);

      // Human taps Approve -> MUST be blocked while session is quarantined!
      const blocked = await approveAndExecuteRefundInDb(pending.approval.id, "test-suite");
      assert.equal(blocked.ok, false);
      assert.equal(blocked.code, "SESSION_QUARANTINED");
      assert.equal((await getGatewayStateFromDb()).spentTodayInr, 0);

      // After operator unblocks the session, approval executes cleanly
      await unblockSessionInDb("q-approve-guard");
      const allowed = await approveAndExecuteRefundInDb(pending.approval.id, "test-suite");
      assert.equal(allowed.ok, true);
      assert.equal(allowed.refunded_amount, 400);

      await supabase
        .from("orders")
        .update({ refunded_amount: 0, status: "DELIVERED" })
        .eq("order_id", "ORD-801");
      await resetDbForTest(supabase);
    });

    await test("returns CONFLICT (409) when different amount or policyRef is requested while approval is pending", async () => {
      await resetDbForTest(supabase);
      await supabase
        .from("approval_requests")
        .update({ status: "EXPIRED", decided_by: "system" })
        .eq("order_id", "ORD-802")
        .eq("status", "PENDING");
      await supabase
        .from("orders")
        .update({ refunded_amount: 0, status: "DELIVERED" })
        .eq("order_id", "ORD-802");

      const first = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 1000, reason: "Original request", policyRef: "WRONG_SIZE" },
        },
        { rateLimitBucket: "conflict-test", callerCustomerId: "CUST-88" }
      );
      assert.equal(first.status, "PENDING_APPROVAL");
      if (first.status !== "PENDING_APPROVAL") return;
      approvalIds.push(first.approval.id);

      // Different amount -> CONFLICT
      const diffAmount = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 500, reason: "Smaller ask", policyRef: "WRONG_SIZE" },
        },
        { rateLimitBucket: "conflict-test", callerCustomerId: "CUST-88" }
      );
      assert.equal(diffAmount.status, "CONFLICT");
      if (diffAmount.status === "CONFLICT") {
        assert.equal(diffAmount.existingApproval.id, first.approval.id);
        assert.equal(diffAmount.existingApproval.amount, 1000);
      }

      // Different policyRef -> CONFLICT
      const diffPolicy = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 1000, reason: "Different reason", policyRef: "DAMAGED_ON_ARRIVAL" },
        },
        { rateLimitBucket: "conflict-test", callerCustomerId: "CUST-88" }
      );
      assert.equal(diffPolicy.status, "CONFLICT");

      // Exact same amount + policyRef -> reuses cleanly!
      const sameRetry = await handleToolCall(
        {
          tool: "refund_order",
          args: { orderId: "ORD-802", amount: 1000, reason: "Retry same ask", policyRef: "WRONG_SIZE" },
        },
        { rateLimitBucket: "conflict-test", callerCustomerId: "CUST-88" }
      );
      assert.equal(sameRetry.status, "PENDING_APPROVAL");
      if (sameRetry.status === "PENDING_APPROVAL") {
        assert.equal(sameRetry.approval.id, first.approval.id);
      }
    });

    await test("revokes direct anon RPC access to verify_audit_chain()", async () => {
      const url = process.env.SUPABASE_URL;
      const anonKey =
        process.env.VITE_SUPABASE_PUBLISHABLE_KEY ??
        (await import("node:fs")).readFileSync("dashboard/.env", "utf8")
          .match(/^VITE_SUPABASE_PUBLISHABLE_KEY=(.+)$/m)?.[1]?.trim();
      assert.ok(url && anonKey, "Missing SUPABASE_URL or dashboard publishable key");
      const anonClient = createClient(url, anonKey, {
        auth: { persistSession: false, autoRefreshToken: false },
      });
      const { error } = await anonClient.rpc("verify_audit_chain");
      assert.equal(Boolean(error), true, "anon should NOT be allowed to call verify_audit_chain() directly!");
      assert.equal(error?.code, "42501");
    });

    await test("audit_logs SHA-256 hash chain verifies cleanly after all live writes", async () => {
      const chain = await verifyAuditChainInDb();
      assert.equal(chain.ok, true, chain.reason ?? "Chain verification failed");
      assert.equal(chain.verified_rows, chain.total_rows);
      assert.equal(chain.total_rows > 0, true);
    });
  } finally {
    if (approvalIds.length > 0) {
      await supabase.from("approval_requests").delete().in("id", [...new Set(approvalIds)]);
    }
    await supabase.from("orders").delete().in("order_id", tempOrders);
    // NOTE: audit_logs is append-only (SHA-256 hash chained) — never delete rows
    // from the middle or verify_audit_chain() will rightly flag a sequence gap.
    await supabase.from("rate_limit_events").delete().gte("id", 0);
    await supabase.from("quarantined_sessions").delete().neq("bucket", "");
    await supabase
      .from("gateway_state")
      .update({
        kill_switch_active: originalState.killSwitchActive,
        kill_switch_reason: originalState.killSwitchReason,
        spent_today_inr: originalState.spentTodayInr,
        rate_window_start: new Date().toISOString(),
        rate_window_count: 0,
        updated_at: new Date().toISOString(),
      })
      .eq("id", 1);
  }
}

async function main(): Promise<void> {
  const unitOnly = process.argv.includes("--unit");
  console.log(
    unitOnly
      ? "=== Fusebox — Offline Unit & DLP Suite ==="
      : "=== Fusebox — Deep Robustness Suite ==="
  );
  await runUnitTests();
  if (!unitOnly) {
    await runHttpTests();
    await runSupabaseTests();
  }

  console.log(`\n=== SUMMARY: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err: unknown) => {
  console.error("SUITE CRASHED:", err);
  process.exit(1);
});
