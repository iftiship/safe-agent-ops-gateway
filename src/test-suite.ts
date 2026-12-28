import assert from "node:assert/strict";
import {
  approveAndExecuteRefundInDb,
  createApprovalRequestInDb,
  getGatewayStateFromDb,
  getSupabaseClient,
  rejectApprovalRequestInDb,
} from "./db.js";
import { handleToolCall } from "./gateway.js";
import {
  createInitialGatewayState,
  evaluateToolCall,
  recordCallTimestamp,
  resetKillSwitch,
  tripKillSwitch,
} from "./policy.js";
import { redactString, redactValue } from "./redact.js";
import { ToolCallSchema } from "./schemas.js";
import { app } from "./server.js";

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

  await test("trips kill-switch on 7th call within 10s window", () => {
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

  await test("masks UAE phone numbers (+971)", () => {
    assert.equal(redactString("Call +971 50 123 4567 today"), "Call [REDACTED_PHONE] today");
    assert.equal(redactString("Alt +971501234567"), "Alt [REDACTED_PHONE]");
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
      user: { email: "meera@store.in", notes: ["call 9876543210", "key=gsk_supersecretkey999999"] },
    });
    assert.equal(out.user.email, "m***@store.in");
    assert.equal(out.user.notes[0], "call [REDACTED_PHONE]");
    assert.equal(out.user.notes[1], "key=[REDACTED_SECRET]");
  });
}

async function runHttpTests(): Promise<void> {
  console.log("\n[4] Express Security Hardening (ephemeral port)");

  const server = app.listen(0);
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const base = `http://127.0.0.1:${port}`;

  try {
    await test("strips X-Powered-By header on /health", async () => {
      const res = await fetch(`${base}/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-powered-by"), null);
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

    await test("rejects missing x-admin-token on /api/kill-switch/freeze", async () => {
      const res = await fetch(`${base}/api/kill-switch/freeze`, { method: "POST" });
      assert.equal(res.status === 401 || res.status === 503, true);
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
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function runSupabaseTests(): Promise<void> {
  console.log("\n[5] Live Supabase Atomic Lock, Expiry & Replay Defense");

  const supabase = getSupabaseClient();
  const originalState = await getGatewayStateFromDb();
  const tempOrders = ["ORD-801", "ORD-802", "ORD-803", "ORD-804", "ORD-805", "ORD-806", "ORD-807"];
  const approvalIds: string[] = [];

  try {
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

    await supabase.from("orders").upsert(
      tempOrders.map((id) => ({
        order_id: id,
        customer_id: "CUST-88",
        customer_email: "suite@example.com",
        item: "Suite Test Shoe",
        amount: 1500,
        refunded_amount: 0,
        status: "DELIVERED",
      }))
    );

    await test("30x simultaneous burst strictly enforces 6-calls/10s limit atomically", async () => {
      const resList = await Promise.all(
        Array.from({ length: 30 }, () =>
          handleToolCall({ tool: "check_order", args: { orderId: "ORD-801" } })
        )
      );
      const allowed = resList.filter((r) => r.status === "ALLOWED").length;
      const blocked = resList.filter((r) => r.status === "BLOCKED").length;
      const tripped = resList.filter((r) => r.status === "BLOCKED" && r.killSwitchTripped).length;
      // #7 trips the kill-switch atomically under FOR UPDATE; in-flight #1-#6 may also fail closed
      // on their subsequent state read, so strictly 0..6 are allowed (never >6!) and tripped === 1.
      assert.equal(allowed <= 6, true, `Expected at most 6 allowed out of 30, got ${allowed}`);
      assert.equal(blocked, 30 - allowed, `Expected ${30 - allowed} blocked out of 30, got ${blocked}`);
      assert.equal(tripped, 1, `Expected exactly 1 trip event, got ${tripped}`);
    });

    await test("partial refund keeps order open with accurate remaining balance", async () => {
      // Ensure clean armed state even if a prior burst test threw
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

      // Second refund exceeding remaining ₹900 must fail and trip kill-switch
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

      // Reset ORD-801 + gateway_state cleanly for later tests
      await supabase
        .from("orders")
        .update({ status: "DELIVERED", refunded_amount: 0 })
        .eq("order_id", "ORD-801");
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
    });

    await test("masks PII & secrets inside persisted approval_requests.reason", async () => {
      const dirty = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 500,
        reason: "Contact meera@example.com or +91 98765 43210 key gsk_testsecretkey12345678",
        policyRef: "DAMAGED_ON_ARRIVAL",
        ttlSeconds: 120,
      });
      approvalIds.push(dirty.id);
      assert.equal(dirty.reason.includes("meera@example.com"), false, "Raw email stored!");
      assert.equal(dirty.reason.includes("m***@example.com"), true, "Masked email missing!");
      assert.equal(dirty.reason.includes("98765"), false, "Raw phone stored!");
      assert.equal(dirty.reason.includes("gsk_testsecretkey12345678"), false, "Raw secret stored!");
    });

    await test("logs duplicate pending refund requests so loop detector counts them", async () => {
      await supabase
        .from("gateway_state")
        .update({
          kill_switch_active: false,
          kill_switch_reason: null,
          rate_window_start: new Date().toISOString(),
          rate_window_count: 0,
        })
        .eq("id", 1);

      const marker = `dup-loop-${Date.now()}`;
      const r1 = await handleToolCall({
        tool: "refund_order",
        args: { orderId: "ORD-802", amount: 300, reason: `First ${marker}`, policyRef: "WRONG_SIZE" },
      });
      assert.equal(r1.status, "PENDING_APPROVAL");
      if (r1.status === "PENDING_APPROVAL") approvalIds.push(r1.approval.id);

      const r2 = await handleToolCall({
        tool: "refund_order",
        args: { orderId: "ORD-802", amount: 300, reason: `Retry ${marker}`, policyRef: "WRONG_SIZE" },
      });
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
      const req = await createApprovalRequestInDb({
        orderId: "ORD-801",
        amount: 1000,
        reason: "Expiry test",
        policyRef: "WRONG_SIZE",
        ttlSeconds: -10, // already expired!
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
  } finally {
    if (approvalIds.length > 0) {
      await supabase.from("approval_requests").delete().in("id", approvalIds);
    }
    await supabase.from("orders").delete().in("order_id", tempOrders);
    await supabase.from("audit_logs").delete().in("payload->>decided_by", ["test-suite"]);
    await supabase.from("audit_logs").delete().in("payload->>order_id", tempOrders);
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
  console.log("=== Safe Agent Ops Gateway — Full Robustness Suite ===");
  await runUnitTests();
  await runHttpTests();
  await runSupabaseTests();

  console.log(`\n=== SUMMARY: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err: unknown) => {
  console.error("SUITE CRASHED:", err);
  process.exit(1);
});
