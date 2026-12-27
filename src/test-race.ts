import {
  approveAndExecuteRefundInDb,
  createApprovalRequestInDb,
  getGatewayStateFromDb,
  getSupabaseClient,
} from "./db.js";

const TEMP_ORDER_IDS = [
  "ORD-991",
  "ORD-992",
  "ORD-993",
  "ORD-994",
  "ORD-995",
  "ORD-999",
];

async function cleanup(
  originalState: {
    killSwitchActive: boolean;
    killSwitchReason: string | null;
    spentTodayInr: number;
  },
  approvalIds: string[]
): Promise<void> {
  const supabase = getSupabaseClient();

  if (approvalIds.length > 0) {
    await supabase.from("approval_requests").delete().in("id", approvalIds);
  }

  await supabase.from("orders").delete().in("order_id", TEMP_ORDER_IDS);

  // Remove audit logs generated strictly by this test run
  await supabase
    .from("audit_logs")
    .delete()
    .in("payload->>decided_by", ["race-test"]);
  await supabase
    .from("audit_logs")
    .delete()
    .in("payload->>order_id", TEMP_ORDER_IDS);

  // Restore original gateway_state cleanly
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

async function main(): Promise<void> {
  const supabase = getSupabaseClient();
  const originalState = await getGatewayStateFromDb();
  const createdApprovalIds: string[] = [];

  console.log("=== Safe Agent Ops Gateway — Atomic Concurrency Test ===\n");

  try {
    // Prepare clean temporary state for deterministic assertions
    await supabase
      .from("gateway_state")
      .update({
        kill_switch_active: false,
        kill_switch_reason: null,
        spent_today_inr: 0,
        updated_at: new Date().toISOString(),
      })
      .eq("id", 1);

    // Seed temporary orders (won't touch ORD-104/105/106!)
    const { error: seedErr } = await supabase.from("orders").upsert([
      { order_id: "ORD-999", customer_id: "CUST-99", customer_email: "test@example.com", item: "Race Test Sneaker", amount: 1500, status: "DELIVERED" },
      { order_id: "ORD-991", customer_id: "CUST-99", customer_email: "test@example.com", item: "Cap Test #1", amount: 1500, status: "DELIVERED" },
      { order_id: "ORD-992", customer_id: "CUST-99", customer_email: "test@example.com", item: "Cap Test #2", amount: 1500, status: "DELIVERED" },
      { order_id: "ORD-993", customer_id: "CUST-99", customer_email: "test@example.com", item: "Cap Test #3", amount: 1500, status: "DELIVERED" },
      { order_id: "ORD-994", customer_id: "CUST-99", customer_email: "test@example.com", item: "Cap Test #4", amount: 1500, status: "DELIVERED" },
      { order_id: "ORD-995", customer_id: "CUST-99", customer_email: "test@example.com", item: "Cap Test #5", amount: 1500, status: "DELIVERED" },
    ]);
    if (seedErr) throw seedErr;

    // ---------------------------------------------------------------
    // TEST A: Double-Tap Replay Attack (5 simultaneous taps on 1 approval)
    // ---------------------------------------------------------------
    const replayReq = await createApprovalRequestInDb({
      orderId: "ORD-999",
      amount: 1500,
      reason: "Double-tap replay test",
      policyRef: "DAMAGED_ON_ARRIVAL",
      ttlSeconds: 120,
    });
    createdApprovalIds.push(replayReq.id);

    console.log("Test A: Firing 5 identical Approve calls at the SAME millisecond...");
    const replayResults = await Promise.all(
      Array.from({ length: 5 }, () =>
        approveAndExecuteRefundInDb(replayReq.id, "race-test")
      )
    );

    const replayOk = replayResults.filter((r) => r.ok).length;
    const replayBlocked = replayResults.filter((r) => !r.ok).length;
    const stateAfterA = await getGatewayStateFromDb();

    console.log(`  Result: ${replayOk} succeeded, ${replayBlocked} rejected`);
    console.log(`  Spend after A: ₹${stateAfterA.spentTodayInr} (expected ₹1,500)`);
    console.log(`  Codes: ${replayResults.map((r) => r.code).join(", ")}\n`);

    if (replayOk !== 1 || stateAfterA.spentTodayInr !== 1500) {
      throw new Error("FAIL: Double-tap replay allowed multiple refunds!");
    }

    // ---------------------------------------------------------------
    // TEST B: Parallel Spend-Cap Race (5 x ₹1,500 = ₹7,500 against ₹5,000 cap)
    // Starting spent_today_inr = ₹2,000 -> only ₹3,000 left -> max 2 can pass!
    // ---------------------------------------------------------------
    await supabase
      .from("gateway_state")
      .update({
        kill_switch_active: false,
        kill_switch_reason: null,
        spent_today_inr: 2000,
        updated_at: new Date().toISOString(),
      })
      .eq("id", 1);

    const capOrderIds = ["ORD-991", "ORD-992", "ORD-993", "ORD-994", "ORD-995"];
    const capReqs = await Promise.all(
      capOrderIds.map((orderId) =>
        createApprovalRequestInDb({
          orderId,
          amount: 1500,
          reason: "Parallel spend-cap race test",
          policyRef: "WRONG_SIZE",
          ttlSeconds: 120,
        })
      )
    );
    createdApprovalIds.push(...capReqs.map((r) => r.id));

    console.log(
      "Test B: Firing 5 x ₹1,500 refunds (₹7,500 total) when only ₹3,000 remains under ₹5,000 cap..."
    );
    const capResults = await Promise.all(
      capReqs.map((req) => approveAndExecuteRefundInDb(req.id, "race-test"))
    );

    const capOk = capResults.filter((r) => r.ok).length;
    const capBlocked = capResults.filter((r) => !r.ok).length;
    const stateAfterB = await getGatewayStateFromDb();

    console.log(`  Result: ${capOk} succeeded, ${capBlocked} blocked`);
    console.log(
      `  Spend after B: ₹${stateAfterB.spentTodayInr} / ₹${stateAfterB.dailyCapInr} | killSwitch=${stateAfterB.killSwitchActive}`
    );
    console.log(`  Codes: ${capResults.map((r) => r.code).join(", ")}\n`);

    if (capOk !== 2 || stateAfterB.spentTodayInr !== 5000) {
      throw new Error(
        `FAIL: Spend cap race expected 2 successes & ₹5,000 spend, got ${capOk} & ₹${stateAfterB.spentTodayInr}`
      );
    }

    console.log("ALL CONCURRENCY TESTS PASSED — Postgres FOR UPDATE locks are bulletproof!");
  } finally {
    await cleanup(originalState, createdApprovalIds);
    console.log("(Temporary test rows cleaned up and original gateway_state restored.)");
  }
}

main().catch((err: unknown) => {
  console.error("RACE TEST FAILED:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
