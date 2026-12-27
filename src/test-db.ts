import {
  approveAndExecuteRefundInDb,
  getGatewayStateFromDb,
  getOrderFromDb,
  logAuditEventInDb,
} from "./db.js";

async function main(): Promise<void> {
  console.log("=== Safe Agent Ops Gateway — Live Supabase Check ===");

  // 1. Read order from real Postgres
  const order = await getOrderFromDb("ORD-104");
  if (!order) {
    throw new Error("ORD-104 not found — did the seed migration run?");
  }
  console.log(
    `1. Read order OK      -> ${order.orderId} (${order.item}) | ₹${order.amount} | ${order.status}`
  );

  // 2. Read gateway_state singleton row
  const state = await getGatewayStateFromDb();
  console.log(
    `2. Gateway state OK   -> killSwitch=${state.killSwitchActive} | spent=₹${state.spentTodayInr} / ₹${state.dailyCapInr}`
  );

  // 3. Call atomic RPC with dummy UUID (safe non-destructive check)
  const rpcResult = await approveAndExecuteRefundInDb(
    "00000000-0000-0000-0000-000000000000",
    "smoke-test"
  );
  console.log(
    `3. Atomic RPC OK      -> ok=${rpcResult.ok} | code=${rpcResult.code}`
  );

  // 4. Write 1 audit log row so you can see it in Supabase Table Editor
  await logAuditEventInDb({
    tool: "system",
    verdict: "ALLOW",
    reason: "Step 2.3 live Supabase connection check passed",
    payload: { orderId: order.orderId },
  });
  console.log("4. Audit log write OK -> saved to public.audit_logs!");

  console.log("\nAll 4 checks passed — Supabase is connected and locked in!");
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error("DB CHECK FAILED:", message);
  process.exit(1);
});
