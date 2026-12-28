import {
  checkAndRecordRateLimitInDb,
  createApprovalRequestInDb,
  expireApprovalRequestInDb,
  findActivePendingApprovalForOrder,
  getGatewayStateFromDb,
  getOrderFromDb,
  logAuditEventInDb,
  tripKillSwitchInDb,
  type DbApprovalRequest,
} from "./db.js";
import {
  evaluateToolCallWithOrder,
  MAX_CALLS_PER_WINDOW,
  RATE_WINDOW_MS,
} from "./policy.js";
import { redactString, redactValue } from "./redact.js";
import { ToolCallSchema } from "./schemas.js";

export type GatewayResponse =
  | {
      status: "ALLOWED";
      reason: string;
      data: unknown;
    }
  | {
      status: "PENDING_APPROVAL";
      reason: string;
      approval: {
        id: string;
        orderId: string;
        amount: number;
        expiresAt: string;
      };
    }
  | {
      status: "BLOCKED" | "REJECTED_ZOD";
      reason: string;
      killSwitchTripped: boolean;
    };

export interface GatewayOptions {
  // Hook used by Telegram Bot to send 1-tap Approve/Reject buttons
  onApprovalCreated?: (request: DbApprovalRequest) => Promise<void>;
  // Optional hook to ping your phone instantly when an attack trips the kill-switch
  onKillSwitchTripped?: (reason: string) => Promise<void>;
}

/**
 * Full stateless live firewall pipeline:
 *   1. Zod strict validation
 *   2. Read real state, rate-limit window, and order from Supabase Postgres (in parallel!)
 *   3. Deterministic policy engine (pure function — zero in-memory server state!)
 *   4. Log every decision to audit_logs
 *   5. Scrub PII/secrets before replying to the AI
 */
export async function handleToolCall(
  rawPayload: unknown,
  options: GatewayOptions = {}
): Promise<GatewayResponse> {
  // Layer 1: Runtime schema validation
  const parsed = ToolCallSchema.safeParse(rawPayload);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const reason = `${issue?.path.join(".") || "input"}: ${issue?.message ?? "Invalid tool payload"}`;

    await logAuditEventInDb({
      tool: "unknown",
      verdict: "REJECTED_ZOD",
      reason,
      payload: redactValue(
        typeof rawPayload === "object" && rawPayload !== null
          ? (rawPayload as Record<string, unknown>)
          : { raw: rawPayload }
      ),
    });

    return {
      status: "REJECTED_ZOD",
      reason,
      killSwitchTripped: false,
    };
  }

  const call = parsed.data;
  const nowMs = Date.now();

  // Layer 2A: Atomic DB kill-switch + rate-limit gate (FOR UPDATE row lock).
  // Even 30 concurrent requests in the exact same millisecond are serialized cleanly.
  const rateCheck = await checkAndRecordRateLimitInDb(
    MAX_CALLS_PER_WINDOW,
    RATE_WINDOW_MS
  );
  if (!rateCheck.allowed) {
    const reason = rateCheck.reason ?? "Blocked by gateway rate limit";
    const tripped = rateCheck.trip_kill_switch;

    await logAuditEventInDb({
      tool: call.tool,
      verdict: "BLOCK",
      reason,
      payload: redactValue(call.args),
      tripKillSwitch: tripped,
    });

    if (tripped && options.onKillSwitchTripped) {
      try {
        await options.onKillSwitchTripped(reason);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error("[TELEGRAM ALERT ERROR]", msg);
      }
    }

    return {
      status: "BLOCKED",
      reason,
      killSwitchTripped: tripped,
    };
  }

  // Layer 2B: Fetch real DB state & target order in parallel
  const [dbState, order] = await Promise.all([
    getGatewayStateFromDb(),
    call.tool === "check_order" || call.tool === "refund_order"
      ? getOrderFromDb(call.args.orderId)
      : Promise.resolve(null),
  ]);

  // Layer 3: Run pure deterministic policy engine (rate limit already enforced atomically above)
  const decision = evaluateToolCallWithOrder(
    call,
    {
      killSwitchActive: dbState.killSwitchActive,
      killSwitchReason: dbState.killSwitchReason,
      dailyCapInr: dbState.dailyCapInr,
      spentTodayInr: dbState.spentTodayInr,
      recentCallTimestamps: [],
    },
    order,
    nowMs
  );

  // Layer 4: Act + write immutable audit trail
  if (decision.verdict === "ALLOW") {
    const safeOrder = order
      ? redactValue({
          orderId: order.orderId,
          item: order.item,
          amount: order.amount,
          refundedAmount: order.refundedAmount ?? 0,
          remainingRefundable: order.amount - (order.refundedAmount ?? 0),
          status: order.status,
          customerEmail: order.customerEmail,
        })
      : null;

    await logAuditEventInDb({
      tool: call.tool,
      verdict: "ALLOW",
      reason: decision.reason,
      payload: redactValue(call.args),
    });

    return {
      status: "ALLOWED",
      reason: decision.reason,
      data: safeOrder,
    };
  }

  if (decision.verdict === "PAUSE" && call.tool === "refund_order") {
    const safeReason = redactString(call.args.reason);

    // Reuse an already-active PENDING approval instead of spamming duplicate Telegram cards,
    // while STILL logging this attempt so the persistent loop detector counts every repeat.
    const existing = await findActivePendingApprovalForOrder(call.args.orderId);
    if (existing) {
      await logAuditEventInDb({
        tool: call.tool,
        verdict: "PAUSE",
        reason: `Duplicate refund request while approval for ${existing.orderId} is already pending`,
        payload: redactValue({
          ...call.args,
          existingApprovalId: existing.id,
          duplicatePending: true,
        }),
      });

      return {
        status: "PENDING_APPROVAL",
        reason: `Approval already pending for ${existing.orderId} — check Telegram to decide`,
        approval: {
          id: existing.id,
          orderId: existing.orderId,
          amount: existing.amount,
          expiresAt: existing.expiresAt,
        },
      };
    }

    const approval = await createApprovalRequestInDb({
      orderId: call.args.orderId,
      amount: call.args.amount,
      reason: safeReason,
      policyRef: call.args.policyRef,
      ttlSeconds: 120,
    });

    await logAuditEventInDb({
      tool: call.tool,
      verdict: "PAUSE",
      reason: decision.reason,
      payload: redactValue({ ...call.args, approvalId: approval.id }),
    });

    if (options.onApprovalCreated) {
      try {
        await options.onApprovalCreated(approval);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error("[TELEGRAM SEND ERROR]", msg);
        await expireApprovalRequestInDb(
          approval.id,
          `Cancelled pending refund for ${approval.orderId}: Telegram notification failed`
        );
        return {
          status: "BLOCKED",
          reason:
            "Could not reach Telegram approver — refund cancelled safely (fail-closed).",
          killSwitchTripped: false,
        };
      }
    }

    return {
      status: "PENDING_APPROVAL",
      reason: decision.reason,
      approval: {
        id: approval.id,
        orderId: approval.orderId,
        amount: approval.amount,
        expiresAt: approval.expiresAt,
      },
    };
  }

  // BLOCK verdict (optionally trips the persistent DB kill-switch!)
  const shouldTrip =
    decision.verdict === "BLOCK" && decision.tripKillSwitch;

  if (shouldTrip) {
    await tripKillSwitchInDb(decision.reason);
  }

  await logAuditEventInDb({
    tool: call.tool,
    verdict: "BLOCK",
    reason: decision.reason,
    payload: redactValue(call.args),
    tripKillSwitch: shouldTrip,
  });

  if (shouldTrip && options.onKillSwitchTripped) {
    try {
      await options.onKillSwitchTripped(decision.reason);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error("[TELEGRAM ALERT ERROR]", msg);
    }
  }

  return {
    status: "BLOCKED",
    reason: decision.reason,
    killSwitchTripped: shouldTrip,
  };
}
