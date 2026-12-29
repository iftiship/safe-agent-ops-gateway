import {
  checkAndRecordRateLimitInDb,
  createOrGetPendingApprovalInDb,
  expireApprovalRequestInDb,
  getGatewayStateFromDb,
  getOrderFromDb,
  logAuditEventInDb,
  quarantineSessionInDb,
  tripKillSwitchInDb,
  type DbApprovalRequest,
} from "./db.js";
import {
  evaluateToolCallWithOrder,
  GLOBAL_MAX_WRITES_PER_WINDOW,
  MAX_CALLS_PER_WINDOW,
  MAX_READ_CALLS_PER_WINDOW,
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
      sessionQuarantined?: boolean;
      bucket?: string;
    };

export interface GatewayOptions {
  // Hook used by Telegram Bot to send 1-tap Approve/Reject buttons
  onApprovalCreated?: (request: DbApprovalRequest) => Promise<void>;
  // Optional hook to ping your phone instantly when an attack trips the kill-switch
  onKillSwitchTripped?: (reason: string) => Promise<void>;
  // Optional per-session / per-actor rate-limit bucket (defaults to "default")
  rateLimitBucket?: string;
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

  // Layer 2A: Atomic DB kill-switch + TRUE sliding-window rate-limit gate.
  // - Read-only check_order: generous per-bucket throttle (20/10s), does NOT freeze the store.
  // - Mutating calls (refund_order, delete_customer): strict 6/10s per bucket + 12/10s global write backstop; trips kill-switch.
  const isWrite = call.tool !== "check_order";
  const bucket =
    (options.rateLimitBucket ?? "default")
      .replace(/[^A-Za-z0-9_.:-]/g, "")
      .slice(0, 64) || "default";

  const rateCheck = await checkAndRecordRateLimitInDb({
    bucket,
    isWrite,
    maxCalls: isWrite ? MAX_CALLS_PER_WINDOW : MAX_READ_CALLS_PER_WINDOW,
    windowMs: RATE_WINDOW_MS,
    globalMaxWrites: GLOBAL_MAX_WRITES_PER_WINDOW,
  });
  if (!rateCheck.allowed) {
    const reason = rateCheck.reason ?? "Blocked by Fusebox rate limit";
    const tripped = rateCheck.trip_kill_switch;
    const quarantined = Boolean(rateCheck.session_quarantined);

    await logAuditEventInDb({
      tool: call.tool,
      verdict: "BLOCK",
      reason,
      payload: redactValue({
        ...call.args,
        ...(quarantined ? { sessionQuarantined: true, bucket } : {}),
      }),
      tripKillSwitch: tripped,
    });

    if ((tripped || quarantined) && options.onKillSwitchTripped) {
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
      sessionQuarantined: quarantined,
      bucket: quarantined ? bucket : undefined,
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

    // Atomic create-or-reuse (FOR UPDATE on order + partial unique index on PENDING).
    // Even 20 identical requests arriving in the same millisecond create EXACTLY ONE approval row.
    const { created, approval } = await createOrGetPendingApprovalInDb({
      orderId: call.args.orderId,
      amount: call.args.amount,
      reason: safeReason,
      policyRef: call.args.policyRef,
      ttlSeconds: 120,
    });

    if (!created) {
      await logAuditEventInDb({
        tool: call.tool,
        verdict: "PAUSE",
        reason: `Duplicate refund request while approval for ${approval.orderId} is already pending`,
        payload: redactValue({
          ...call.args,
          existingApprovalId: approval.id,
          duplicatePending: true,
        }),
      });

      return {
        status: "PENDING_APPROVAL",
        reason: `Approval already pending for ${approval.orderId} — check Telegram to decide`,
        approval: {
          id: approval.id,
          orderId: approval.orderId,
          amount: approval.amount,
          expiresAt: approval.expiresAt,
        },
      };
    }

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

  // BLOCK verdict:
  // - Store-wide cap breaches (or anonymous "default" sessions) flip the Main Switch.
  // - Severe policy attacks from a named session quarantine ONLY that user's breaker!
  const isSevere = decision.verdict === "BLOCK" && decision.tripKillSwitch;
  const isDailyCapBreach =
    decision.verdict === "BLOCK" &&
    decision.reason.startsWith("Daily cap exceeded");
  const shouldQuarantineSession =
    isSevere && !isDailyCapBreach && bucket !== "default";
  const shouldTripMainSwitch = isSevere && !shouldQuarantineSession;

  if (shouldQuarantineSession) {
    await quarantineSessionInDb(bucket, decision.reason, null);
  } else if (shouldTripMainSwitch) {
    await tripKillSwitchInDb(decision.reason);
  }

  const loggedReason = shouldQuarantineSession
    ? `Session ${bucket} quarantined: ${decision.reason}`
    : decision.reason;

  await logAuditEventInDb({
    tool: call.tool,
    verdict: "BLOCK",
    reason: loggedReason,
    payload: redactValue({
      ...call.args,
      ...(shouldQuarantineSession ? { sessionQuarantined: true, bucket } : {}),
    }),
    tripKillSwitch: shouldTripMainSwitch,
  });

  if ((shouldTripMainSwitch || shouldQuarantineSession) && options.onKillSwitchTripped) {
    try {
      await options.onKillSwitchTripped(loggedReason);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error("[TELEGRAM ALERT ERROR]", msg);
    }
  }

  return {
    status: "BLOCKED",
    reason: loggedReason,
    killSwitchTripped: shouldTripMainSwitch,
    sessionQuarantined: shouldQuarantineSession,
    bucket: shouldQuarantineSession ? bucket : undefined,
  };
}
