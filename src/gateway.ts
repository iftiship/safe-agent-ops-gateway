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

// Severe policy-attack session quarantines auto-expire after 15 minutes
// (matching rate-limit write-loop quarantines in migration 005).
export const DEFAULT_SESSION_QUARANTINE_TTL_SECONDS = 15 * 60;

// Prevents concurrent duplicate Telegram cards for the same approval.id within one process.
const inFlightTelegramApprovalIds = new Set<string>();
const recentlySentTelegramApprovalIds = new Map<string, number>();
const TELEGRAM_SENT_DEDUPE_MS = 2 * 60 * 1000;

// Prevents repeated retries from an already-quarantined session from spamming Telegram alerts.
const recentlySentAlertKeys = new Map<string, number>();
export const TELEGRAM_ALERT_DEDUPE_MS = 2 * 60 * 1000;

export function shouldSendBreakerAlert(
  key: string,
  nowMs: number = Date.now(),
  ttlMs: number = TELEGRAM_ALERT_DEDUPE_MS
): boolean {
  for (const [k, ts] of recentlySentAlertKeys) {
    if (nowMs - ts >= ttlMs) {
      recentlySentAlertKeys.delete(k);
    }
  }
  if (recentlySentAlertKeys.has(key)) {
    return false;
  }
  recentlySentAlertKeys.set(key, nowMs);
  return true;
}

export function clearBreakerAlertCache(): void {
  recentlySentAlertKeys.clear();
}

function wasTelegramRecentlySent(approvalId: string): boolean {
  const now = Date.now();
  for (const [id, ts] of recentlySentTelegramApprovalIds) {
    if (now - ts > TELEGRAM_SENT_DEDUPE_MS) {
      recentlySentTelegramApprovalIds.delete(id);
    }
  }
  return recentlySentTelegramApprovalIds.has(approvalId);
}

async function deliverApprovalPromptFailClosed(
  approval: DbApprovalRequest,
  onApprovalCreated: (request: DbApprovalRequest) => Promise<void>
): Promise<boolean> {
  if (
    inFlightTelegramApprovalIds.has(approval.id) ||
    wasTelegramRecentlySent(approval.id)
  ) {
    return true;
  }
  inFlightTelegramApprovalIds.add(approval.id);
  try {
    await onApprovalCreated(approval);
    recentlySentTelegramApprovalIds.set(approval.id, Date.now());
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error("[TELEGRAM SEND ERROR]", msg);
    await expireApprovalRequestInDb(
      approval.id,
      `Cancelled pending refund for ${approval.orderId}: Telegram notification failed`
    );
    return false;
  } finally {
    inFlightTelegramApprovalIds.delete(approval.id);
  }
}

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
      status: "CONFLICT";
      reason: string;
      existingApproval: {
        id: string;
        orderId: string;
        amount: number;
        policyRef: string;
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
  // Verified customer ID used to enforce order ownership (e.g. "CUST-02")
  callerCustomerId?: string;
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

    const newlyTrippedOrQuarantined = (tripped || quarantined) && rateCheck.count > 0;
    const alertKey = `${bucket}:${tripped ? "mainswitch" : "quarantine"}`;

    if (
      newlyTrippedOrQuarantined &&
      options.onKillSwitchTripped &&
      shouldSendBreakerAlert(alertKey)
    ) {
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
    nowMs,
    options.callerCustomerId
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
    // Identical amount + policy_ref reuse the existing approval; conflicting asks return 409 CONFLICT.
    const { created, conflict, approval } = await createOrGetPendingApprovalInDb({
      orderId: call.args.orderId,
      amount: call.args.amount,
      reason: safeReason,
      policyRef: call.args.policyRef,
      ttlSeconds: 120,
      sessionBucket: bucket,
    });

    if (conflict) {
      const conflictReason = `Conflict: a pending refund for ₹${approval.amount} (${approval.policyRef}) already exists on ${approval.orderId} — resolve it before requesting ₹${call.args.amount} (${call.args.policyRef})`;
      await logAuditEventInDb({
        tool: call.tool,
        verdict: "BLOCK",
        reason: conflictReason,
        payload: redactValue({
          ...call.args,
          existingApprovalId: approval.id,
          existingAmount: approval.amount,
          existingPolicyRef: approval.policyRef,
          conflictPending: true,
        }),
      });

      return {
        status: "CONFLICT",
        reason: conflictReason,
        existingApproval: {
          id: approval.id,
          orderId: approval.orderId,
          amount: approval.amount,
          policyRef: approval.policyRef,
          expiresAt: approval.expiresAt,
        },
      };
    }

    // Attach verified DB receipt math so Telegram cards prevent blind "rubber-stamp" approvals (OWASP ASI09)
    const approvalWithPreview: DbApprovalRequest = order
      ? {
          ...approval,
          preview: {
            orderItem: order.item,
            orderStatus: order.status,
            orderAmount: order.amount,
            alreadyRefunded: order.refundedAmount ?? 0,
            remainingAfter:
              order.amount - (order.refundedAmount ?? 0) - approval.amount,
            spentTodayInr: dbState.spentTodayInr,
            dailyCapInr: dbState.dailyCapInr,
            spentAfterInr: dbState.spentTodayInr + approval.amount,
          },
        }
      : approval;

    if (!created) {
      // If a prior run created this PENDING approval without sending a Telegram card
      // (telegramMessageId is null), deliver the card now so the operator isn't stranded.
      let resent = false;
      if (
        !approvalWithPreview.telegramMessageId &&
        options.onApprovalCreated &&
        !inFlightTelegramApprovalIds.has(approvalWithPreview.id) &&
        !wasTelegramRecentlySent(approvalWithPreview.id)
      ) {
        const sent = await deliverApprovalPromptFailClosed(
          approvalWithPreview,
          options.onApprovalCreated
        );
        if (!sent) {
          return {
            status: "BLOCKED",
            reason:
              "Could not reach Telegram approver — refund cancelled safely (fail-closed).",
            killSwitchTripped: false,
          };
        }
        resent = true;
      }

      await logAuditEventInDb({
        tool: call.tool,
        verdict: "PAUSE",
        reason: resent
          ? `Re-sent Telegram approval card for pending refund on ${approvalWithPreview.orderId}`
          : `Duplicate refund request while approval for ${approvalWithPreview.orderId} is already pending`,
        payload: redactValue({
          ...call.args,
          existingApprovalId: approvalWithPreview.id,
          duplicatePending: true,
          ...(resent ? { telegramResent: true } : {}),
        }),
      });

      return {
        status: "PENDING_APPROVAL",
        reason: resent
          ? `Approval already pending for ${approvalWithPreview.orderId} — Telegram card sent`
          : `Approval already pending for ${approvalWithPreview.orderId} — check Telegram to decide`,
        approval: {
          id: approvalWithPreview.id,
          orderId: approvalWithPreview.orderId,
          amount: approvalWithPreview.amount,
          expiresAt: approvalWithPreview.expiresAt,
        },
      };
    }

    await logAuditEventInDb({
      tool: call.tool,
      verdict: "PAUSE",
      reason: decision.reason,
      payload: redactValue({ ...call.args, approvalId: approvalWithPreview.id }),
    });

    if (options.onApprovalCreated) {
      const sent = await deliverApprovalPromptFailClosed(
        approvalWithPreview,
        options.onApprovalCreated
      );
      if (!sent) {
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
        id: approvalWithPreview.id,
        orderId: approvalWithPreview.orderId,
        amount: approvalWithPreview.amount,
        expiresAt: approvalWithPreview.expiresAt,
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
    await quarantineSessionInDb(
      bucket,
      decision.reason,
      DEFAULT_SESSION_QUARANTINE_TTL_SECONDS
    );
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

  const alertKey = `${bucket}:${shouldTripMainSwitch ? "mainswitch" : "quarantine"}`;

  if (
    (shouldTripMainSwitch || shouldQuarantineSession) &&
    options.onKillSwitchTripped &&
    shouldSendBreakerAlert(alertKey)
  ) {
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
