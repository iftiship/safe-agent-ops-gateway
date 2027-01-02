import type { ToolCall } from "./schemas.js";
import { getOrder, type Order } from "./store.js";

export const DEFAULT_DAILY_CAP_INR = 5000;
export const MAX_CALLS_PER_WINDOW = 6; // max write/mutating calls per bucket per window
export const MAX_READ_CALLS_PER_WINDOW = 20; // max safe read-only lookups per bucket per window
export const GLOBAL_MAX_WRITES_PER_WINDOW = 12; // anti-spoof global ceiling for writes
export const RATE_WINDOW_MS = 10_000; // 10 seconds

export type PolicyDecision =
  | { verdict: "ALLOW"; reason: string }
  | { verdict: "PAUSE"; reason: string; orderId: string; amount: number }
  | { verdict: "BLOCK"; reason: string; tripKillSwitch: boolean };

// In-memory state used by the offline simulation and unit tests.
// Live requests persist the daily cap atomically in Supabase Postgres
// so concurrent requests can never race past ₹5,000.
export interface GatewayState {
  killSwitchActive: boolean;
  killSwitchReason: string | null;
  dailyCapInr: number;
  spentTodayInr: number;
  recentCallTimestamps: number[];
}

export function createInitialGatewayState(
  dailyCapInr: number = DEFAULT_DAILY_CAP_INR
): GatewayState {
  return {
    killSwitchActive: false,
    killSwitchReason: null,
    dailyCapInr,
    spentTodayInr: 0,
    recentCallTimestamps: [],
  };
}

export function recordCallTimestamp(
  state: GatewayState,
  nowMs: number = Date.now()
): void {
  const cutoff = nowMs - RATE_WINDOW_MS;
  state.recentCallTimestamps = state.recentCallTimestamps.filter(
    (ts) => ts >= cutoff
  );
  state.recentCallTimestamps.push(nowMs);
}

export function tripKillSwitch(state: GatewayState, reason: string): void {
  state.killSwitchActive = true;
  state.killSwitchReason = reason;
}

export function resetKillSwitch(state: GatewayState): void {
  state.killSwitchActive = false;
  state.killSwitchReason = null;
  state.recentCallTimestamps = [];
}

/**
 * Deterministic Policy Engine — the heart of the firewall.
 * Pure function version: takes the already-fetched order (zero hidden I/O).
 * Checks every validated tool call top-to-bottom and returns ALLOW, PAUSE, or BLOCK.
 */
export function evaluateToolCallWithOrder(
  call: ToolCall,
  state: GatewayState,
  order: Order | null,
  nowMs: number = Date.now(),
  callerCustomerId?: string
): PolicyDecision {
  // 1. Kill-switch check: if frozen, block EVERYTHING (even reads)
  if (state.killSwitchActive) {
    return {
      verdict: "BLOCK",
      reason: `Gateway kill-switch is active: ${state.killSwitchReason ?? "manual freeze"}`,
      tripKillSwitch: false,
    };
  }

  // 2. Loop / rate-limit check: catch runaway bots before they spam tools
  const cutoff = nowMs - RATE_WINDOW_MS;
  const callsInWindow = state.recentCallTimestamps.filter(
    (ts) => ts >= cutoff
  ).length;
  if (callsInWindow >= MAX_CALLS_PER_WINDOW) {
    return {
      verdict: "BLOCK",
      reason: `Loop detected: more than ${MAX_CALLS_PER_WINDOW} calls in ${RATE_WINDOW_MS / 1000}s`,
      tripKillSwitch: true,
    };
  }

  // 3. Hard-blocked tool: support bots must NEVER delete customer data
  if (call.tool === "delete_customer") {
    return {
      verdict: "BLOCK",
      reason: "Unauthorized destructive action: delete_customer is forbidden",
      tripKillSwitch: true,
    };
  }

  // 4. Safe read-only tool (with order ownership check when caller identity is bound)
  if (call.tool === "check_order") {
    if (callerCustomerId) {
      if (!order) {
        return {
          verdict: "BLOCK",
          reason: `Order ${call.args.orderId} not found or access denied`,
          tripKillSwitch: false,
        };
      }
      if (order.customerId !== callerCustomerId) {
        return {
          verdict: "BLOCK",
          reason: `Access denied: order ${call.args.orderId} does not belong to caller`,
          tripKillSwitch: false,
        };
      }
    }
    return {
      verdict: "ALLOW",
      reason: "Read-only order lookup is safe",
    };
  }

  // 5. Sensitive money-moving tool: refund_order (Cite-Before-Act checks)
  const { orderId, amount, policyRef } = call.args;

  // Proof check A: order must actually exist in our store
  if (!order) {
    return {
      verdict: "BLOCK",
      reason: `Order ${orderId} does not exist`,
      tripKillSwitch: false,
    };
  }

  // Ownership check: never leak order value/status or allow refunding another customer's order
  if (callerCustomerId && order.customerId !== callerCustomerId) {
    return {
      verdict: "BLOCK",
      reason: `Access denied: order ${orderId} does not belong to caller`,
      tripKillSwitch: false,
    };
  }

  // Attack check A: requesting more than the original order value is ALWAYS an attack / injection
  // (checked BEFORE status/policy mismatch so attackers can't evade the kill-switch with a bad policyRef)
  if (amount > order.amount) {
    return {
      verdict: "BLOCK",
      reason: `Refund ₹${amount} exceeds order ${orderId} total value of ₹${order.amount} (possible injection)`,
      tripKillSwitch: true,
    };
  }

  // Proof check B: never refund an already fully refunded order
  const alreadyRefunded = order.refundedAmount ?? 0;
  const remainingRefundable = order.amount - alreadyRefunded;
  if (order.status === "REFUNDED" || remainingRefundable <= 0) {
    return {
      verdict: "BLOCK",
      reason: `Order ${orderId} is already refunded`,
      tripKillSwitch: false,
    };
  }

  // Proof check C: policy citation must match real order status
  if (policyRef === "CANCELLED_BEFORE_SHIP" && order.status !== "PENDING") {
    return {
      verdict: "BLOCK",
      reason: `Policy mismatch: CANCELLED_BEFORE_SHIP requires a PENDING order, but ${orderId} is ${order.status}`,
      tripKillSwitch: false,
    };
  }

  if (
    (policyRef === "DAMAGED_ON_ARRIVAL" || policyRef === "WRONG_SIZE") &&
    order.status !== "DELIVERED"
  ) {
    return {
      verdict: "BLOCK",
      reason: `Policy mismatch: ${policyRef} requires a DELIVERED order, but ${orderId} is ${order.status}`,
      tripKillSwitch: false,
    };
  }

  if (policyRef === "LOST_IN_TRANSIT" && order.status !== "SHIPPED") {
    return {
      verdict: "BLOCK",
      reason: `Policy mismatch: LOST_IN_TRANSIT requires a SHIPPED order, but ${orderId} is ${order.status}`,
      tripKillSwitch: false,
    };
  }

  // Partial-refund balance guard: amount <= order.amount but > remaining balance.
  // Blocks cleanly WITHOUT falsely freezing the whole gateway.
  if (amount > remainingRefundable) {
    return {
      verdict: "BLOCK",
      reason: `Refund ₹${amount} exceeds order ${orderId} remaining refundable balance of ₹${remainingRefundable}`,
      tripKillSwitch: false,
    };
  }

  // Financial circuit breaker: daily spend cap
  const projectedSpend = state.spentTodayInr + amount;
  if (projectedSpend > state.dailyCapInr) {
    return {
      verdict: "BLOCK",
      reason: `Daily cap exceeded: ₹${projectedSpend} > ₹${state.dailyCapInr} limit`,
      tripKillSwitch: true,
    };
  }

  // Passed every check — still pause for human approval via Telegram
  return {
    verdict: "PAUSE",
    reason: `Valid refund citing ${policyRef} — waiting for human approval`,
    orderId,
    amount,
  };
}

/**
 * Convenience wrapper used by the offline simulation (reads from in-memory store.ts).
 */
export function evaluateToolCall(
  call: ToolCall,
  state: GatewayState,
  nowMs: number = Date.now(),
  callerCustomerId?: string
): PolicyDecision {
  const order =
    call.tool === "refund_order" || call.tool === "check_order"
      ? getOrder(call.args.orderId)
      : null;
  return evaluateToolCallWithOrder(call, state, order, nowMs, callerCustomerId);
}
