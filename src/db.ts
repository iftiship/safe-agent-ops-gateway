import "dotenv/config";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { redactString } from "./redact.js";
import type { RefundPolicyRef } from "./schemas.js";
import type { Order, OrderStatus } from "./store.js";

export type AuditVerdict =
  | "ALLOW"
  | "PAUSE"
  | "BLOCK"
  | "REJECTED_ZOD"
  | "APPROVED"
  | "DENIED"
  | "EXPIRED"
  | "KILL_SWITCH_RESET";

export interface DbGatewayState {
  killSwitchActive: boolean;
  killSwitchReason: string | null;
  dailyCapInr: number;
  spentTodayInr: number;
  spendDate: string;
  updatedAt: string;
}

function getTodayIstDate(): string {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
}

export interface ApprovalPreviewContext {
  orderItem: string;
  orderStatus: OrderStatus;
  orderAmount: number;
  alreadyRefunded: number;
  remainingAfter: number;
  spentTodayInr: number;
  dailyCapInr: number;
  spentAfterInr: number;
}

export interface DbApprovalRequest {
  id: string;
  orderId: string;
  amount: number;
  reason: string;
  policyRef: RefundPolicyRef;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
  telegramMessageId: number | null;
  sessionBucket?: string | null;
  expiresAt: string;
  preview?: ApprovalPreviewContext;
}

export interface AuditChainStatus {
  ok: boolean;
  total_rows: number;
  verified_rows: number;
  head_hash: string;
  broken_at_id: string | null;
  broken_at_seq: number | null;
  reason: string | null;
}

export interface AtomicRefundResult {
  ok: boolean;
  code: string;
  message?: string;
  order_id?: string;
  amount?: number;
  refunded_amount?: number;
  remaining_refundable?: number;
  order_status?: OrderStatus;
  spent_today_inr?: number;
  daily_cap_inr?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  code: string;
  trip_kill_switch: boolean;
  session_quarantined?: boolean;
  bucket?: string;
  reason?: string;
  count: number;
}

let cachedClient: SupabaseClient | null = null;

/**
 * Returns a server-only Supabase client using SUPABASE_SERVICE_ROLE_KEY.
 * Created lazily so pure offline scripts (like unit tests) still work without .env.
 */
export function getSupabaseClient(): SupabaseClient {
  if (cachedClient) return cachedClient;

  const url = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !serviceKey) {
    throw new Error(
      "Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY. Copy .env.example to .env and fill in your key."
    );
  }

  cachedClient = createClient(url, serviceKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });

  return cachedClient;
}

export async function getOrderFromDb(orderId: string): Promise<Order | null> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from("orders")
    .select("order_id, customer_id, customer_email, item, amount, refunded_amount, status")
    .eq("order_id", orderId)
    .maybeSingle();

  if (error) throw error;
  if (!data) return null;

  return {
    orderId: data.order_id as string,
    customerId: data.customer_id as string,
    customerEmail: data.customer_email as string,
    item: data.item as string,
    amount: data.amount as number,
    refundedAmount: (data.refunded_amount as number | null) ?? 0,
    status: data.status as OrderStatus,
  };
}

export async function getGatewayStateFromDb(): Promise<DbGatewayState> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from("gateway_state")
    .select(
      "kill_switch_active, kill_switch_reason, daily_cap_inr, spent_today_inr, spend_date, updated_at"
    )
    .eq("id", 1)
    .single();

  if (error) throw error;

  const todayIst = getTodayIstDate();
  const dbSpendDate = (data.spend_date as string | null) ?? todayIst;
  const effectiveSpent =
    dbSpendDate < todayIst ? 0 : (data.spent_today_inr as number);

  return {
    killSwitchActive: data.kill_switch_active as boolean,
    killSwitchReason: (data.kill_switch_reason as string | null) ?? null,
    dailyCapInr: data.daily_cap_inr as number,
    spentTodayInr: effectiveSpent,
    spendDate: dbSpendDate,
    updatedAt: data.updated_at as string,
  };
}

export async function tripKillSwitchInDb(reason: string): Promise<void> {
  const supabase = getSupabaseClient();
  const { error } = await supabase
    .from("gateway_state")
    .update({
      kill_switch_active: true,
      kill_switch_reason: reason,
      updated_at: new Date().toISOString(),
    })
    .eq("id", 1);

  if (error) throw error;
}

export async function checkAndRecordRateLimitInDb(opts: {
  bucket?: string;
  isWrite: boolean;
  maxCalls: number;
  windowMs: number;
  globalMaxWrites?: number;
}): Promise<RateLimitResult> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase.rpc("check_and_record_rate_limit", {
    p_bucket: opts.bucket ?? "default",
    p_is_write: opts.isWrite,
    p_max_calls: opts.maxCalls,
    p_window_ms: opts.windowMs,
    p_global_max_writes: opts.globalMaxWrites ?? 12,
  });

  if (error) throw error;
  return data as RateLimitResult;
}

export async function getRecentWriteCountForBucketInDb(
  bucket: string,
  windowMs: number
): Promise<number> {
  const supabase = getSupabaseClient();
  const cutoffIso = new Date(Date.now() - windowMs).toISOString();
  const { count, error } = await supabase
    .from("rate_limit_events")
    .select("id", { count: "exact", head: true })
    .eq("bucket", bucket)
    .eq("is_write", true)
    .gte("created_at", cutoffIso);

  if (error) throw error;
  return count ?? 0;
}

export async function quarantineSessionInDb(
  bucket: string,
  reason: string,
  ttlSeconds: number | null = null
): Promise<void> {
  const supabase = getSupabaseClient();
  const { error } = await supabase.rpc("quarantine_session", {
    p_bucket: bucket,
    p_reason: reason,
    p_ttl_seconds: ttlSeconds,
  });

  if (error) throw error;
}

export async function unblockSessionInDb(bucket: string): Promise<void> {
  const supabase = getSupabaseClient();
  const { error } = await supabase
    .from("quarantined_sessions")
    .delete()
    .eq("bucket", bucket);

  if (error) throw error;

  const { error: rlError } = await supabase
    .from("rate_limit_events")
    .delete()
    .eq("bucket", bucket);

  if (rlError) throw rlError;

  await logAuditEventInDb({
    tool: "system",
    verdict: "KILL_SWITCH_RESET",
    reason: `Operator unblocked quarantined session ${bucket}`,
    payload: { bucket },
  });
}

export async function resetKillSwitchInDb(): Promise<void> {
  const supabase = getSupabaseClient();
  const nowIso = new Date().toISOString();
  const { error } = await supabase
    .from("gateway_state")
    .update({
      kill_switch_active: false,
      kill_switch_reason: null,
      rate_window_start: nowIso,
      rate_window_count: 0,
      updated_at: nowIso,
    })
    .eq("id", 1);

  if (error) throw error;

  // Clear sliding-window rate events AND quarantined sessions so master reset re-arms cleanly
  const [rlRes, qRes] = await Promise.all([
    supabase.from("rate_limit_events").delete().gte("id", 0),
    supabase.from("quarantined_sessions").delete().neq("bucket", ""),
  ]);
  if (rlRes.error) throw rlRes.error;
  if (qRes.error) throw qRes.error;

  await logAuditEventInDb({
    tool: "system",
    verdict: "KILL_SWITCH_RESET",
    reason: "Human manually reset the Fusebox main switch",
    payload: {},
  });
}

export async function findActivePendingApprovalForOrder(
  orderId: string
): Promise<DbApprovalRequest | null> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from("approval_requests")
    .select(
      "id, order_id, amount, reason, policy_ref, status, telegram_message_id, expires_at"
    )
    .eq("order_id", orderId)
    .eq("status", "PENDING")
    .gt("expires_at", new Date().toISOString())
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw error;
  if (!data) return null;

  return {
    id: data.id as string,
    orderId: data.order_id as string,
    amount: data.amount as number,
    reason: data.reason as string,
    policyRef: data.policy_ref as RefundPolicyRef,
    status: data.status as DbApprovalRequest["status"],
    telegramMessageId: (data.telegram_message_id as number | null) ?? null,
    expiresAt: data.expires_at as string,
  };
}

export async function expireApprovalRequestInDb(
  approvalId: string,
  reason: string
): Promise<void> {
  const supabase = getSupabaseClient();
  await supabase
    .from("approval_requests")
    .update({
      status: "EXPIRED",
      decided_by: "system",
      decided_at: new Date().toISOString(),
    })
    .eq("id", approvalId)
    .eq("status", "PENDING");

  await logAuditEventInDb({
    tool: "refund_order",
    verdict: "EXPIRED",
    reason,
    payload: { approval_id: approvalId },
  });
}

function mapApprovalRow(row: Record<string, unknown>): DbApprovalRequest {
  return {
    id: row.id as string,
    orderId: row.order_id as string,
    amount: row.amount as number,
    reason: row.reason as string,
    policyRef: row.policy_ref as RefundPolicyRef,
    status: row.status as DbApprovalRequest["status"],
    telegramMessageId: (row.telegram_message_id as number | null) ?? null,
    sessionBucket: (row.session_bucket as string | null) ?? null,
    expiresAt: row.expires_at as string,
  };
}

/**
 * Atomically creates a new PENDING approval OR returns the existing active PENDING
 * approval for the same order_id (backed by orders FOR UPDATE + partial unique index).
 * Only reuses when amount and policy_ref match; otherwise returns conflict=true.
 */
export async function createOrGetPendingApprovalInDb(input: {
  orderId: string;
  amount: number;
  reason: string;
  policyRef: RefundPolicyRef;
  ttlSeconds?: number;
  sessionBucket?: string | null;
}): Promise<{ created: boolean; conflict: boolean; approval: DbApprovalRequest }> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase.rpc("create_or_get_pending_approval", {
    p_order_id: input.orderId,
    p_amount: input.amount,
    p_reason: redactString(input.reason),
    p_policy_ref: input.policyRef,
    p_ttl_seconds: input.ttlSeconds ?? 120,
    p_session_bucket: input.sessionBucket ?? null,
  });

  if (error) throw error;
  const res = data as {
    ok: boolean;
    code?: string;
    created?: boolean;
    conflict?: boolean;
    approval?: Record<string, unknown>;
  };

  if (res.conflict && res.approval) {
    return {
      created: false,
      conflict: true,
      approval: mapApprovalRow(res.approval),
    };
  }

  if (!res.ok || !res.approval) {
    throw new Error(
      `Failed to create/get pending approval: ${res.code ?? "UNKNOWN"}`
    );
  }

  return {
    created: Boolean(res.created),
    conflict: false,
    approval: mapApprovalRow(res.approval),
  };
}

export async function createApprovalRequestInDb(input: {
  orderId: string;
  amount: number;
  reason: string;
  policyRef: RefundPolicyRef;
  ttlSeconds?: number;
  sessionBucket?: string | null;
}): Promise<DbApprovalRequest> {
  const res = await createOrGetPendingApprovalInDb(input);
  if (res.conflict) {
    throw new Error(
      `Conflicting pending approval already exists for ${input.orderId} (₹${res.approval.amount} / ${res.approval.policyRef})`
    );
  }
  return res.approval;
}

export async function setApprovalTelegramMessageId(
  approvalId: string,
  messageId: number
): Promise<void> {
  const supabase = getSupabaseClient();
  const { error } = await supabase
    .from("approval_requests")
    .update({ telegram_message_id: messageId })
    .eq("id", approvalId);

  if (error) throw error;
}

/**
 * Atomically executes an approved refund via our Postgres RPC (FOR UPDATE locks).
 * Guarantees no double-refunds and no racing past the ₹5,000 daily cap.
 */
export async function approveAndExecuteRefundInDb(
  approvalId: string,
  decidedBy: string
): Promise<AtomicRefundResult> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase.rpc("approve_and_execute_refund", {
    p_approval_id: approvalId,
    p_decided_by: decidedBy,
  });

  if (error) throw error;
  return data as AtomicRefundResult;
}

/**
 * Atomically rejects a PENDING approval request so double-tapping cannot overwrite state.
 */
export async function rejectApprovalRequestInDb(
  approvalId: string,
  decidedBy: string
): Promise<{ ok: boolean; message: string }> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from("approval_requests")
    .update({
      status: "REJECTED",
      decided_by: decidedBy,
      decided_at: new Date().toISOString(),
    })
    .eq("id", approvalId)
    .eq("status", "PENDING")
    .select("id, order_id, amount")
    .maybeSingle();

  if (error) throw error;
  if (!data) {
    return { ok: false, message: "Approval already decided or not found" };
  }

  await logAuditEventInDb({
    tool: "refund_order",
    verdict: "DENIED",
    reason: `Human rejected ₹${data.amount} refund on ${data.order_id} (by ${decidedBy})`,
    payload: {
      approval_id: approvalId,
      order_id: data.order_id,
      amount: data.amount,
      decided_by: decidedBy,
    },
  });

  return { ok: true, message: `Rejected refund for ${data.order_id}` };
}

export async function getRecentCallTimestampsFromDb(
  windowMs: number
): Promise<number[]> {
  const supabase = getSupabaseClient();
  const windowCutoff = new Date(Date.now() - windowMs).toISOString();

  // Fetch recent agent tool-call logs (exclude system/admin events)
  // AND the latest KILL_SWITCH_RESET so resetting clears the prior burst cleanly.
  const [callsRes, resetRes] = await Promise.all([
    supabase
      .from("audit_logs")
      .select("created_at")
      .gte("created_at", windowCutoff)
      .neq("tool", "system")
      .in("verdict", ["ALLOW", "PAUSE", "BLOCK", "REJECTED_ZOD"])
      .order("created_at", { ascending: false })
      .limit(50),
    supabase
      .from("audit_logs")
      .select("created_at")
      .eq("verdict", "KILL_SWITCH_RESET")
      .gte("created_at", windowCutoff)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle(),
  ]);

  if (callsRes.error) throw callsRes.error;
  if (resetRes.error) throw resetRes.error;

  const resetMs = resetRes.data
    ? Date.parse(resetRes.data.created_at as string)
    : 0;

  return (callsRes.data ?? [])
    .map((row) => Date.parse(row.created_at as string))
    .filter((ts) => Number.isFinite(ts) && ts > resetMs);
}

export async function logAuditEventInDb(event: {
  tool: string;
  verdict: AuditVerdict;
  reason: string;
  payload?: Record<string, unknown>;
  tripKillSwitch?: boolean;
}): Promise<void> {
  const supabase = getSupabaseClient();
  const { error } = await supabase.from("audit_logs").insert({
    tool: event.tool,
    verdict: event.verdict,
    reason: event.reason,
    payload: event.payload ?? {},
    trip_kill_switch: event.tripKillSwitch ?? false,
  });

  if (error) throw error;
}

/**
 * Verifies the SHA-256 hash chain across every row in public.audit_logs.
 * Detects edited fields, broken prev_hash links, AND deleted rows (sequence gaps).
 */
export async function verifyAuditChainInDb(): Promise<AuditChainStatus> {
  const supabase = getSupabaseClient();
  const { data, error } = await supabase.rpc("verify_audit_chain");
  if (error) throw error;
  return data as AuditChainStatus;
}
