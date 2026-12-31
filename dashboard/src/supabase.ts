import { createClient } from "@supabase/supabase-js";

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL as string;
const supabaseKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string;

export const GATEWAY_URL =
  (import.meta.env.VITE_GATEWAY_URL as string | undefined) ??
  "http://localhost:3000";

if (!supabaseUrl || !supabaseKey) {
  throw new Error(
    "Missing VITE_SUPABASE_URL or VITE_SUPABASE_PUBLISHABLE_KEY in dashboard/.env"
  );
}

// Browser client uses ONLY the safe public publishable key.
// Supabase RLS enforces strictly read-only access (zero writes from the browser).
export const supabase = createClient(supabaseUrl, supabaseKey);

export interface GatewayStateRow {
  id: number;
  kill_switch_active: boolean;
  kill_switch_reason: string | null;
  daily_cap_inr: number;
  spent_today_inr: number;
  spend_date?: string;
  updated_at: string;
}

export type AuditVerdict =
  | "ALLOW"
  | "PAUSE"
  | "BLOCK"
  | "REJECTED_ZOD"
  | "APPROVED"
  | "DENIED"
  | "EXPIRED"
  | "KILL_SWITCH_RESET";

export interface AuditLogRow {
  id: string;
  tool: string;
  verdict: AuditVerdict;
  reason: string;
  payload: Record<string, unknown>;
  trip_kill_switch: boolean;
  created_at: string;
  chain_seq?: number;
  prev_hash?: string;
  entry_hash?: string;
}

export interface AuditChainVerification {
  ok: boolean;
  total_rows: number;
  verified_rows: number;
  head_hash: string;
  broken_at_id: string | null;
  broken_at_seq: number | null;
  reason: string | null;
}

export interface ApprovalRequestRow {
  id: string;
  order_id: string;
  amount: number;
  reason: string;
  policy_ref: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
  decided_by: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

export interface QuarantinedSessionRow {
  bucket: string;
  reason: string;
  quarantined_at: string;
  expires_at: string | null;
}