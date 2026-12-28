-- Safe Agent Ops Gateway — Migration 003
-- Fixes:
--   1. Atomic Postgres rate-limit / loop-breaker RPC (check_and_record_rate_limit)
--      backed by gateway_state FOR UPDATE row lock so even 30 concurrent calls
--      cannot race past MAX_CALLS_PER_WINDOW (6 calls / 10s).
--   2. Tracks orders.refunded_amount so partial refunds reduce remaining
--      refundable balance instead of closing the whole order as REFUNDED.

alter table public.orders
  add column if not exists refunded_amount integer not null default 0 check (refunded_amount >= 0);

-- Backfill already-refunded orders so remaining balance stays 0
update public.orders
set refunded_amount = amount
where status = 'REFUNDED' and refunded_amount = 0;

alter table public.gateway_state
  add column if not exists rate_window_start timestamptz not null default now(),
  add column if not exists rate_window_count integer not null default 0 check (rate_window_count >= 0);

-- Atomic loop-breaker / rate limiter (service_role only)
create or replace function public.check_and_record_rate_limit(
  p_max_calls integer default 6,
  p_window_ms integer default 10000
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_state public.gateway_state%rowtype;
  v_now timestamptz := now();
  v_elapsed_ms double precision;
  v_reason text;
begin
  select * into v_state
  from public.gateway_state
  where id = 1
  for update;

  if not found then
    return jsonb_build_object(
      'allowed', false,
      'code', 'NO_STATE',
      'trip_kill_switch', false,
      'reason', 'Gateway state missing',
      'count', 0
    );
  end if;

  if v_state.kill_switch_active then
    return jsonb_build_object(
      'allowed', false,
      'code', 'KILL_SWITCH_ACTIVE',
      'trip_kill_switch', false,
      'reason', format('Gateway kill-switch is active: %s', coalesce(v_state.kill_switch_reason, 'manual freeze')),
      'count', v_state.rate_window_count
    );
  end if;

  v_elapsed_ms := extract(epoch from (v_now - v_state.rate_window_start)) * 1000.0;

  -- Start a fresh tumbling window if expired
  if v_elapsed_ms >= p_window_ms then
    update public.gateway_state
    set rate_window_start = v_now,
        rate_window_count = 1,
        updated_at = v_now
    where id = 1;

    return jsonb_build_object(
      'allowed', true,
      'code', 'OK',
      'trip_kill_switch', false,
      'count', 1
    );
  end if;

  -- Rate limit breached inside the lock — atomically trip kill-switch!
  if v_state.rate_window_count >= p_max_calls then
    v_reason := format('Loop detected: more than %s calls in %ss', p_max_calls, greatest(1, p_window_ms / 1000));

    update public.gateway_state
    set kill_switch_active = true,
        kill_switch_reason = v_reason,
        rate_window_count = v_state.rate_window_count + 1,
        updated_at = v_now
    where id = 1;

    return jsonb_build_object(
      'allowed', false,
      'code', 'RATE_LIMIT_EXCEEDED',
      'trip_kill_switch', true,
      'reason', v_reason,
      'count', v_state.rate_window_count + 1
    );
  end if;

  -- Allowed — increment strictly under lock
  update public.gateway_state
  set rate_window_count = v_state.rate_window_count + 1,
      updated_at = v_now
  where id = 1;

  return jsonb_build_object(
    'allowed', true,
    'code', 'OK',
    'trip_kill_switch', false,
    'count', v_state.rate_window_count + 1
  );
end;
$$;

revoke execute on function public.check_and_record_rate_limit(integer, integer) from public, anon, authenticated;
grant execute on function public.check_and_record_rate_limit(integer, integer) to service_role;

-- Update approve_and_execute_refund() to support accurate partial refunds
create or replace function public.approve_and_execute_refund(
  p_approval_id uuid,
  p_decided_by text default 'human'
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_today date := (now() at time zone 'Asia/Kolkata')::date;
  v_state public.gateway_state%rowtype;
  v_req public.approval_requests%rowtype;
  v_order public.orders%rowtype;
  v_remaining integer;
  v_new_refunded integer;
  v_new_status text;
begin
  -- Lock gateway_state FIRST to serialize all concurrent refunds cleanly
  select * into v_state
  from public.gateway_state
  where id = 1
  for update;

  if not found then
    return jsonb_build_object('ok', false, 'code', 'NO_STATE', 'message', 'Gateway state missing');
  end if;

  -- Auto-reset daily spend counter at IST midnight
  if v_state.spend_date < v_today then
    update public.gateway_state
    set spent_today_inr = 0,
        spend_date = v_today,
        updated_at = now()
    where id = 1;

    v_state.spent_today_inr := 0;
    v_state.spend_date := v_today;
  end if;

  if v_state.kill_switch_active then
    return jsonb_build_object('ok', false, 'code', 'KILL_SWITCH_ACTIVE', 'message', 'Kill-switch is active; refund frozen');
  end if;

  -- Lock the approval request row
  select * into v_req
  from public.approval_requests
  where id = p_approval_id
  for update;

  if not found then
    return jsonb_build_object('ok', false, 'code', 'NOT_FOUND', 'message', 'Approval request not found');
  end if;

  if v_req.status <> 'PENDING' then
    return jsonb_build_object('ok', false, 'code', 'ALREADY_DECIDED', 'message', format('Approval already %s', v_req.status));
  end if;

  if v_req.expires_at <= now() then
    update public.approval_requests
    set status = 'EXPIRED', decided_at = now()
    where id = p_approval_id;

    insert into public.audit_logs (tool, verdict, reason, payload)
    values (
      'refund_order',
      'EXPIRED',
      format('Approval for %s (₹%s) expired before decision', v_req.order_id, v_req.amount),
      jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount)
    );

    return jsonb_build_object('ok', false, 'code', 'EXPIRED', 'message', 'Approval request expired');
  end if;

  -- Lock the target order row
  select * into v_order
  from public.orders
  where order_id = v_req.order_id
  for update;

  if not found then
    return jsonb_build_object('ok', false, 'code', 'ORDER_NOT_FOUND', 'message', 'Order no longer exists');
  end if;

  v_remaining := v_order.amount - v_order.refunded_amount;

  if v_order.status = 'REFUNDED' or v_remaining <= 0 then
    update public.approval_requests
    set status = 'REJECTED', decided_by = 'system', decided_at = now()
    where id = p_approval_id;

    return jsonb_build_object('ok', false, 'code', 'ALREADY_REFUNDED', 'message', format('Order %s already fully refunded', v_req.order_id));
  end if;

  if v_req.amount > v_remaining then
    update public.gateway_state
    set kill_switch_active = true,
        kill_switch_reason = format('Refund ₹%s exceeds remaining refundable balance ₹%s on %s', v_req.amount, v_remaining, v_req.order_id),
        updated_at = now()
    where id = 1;

    insert into public.audit_logs (tool, verdict, reason, payload, trip_kill_switch)
    values (
      'refund_order',
      'BLOCK',
      format('Atomic check blocked ₹%s refund exceeding %s remaining balance ₹%s', v_req.amount, v_req.order_id, v_remaining),
      jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount, 'remaining_balance', v_remaining),
      true
    );

    return jsonb_build_object('ok', false, 'code', 'AMOUNT_EXCEEDS_ORDER', 'message', 'Refund exceeds remaining refundable balance; kill-switch tripped');
  end if;

  if v_state.spent_today_inr + v_req.amount > v_state.daily_cap_inr then
    update public.gateway_state
    set kill_switch_active = true,
        kill_switch_reason = format('Daily cap exceeded: ₹%s > ₹%s', v_state.spent_today_inr + v_req.amount, v_state.daily_cap_inr),
        updated_at = now()
    where id = 1;

    insert into public.audit_logs (tool, verdict, reason, payload, trip_kill_switch)
    values (
      'refund_order',
      'BLOCK',
      format('Atomic cap check blocked ₹%s refund on %s (spent ₹%s / ₹%s)', v_req.amount, v_req.order_id, v_state.spent_today_inr, v_state.daily_cap_inr),
      jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount),
      true
    );

    return jsonb_build_object('ok', false, 'code', 'CAP_EXCEEDED', 'message', 'Daily cap exceeded; kill-switch tripped');
  end if;

  v_new_refunded := v_order.refunded_amount + v_req.amount;
  v_new_status := case when v_new_refunded >= v_order.amount then 'REFUNDED' else v_order.status end;

  update public.orders
  set refunded_amount = v_new_refunded,
      status = v_new_status
  where order_id = v_req.order_id;

  update public.gateway_state
  set spent_today_inr = spent_today_inr + v_req.amount,
      spend_date = v_today,
      updated_at = now()
  where id = 1;

  update public.approval_requests
  set status = 'APPROVED',
      decided_by = p_decided_by,
      decided_at = now()
  where id = p_approval_id;

  insert into public.audit_logs (tool, verdict, reason, payload)
  values (
    'refund_order',
    'APPROVED',
    format(
      'Approved & refunded ₹%s on %s (%s; ₹%s / ₹%s refunded, by %s)',
      v_req.amount,
      v_req.order_id,
      case when v_new_status = 'REFUNDED' then 'fully refunded' else 'partial refund' end,
      v_new_refunded,
      v_order.amount,
      p_decided_by
    ),
    jsonb_build_object(
      'approval_id', p_approval_id,
      'order_id', v_req.order_id,
      'amount', v_req.amount,
      'refunded_amount', v_new_refunded,
      'order_status', v_new_status,
      'decided_by', p_decided_by
    )
  );

  return jsonb_build_object(
    'ok', true,
    'code', 'REFUNDED',
    'order_id', v_req.order_id,
    'amount', v_req.amount,
    'refunded_amount', v_new_refunded,
    'remaining_refundable', v_order.amount - v_new_refunded,
    'order_status', v_new_status,
    'spent_today_inr', v_state.spent_today_inr + v_req.amount,
    'daily_cap_inr', v_state.daily_cap_inr
  );
end;
$$;

revoke execute on function public.approve_and_execute_refund(uuid, text) from public, anon, authenticated;
grant execute on function public.approve_and_execute_refund(uuid, text) to service_role;
