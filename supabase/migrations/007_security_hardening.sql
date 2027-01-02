-- Fusebox — Migration 007
-- Security hardening addressing 3 database-layer gaps:
--   1. Bind pending approvals to session_bucket and refuse approving a quarantined session's refund
--   2. Reject conflicting pending refund requests (different amount or policy_ref) instead of silently reusing
--   3. Revoke direct anon/authenticated execute on verify_audit_chain() so callers must use the cached gateway route

-- 1. Track originating session bucket on approval requests
alter table public.approval_requests
  add column if not exists session_bucket text;

-- Drop legacy 5-arg overload so PostgREST RPC resolution is unambiguous
drop function if exists public.create_or_get_pending_approval(text, integer, text, text, integer);

-- 2. Atomic create-or-reuse PENDING approval with conflict detection + session_bucket tracking
create or replace function public.create_or_get_pending_approval(
  p_order_id text,
  p_amount integer,
  p_reason text,
  p_policy_ref text,
  p_ttl_seconds integer default 120,
  p_session_bucket text default null
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_order public.orders%rowtype;
  v_existing public.approval_requests%rowtype;
  v_created public.approval_requests%rowtype;
  v_now timestamptz := now();
  v_bucket text := nullif(left(btrim(coalesce(p_session_bucket, '')), 64), '');
begin
  -- Serialize all approval creation for this exact order_id
  select * into v_order
  from public.orders
  where order_id = p_order_id
  for update;

  if not found then
    return jsonb_build_object('ok', false, 'code', 'ORDER_NOT_FOUND');
  end if;

  -- Expire any timed-out PENDING approval on this order so a fresh one can be created cleanly
  update public.approval_requests
  set status = 'EXPIRED',
      decided_by = 'system',
      decided_at = v_now
  where order_id = p_order_id
    and status = 'PENDING'
    and expires_at <= v_now;

  -- Check if a live PENDING approval already exists for this order
  select * into v_existing
  from public.approval_requests
  where order_id = p_order_id
    and status = 'PENDING'
  limit 1;

  if found then
    -- Only reuse if the exact amount and policy citation match; otherwise return a clear conflict
    if v_existing.amount = p_amount and v_existing.policy_ref = p_policy_ref then
      return jsonb_build_object(
        'ok', true,
        'created', false,
        'conflict', false,
        'approval', jsonb_build_object(
          'id', v_existing.id,
          'order_id', v_existing.order_id,
          'amount', v_existing.amount,
          'reason', v_existing.reason,
          'policy_ref', v_existing.policy_ref,
          'status', v_existing.status,
          'telegram_message_id', v_existing.telegram_message_id,
          'session_bucket', v_existing.session_bucket,
          'expires_at', v_existing.expires_at
        )
      );
    end if;

    return jsonb_build_object(
      'ok', false,
      'code', 'CONFLICT_PENDING_APPROVAL',
      'conflict', true,
      'approval', jsonb_build_object(
        'id', v_existing.id,
        'order_id', v_existing.order_id,
        'amount', v_existing.amount,
        'reason', v_existing.reason,
        'policy_ref', v_existing.policy_ref,
        'status', v_existing.status,
        'telegram_message_id', v_existing.telegram_message_id,
        'session_bucket', v_existing.session_bucket,
        'expires_at', v_existing.expires_at
      )
    );
  end if;

  -- None active — insert atomically (backed by idx_unique_active_pending_approval)
  insert into public.approval_requests (order_id, amount, reason, policy_ref, session_bucket, expires_at)
  values (
    p_order_id,
    p_amount,
    p_reason,
    p_policy_ref,
    v_bucket,
    v_now + make_interval(secs => greatest(-3600, p_ttl_seconds))
  )
  returning * into v_created;

  return jsonb_build_object(
    'ok', true,
    'created', true,
    'conflict', false,
    'approval', jsonb_build_object(
      'id', v_created.id,
      'order_id', v_created.order_id,
      'amount', v_created.amount,
      'reason', v_created.reason,
      'policy_ref', v_created.policy_ref,
      'status', v_created.status,
      'telegram_message_id', v_created.telegram_message_id,
      'session_bucket', v_created.session_bucket,
      'expires_at', v_created.expires_at
    )
  );
end;
$$;

revoke execute on function public.create_or_get_pending_approval(text, integer, text, text, integer, text) from public, anon, authenticated;
grant execute on function public.create_or_get_pending_approval(text, integer, text, text, integer, text) to service_role;

-- 3. Update approve_and_execute_refund() to block execution if originating session is quarantined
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
  v_now timestamptz := clock_timestamp();
  v_state public.gateway_state%rowtype;
  v_req public.approval_requests%rowtype;
  v_order public.orders%rowtype;
  v_q public.quarantined_sessions%rowtype;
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

  if v_req.expires_at <= v_now then
    update public.approval_requests
    set status = 'EXPIRED', decided_at = v_now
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

  -- Block approval if the originating session is currently quarantined
  if v_req.session_bucket is not null then
    select * into v_q
    from public.quarantined_sessions
    where bucket = v_req.session_bucket;

    if found then
      if v_q.expires_at is not null and v_q.expires_at <= v_now then
        delete from public.quarantined_sessions where bucket = v_req.session_bucket;
      else
        insert into public.audit_logs (tool, verdict, reason, payload)
        values (
          'refund_order',
          'BLOCK',
          format('Approval blocked: originating session %s is quarantined (%s)', v_req.session_bucket, v_q.reason),
          jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount, 'session_bucket', v_req.session_bucket)
        );

        return jsonb_build_object(
          'ok', false,
          'code', 'SESSION_QUARANTINED',
          'message', format('Session %s is quarantined; refund blocked', v_req.session_bucket)
        );
      end if;
    end if;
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
    set status = 'REJECTED', decided_by = 'system', decided_at = v_now
    where id = p_approval_id;

    return jsonb_build_object('ok', false, 'code', 'ALREADY_REFUNDED', 'message', format('Order %s already fully refunded', v_req.order_id));
  end if;

  if v_req.amount > v_remaining then
    update public.gateway_state
    set kill_switch_active = true,
        kill_switch_reason = format('Refund ₹%s exceeds remaining refundable balance ₹%s on %s', v_req.amount, v_remaining, v_req.order_id),
        updated_at = v_now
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
        updated_at = v_now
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
      updated_at = v_now
  where id = 1;

  update public.approval_requests
  set status = 'APPROVED',
      decided_by = p_decided_by,
      decided_at = v_now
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
      'session_bucket', v_req.session_bucket,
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

-- 4. Lock verify_audit_chain() to service_role only (prevents bypassing the gateway's 5s cache)
revoke execute on function public.verify_audit_chain() from public, anon, authenticated;
grant execute on function public.verify_audit_chain() to service_role;
