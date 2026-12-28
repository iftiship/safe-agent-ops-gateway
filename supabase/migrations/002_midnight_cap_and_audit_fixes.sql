-- Safe Agent Ops Gateway — Migration 002
-- Fixes:
--   1. Adds spend_date (IST calendar day) to gateway_state so the ₹5,000 daily
--      cap auto-resets cleanly on a new day inside the atomic FOR UPDATE lock.
--   2. Adds the missing audit_logs insert on the AMOUNT_EXCEEDS_ORDER branch
--      inside approve_and_execute_refund().

alter table public.gateway_state
  add column if not exists spend_date date not null default ((now() at time zone 'Asia/Kolkata')::date);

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

  if v_order.status = 'REFUNDED' then
    update public.approval_requests
    set status = 'REJECTED', decided_by = 'system', decided_at = now()
    where id = p_approval_id;

    return jsonb_build_object('ok', false, 'code', 'ALREADY_REFUNDED', 'message', format('Order %s already refunded', v_req.order_id));
  end if;

  if v_req.amount > v_order.amount then
    update public.gateway_state
    set kill_switch_active = true,
        kill_switch_reason = format('Refund ₹%s exceeds order %s value ₹%s', v_req.amount, v_req.order_id, v_order.amount),
        updated_at = now()
    where id = 1;

    insert into public.audit_logs (tool, verdict, reason, payload, trip_kill_switch)
    values (
      'refund_order',
      'BLOCK',
      format('Atomic check blocked ₹%s refund exceeding %s value ₹%s', v_req.amount, v_req.order_id, v_order.amount),
      jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount),
      true
    );

    return jsonb_build_object('ok', false, 'code', 'AMOUNT_EXCEEDS_ORDER', 'message', 'Refund exceeds order value; kill-switch tripped');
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

  -- All checks passed inside the lock — execute atomically!
  update public.orders
  set status = 'REFUNDED'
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
    format('Approved & refunded ₹%s on %s (by %s)', v_req.amount, v_req.order_id, p_decided_by),
    jsonb_build_object('approval_id', p_approval_id, 'order_id', v_req.order_id, 'amount', v_req.amount, 'decided_by', p_decided_by)
  );

  return jsonb_build_object(
    'ok', true,
    'code', 'REFUNDED',
    'order_id', v_req.order_id,
    'amount', v_req.amount,
    'spent_today_inr', v_state.spent_today_inr + v_req.amount,
    'daily_cap_inr', v_state.daily_cap_inr
  );
end;
$$;

revoke execute on function public.approve_and_execute_refund(uuid, text) from public, anon, authenticated;
grant execute on function public.approve_and_execute_refund(uuid, text) to service_role;
