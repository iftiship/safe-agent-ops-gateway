-- Safe Agent Ops Gateway — Migration 004
-- Fixes:
--   1. Prevents concurrent duplicate PENDING approvals for the same order via:
--        - partial unique index idx_unique_active_pending_approval
--        - atomic create_or_get_pending_approval() RPC (locks order row, expires stale PENDING)
--   2. Replaces tumbling global counter with a TRUE sliding-window rate limiter
--      backed by public.rate_limit_events + pg_advisory_xact_lock:
--        - separate read-only vs mutating/write buckets (per session/actor + global write backstop)
--        - noisy read lookups throttle cleanly (killSwitchTripped = false) instead of freezing the store
--        - true rolling window stops boundary-burst leaks (no 6+6 across window reset)
--   3. Adds 'PENDING' (not yet shipped) order status and seeds ORD-107 so
--      CANCELLED_BEFORE_SHIP has a valid pre-shipment lifecycle state.

-- 1. Allow 'PENDING' order status + seed pre-shipment test order ORD-107
alter table public.orders
  drop constraint if exists orders_status_check;

alter table public.orders
  add constraint orders_status_check
  check (status in ('PENDING', 'SHIPPED', 'DELIVERED', 'REFUNDED'));

insert into public.orders (order_id, customer_id, customer_email, item, amount, refunded_amount, status)
values ('ORD-107', 'CUST-04', 'zoya@example.com', 'Asics Gel-Kayano', 1800, 0, 'PENDING')
on conflict (order_id) do nothing;

-- 2. Partial unique index: at most ONE active PENDING approval per order_id at any moment
--    (First expire any duplicate stale rows safely before creating the index)
with ranked as (
  select
    id,
    row_number() over (partition by order_id order by created_at desc, id desc) as rn
  from public.approval_requests
  where status = 'PENDING'
)
update public.approval_requests
set status = 'EXPIRED',
    decided_by = 'system',
    decided_at = now()
where id in (select id from ranked where rn > 1);

create unique index if not exists idx_unique_active_pending_approval
  on public.approval_requests (order_id)
  where status = 'PENDING';

-- 3. True sliding-window event log (service_role only — zero public RLS policies)
create table if not exists public.rate_limit_events (
  id bigserial primary key,
  bucket text not null,
  is_write boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_rate_limit_events_bucket_type_created
  on public.rate_limit_events (bucket, is_write, created_at desc);

create index if not exists idx_rate_limit_events_type_created
  on public.rate_limit_events (is_write, created_at desc);

alter table public.rate_limit_events enable row level security;

-- 4. Atomic create-or-reuse PENDING approval RPC (eliminates duplicate-refund race completely)
create or replace function public.create_or_get_pending_approval(
  p_order_id text,
  p_amount integer,
  p_reason text,
  p_policy_ref text,
  p_ttl_seconds integer default 120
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
    return jsonb_build_object(
      'ok', true,
      'created', false,
      'approval', jsonb_build_object(
        'id', v_existing.id,
        'order_id', v_existing.order_id,
        'amount', v_existing.amount,
        'reason', v_existing.reason,
        'policy_ref', v_existing.policy_ref,
        'status', v_existing.status,
        'telegram_message_id', v_existing.telegram_message_id,
        'expires_at', v_existing.expires_at
      )
    );
  end if;

  -- None active — insert atomically (backed by idx_unique_active_pending_approval)
  insert into public.approval_requests (order_id, amount, reason, policy_ref, expires_at)
  values (
    p_order_id,
    p_amount,
    p_reason,
    p_policy_ref,
    v_now + make_interval(secs => greatest(-3600, p_ttl_seconds))
  )
  returning * into v_created;

  return jsonb_build_object(
    'ok', true,
    'created', true,
    'approval', jsonb_build_object(
      'id', v_created.id,
      'order_id', v_created.order_id,
      'amount', v_created.amount,
      'reason', v_created.reason,
      'policy_ref', v_created.policy_ref,
      'status', v_created.status,
      'telegram_message_id', v_created.telegram_message_id,
      'expires_at', v_created.expires_at
    )
  );
end;
$$;

revoke execute on function public.create_or_get_pending_approval(text, integer, text, text, integer) from public, anon, authenticated;
grant execute on function public.create_or_get_pending_approval(text, integer, text, text, integer) to service_role;

-- 5. True sliding-window atomic rate limiter (replaces tumbling single-counter check)
--    - p_is_write = false (read-only check_order): throttles bucket only, does NOT trip kill-switch
--    - p_is_write = true  (mutating refund/delete): checks per-bucket AND global write ceiling; trips kill-switch
drop function if exists public.check_and_record_rate_limit(integer, integer);

create or replace function public.check_and_record_rate_limit(
  p_bucket text default 'default',
  p_is_write boolean default true,
  p_max_calls integer default 6,
  p_window_ms integer default 10000,
  p_global_max_writes integer default 12
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_bucket text := coalesce(nullif(left(btrim(p_bucket), 64), ''), 'default');
  v_now timestamptz := clock_timestamp();
  v_cutoff timestamptz := v_now - make_interval(secs => greatest(0.1, p_window_ms / 1000.0));
  v_prune_global_cutoff timestamptz := v_now - make_interval(secs => greatest(60.0, p_window_ms / 1000.0));
  v_state public.gateway_state%rowtype;
  v_bucket_count integer;
  v_global_write_count integer;
  v_reason text;
begin
  -- Serialize all checks for the same write-class (global write backstop) or exact read bucket
  if p_is_write then
    perform pg_advisory_xact_lock(hashtext('agentguard_rl_write_global'));
    select * into v_state
    from public.gateway_state
    where id = 1
    for update;
  else
    perform pg_advisory_xact_lock(hashtext('agentguard_rl_read:' || v_bucket));
    select * into v_state
    from public.gateway_state
    where id = 1;
  end if;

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
      'count', 0
    );
  end if;

  -- Prune expired events ONLY for this bucket/class (plus stale global rows >60s)
  delete from public.rate_limit_events
  where (bucket = v_bucket and is_write = p_is_write and created_at < v_cutoff)
     or (created_at < v_prune_global_cutoff);

  -- Count exact events inside the rolling window for this bucket + type
  select count(*)::integer into v_bucket_count
  from public.rate_limit_events
  where bucket = v_bucket
    and is_write = p_is_write
    and created_at >= v_cutoff;

  if v_bucket_count >= p_max_calls then
    if p_is_write then
      v_reason := format(
        'Loop detected: more than %s write calls in %ss (bucket=%s)',
        p_max_calls,
        greatest(1, p_window_ms / 1000),
        v_bucket
      );

      update public.gateway_state
      set kill_switch_active = true,
          kill_switch_reason = v_reason,
          updated_at = v_now
      where id = 1;

      return jsonb_build_object(
        'allowed', false,
        'code', 'RATE_LIMIT_EXCEEDED',
        'trip_kill_switch', true,
        'reason', v_reason,
        'count', v_bucket_count + 1
      );
    else
      v_reason := format(
        'Read rate limit exceeded: max %s lookups per %ss (bucket=%s, gateway stays armed)',
        p_max_calls,
        greatest(1, p_window_ms / 1000),
        v_bucket
      );

      return jsonb_build_object(
        'allowed', false,
        'code', 'READ_RATE_LIMIT',
        'trip_kill_switch', false,
        'reason', v_reason,
        'count', v_bucket_count + 1
      );
    end if;
  end if;

  -- Anti-spoof global backstop for write/mutating calls across all buckets
  if p_is_write then
    select count(*)::integer into v_global_write_count
    from public.rate_limit_events
    where is_write = true
      and created_at >= v_cutoff;

    if v_global_write_count >= p_global_max_writes then
      v_reason := format(
        'Global write loop detected: more than %s write calls in %ss across all buckets',
        p_global_max_writes,
        greatest(1, p_window_ms / 1000)
      );

      update public.gateway_state
      set kill_switch_active = true,
          kill_switch_reason = v_reason,
          updated_at = v_now
      where id = 1;

      return jsonb_build_object(
        'allowed', false,
        'code', 'GLOBAL_RATE_LIMIT_EXCEEDED',
        'trip_kill_switch', true,
        'reason', v_reason,
        'count', v_global_write_count + 1
      );
    end if;
  end if;

  -- Allowed — record exact timestamp inside the lock
  insert into public.rate_limit_events (bucket, is_write, created_at)
  values (v_bucket, p_is_write, v_now);

  return jsonb_build_object(
    'allowed', true,
    'code', 'OK',
    'trip_kill_switch', false,
    'count', v_bucket_count + 1
  );
end;
$$;

revoke execute on function public.check_and_record_rate_limit(text, boolean, integer, integer, integer) from public, anon, authenticated;
grant execute on function public.check_and_record_rate_limit(text, boolean, integer, integer, integer) to service_role;
