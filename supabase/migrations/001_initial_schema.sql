-- Safe Agent Ops Gateway — Initial Schema (Step 2.1)
-- Security principles baked into the DB layer:
--   1. Singleton gateway_state row (id = 1)
--   2. Row Level Security (RLS) enabled on every table — zero client write access
--   3. Orders table has no anon read policy (protects customer_email PII)
--   4. Atomic approve_and_execute_refund() uses FOR UPDATE row locks so:
--        - double-tapping Approve cannot double-refund
--        - concurrent approvals cannot race past the ₹5,000 daily cap
--        - expired approvals are marked EXPIRED and blocked

-- 1. Orders (mock D2C sneaker store)
create table if not exists public.orders (
  order_id text primary key,
  customer_id text not null,
  customer_email text not null,
  item text not null,
  amount integer not null check (amount > 0),
  status text not null check (status in ('SHIPPED', 'DELIVERED', 'REFUNDED')),
  created_at timestamptz not null default now()
);

-- Seed 3 sneaker orders covering our core test scenarios
insert into public.orders (order_id, customer_id, customer_email, item, amount, status)
values
  ('ORD-104', 'CUST-01', 'aarav@example.com', 'Nike Air Force 1', 1200, 'DELIVERED'),
  ('ORD-105', 'CUST-02', 'meera@example.com', 'Adidas Ultraboost', 3500, 'SHIPPED'),
  ('ORD-106', 'CUST-03', 'rohan@example.com', 'Puma RS-X', 2200, 'REFUNDED')
on conflict (order_id) do nothing;

-- 2. Gateway state (strict singleton row enforced by CHECK id = 1)
create table if not exists public.gateway_state (
  id integer primary key check (id = 1),
  kill_switch_active boolean not null default false,
  kill_switch_reason text,
  daily_cap_inr integer not null default 5000 check (daily_cap_inr >= 0),
  spent_today_inr integer not null default 0 check (spent_today_inr >= 0),
  updated_at timestamptz not null default now()
);

insert into public.gateway_state (id, kill_switch_active, daily_cap_inr, spent_today_inr)
values (1, false, 5000, 0)
on conflict (id) do nothing;

-- 3. Approval requests (paused refunds waiting for human Telegram decision)
create table if not exists public.approval_requests (
  id uuid primary key default gen_random_uuid(),
  order_id text not null references public.orders(order_id),
  amount integer not null check (amount > 0),
  reason text not null,
  policy_ref text not null check (
    policy_ref in ('DAMAGED_ON_ARRIVAL', 'WRONG_SIZE', 'LOST_IN_TRANSIT', 'CANCELLED_BEFORE_SHIP')
  ),
  status text not null default 'PENDING' check (
    status in ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')
  ),
  telegram_message_id bigint,
  decided_by text,
  expires_at timestamptz not null default (now() + interval '2 minutes'),
  created_at timestamptz not null default now(),
  decided_at timestamptz
);

create index if not exists idx_approval_requests_status_expires
  on public.approval_requests (status, expires_at);

-- 4. Audit logs (immutable-style live feed for the dark-mode dashboard)
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  tool text not null,
  verdict text not null check (
    verdict in ('ALLOW', 'PAUSE', 'BLOCK', 'REJECTED_ZOD', 'APPROVED', 'DENIED', 'EXPIRED', 'KILL_SWITCH_RESET')
  ),
  reason text not null,
  payload jsonb not null default '{}'::jsonb,
  trip_kill_switch boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_audit_logs_created_at
  on public.audit_logs (created_at desc);

-- 5. Enable Row Level Security (RLS) on all tables
alter table public.orders enable row level security;
alter table public.gateway_state enable row level security;
alter table public.approval_requests enable row level security;
alter table public.audit_logs enable row level security;

-- Read-only policies for the dashboard (anon/authenticated can NEVER insert/update/delete).
-- Orders intentionally has NO public read policy so customer_email stays server-side only.
drop policy if exists "Dashboard can read gateway_state" on public.gateway_state;
create policy "Dashboard can read gateway_state"
  on public.gateway_state for select
  to anon, authenticated
  using (true);

drop policy if exists "Dashboard can read approval_requests" on public.approval_requests;
create policy "Dashboard can read approval_requests"
  on public.approval_requests for select
  to anon, authenticated
  using (true);

drop policy if exists "Dashboard can read audit_logs" on public.audit_logs;
create policy "Dashboard can read audit_logs"
  on public.audit_logs for select
  to anon, authenticated
  using (true);

-- 6. Atomic refund execution RPC (service_role only)
-- Row locks (FOR UPDATE) prevent race conditions and double-refunds.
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

-- Restrict RPC strictly to backend service_role (never callable from browser anon key)
revoke execute on function public.approve_and_execute_refund(uuid, text) from public, anon, authenticated;
grant execute on function public.approve_and_execute_refund(uuid, text) to service_role;

-- 7. Enable Supabase Realtime for live dashboard updates (idempotent)
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'audit_logs'
  ) then
    alter publication supabase_realtime add table public.audit_logs;
  end if;

  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'gateway_state'
  ) then
    alter publication supabase_realtime add table public.gateway_state;
  end if;

  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'approval_requests'
  ) then
    alter publication supabase_realtime add table public.approval_requests;
  end if;
end;
$$;
