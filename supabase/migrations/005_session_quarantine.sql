-- Fusebox (formerly AgentGuard) — Migration 005
-- Adds per-session circuit breaker quarantine ("flip one room's breaker, keep the house running"):
--   - public.quarantined_sessions tracks isolated bad users/sessions (with optional TTL)
--   - Named sessions breaching write limits (or severe policy attacks) quarantine ONLY that session
--   - Global Main Switch (gateway_state.kill_switch_active) is reserved for anonymous bursts,
--     rotating/spoofed global write floods, daily cap breaches, and manual operator freeze.

create table if not exists public.quarantined_sessions (
  bucket text primary key,
  reason text not null,
  quarantined_at timestamptz not null default now(),
  expires_at timestamptz
);

create index if not exists idx_quarantined_sessions_expires_at
  on public.quarantined_sessions (expires_at);

alter table public.quarantined_sessions enable row level security;

drop policy if exists "Dashboard can read quarantined_sessions" on public.quarantined_sessions;
create policy "Dashboard can read quarantined_sessions"
  on public.quarantined_sessions for select
  to anon, authenticated
  using (true);

-- Enable Realtime push for quarantined sessions (idempotent)
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'quarantined_sessions'
  ) then
    alter publication supabase_realtime add table public.quarantined_sessions;
  end if;
end;
$$;

-- Helper RPC to quarantine a single session atomically (service_role only)
create or replace function public.quarantine_session(
  p_bucket text,
  p_reason text,
  p_ttl_seconds integer default null
)
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_bucket text := coalesce(nullif(left(btrim(p_bucket), 64), ''), 'default');
  v_now timestamptz := clock_timestamp();
  v_expires timestamptz := case
    when p_ttl_seconds is null then null
    else v_now + make_interval(secs => greatest(1, p_ttl_seconds))
  end;
begin
  insert into public.quarantined_sessions (bucket, reason, quarantined_at, expires_at)
  values (v_bucket, p_reason, v_now, v_expires)
  on conflict (bucket) do update
    set reason = excluded.reason,
        quarantined_at = excluded.quarantined_at,
        expires_at = excluded.expires_at;

  return jsonb_build_object(
    'ok', true,
    'bucket', v_bucket,
    'expires_at', v_expires
  );
end;
$$;

revoke execute on function public.quarantine_session(text, text, integer) from public, anon, authenticated;
grant execute on function public.quarantine_session(text, text, integer) to service_role;

-- Update sliding-window rate limiter to flip per-session breaker on named sessions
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
  v_q public.quarantined_sessions%rowtype;
  v_bucket_count integer;
  v_global_write_count integer;
  v_reason text;
begin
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
      'session_quarantined', false,
      'reason', 'Gateway state missing',
      'count', 0
    );
  end if;

  -- 1. Global Main Switch freezes EVERYTHING (emergency only)
  if v_state.kill_switch_active then
    return jsonb_build_object(
      'allowed', false,
      'code', 'KILL_SWITCH_ACTIVE',
      'trip_kill_switch', false,
      'session_quarantined', false,
      'reason', format('Main switch is active: %s', coalesce(v_state.kill_switch_reason, 'manual freeze')),
      'count', 0
    );
  end if;

  -- 2. Per-session breaker check (bad user stays locked out while everyone else runs!)
  select * into v_q
  from public.quarantined_sessions
  where bucket = v_bucket;

  if found then
    if v_q.expires_at is not null and v_q.expires_at <= v_now then
      delete from public.quarantined_sessions where bucket = v_bucket;
    else
      return jsonb_build_object(
        'allowed', false,
        'code', 'SESSION_QUARANTINED',
        'trip_kill_switch', false,
        'session_quarantined', true,
        'bucket', v_bucket,
        'reason', format('Session %s quarantined: %s', v_bucket, v_q.reason),
        'count', 0
      );
    end if;
  end if;

  -- Prune expired events ONLY for this bucket/class (plus stale global rows >60s)
  delete from public.rate_limit_events
  where (bucket = v_bucket and is_write = p_is_write and created_at < v_cutoff)
     or (created_at < v_prune_global_cutoff);

  select count(*)::integer into v_bucket_count
  from public.rate_limit_events
  where bucket = v_bucket
    and is_write = p_is_write
    and created_at >= v_cutoff;

  if v_bucket_count >= p_max_calls then
    if p_is_write then
      if v_bucket <> 'default' then
        -- Named session: flip ONLY this session's breaker (15-min auto-cooloff)
        v_reason := format(
          'Write loop detected: more than %s write calls in %ss',
          p_max_calls,
          greatest(1, p_window_ms / 1000)
        );

        insert into public.quarantined_sessions (bucket, reason, quarantined_at, expires_at)
        values (v_bucket, v_reason, v_now, v_now + interval '15 minutes')
        on conflict (bucket) do update
          set reason = excluded.reason,
              quarantined_at = excluded.quarantined_at,
              expires_at = excluded.expires_at;

        return jsonb_build_object(
          'allowed', false,
          'code', 'SESSION_QUARANTINED',
          'trip_kill_switch', false,
          'session_quarantined', true,
          'bucket', v_bucket,
          'reason', format('Session %s quarantined: %s', v_bucket, v_reason),
          'count', v_bucket_count + 1
        );
      else
        -- Anonymous/default bucket: fail closed with the Main Switch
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
          'session_quarantined', false,
          'reason', v_reason,
          'count', v_bucket_count + 1
        );
      end if;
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
        'session_quarantined', false,
        'reason', v_reason,
        'count', v_bucket_count + 1
      );
    end if;
  end if;

  -- Anti-spoof global backstop for write/mutating calls across all buckets (Main Switch!)
  if p_is_write then
    select count(*)::integer into v_global_write_count
    from public.rate_limit_events
    where is_write = true
      and created_at >= v_cutoff;

    if v_global_write_count >= p_global_max_writes then
      v_reason := format(
        'Global write flood detected: more than %s write calls in %ss across all buckets',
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
        'session_quarantined', false,
        'reason', v_reason,
        'count', v_global_write_count + 1
      );
    end if;
  end if;

  insert into public.rate_limit_events (bucket, is_write, created_at)
  values (v_bucket, p_is_write, v_now);

  return jsonb_build_object(
    'allowed', true,
    'code', 'OK',
    'trip_kill_switch', false,
    'session_quarantined', false,
    'count', v_bucket_count + 1
  );
end;
$$;

revoke execute on function public.check_and_record_rate_limit(text, boolean, integer, integer, integer) from public, anon, authenticated;
grant execute on function public.check_and_record_rate_limit(text, boolean, integer, integer, integer) to service_role;
