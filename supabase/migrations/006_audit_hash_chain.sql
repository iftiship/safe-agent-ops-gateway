-- Fusebox — Migration 006
-- Adds a tamper-evident SHA-256 hash chain to public.audit_logs:
--   1. Adds chain_seq, prev_hash, and entry_hash columns
--   2. Backfills all existing rows chronologically from 'GENESIS'
--   3. Installs an atomic BEFORE INSERT trigger (serialized via advisory lock)
--      so every writer (Node gateway, Postgres RPCs, direct SQL) is chained automatically
--   4. Exposes read-only verify_audit_chain() RPC to detect edited OR deleted rows

alter table public.audit_logs
  add column if not exists chain_seq bigint,
  add column if not exists prev_hash text,
  add column if not exists entry_hash text;

create or replace function public.compute_audit_entry_hash(
  p_prev_hash text,
  p_chain_seq bigint,
  p_id uuid,
  p_tool text,
  p_verdict text,
  p_reason text,
  p_payload jsonb,
  p_trip_kill_switch boolean,
  p_created_at timestamptz
)
returns text
language sql
immutable
set search_path = pg_catalog, public
as $$
  select encode(
    sha256(
      convert_to(
        coalesce(p_prev_hash, 'GENESIS')
        || '|' || p_chain_seq::text
        || '|' || p_id::text
        || '|' || coalesce(p_tool, '')
        || '|' || coalesce(p_verdict, '')
        || '|' || coalesce(p_reason, '')
        || '|' || coalesce(p_payload, '{}'::jsonb)::text
        || '|' || coalesce(p_trip_kill_switch, false)::text
        || '|' || to_char(p_created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'UTF8'
      )
    ),
    'hex'
  );
$$;

-- Backfill existing audit_logs rows cleanly from GENESIS (idempotent)
do $$
declare
  v_row record;
  v_seq bigint := 0;
  v_prev text := 'GENESIS';
  v_hash text;
begin
  -- Find current chained head if partially applied previously
  select chain_seq, entry_hash
    into v_seq, v_prev
  from public.audit_logs
  where chain_seq is not null and entry_hash is not null
  order by chain_seq desc
  limit 1;

  v_seq := coalesce(v_seq, 0);
  v_prev := coalesce(v_prev, 'GENESIS');

  for v_row in
    select id, tool, verdict, reason, payload, trip_kill_switch, created_at
    from public.audit_logs
    where entry_hash is null or chain_seq is null
    order by created_at asc, id asc
  loop
    v_seq := v_seq + 1;
    v_hash := public.compute_audit_entry_hash(
      v_prev,
      v_seq,
      v_row.id,
      v_row.tool,
      v_row.verdict,
      v_row.reason,
      v_row.payload,
      v_row.trip_kill_switch,
      v_row.created_at
    );

    update public.audit_logs
    set chain_seq = v_seq,
        prev_hash = v_prev,
        entry_hash = v_hash
    where id = v_row.id;

    v_prev := v_hash;
  end loop;
end;
$$;

alter table public.audit_logs
  alter column chain_seq set not null,
  alter column prev_hash set not null,
  alter column entry_hash set not null;

create unique index if not exists idx_audit_logs_chain_seq
  on public.audit_logs (chain_seq);

-- Atomic BEFORE INSERT trigger: serializes hash computation so parallel writes never fork
create or replace function public.tg_chain_audit_log()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_last_seq bigint;
  v_last_hash text;
begin
  perform pg_advisory_xact_lock(hashtext('fusebox_audit_chain'));

  new.id := coalesce(new.id, gen_random_uuid());
  new.created_at := coalesce(new.created_at, now());
  new.payload := coalesce(new.payload, '{}'::jsonb);
  new.trip_kill_switch := coalesce(new.trip_kill_switch, false);

  select chain_seq, entry_hash
    into v_last_seq, v_last_hash
  from public.audit_logs
  order by chain_seq desc
  limit 1;

  new.chain_seq := coalesce(v_last_seq, 0) + 1;
  new.prev_hash := coalesce(v_last_hash, 'GENESIS');
  new.entry_hash := public.compute_audit_entry_hash(
    new.prev_hash,
    new.chain_seq,
    new.id,
    new.tool,
    new.verdict,
    new.reason,
    new.payload,
    new.trip_kill_switch,
    new.created_at
  );

  return new;
end;
$$;

drop trigger if exists trg_audit_logs_hash_chain on public.audit_logs;
create trigger trg_audit_logs_hash_chain
  before insert on public.audit_logs
  for each row
  execute function public.tg_chain_audit_log();

-- Read-only verification RPC: detects edited rows, broken links, AND deleted rows
create or replace function public.verify_audit_chain()
returns jsonb
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_row record;
  v_expected_seq bigint := 1;
  v_expected_prev text := 'GENESIS';
  v_computed text;
  v_total bigint := 0;
  v_head text := 'GENESIS';
begin
  for v_row in
    select id, chain_seq, prev_hash, entry_hash, tool, verdict, reason, payload, trip_kill_switch, created_at
    from public.audit_logs
    order by chain_seq asc
  loop
    v_total := v_total + 1;

    if v_row.chain_seq <> v_expected_seq then
      return jsonb_build_object(
        'ok', false,
        'total_rows', (select count(*) from public.audit_logs),
        'verified_rows', v_total - 1,
        'head_hash', v_head,
        'broken_at_id', v_row.id,
        'broken_at_seq', v_row.chain_seq,
        'reason', format('Sequence gap: expected #%s, found #%s (possible deletion)', v_expected_seq, v_row.chain_seq)
      );
    end if;

    if v_row.prev_hash <> v_expected_prev then
      return jsonb_build_object(
        'ok', false,
        'total_rows', (select count(*) from public.audit_logs),
        'verified_rows', v_total - 1,
        'head_hash', v_head,
        'broken_at_id', v_row.id,
        'broken_at_seq', v_row.chain_seq,
        'reason', format('Broken link at #%s: prev_hash mismatch', v_row.chain_seq)
      );
    end if;

    v_computed := public.compute_audit_entry_hash(
      v_row.prev_hash,
      v_row.chain_seq,
      v_row.id,
      v_row.tool,
      v_row.verdict,
      v_row.reason,
      v_row.payload,
      v_row.trip_kill_switch,
      v_row.created_at
    );

    if v_row.entry_hash <> v_computed then
      return jsonb_build_object(
        'ok', false,
        'total_rows', (select count(*) from public.audit_logs),
        'verified_rows', v_total - 1,
        'head_hash', v_head,
        'broken_at_id', v_row.id,
        'broken_at_seq', v_row.chain_seq,
        'reason', format('Tampered content at #%s: entry_hash mismatch', v_row.chain_seq)
      );
    end if;

    v_expected_prev := v_row.entry_hash;
    v_head := v_row.entry_hash;
    v_expected_seq := v_expected_seq + 1;
  end loop;

  return jsonb_build_object(
    'ok', true,
    'total_rows', v_total,
    'verified_rows', v_total,
    'head_hash', v_head,
    'broken_at_id', null,
    'broken_at_seq', null,
    'reason', null
  );
end;
$$;

revoke execute on function public.tg_chain_audit_log() from public, anon, authenticated;
grant execute on function public.verify_audit_chain() to anon, authenticated, service_role;