-- deploylens init: quota, scan log and report cache.
--
-- Tables live in the private schema `scan`, which the Data API does not serve. They have row level
-- security on and no policies, and no role but the owner can touch them. The only way in is the
-- three SECURITY DEFINER functions in `public` below, executable by service_role (a SigV4-signed
-- server call) alone: anon and authenticated are refused.

create schema if not exists scan;

-- One row per (hashed IP, UTC day). ip_key is an HMAC, never an address.
create table scan.quota_day (
  ip_key   text   not null check (length(ip_key) between 16 and 128),
  day      date   not null,
  scans    int    not null default 0 check (scans >= 0),
  requests int    not null default 0 check (requests >= 0),
  primary key (ip_key, day)
);
create index quota_day_day_idx on scan.quota_day (day);

-- Scans the whole service ran per UTC day.
create table scan.global_day (
  day   date primary key,
  scans int  not null default 0 check (scans >= 0)
);

-- One row per scan that was allowed to start. Hostname only: never a URL path, query or address.
create table scan.scan_request (
  id          uuid        primary key default gen_random_uuid(),
  created_at  timestamptz not null default now(),
  host        text        not null check (length(host) between 1 and 255 and host !~ '[/?#@[:space:]]'),
  mode        text        not null check (mode in ('quick', 'deep')),
  ip_key      text        not null,
  status      int,                       -- null until scan_finish runs
  code        text,
  duration_ms int,
  cpu_ms      int,
  score       int,
  ai_score    int
);
create index scan_request_created_idx on scan.scan_request (created_at);

-- The newest report per (host, mode). Only root-page https scans are cached by the app.
create table scan.scan_cache (
  host       text        not null check (length(host) between 1 and 255 and host !~ '[/?#@[:space:]]'),
  mode       text        not null check (mode in ('quick', 'deep')),
  report     jsonb       not null,
  created_at timestamptz not null default now(),
  primary key (host, mode)
);
create index scan_cache_created_idx on scan.scan_cache (created_at);

alter table scan.quota_day    enable row level security;
alter table scan.global_day   enable row level security;
alter table scan.scan_request enable row level security;
alter table scan.scan_cache   enable row level security;

revoke all on scan.quota_day, scan.global_day, scan.scan_request, scan.scan_cache
  from public, anon, authenticated;
revoke all on schema scan from public, anon, authenticated;

-- ---------------------------------------------------------------------------------------------
-- scan_maintenance(): purge old rows. Returns the number of rows removed per table.
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := (now() at time zone 'utc')::date;
  v_quota int;
  v_global int;
  v_requests int;
  v_cache int;
begin
  delete from scan.quota_day where day < v_today - 1;
  get diagnostics v_quota = row_count;
  delete from scan.global_day where day < v_today - 7;
  get diagnostics v_global = row_count;
  delete from scan.scan_request where created_at < now() - interval '14 days';
  get diagnostics v_requests = row_count;
  -- Cache rows are served only inside their TTL (at most a day); keep them 2 days for inspection.
  delete from scan.scan_cache where created_at < now() - interval '2 days';
  get diagnostics v_cache = row_count;
  return jsonb_build_object(
    'quota_day', v_quota, 'global_day', v_global, 'scan_request', v_requests, 'scan_cache', v_cache
  );
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_begin(): decide whether a scan may start. One transaction, so the row lock taken by the
-- quota_day upsert serializes requests from one key.
--
--   1. upsert quota_day, requests + 1 (row lock)
--   2. request ceiling                      -> 'request_ceiling'
--   3. fresh cache hit                      -> 'cache_hit' (+ report); spends NO scan
--   4. scans < daily limit                  -> 'daily_limit'
--   5. global cap (update ... where scans < cap) -> 'global_cap'
--   6. scans + 1, insert scan_request       -> 'allowed' (+ scan_id)
--
-- A cache hit DOES count toward the request ceiling (step 1 runs first): the ceiling protects the
-- service from one key hammering it, whatever the answer. It does not spend a scan.
-- The requests+1 write survives every outcome, including refusals (the function returns normally).
-- p_cache_ttl_sec <= 0 skips the cache lookup.
-- About 2% of calls also run scan_maintenance().
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_begin(
  p_ip_key        text,
  p_host          text,
  p_mode          text,
  p_daily_limit   int,
  p_req_ceiling   int,
  p_global_cap    int,
  p_cache_ttl_sec int
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now    timestamptz := now();
  v_day    date := (v_now at time zone 'utc')::date;
  v_retry  int := greatest(1, ceil(extract(epoch from
               (((v_now at time zone 'utc')::date + 1)::timestamp - (v_now at time zone 'utc'))))::int);
  v_requests int;
  v_scans    int;
  v_report   jsonb;
  v_id       uuid;
begin
  if p_ip_key is null or length(p_ip_key) < 16 then
    raise exception 'ip_key required' using errcode = '22023';
  end if;

  if random() < 0.02 then
    perform public.scan_maintenance();
  end if;

  -- 1. count the request under a row lock
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_ip_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.requests, q.scans into v_requests, v_scans;

  -- 2. request ceiling
  if v_requests > p_req_ceiling then
    return jsonb_build_object('decision', 'request_ceiling', 'retry_after', v_retry);
  end if;

  -- 3. fresh cache hit: no scan spent
  if p_cache_ttl_sec > 0 then
    select c.report into v_report
      from scan.scan_cache c
     where c.host = p_host and c.mode = p_mode
       and c.created_at > v_now - make_interval(secs => p_cache_ttl_sec);
    if found then
      return jsonb_build_object('decision', 'cache_hit', 'report', v_report, 'retry_after', 0);
    end if;
  end if;

  -- 4. per-key daily scans
  if v_scans >= p_daily_limit then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 5. global cap
  insert into scan.global_day (day, scans) values (v_day, 0) on conflict (day) do nothing;
  update scan.global_day g set scans = g.scans + 1 where g.day = v_day and g.scans < p_global_cap;
  if not found then
    return jsonb_build_object('decision', 'global_cap', 'retry_after', v_retry);
  end if;

  -- 6. spend the scan and log it
  update scan.quota_day q set scans = q.scans + 1 where q.ip_key = p_ip_key and q.day = v_day;
  insert into scan.scan_request (host, mode, ip_key) values (p_host, p_mode, p_ip_key)
  returning id into v_id;

  return jsonb_build_object('decision', 'allowed', 'scan_id', v_id, 'retry_after', 0);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_finish(): record the outcome. refund = true gives back the scan of a target rejected before
-- any request was sent to it. Idempotent: only the first call for an id does anything.
-- A successful scan (status 200) with a report refreshes the cache.
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_finish(
  p_id          uuid,
  p_status      int,
  p_code        text,
  p_duration_ms int,
  p_cpu_ms      int,
  p_score       int,
  p_ai_score    int,
  p_refund      boolean,
  p_report      jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  r scan.scan_request%rowtype;
  v_day date;
begin
  update scan.scan_request s
     set status = p_status, code = left(p_code, 64), duration_ms = p_duration_ms, cpu_ms = p_cpu_ms,
         score = p_score, ai_score = p_ai_score
   where s.id = p_id and s.status is null
  returning s.* into r;
  if not found then
    return jsonb_build_object('ok', false, 'reason', 'unknown_or_finished');
  end if;

  if p_refund then
    v_day := (r.created_at at time zone 'utc')::date;
    update scan.quota_day q set scans = q.scans - 1
     where q.ip_key = r.ip_key and q.day = v_day and q.scans > 0;
    update scan.global_day g set scans = g.scans - 1 where g.day = v_day and g.scans > 0;
  elsif p_status = 200 and p_report is not null then
    insert into scan.scan_cache as c (host, mode, report, created_at)
    values (r.host, r.mode, p_report, now())
    on conflict (host, mode) do update set report = excluded.report, created_at = excluded.created_at;
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- Only service_role (a SigV4-signed server call) may call these.
revoke all on function public.scan_maintenance() from public, anon, authenticated;
revoke all on function public.scan_begin(text, text, text, int, int, int, int) from public, anon, authenticated;
revoke all on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  from public, anon, authenticated;
grant execute on function public.scan_maintenance() to service_role;
grant execute on function public.scan_begin(text, text, text, int, int, int, int) to service_role;
grant execute on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  to service_role;
