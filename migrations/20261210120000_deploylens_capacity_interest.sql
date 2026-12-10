-- deploylens capacity + interest, on top of the earlier migrations (which stay as they were applied):
--   * scan.target_day: live (non-cached) scans per target per UTC day, for the per-target daily cap.
--     The key is the normalized host, as the report cache already stores it (host or host:http).
--   * scan_begin gets four trailing parameters with defaults, so existing callers keep working:
--       p_target_cap      live scans one target may have per UTC day (clamped 1..100000; 0 = no cap)
--       p_target_exempt   true for the pre-warmed example targets: never counted, never capped
--       p_popular_ttl_sec cache lifetime for a popular target (see below; 0 = off)
--       p_stale_max_sec   how old a report may be and still be served when the target cap is hit
--     New decision 'target_cap' (+ report and cached_at when a stored report is still inside
--     p_stale_max_sec). Nothing is spent for the requester on it: no scan, no network scan.
--   * popular target: when a target was live-scanned at least 3 times in the last hour, its cached
--     report is served for p_popular_ttl_sec instead of p_cache_ttl_sec.
--   * scan.interest_day: an anonymous daily count of "I would use a team tier" clicks. Nothing but
--     the day and the count. One click per client per day is enforced with a flag on the existing
--     quota_day row (the HMAC key that table already holds); no new personal data is stored.
--   * scan_finish / scan_maintenance are replaced: a refund also gives the target slot back, and
--     the purge also removes old target_day and interest_day rows.

-- ---------------------------------------------------------------------------------------------
-- Tables (private schema, RLS on, no policies, no grants)
-- ---------------------------------------------------------------------------------------------
create table scan.target_day (
  target_key text not null check (length(target_key) between 1 and 255 and target_key !~ '[/?#@[:space:]]'),
  day        date not null,
  scans      int  not null default 0 check (scans >= 0),
  primary key (target_key, day)
);
create index target_day_day_idx on scan.target_day (day);

create table scan.interest_day (
  day    date primary key,
  clicks int  not null default 0 check (clicks >= 0)
);

alter table scan.quota_day add column interest boolean not null default false;

-- Popular-target lookups: scans of one host in the last hour.
create index scan_request_host_created_idx on scan.scan_request (host, created_at);

alter table scan.target_day   enable row level security;
alter table scan.interest_day enable row level security;
revoke all on scan.target_day, scan.interest_day from public, anon, authenticated;

-- Give a target's slot back on the day the scan started (refund or abandoned scan).
create function scan.release_target(p_host text, p_created timestamptz)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update scan.target_day t set scans = t.scans - 1
   where t.target_key = p_host and t.day = (p_created at time zone 'utc')::date and t.scans > 0;
end;
$$;
revoke all on function scan.release_target(text, timestamptz) from public, anon, authenticated;

-- ---------------------------------------------------------------------------------------------
-- scan_begin(): as before, plus the per-target cap and the popular-target cache lifetime.
--   1 request count   2 ceiling   3 cache (normal or popular lifetime)   4 client daily
--   5 network daily   6 target cap (atomic check + increment)   7 global cap   8 spend and log
-- The target counter is one UPDATE ... WHERE scans < cap on a locked row, so two concurrent
-- requests cannot both take the last slot. When the global cap then refuses, the target slot is
-- given back in the same transaction.
-- ---------------------------------------------------------------------------------------------
drop function public.scan_begin(text, text, text, text, int, int, int, int, int);

create function public.scan_begin(
  p_ip_key            text,
  p_wide_key          text,
  p_host              text,
  p_mode              text,
  p_daily_limit       int,
  p_wide_limit        int,
  p_req_ceiling       int,
  p_global_cap        int,
  p_cache_ttl_sec     int,
  p_target_cap        int     default 0,
  p_target_exempt     boolean default false,
  p_popular_ttl_sec   int     default 0,
  p_stale_max_sec     int     default 0
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now      timestamptz := now();
  v_day      date := (v_now at time zone 'utc')::date;
  v_retry    int := greatest(1, ceil(extract(epoch from
               (((v_now at time zone 'utc')::date + 1)::timestamp - (v_now at time zone 'utc'))))::int);
  v_requests int;
  v_scans    int;
  v_wide     int;
  v_report   jsonb;
  v_cached   timestamptz;
  v_recent   int;
  v_tcap     int := least(greatest(coalesce(p_target_cap, 0), 0), 100000);
  v_target   boolean := false;
  v_id       uuid;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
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

  -- 3. cache hit: no scan spent. A popular target (3 or more live scans in the last hour) keeps
  --    its report for the longer popular lifetime.
  if p_cache_ttl_sec > 0 then
    select c.report, c.created_at into v_report, v_cached
      from scan.scan_cache c
     where c.host = p_host and c.mode = p_mode
       and c.created_at > v_now - make_interval(secs => greatest(p_cache_ttl_sec, coalesce(p_popular_ttl_sec, 0)));
    if found then
      if v_cached > v_now - make_interval(secs => p_cache_ttl_sec) then
        return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                  'cached_at', v_cached, 'retry_after', 0);
      end if;
      select count(*) into v_recent
        from scan.scan_request s
       where s.host = p_host and s.mode = p_mode and s.created_at > v_now - interval '1 hour'
         and (s.status is null or s.status = 200);
      if v_recent >= 3 then
        return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                  'cached_at', v_cached, 'retry_after', 0);
      end if;
    end if;
  end if;

  -- 4. per-client daily scans
  if v_scans >= p_daily_limit then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 5. per-network daily scans (the wider bucket)
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_wide_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.scans into v_wide;
  if v_wide >= p_wide_limit then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 6. per-target daily cap (example targets are exempt)
  if v_tcap > 0 and not coalesce(p_target_exempt, false) then
    insert into scan.target_day (target_key, day, scans) values (p_host, v_day, 0)
    on conflict (target_key, day) do nothing;
    update scan.target_day t set scans = t.scans + 1
     where t.target_key = p_host and t.day = v_day and t.scans < v_tcap;
    if not found then
      v_report := null;
      if coalesce(p_stale_max_sec, 0) > 0 then
        select c.report, c.created_at into v_report, v_cached
          from scan.scan_cache c
         where c.host = p_host and c.mode = p_mode
           and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
      end if;
      if v_report is not null then
        return jsonb_build_object('decision', 'target_cap', 'report', v_report,
                                  'cached_at', v_cached, 'retry_after', v_retry);
      end if;
      return jsonb_build_object('decision', 'target_cap', 'retry_after', v_retry);
    end if;
    v_target := true;
  end if;

  -- 7. global cap
  insert into scan.global_day (day, scans) values (v_day, 0) on conflict (day) do nothing;
  update scan.global_day g set scans = g.scans + 1 where g.day = v_day and g.scans < p_global_cap;
  if not found then
    if v_target then
      update scan.target_day t set scans = t.scans - 1 where t.target_key = p_host and t.day = v_day;
    end if;
    return jsonb_build_object('decision', 'global_cap', 'retry_after', v_retry);
  end if;

  -- 8. spend the scan on both buckets and log it
  update scan.quota_day q set scans = q.scans + 1
   where q.day = v_day and q.ip_key in (p_ip_key, p_wide_key);
  insert into scan.scan_request (host, mode, ip_key, wide_key) values (p_host, p_mode, p_ip_key, p_wide_key)
  returning id into v_id;

  return jsonb_build_object('decision', 'allowed', 'scan_id', v_id, 'retry_after', 0);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_finish(): unchanged except that a refund also gives the target slot back.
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
begin
  if p_status is null then
    raise exception 'status required' using errcode = '22023';
  end if;

  update scan.scan_request s
     set status = p_status, code = left(p_code, 64), duration_ms = p_duration_ms, cpu_ms = p_cpu_ms,
         score = p_score, ai_score = p_ai_score
   where s.id = p_id and s.status is null
  returning s.* into r;
  if not found then
    return jsonb_build_object('ok', false, 'reason', 'unknown_or_finished');
  end if;

  if p_refund then
    perform scan.release_slots(r.ip_key, r.wide_key, r.created_at);
    perform scan.release_target(r.host, r.created_at);
  elsif p_status = 200 and p_report is not null then
    insert into scan.scan_cache as c (host, mode, report, created_at)
    values (r.host, r.mode, p_report, now())
    on conflict (host, mode) do update set report = excluded.report, created_at = excluded.created_at;
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- interest_count(): one anonymous "team tier" click. Decisions: counted, duplicate (this client
-- already counted today), capped (the service-wide daily cap is reached). The client key is the
-- same HMAC the quota uses; the flag lives on its quota_day row, which is purged after a day.
-- ---------------------------------------------------------------------------------------------
create function public.interest_count(p_ip_key text, p_daily_cap int)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_day   date := (now() at time zone 'utc')::date;
  v_cap   int := least(greatest(coalesce(p_daily_cap, 5000), 1), 100000);
  v_count int;
begin
  if p_ip_key is null or length(p_ip_key) < 16 then
    raise exception 'ip_key required' using errcode = '22023';
  end if;

  insert into scan.quota_day as q (ip_key, day, scans, requests, interest)
  values (p_ip_key, v_day, 0, 0, true)
  on conflict (ip_key, day) do update set interest = true where q.interest = false;
  get diagnostics v_count = row_count;
  if v_count = 0 then
    return jsonb_build_object('decision', 'duplicate');
  end if;

  insert into scan.interest_day (day, clicks) values (v_day, 0) on conflict (day) do nothing;
  update scan.interest_day i set clicks = i.clicks + 1 where i.day = v_day and i.clicks < v_cap;
  if not found then
    update scan.quota_day q set interest = false where q.ip_key = p_ip_key and q.day = v_day;
    return jsonb_build_object('decision', 'capped');
  end if;
  return jsonb_build_object('decision', 'counted');
end;
$$;

-- interest_daily(): the daily counts of the last p_days days (1..365), newest first.
create function public.interest_daily(p_days int default 60)
returns jsonb
language sql
security definer
set search_path = ''
as $$
  select coalesce(jsonb_agg(jsonb_build_object('day', i.day, 'count', i.clicks) order by i.day desc), '[]'::jsonb)
    from scan.interest_day i
   where i.day > (now() at time zone 'utc')::date - least(greatest(coalesce(p_days, 60), 1), 365);
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_maintenance(): as before, plus target slots of abandoned scans, and the purge of
-- target_day (2 days) and interest_day (90 days).
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := (now() at time zone 'utc')::date;
  v_abandoned int := 0;
  v_quota int;
  v_global int;
  v_requests int;
  v_cache int;
  v_shared int;
  v_target int;
  v_interest int;
  r record;
begin
  -- Scans that started but never reported back (a crashed instance): close them and give the slots back.
  for r in
    select s.id, s.host, s.ip_key, s.wide_key, s.created_at
      from scan.scan_request s
     where s.status is null and s.created_at < now() - interval '5 minutes'
     for update skip locked
  loop
    update scan.scan_request s set status = 0, code = 'ABANDONED' where s.id = r.id;
    perform scan.release_slots(r.ip_key, r.wide_key, r.created_at);
    perform scan.release_target(r.host, r.created_at);
    v_abandoned := v_abandoned + 1;
  end loop;

  delete from scan.quota_day where day < v_today - 1;
  get diagnostics v_quota = row_count;
  delete from scan.global_day where day < v_today - 7;
  get diagnostics v_global = row_count;
  delete from scan.target_day where day < v_today - 1;
  get diagnostics v_target = row_count;
  delete from scan.interest_day where day < v_today - 90;
  get diagnostics v_interest = row_count;
  delete from scan.scan_request where created_at < now() - interval '14 days';
  get diagnostics v_requests = row_count;
  -- Cache rows are served only inside their TTL (at most a day) or as a stale answer for a capped
  -- target; keep them 2 days.
  delete from scan.scan_cache where created_at < now() - interval '2 days';
  get diagnostics v_cache = row_count;
  -- Shared reports are public for 30 days at most.
  delete from scan.shared_report where expires_at <= now();
  get diagnostics v_shared = row_count;
  return jsonb_build_object(
    'abandoned', v_abandoned, 'quota_day', v_quota, 'global_day', v_global,
    'target_day', v_target, 'interest_day', v_interest,
    'scan_request', v_requests, 'scan_cache', v_cache, 'shared_report', v_shared
  );
end;
$$;

revoke all on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  from public, anon, authenticated;
revoke all on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  from public, anon, authenticated;
revoke all on function public.scan_maintenance() from public, anon, authenticated;
revoke all on function public.interest_count(text, int) from public, anon, authenticated;
revoke all on function public.interest_daily(int) from public, anon, authenticated;
grant execute on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  to service_role;
grant execute on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  to service_role;
grant execute on function public.scan_maintenance() to service_role;
grant execute on function public.interest_count(text, int) to service_role;
grant execute on function public.interest_daily(int) to service_role;
