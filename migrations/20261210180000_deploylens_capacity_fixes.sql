-- deploylens capacity fixes, on top of 20261210120000_deploylens_capacity_interest.sql (which stays
-- as it was applied):
--   * lock order: every path that touches the counters now takes the rows in ONE order, the order
--     scan_begin already uses: quota_day (client, then network) -> target_day -> global_day. The
--     refund and abandoned-scan paths used global_day before target_day (and the earlier version
--     could take target_day before quota_day), which could deadlock against scan_begin. Refunds go
--     through scan.release_scan(), which follows that order. The functions also pin a lock_timeout so
--     a rare wait fails closed (the caller already treats a database error as busy) instead of piling up.
--   * owner lockout: one network may take at most 3 live scans of one target per UTC day, and a capped
--     target allows ONE live home-page scan per hour (the trickle) once its newest report is older
--     than 60 minutes, so a target's owner always sees a report at most about an hour old.
--   * popular targets: only when 3 or more DIFFERENT networks live-scanned it in the last hour, so one
--     client cannot make a target popular by scanning several paths; the report row is read from the
--     long window only then.
--   * a requester at their own limit still gets the stale report of a capped target (free).
--   * only a scan that really took a target slot gives it back (scan_request.target_counted).
--   * interest: a second choice ("no") in the same daily aggregate, and at most 2 counted clicks per
--     network per day (a flag counter on the network's own quota_day row).
set local lock_timeout = '5s';

alter table scan.target_day add column last_trickle_at timestamptz;
alter table scan.scan_request add column target_counted boolean not null default false;
alter table scan.quota_day add column interest_n int not null default 0 check (interest_n >= 0);
alter table scan.interest_day add column declines int not null default 0 check (declines >= 0);

-- Give a scan's slots back, in the one lock order: client and network -> target -> global.
create function scan.release_scan(
  p_ip_key text, p_wide_key text, p_host text, p_target_counted boolean, p_created timestamptz
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_day date := (p_created at time zone 'utc')::date;
begin
  update scan.quota_day q set scans = q.scans - 1
   where q.day = v_day and q.scans > 0 and q.ip_key in (p_ip_key, coalesce(p_wide_key, p_ip_key));
  if p_target_counted then
    update scan.target_day t set scans = t.scans - 1
     where t.target_key = p_host and t.day = v_day and t.scans > 0;
  end if;
  update scan.global_day g set scans = g.scans - 1 where g.day = v_day and g.scans > 0;
end;
$$;
revoke all on function scan.release_scan(text, text, text, boolean, timestamptz)
  from public, anon, authenticated;

-- ---------------------------------------------------------------------------------------------
-- scan_begin(): same signature as before.
--   1 request count   2 ceiling   3 cache (normal lifetime, or the popular one)
--   3b capped target with a report newer than 60 minutes -> that report
--   4 client daily    5 network daily   (both answer with the stale report when the target is capped)
--   6 target: network cap (3 per target per day), then the atomic daily counter, then the trickle
--   7 global cap      8 spend and log
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_begin(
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
set lock_timeout = '5s'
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
  v_distinct int;
  v_net      int;
  v_tcap     int := least(greatest(coalesce(p_target_cap, 0), 0), 100000);
  v_apply    boolean := false;
  v_capped   boolean := false;
  v_stale    jsonb;
  v_stale_at timestamptz;
  v_loaded   boolean := false;
  v_have     boolean := false;
  v_counted  boolean := false;
  v_trickle  boolean := false;
  v_id       uuid;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
  end if;
  v_apply := v_tcap > 0 and not coalesce(p_target_exempt, false);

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

  -- 3. cache hit: no scan spent
  if p_cache_ttl_sec > 0 then
    select c.report, c.created_at into v_report, v_cached
      from scan.scan_cache c
     where c.host = p_host and c.mode = p_mode
       and c.created_at > v_now - make_interval(secs => p_cache_ttl_sec);
    if found then
      return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                'cached_at', v_cached, 'retry_after', 0);
    end if;
    -- A popular target (3 or more different networks live-scanned it in the last hour) keeps its
    -- report for the longer lifetime. The report is only read when that applies.
    if coalesce(p_popular_ttl_sec, 0) > p_cache_ttl_sec then
      perform 1 from scan.scan_cache c
       where c.host = p_host and c.mode = p_mode
         and c.created_at > v_now - make_interval(secs => p_popular_ttl_sec);
      if found then
        select count(distinct s.wide_key) into v_distinct
          from scan.scan_request s
         where s.host = p_host and s.mode = p_mode and s.created_at > v_now - interval '1 hour'
           and (s.status is null or s.status = 200);
        if v_distinct >= 3 then
          select c.report, c.created_at into v_report, v_cached
            from scan.scan_cache c
           where c.host = p_host and c.mode = p_mode
             and c.created_at > v_now - make_interval(secs => p_popular_ttl_sec);
          if found then
            return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                      'cached_at', v_cached, 'retry_after', 0);
          end if;
        end if;
      end if;
    end if;
  end if;

  -- 3b. a target already at its daily cap: a stored report newer than 60 minutes is the answer;
  --     an older one is kept for the refusals and the trickle below.
  if v_apply then
    select (t.scans >= v_tcap) into v_capped
      from scan.target_day t where t.target_key = p_host and t.day = v_day;
    v_capped := coalesce(v_capped, false);
    if v_capped and coalesce(p_stale_max_sec, 0) > 0 then
      select c.report, c.created_at into v_stale, v_stale_at
        from scan.scan_cache c
       where c.host = p_host and c.mode = p_mode
         and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
      v_have := found;
      v_loaded := true;
      if v_have and v_stale_at > v_now - interval '60 minutes' then
        return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                  'cached_at', v_stale_at, 'retry_after', v_retry);
      end if;
    end if;
  end if;

  -- 4. per-client daily scans (a capped target still gets its free stale report)
  if v_scans >= p_daily_limit then
    if v_have then
      return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                'cached_at', v_stale_at, 'retry_after', v_retry);
    end if;
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 5. per-network daily scans (the wider bucket)
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_wide_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.scans into v_wide;
  if v_wide >= p_wide_limit then
    if v_have then
      return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                'cached_at', v_stale_at, 'retry_after', v_retry);
    end if;
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 6. per-target limits (example targets are exempt)
  if v_apply then
    -- One network may take at most 3 live scans of one target per UTC day.
    select count(*) into v_net
      from scan.scan_request s
     where s.host = p_host and s.mode = p_mode and s.wide_key = p_wide_key
       and s.created_at >= (v_day::timestamp at time zone 'utc')
       and (s.status is null or s.status = 200);
    if v_net >= 3 then
      if not v_loaded and coalesce(p_stale_max_sec, 0) > 0 then
        select c.report, c.created_at into v_stale, v_stale_at
          from scan.scan_cache c
         where c.host = p_host and c.mode = p_mode
           and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
        v_have := found;
        v_loaded := true;
      end if;
      if v_have then
        return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                  'cached_at', v_stale_at, 'retry_after', v_retry);
      end if;
      return jsonb_build_object('decision', 'target_cap', 'retry_after', v_retry);
    end if;

    -- The daily counter: one UPDATE on a locked row, so two requests cannot both take the last slot.
    insert into scan.target_day (target_key, day, scans) values (p_host, v_day, 0)
    on conflict (target_key, day) do nothing;
    update scan.target_day t set scans = t.scans + 1
     where t.target_key = p_host and t.day = v_day and t.scans < v_tcap;
    if found then
      v_counted := true;
    else
      -- Capped. Once the newest report is older than 60 minutes ONE live home-page scan per hour
      -- is let through (the trickle), so the target's owner still sees a recent report.
      if not v_loaded and coalesce(p_stale_max_sec, 0) > 0 then
        select c.report, c.created_at into v_stale, v_stale_at
          from scan.scan_cache c
         where c.host = p_host and c.mode = p_mode
           and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
        v_have := found;
        v_loaded := true;
      end if;
      if coalesce(p_stale_max_sec, 0) > 0 and (not v_have or v_stale_at <= v_now - interval '60 minutes') then
        update scan.target_day t set last_trickle_at = v_now
         where t.target_key = p_host and t.day = v_day
           and (t.last_trickle_at is null or t.last_trickle_at < v_now - interval '1 hour');
        if found then
          v_trickle := true;
        end if;
      end if;
      if not v_trickle then
        if v_have then
          return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                    'cached_at', v_stale_at, 'retry_after', v_retry);
        end if;
        return jsonb_build_object('decision', 'target_cap', 'retry_after', v_retry);
      end if;
    end if;
  end if;

  -- 7. global cap
  insert into scan.global_day (day, scans) values (v_day, 0) on conflict (day) do nothing;
  update scan.global_day g set scans = g.scans + 1 where g.day = v_day and g.scans < p_global_cap;
  if not found then
    if v_counted then
      update scan.target_day t set scans = t.scans - 1 where t.target_key = p_host and t.day = v_day;
    end if;
    if v_trickle then
      update scan.target_day t set last_trickle_at = null where t.target_key = p_host and t.day = v_day;
    end if;
    return jsonb_build_object('decision', 'global_cap', 'retry_after', v_retry);
  end if;

  -- 8. spend the scan on both buckets and log it
  update scan.quota_day q set scans = q.scans + 1
   where q.day = v_day and q.ip_key in (p_ip_key, p_wide_key);
  insert into scan.scan_request (host, mode, ip_key, wide_key, target_counted)
  values (p_host, p_mode, p_ip_key, p_wide_key, v_counted)
  returning id into v_id;

  return jsonb_build_object('decision', 'allowed', 'scan_id', v_id, 'retry_after', 0);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_finish(): a refund gives the slots back through release_scan (one lock order).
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
set lock_timeout = '5s'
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
    perform scan.release_scan(r.ip_key, r.wide_key, r.host, r.target_counted, r.created_at);
  elsif p_status = 200 and p_report is not null then
    insert into scan.scan_cache as c (host, mode, report, created_at)
    values (r.host, r.mode, p_report, now())
    on conflict (host, mode) do update set report = excluded.report, created_at = excluded.created_at;
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- scan_maintenance(): abandoned scans go through release_scan too.
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
set lock_timeout = '5s'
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
    select s.id, s.host, s.ip_key, s.wide_key, s.target_counted, s.created_at
      from scan.scan_request s
     where s.status is null and s.created_at < now() - interval '5 minutes'
     order by s.created_at
     for update skip locked
  loop
    update scan.scan_request s set status = 0, code = 'ABANDONED' where s.id = r.id;
    perform scan.release_scan(r.ip_key, r.wide_key, r.host, r.target_counted, r.created_at);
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

-- ---------------------------------------------------------------------------------------------
-- interest_count(): one anonymous answer to "would your team use a team tier", 'team' (yes) or 'no'.
-- Decisions: counted, duplicate (this client, or this network's 2 clicks, already counted today),
-- capped (the service-wide daily cap is reached). The flags live on the pseudonymous quota_day
-- rows (the keyed hashes the quota already holds), which are purged after a day.
-- ---------------------------------------------------------------------------------------------
drop function public.interest_count(text, int);

create function public.interest_count(p_ip_key text, p_wide_key text, p_choice text, p_daily_cap int)
returns jsonb
language plpgsql
security definer
set search_path = ''
set lock_timeout = '5s'
as $$
declare
  v_day   date := (now() at time zone 'utc')::date;
  v_cap   int := least(greatest(coalesce(p_daily_cap, 5000), 1), 100000);
  v_count int;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
  end if;
  if p_choice is null or p_choice not in ('team', 'no') then
    raise exception 'choice must be team or no' using errcode = '22023';
  end if;

  -- one counted answer per client per day
  insert into scan.quota_day as q (ip_key, day, scans, requests, interest)
  values (p_ip_key, v_day, 0, 0, true)
  on conflict (ip_key, day) do update set interest = true where q.interest = false;
  get diagnostics v_count = row_count;
  if v_count = 0 then
    return jsonb_build_object('decision', 'duplicate');
  end if;

  -- at most 2 counted answers per network per day
  insert into scan.quota_day as q (ip_key, day, scans, requests, interest_n)
  values (p_wide_key, v_day, 0, 0, 1)
  on conflict (ip_key, day) do update set interest_n = q.interest_n + 1 where q.interest_n < 2;
  get diagnostics v_count = row_count;
  if v_count = 0 then
    update scan.quota_day q set interest = false where q.ip_key = p_ip_key and q.day = v_day;
    return jsonb_build_object('decision', 'duplicate');
  end if;

  insert into scan.interest_day (day, clicks, declines) values (v_day, 0, 0) on conflict (day) do nothing;
  update scan.interest_day i
     set clicks = i.clicks + (p_choice = 'team')::int, declines = i.declines + (p_choice = 'no')::int
   where i.day = v_day and i.clicks + i.declines < v_cap;
  if not found then
    update scan.quota_day q set interest = false where q.ip_key = p_ip_key and q.day = v_day;
    update scan.quota_day q set interest_n = q.interest_n - 1
     where q.ip_key = p_wide_key and q.day = v_day and q.interest_n > 0;
    return jsonb_build_object('decision', 'capped');
  end if;
  return jsonb_build_object('decision', 'counted');
end;
$$;

-- interest_daily(): the daily counts of the last p_days days (1..365), newest first.
create or replace function public.interest_daily(p_days int default 60)
returns jsonb
language sql
security definer
set search_path = ''
as $$
  select coalesce(
    jsonb_agg(jsonb_build_object('day', i.day, 'yes', i.clicks, 'no', i.declines) order by i.day desc),
    '[]'::jsonb)
    from scan.interest_day i
   where i.day > (now() at time zone 'utc')::date - least(greatest(coalesce(p_days, 60), 1), 365);
$$;

revoke all on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  from public, anon, authenticated;
revoke all on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  from public, anon, authenticated;
revoke all on function public.scan_maintenance() from public, anon, authenticated;
revoke all on function public.interest_count(text, text, text, int) from public, anon, authenticated;
revoke all on function public.interest_daily(int) from public, anon, authenticated;
grant execute on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  to service_role;
grant execute on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  to service_role;
grant execute on function public.scan_maintenance() to service_role;
grant execute on function public.interest_count(text, text, text, int) to service_role;
grant execute on function public.interest_daily(int) to service_role;
